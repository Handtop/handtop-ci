"""Run the Update suite against a prepared ARM64 candidate in a disposable checkout."""
from pathlib import Path
from datetime import datetime
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time


ANCHOR = 'HANDTOP_FFMPEG_PKGS="$SRC_WORK/pkg-ffmpeg" "$TOP/build/09b-packages.sh"\n'
VERIFY = ('python3 -IB "$CI_VERIFIER" "$SRC_WORK/rootfs" "$ROOTFS" '
          '"$WORK/pkg/packages.txt" "$SRC_WORK/Packages"\n')
VERIFIED = "Update payloads verified"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
DEV = VERSION + r"\+([0-9]{12})\.g([0-9a-f]{7,40})"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    need(path.is_file() and not path.is_symlink(), "invalid file")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build_stamp(kind, version):
    if kind == "release":
        need(re.fullmatch(VERSION, version), "expected release version")
        return None
    match = re.fullmatch(DEV, version)
    need(kind == "test" and match, "expected test build version")
    datetime.strptime(match[1], "%Y%m%d%H%M")
    return match[1]


def validate_update(report, version, kind="release", *, expected):
    """Check the ordered evidence against the saved plan for this build."""
    build_stamp(kind, version)
    need(type(report) is dict and {"checks", "passed", "exit_code", "payload_verified",
                                   "checks_sha256"} <= report.keys(), "missing Update evidence")
    lines = report["checks"]
    need(type(report["passed"]) is int and
         report["passed"] == expected["count"] and type(report["exit_code"]) is int and
         report["exit_code"] == 0 and report["payload_verified"] is True and
         isinstance(lines, list) and len(lines) == report["passed"], "invalid Update evidence")
    need(all(isinstance(s, str) and re.fullmatch(r"PASS: [^\n\r]+\n", s)
             and "@candidate" not in s for s in lines), "malformed Update assertion")
    # Keep the test package suffix (+t2) when normalizing the candidate version.
    normalized = "".join(lines).replace("Handtop at " + version, "Handtop at @candidate")
    need(hashlib.sha256(normalized.encode()).hexdigest() == expected["sha256"] ==
         report["checks_sha256"], "Update assertions changed")
    return True


def parse_log(text, version, kind="release", *, expected):
    lines = text.splitlines(keepends=True)
    need(lines and lines[-1] == f"update-test: {expected['count']} passed, 0 failed\n" and
         lines.count(VERIFIED + "\n") == 1 and
         not any(re.match(r"^(FAIL|SKIP|SKIPPED)\b", s) for s in lines),
         "incomplete Update suite")
    checks = [s for s in lines if s.startswith("PASS:")]
    result = dict(checks=checks, checks_sha256=expected["sha256"], passed=len(checks),
                  exit_code=0, payload_verified=True)
    validate_update(result, version, kind, expected=expected)
    return result


def _anchor(text):
    need(text.count(ANCHOR) == 1 and "\n"+ANCHOR in text and VERIFY not in text and
         "export -f date" not in text,
         "review the Update suite after its package setup changed")


def dev_script(text, version):
    """Match the development package minute without changing Git or the system clock."""
    _anchor(text)
    stamp = build_stamp("test", version)
    return text.replace(ANCHOR, r"""(
date() {
  if [[ $0 == */build/09b-packages.sh && $# == 2 && $1 == -u && $2 == +%Y%m%d%H%M ]]; then
    printf '%s\n' '@minute@'
  else
    command date "$@"
  fi
}
export -f date
""".replace("@minute@", stamp) + ANCHOR + ")\n")


def checked_script(text, dev_version=None):
    # Inspect the reinstalled files before the test deliberately modifies them.
    # The original checkout and the suite's cleanup trap stay intact.
    _anchor(text)
    if dev_version is not None:
        text = dev_script(text, dev_version)
        return text.replace(ANCHOR+")\n", ANCHOR+")\n"+VERIFY)
    return text.replace(ANCHOR, ANCHOR+VERIFY)


def inventory(root, packages):
    """Compare dpkg payloads. Logs, package databases and build-time DNS are transient."""
    paths, files = set(), {}
    for name in packages:
        base = root / "var/lib/dpkg/info"
        indexes = [p for p in (base/(name+".list"), base/(name+":arm64.list")) if p.exists()]
        need(len(indexes) == 1 and not indexes[0].is_symlink(), "missing package list")
        items = frozenset(indexes[0].read_text().splitlines())
        need(items and all(p.startswith("/") and not p.startswith("//") and ".." not in p.split("/")
                           for p in items), "invalid package list")
        files[name] = items
        paths.update(items - {"/.", "/"})

    links = {}
    for item in sorted(paths):
        path = root/item[1:]
        need(path.parent.resolve(strict=True) == path.parent, "link in package path")
        meta = path.lstat()
        attrs = {key: os.getxattr(path, key, follow_symlinks=False)
                 for key in os.listxattr(path, follow_symlinks=False)}
        if stat.S_ISREG(meta.st_mode):
            data = (sha(path), meta.st_nlink, links.setdefault((meta.st_dev, meta.st_ino), item))
        elif stat.S_ISLNK(meta.st_mode):
            data = os.readlink(path)
        else:
            need(stat.S_ISDIR(meta.st_mode), "unexpected package file type")
            data = None
        files[item] = (meta.st_mode, meta.st_uid, meta.st_gid, attrs, data)
    return files


def release_index(path):
    packages = {}
    for paragraph in path.read_text().strip().split("\n\n"):
        fields = dict(s.split(": ", 1) for s in paragraph.splitlines()
                      if not s.startswith(" ") and ": " in s)
        name = fields["Package"]
        filename = fields["Filename"].removeprefix("./")
        need(name not in packages and re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name)
             and re.fullmatch(re.escape(name) + r"_[a-z0-9+.~-]+_(all|arm64)\.deb", filename),
             "bad release index")
        packages[name] = fields
    need({"handtop", "handtop-core", "ffmpeg"} <= packages.keys(), "incomplete release index")
    return packages


def compare_payloads(original, installed, package_list, release):
    packages = release_index(release)
    rebuilt = set()
    for line in package_list.read_text().splitlines():
        name, version, arch, digest = line.split()
        need(name in packages and name not in rebuilt, "unexpected package")
        rebuilt.add(name)
        fields = packages[name]
        # The harness repacks Handtop. Compare its installed files and metadata below.
        # FFmpeg comes from r1 without repacking until the intentional version bump.
        need(fields["Version"] == version and fields["Architecture"] == arch and
             (name.startswith("handtop") or fields["SHA256"] == digest), "package mismatch")
    need(rebuilt == packages.keys(), "missing rebuilt package")
    before, after = inventory(original, packages), inventory(installed, packages)
    if before != after:
        # Keep directory checks strict. Distinguish metadata drift without logging paths.
        directory_only = all(path.startswith("/") and path in after and
                             stat.S_ISDIR(value[0]) and stat.S_ISDIR(after[path][0])
                             for path, value in before.items() if value != after.get(path))
        raise ValueError("directory metadata changed" if directory_only
                         else "installed payloads changed after rebuild")


def stage_inputs(work, r1, manifest, descriptor):
    # This entry point runs in the collector's module context, never the root verifier.
    import ci_plan
    ci_plan.check_version(manifest["kind"], manifest["source"], manifest["version"])
    ci_plan.check_reference({key: descriptor.get(key) for key in ("platform", "model", "ram")})
    build_stamp(manifest["kind"], manifest["version"])
    need(descriptor["version"] == "v" + manifest["version"] and
         all(descriptor.get(k) == manifest[k] for k in ("source", "build_id", "kind")),
         "candidate mismatch")
    kernel = work/"KERNEL"
    abi = work/"rootfs/etc/handtop/boot-abi"
    kernel_sha = sha(kernel)
    need(kernel_sha == descriptor["assets"]["KERNEL"] and sha(abi) == descriptor["boot_abi_sha256"]
         and re.findall(r"^platform=(.+)$", abi.read_text(), re.M) == [descriptor["platform"]]
         and re.findall(r"^kernel_sha256=(.+)$", abi.read_text(), re.M) == [kernel_sha],
         "kernel mismatch")
    boot = work/"rocknix"
    boot.mkdir()
    (boot/"boot").mkdir()
    shutil.copyfile(kernel, boot/"boot/KERNEL")
    need(sha(boot/"boot/KERNEL") == kernel_sha, "kernel copy failed")
    dest = work/"pkg-ffmpeg"
    dest.mkdir()
    need(sha(r1/"Packages") == manifest["files"]["Packages"], "bad package index")
    shutil.copyfile(r1/"Packages", work/"Packages")
    packages = release_index(work/"Packages")
    need({p["Filename"].removeprefix("./") for p in packages.values()} ==
         set(manifest["files"]) - {"Packages", "Release"}, "wrong package inventory")
    for name, fields in packages.items():
        if name.startswith("handtop"):
            need(fields["Version"] == manifest["version"], "wrong Handtop package version")
            continue
        filename = fields["Filename"].removeprefix("./")
        digest = manifest["files"][filename]
        need(fields["Version"] == packages["ffmpeg"]["Version"]
             and sha(r1/filename) == fields["SHA256"] == digest, "invalid FFmpeg package")
        shutil.copyfile(r1/filename, dest/filename)
        need(sha(dest/filename) == digest, "FFmpeg copy failed")


def check_source(source, manifest):
    def git(*args):
        return sp.check_output(["git", "-C", source, *args], stderr=sp.DEVNULL,
                               timeout=60, text=True).strip()

    version = manifest["version"]
    stamp = build_stamp(manifest["kind"], version)
    need(git("rev-parse", "HEAD") == manifest["source"] and
         not git("status", "--porcelain", "--untracked-files=no"), "wrong Update checkout")
    if stamp is None:
        need(git("rev-parse", f"refs/tags/v{version}^{{commit}}") == manifest["source"],
             "wrong Update release tag")
    else:
        need(not git("tag", "--points-at", "HEAD") and
             git("rev-parse", "--short=7", "HEAD") == version.split(".g")[-1],
             "unexpected development tag or revision")


class UpdateFailure(ValueError):
    """A fixed stage and a count are safe to include in a failed report."""
    def __init__(self, stage, text, limit):
        self.stage = stage
        self.passed = min(limit, len(re.findall(r"^PASS: ", text, re.M)))
        super().__init__("Update " + stage + " failed")


def run_update(source, work, r1, manifest, descriptor, *, expected, trial_script=""):
    """Run after ci_root.prepare and extraction of the verified r1 archive."""
    source, work, r1 = (Path(p).resolve(strict=True) for p in (source, work, r1))
    need(platform.machine() == "aarch64" and (work/"rootfs").is_dir() and
         not (work/"rootfs").is_symlink(), "expected prepared ARM64 root")
    need(shutil.disk_usage(source).free >= descriptor["root_bytes"] + 2*1024**3,
         "insufficient disk space")
    check_source(source, manifest)
    stage_inputs(work, r1, manifest, descriptor)
    script = source/"tools/update-test.sh"
    contents = checked_script(script.read_text(),
                              manifest["version"] if manifest["kind"] == "test" else None)
    scratch = Path(tempfile.mkdtemp(dir=source, prefix="update-work-"))
    command = [
        "sudo", "-n", "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
        "-p", "CPUAccounting=yes", "-p", "MemoryAccounting=yes", "-p", "RuntimeMaxSec=2700",
        "unshare", "--mount", "--propagation", "private", "--", "/bin/bash", "-c", r"""
set -uo pipefail
cd "$1" || exit 1
if [[ $6 == release ]]; then export HANDTOP_RELEASE=1; else unset HANDTOP_RELEASE; fi
export SRC_WORK="$2" WORK="$3" CI_VERIFIER="$4" PYTHONDONTWRITEBYTECODE=1
export PLATFORM="$7" RAM_TYPE="$8"
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$1"
umask 022
bash -c "$(cat "$5")" "$1/tools/update-test.sh"
rc=$?
if [[ $rc == 0 && -n $9 ]]; then
    bash "$9"
    rc=$?
fi
cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
echo "RESOURCES $(awk '/^usage_usec/ {print $2}' "$cg/cpu.stat") $(cat "$cg/memory.peak")"
exit "$rc"
""", "update", source, work, scratch, Path(__file__).resolve(), scratch/"suite.sh",
        manifest["kind"], descriptor["platform"], descriptor["ram"], trial_script]
    (scratch/"suite.sh").write_text(contents)
    start = time.monotonic()
    disk = low = shutil.disk_usage(source).free
    with tempfile.TemporaryFile() as stream:
        with sp.Popen(command, stdin=sp.DEVNULL, stdout=stream, stderr=sp.STDOUT) as proc:
            while proc.poll() is None:
                low = min(low, shutil.disk_usage(source).free)
                time.sleep(1)
        stream.seek(0)
        text = stream.read().decode(errors="replace")
    if proc.returncode:
        raise UpdateFailure("suite", text, expected["count"])
    resources = re.search(r"^RESOURCES (\d+) (\d+)\n\Z", text, re.M)
    if not resources or {p.name for p in scratch.iterdir()} != {"suite.sh"}:
        raise UpdateFailure("accounting", text, expected["count"])
    try:
        result = parse_log(text[:resources.start()], manifest["version"], manifest["kind"],
                           expected=expected)
    except ValueError:
        raise UpdateFailure("evidence", text, expected["count"]) from None
    result.update(seconds=round(time.monotonic()-start, 2), cpu_seconds=int(resources[1])/1e6,
                  peak_mib=round(int(resources[2])/2**20, 2), disk_used_mib=(disk-low)//2**20)
    return result


if __name__ == "__main__":
    compare_payloads(*map(Path, sys.argv[1:]))
    print(VERIFIED)
