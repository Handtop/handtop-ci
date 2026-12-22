"""Run a stock migration or a bridge update on a disposable native ARM64 runner."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time

REPO = "Handtop/handtop-ci"
HISTORIC = "0d7ee0629ca22b9803dc194208ee5b80d8fe2cad"
KEY_SHA = "95c524cec0d8516a8dfb1a8167df0540a361c1c70ce92b560d8cfaf81fab6684"
FPR = "EF04B02F6569FB6FC8EAF9C5F5962C429E9C69FF"
BRIDGE = "2db2da51361b47b7b3044f6e9988b083c362456f10e0f350914ddb6ee87ae4fb"
# Image date and compressed image SHA-256.
IMAGES = {
    "v0.4.0": ("20261112", "ab61303d49dff6b77d5131f80630b5d2d8dd3883c67b0286b14265ae59b00d32"),
    "v0.4.1": ("20261118", "8290e50d26df41f5039f7c0864bd0472a56d80ddc2ed817ff34f684151a8af01"),
}
JUMP = "v0.6.3"
CASES = {**IMAGES, JUMP: (
    "20261217", "90504ac436c261987f0e68aadfa78d494d06d2a5bdf4094d253d8412e54d0443")}
SHA = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
ID = r"ci-[0-9a-f]{32}"
VERSION = r"\d+\.\d+\.\d+(?:\+\d{12}\.g[0-9a-f]{7,40})?"
FILE = r"Packages|Release|[a-z0-9][a-z0-9+._~-]*_(?:arm64|all)\.deb"


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args, cwd=None):
    return sp.check_output(args, cwd=cwd, stderr=sp.STDOUT, text=True, timeout=420).strip()


def fetch(url, path, limit, digest=None):
    run("curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
        "--max-filesize", str(limit), "--retry", "2", "--max-time", "120", "-o", path, url)
    need(path.is_file() and 0 < path.stat().st_size <= limit, "download size")
    if digest:
        need(sha(path) == digest, "download digest")


def checkout(folder, name, revision):
    need(re.fullmatch(COMMIT, revision), "commit")
    run("git", "init", "-q", folder)
    url = f"https://github.com/Handtop/{name}.git"
    run("git", "fetch", "-q", "--depth=1", "--no-tags", url, revision, cwd=folder)
    run("git", "checkout", "--detach", "-q", "FETCH_HEAD", cwd=folder)
    need(run("git", "rev-parse", "HEAD", cwd=folder) == revision, "checkout")
    return url


def read_manifest(path, build_id, digest):
    need(re.fullmatch(ID, build_id) and re.fullmatch(SHA, digest) and sha(path) == digest,
         "invalid request")
    data = json.loads(path.read_bytes())
    need(data.get("schema") == 1 and data["build_id"] == build_id and
         data["kind"] in ("pilot", "test", "release") and data["bridge"] == BRIDGE and
         re.fullmatch(COMMIT, data["source"]) and re.fullmatch(COMMIT, data["archive"]) and
         re.fullmatch(VERSION, data["version"]) and re.fullmatch(SHA, data["bundle"]) and
         (data["kind"] == "release") == ("+" not in data["version"]), "bad manifest")
    if "+" in data["version"]:
        need(data["source"].startswith(data["version"].split(".g")[-1]), "wrong candidate")
    files = data["files"]
    need(3 <= len(files) <= 128 and {"Packages", "Release"} <= set(files) and all(
        re.fullmatch(FILE, name) and re.fullmatch(SHA, h) for name, h in files.items()),
        "invalid package inventory")
    return data


def unpack(bundle, dest, manifest):
    need(sha(bundle) == manifest["bundle"], "candidate digest")
    dest.mkdir()
    seen = set()
    with tarfile.open(bundle, mode="r:") as archive:
        for item in archive:
            name = item.name
            need(name in manifest["files"] and name not in seen and item.isreg()
                 and re.fullmatch(FILE, name) and 0 < item.size <= 128 * 1024**2
                 and item.sparse is None, "invalid archive entry")
            path = dest / name
            with archive.extractfile(item) as src, path.open("xb") as out:
                shutil.copyfileobj(src, out)
            need(sha(path) == manifest["files"][name], "package digest")
            seen.add(name)
    need(seen == set(manifest["files"]), "incomplete archive")
    versions = re.findall(r"^Package: handtop\nVersion: (\S+)$",
                          (dest / "Packages").read_text(), re.M)
    need(versions == [manifest["version"]], "candidate version")


def verify_tree(src, apt, gnupg):
    key = src / "overlay/usr/share/keyrings/handtop-archive.asc"
    record = src / "build/pkg/bridge.txt"
    need(sha(key) == KEY_SHA and sha(record) == BRIDGE, "archive trust inputs")
    gnupg.mkdir(mode=0o700)
    run("gpg", "--batch", "--homedir", gnupg, "--import", key)
    run("python3", "-B", src / "tools/apt/verify-tree.py", apt,
        "--gnupghome", gnupg, "--fpr", FPR, "--key", key, "--checkout",
        "--require-migrate", "--bridge", record, "--nonempty", "trixie-stable",
        "--nonempty", "trixie-bridge", "--min-valid-days", "0")


def image_name(stock):
    model = "-rg35xx-h" if stock == JUMP else ""
    return f"handtop-{CASES[stock][0]}-{stock}{model}.img.xz"


def label(stock, version):
    return f"{image_name(stock)} to {version}" if stock == JUMP else stock


def pilot_expectation(stock):
    """Frozen for the legacy migration workflow. Candidate jobs use their saved plan."""
    count, digest = {
        "v0.4.0": (65, "262d2ec88263a470794cc900c9d4780c9d69d0843a83c7717ad126c006ddad92"),
        "v0.4.1": (64, "320ad66f597c1dbd98192d2b0a7e83bce3e73bd218432aa956d705a1379bd35c"),
        "v0.6.3": (21, "0000c1cc65dbeba0d6b52b75fd230b62d738d5bf072a840d027ad59a0a3e7912"),
    }[stock]
    return dict(count=count, sha256=digest)


def check_log(text, stock, version, *, expected):
    count = expected["count"]
    lines = text.splitlines(keepends=True)
    need(lines and lines[-1] == f"{label(stock, version)}: {count} passed, 0 failed\n" and
         not any(re.match(r"^(FAIL|SKIP|SKIPPED)\b", s) for s in lines), "missing test summary")
    passed = [s for s in lines if s.startswith("PASS:")]
    target = (f"PASS: Handtop's packages at {version} (forward again)\n" if stock == JUMP
              else f"PASS: Handtop at {version}\n")
    need(target in passed and len(passed) == count, "version or count")
    need(all(re.fullmatch(r"PASS: [^\n\r]+\n", s) and "@candidate" not in s for s in passed),
         "malformed upgrade assertion")
    normalized = "".join(passed).replace(version, "@candidate")
    need(hashlib.sha256(normalized.encode()).hexdigest() == expected["sha256"], "assertions changed")
    return passed


def execute(work, image, version, report, *, expected, trial_script=""):
    command = [
        "sudo", "-n", "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
        "-p", "CPUAccounting=yes", "-p", "MemoryAccounting=yes", "-p", "RuntimeMaxSec=2700",
        "unshare", "--mount", "--propagation", "private", "--", "/bin/bash", "-c", r"""
set -uo pipefail
cd "$1/source" || exit 1
export HANDTOP_TEST_ARCHIVE="$1/r1" HANDTOP_ARCHIVE_TREE="$1/apt"
export PYTHONDONTWRITEBYTECODE=1
bash "$3" "$2"
rc=$?
if [[ $rc == 0 && -n $4 ]]; then
    bash "$4"
    rc=$?
fi
cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
echo "RESOURCES $(awk '/^usage_usec/ {print $2}' "$cg/cpu.stat") $(cat "$cg/memory.peak")"
exit "$rc"
""", "bridge", work, image,
        "tools/jump-test.sh" if report["stock"] == JUMP else "tools/migrate-test.sh", trial_script]
    log = work / "migration.log"
    start = time.monotonic()
    disk = shutil.disk_usage(work).free
    low = disk
    with log.open("xb") as stream:
        proc = sp.Popen(command, stdout=stream, stderr=sp.STDOUT)
        while proc.poll() is None:
            low = min(low, shutil.disk_usage(work).free)
            time.sleep(1)
    text = log.read_text(errors="replace")
    report.update(exit_code=proc.returncode, seconds=round(time.monotonic()-start, 2),
                  disk_used_mib=(disk-low)//2**20,
                  passed=sum(s.startswith("PASS: ") for s in text.splitlines()))
    match = re.search(r"^RESOURCES (\d+) (\d+)\n\Z", text, re.M)
    need(match and proc.returncode == 0, "migration or cleanup failed")
    report.update(cpu_seconds=int(match[1])/1e6, peak_mib=round(int(match[2])/2**20, 2))
    need(not run("sudo", "-n", "losetup", "-ln", "-O", "BACK-FILE").count(str(work)),
         "loop still attached")
    report["checks"] = check_log(text[:match.start()], report["stock"], version, expected=expected)


def main():
    stock = os.environ["STOCK"]
    image_sha = CASES[stock][1]
    bid, digest = os.environ["BUILD_ID"], os.environ["MANIFEST_SHA256"]
    need(re.fullmatch(ID, bid) and re.fullmatch(SHA, digest), "invalid identifiers")
    report = dict(build_id=bid, manifest=digest, stock=stock, image=image_sha,
                  run_id=int(os.environ["GITHUB_RUN_ID"]), attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
                  workflow=os.environ["GITHUB_SHA"], result="FAIL", stage="runner")
    try:
        need(platform.machine() == "aarch64" and os.environ["GITHUB_REPOSITORY"] == REPO,
             "unexpected runner")
        run("sudo", "-n", "true")
        run("sudo", "-n", "losetup", "--find")
        for dep in ("xz", "gpg", "rsync", "git", "curl", "systemd-run"):
            need(shutil.which(dep), "missing host tool")
        work = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
        need(shutil.disk_usage(work).free >= 9*1024**3, "disk space")
        report["stage"] = "candidate"
        url = f"https://github.com/{REPO}/releases/download/{bid}"
        fetch(url + "/manifest.json", work/"manifest.json", 65536, digest)
        m = read_manifest(work/"manifest.json", bid, digest)
        need(m["kind"] in ("pilot", "release"), "trial requires the candidate workflow")
        report.update({k:m[k] for k in ("source", "version", "archive", "bridge", "bundle", "kind")})
        fetch(url + "/r1.tar", work/"r1.tar", 256*1024**2, m["bundle"])
        unpack(work/"r1.tar", work/"r1", m)
        src, apt = work/"source", work/"apt"
        report["stage"] = "source"
        origin = checkout(src, "handtop", m["source"])
        run("git", "fetch", "-q", "--depth=1", "--no-tags", origin, "refs/tags/v0.6.2:refs/tags/v0.6.2",
            cwd=src)
        need(run("git", "rev-parse", "v0.6.2^{commit}", cwd=src) == HISTORIC, "historical tag")
        if m["kind"] == "release":
            run("git", "tag", "v"+m["version"], m["source"], cwd=src)
        report["stage"] = "archive"
        checkout(apt, "handtop-apt", m["archive"])
        verify_tree(src, apt, work/"gnupg")
        report["stage"] = "image"
        name = image_name(stock)
        base = f"https://github.com/Handtop/handtop/releases/download/{stock}/{name}"
        fetch(base+".sha256", work/"checksum", 4096)
        need((work/"checksum").read_text().split() == [image_sha, name], "image sidecar")
        fetch(base, work/name, 1024**3, image_sha)
        report["stage"] = "jump" if stock == JUMP else "migration"
        execute(work, work/name, m["version"], report, expected=pilot_expectation(stock))
        report.update(result="PASS", stage="complete")
    except Exception:
        # Raw package and child-process output may contain local paths.
        print("::error::Check failed during", report["stage"], "after", report.get("passed",0), "checks")
        return 1
    finally:
        Path("report.json").write_text(json.dumps(report, indent=2)+"\n")
    print(stock, "passed", report["passed"], "checks in", report["seconds"], "seconds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
