"""Receive a pinned root partition and kernel on a disposable Linux runner."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import ci_plan


MIB = 1 << 20
SHA = r"[0-9a-f]{64}"
ASSETS = {"KERNEL": 128 * MIB, "root.ext4.zst": 2048 * MIB}
FIELDS = {"schema", "kind", "platform", "model", "ram", "build_id", "source", "version", "manifest", "image",
          "image_sha256", "root_offset", "root_bytes", "root_sha256",
          "boot_abi_sha256", "assets"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "duplicate descriptor field")
    return data


def image_date(name, kind, version, source, reference):
    """Validate the same image naming rules as 10-image.sh against reviewed inputs."""
    ci_plan.check_reference(reference)
    require(type(version) is str and version.startswith("v") and type(name) is str,
            "image identity")
    ci_plan.check_version(kind, source, version[1:])
    label = version
    if kind == "test":
        # Package builds request a seven-character abbreviation. The image builder
        # uses git's default short length. Bind both prefixes to the same full commit.
        label = name.split("-")[2] if name.count("-") >= 3 else ""
        require(re.fullmatch("[0-9a-f]{7,40}", label) and source.startswith(label),
                "development image commit")
    suffix = "" if reference["ram"] == "DDR4" else "-" + reference["ram"]
    tail = label + "-" + reference["model"] + suffix + ".img.xz"
    match = re.fullmatch(r"handtop-([0-9]{8})-" + re.escape(tail), name)
    require(match, "image identity")
    return match[1]


def model_identity(d):
    date = d["image"].split("-")[1]
    return f"model={d['model']}\nram={d['ram']}\nimage={date}\n".encode()


def descriptor(raw, digest, manifest, manifest_sha256, image_sha256, reference):
    """Check against independently supplied pins. The caller verifies the package manifest."""
    require(len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == digest,
            "descriptor digest")
    d = json.loads(raw, object_pairs_hook=_unique)
    require(type(d) is dict and set(d) == FIELDS and type(d["schema"]) is int
            and d["schema"] == 1, "descriptor schema")
    require(d["kind"] == manifest["kind"] and d["build_id"] == manifest["build_id"]
            and re.fullmatch(r"ci-[a-f0-9]{32}", d["build_id"])
            and d["source"] == manifest["source"] and re.fullmatch(r"[0-9a-f]{40}", d["source"])
            and d["version"] == "v" + manifest["version"]
            and d["manifest"] == manifest_sha256, "descriptor identity")
    require(type(d["assets"]) is dict and set(d["assets"]) == set(ASSETS)
            and all(type(h) is str and re.fullmatch(SHA, h) for h in (
                d["manifest"], d["image_sha256"], d["root_sha256"],
                d["boot_abi_sha256"], *d["assets"].values())), "asset inventory")
    image_date(d["image"], d["kind"], d["version"], d["source"], reference)
    require(image_sha256 == d["image_sha256"] and all(d[k] == v for k, v in reference.items()),
            "image identity")
    for field, limit in (("root_offset", 1024*MIB), ("root_bytes", 8192*MIB)):
        value = d[field]
        require(type(value) is int and 0 < value <= limit and value % 512 == 0, "partition range")
    return d


def _fetch(url, path, limit, digest):
    sp.run(["curl", "--disable", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
            "--max-filesize", str(limit), "--retry", "2", "--max-time", "360",
            "-o", path, url], timeout=1200, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def _decompress(path, target, d):
    """Bound both zstd's window and the number of output bytes before touching a mount."""
    remaining = d["root_bytes"]
    actual = hashlib.sha256()
    with target.open("xb") as out, sp.Popen(
        ["zstd", "-qdc", "-M128MB", "--", path], stdin=sp.DEVNULL,
        stdout=sp.PIPE, stderr=sp.DEVNULL
    ) as proc:
        try:
            while remaining:
                part = proc.stdout.read(min(4*MIB, remaining))
                require(part, "truncated partition")
                remaining -= len(part)
                actual.update(part)
                out.write(part)
            require(not proc.stdout.read(1), "oversized partition")
            require(proc.wait() == 0 and actual.hexdigest() == d["root_sha256"],
                    "partition digest or decompression error")
        finally:
            if proc.poll() is None:
                proc.kill()


# The mount lives only in this process tree. mount's loop association uses autoclear.
# A second pass compares content, links, permissions, owners, ACLs and extended attributes.
_COPY = r"""
set -euo pipefail
mount -t ext4 -o loop,ro,noload,nosuid,nodev,noexec -- "$1" "$2"
trap 'umount -- "$2"' EXIT
rsync -aHAXx --numeric-ids -- "$2/" "$3/"
changes=$(rsync -aHAXxc --numeric-ids --dry-run --itemize-changes -- "$2/" "$3/")
test -z "$changes"
umount -- "$2"
trap - EXIT
"""


def _copy_root(image, target):
    mount = image.parent / "mount"
    mount.mkdir()
    target.mkdir()
    sp.run(["sudo", "-n", "unshare", "--mount", "--propagation", "private",
            "--fork", "--kill-child", "--", "/bin/bash", "-c", _COPY,
            "copy", image, mount, target], check=True, timeout=900,
           stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    loops = sp.check_output(["sudo", "-n", "losetup", "-j", image],
                            timeout=30, stderr=sp.DEVNULL)
    require(not loops and not target.is_mount() and not mount.is_mount(), "mount cleanup")


def _verify_tree(root, kernel, d):
    def read(name):
        p = root / "etc/handtop" / name
        require(p.resolve(strict=True) == p and p.is_file() and p.stat().st_size <= 65536,
                "unexpected identity file")
        return p.read_bytes()

    abi = read("boot-abi")
    require(hashlib.sha256(abi).hexdigest() == d["boot_abi_sha256"]
            and sha(kernel) == d["assets"]["KERNEL"]
            and re.findall(rb"^kernel_sha256=([^\n]+)$", abi, re.M)
            == [d["assets"]["KERNEL"].encode()], "kernel ABI")
    require(read("model") == model_identity(d), "reference image profile")


def prepare(work, descriptor_sha256, manifest, manifest_sha256, *, fetch=None, image_sha256, reference):
    """Populate fresh work/rootfs and work/KERNEL. Never reuse a partial work directory."""
    work = Path(work).absolute()
    require(work.resolve() == work, "unsafe work path")
    work.mkdir(mode=0o700, exist_ok=True)
    require(not work.is_mount() and not any(work.iterdir()), "work directory must be empty")
    bid = manifest["build_id"]
    require(re.fullmatch(r"ci-[0-9a-f]{32}", bid) and re.fullmatch(SHA, descriptor_sha256),
            "candidate pin")
    base = f"https://github.com/Handtop/handtop-ci/releases/download/{bid}/"

    def receive(directory, name, limit, digest):
        path = directory / name
        (fetch or _fetch)(base + name, path, limit, digest)
        require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit
                and sha(path) == digest, "download verification")
        return path

    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        payload = receive(folder, "candidate.json", 65536, descriptor_sha256)
        d = descriptor(payload.read_bytes(), descriptor_sha256, manifest, manifest_sha256,
                       image_sha256, reference)
        budget = 2*d["root_bytes"] + sum(ASSETS.values()) + 1024*MIB
        require(shutil.disk_usage(work).free >= budget, "insufficient scratch space")
        kernel = receive(folder, "KERNEL", ASSETS["KERNEL"], d["assets"]["KERNEL"])
        zst = "root.ext4.zst"
        compressed = receive(folder, zst, ASSETS[zst], d["assets"][zst])
        image = folder / "root.ext4"
        _decompress(compressed, image, d)
        _copy_root(image, work / "rootfs")
        _verify_tree(work / "rootfs", kernel, d)
        # The builder adds this file only to the image. Restore the common input
        # for Update and Virtual after verifying the exact shipped identity.
        model = work / "rootfs/etc/handtop/model"
        try:
            model.unlink()
        except PermissionError:
            sp.run(["sudo", "-n", "unlink", "--", model], check=True, timeout=30,
                   stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        require(not model.exists() and not model.is_symlink(), "stale model")
        kernel.rename(work / "KERNEL")
    return d
