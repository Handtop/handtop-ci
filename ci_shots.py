"""Pack only the PNG evidence selected by the verified Virtual report."""
import hashlib
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile


MAX_FILES = 1024
MAX_PNG = 64 * 1024**2
MAX_TAR = 512 * 1024**2
ID = r"[a-z0-9]+(?:-[a-z0-9]+)*"
PNG = re.compile(rf"{ID}/{ID}/{ID}\.png")


def _need(value, error):
    if not value:
        raise ValueError(error)


def _new(path):
    path = Path(path).absolute()
    _need(path.parent.resolve() == path.parent and path.parent.is_dir()
          and not os.path.lexists(path), "expected a new output in an existing directory")
    return path


def _file(path, limit):
    path = Path(path).absolute()
    _need(path.resolve() == path, "unexpected link")
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit,
          "invalid evidence file")
    return path


def _entries(expected):
    _need(type(expected) is dict and 0 < len(expected) <= MAX_FILES, "invalid screenshot count")
    for name, sha in expected.items():
        _need(type(name) is str and len(name) <= 100 and PNG.fullmatch(name)
              and type(sha) is str and re.fullmatch("[0-9a-f]{64}", sha),
              "invalid screenshot path or digest")
    return sorted(expected.items())


def _checked(raw, digest):
    _need(32 < len(raw) <= MAX_PNG and raw.startswith(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
          and raw.endswith(b"\0\0\0\0IEND\xaeB\x60\x82")
          and hashlib.sha256(raw).hexdigest() == digest, "wrong screenshot contents")
    return raw


def _header(name, size):
    # Recreate the exact header when reading. This excludes links, alternate
    # paths, extension records and all host ownership and timestamp metadata.
    entry = tarfile.TarInfo(name)
    entry.mode = 0o600
    entry.size = size
    return entry.tobuf(format=tarfile.USTAR_FORMAT)


def _pack(root, entries, stream):
    for name, digest in entries:
        path = _file(root / name, MAX_PNG)
        with path.open("rb") as image:
            raw = _checked(image.read(MAX_PNG + 1), digest)
        pad = -len(raw) % 512
        _need(stream.tell() + 512 + len(raw) + pad + 1024 <= MAX_TAR, "screenshots too large")
        stream.write(_header(name, len(raw)))
        stream.write(raw)
        stream.write(bytes(pad))
    stream.write(bytes(1024))
    stream.seek(0)


def _unpack(stream, entries, root):
    # Never extract a path supplied by the tar. Consume each planned name in order.
    _need(0 < stream.tell() <= MAX_TAR, "bad screenshot tar size")
    stream.seek(0)
    for name, digest in entries:
        header = stream.read(512)
        _need(len(header) == 512 and re.fullmatch(rb"[0-7]{11}\0", header[124:136]),
              "bad screenshot entry")
        size = int(header[124:135], 8)
        _need(32 < size <= MAX_PNG and header == _header(name, size), "unexpected tar entry")
        raw = _checked(stream.read(size), digest)
        pad = -size % 512
        _need(stream.read(pad) == bytes(pad), "nonzero tar padding")
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("xb") as out:
            out.write(raw)
        path.chmod(0o600)
    _need(stream.read(1025) == bytes(1024), "unexpected or truncated tar data")


def pack(root, expected, output):
    """Recheck the exact PNG bytes, then publish one uncompressed tar in planned order."""
    entries = _entries(expected)
    target = _new(output)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp) / "screens.tar"
        with archive.open("xb", buffering=0) as stream:
            _pack(Path(root), entries, stream)
        _file(archive, MAX_TAR)
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        os.link(archive, target)
    return digest


def unpack(archive, expected, dest):
    """Verify the whole archive before making any PNG visible."""
    target = _new(dest)
    entries = _entries(expected)
    archive = _file(archive, MAX_TAR)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        root = Path(tmp) / "screens"
        root.mkdir(mode=0o700)
        with archive.open("rb", buffering=0) as stream:
            stream.seek(0, 2)
            _unpack(stream, entries, root)
        _new(target)
        root.rename(target)
    return target
