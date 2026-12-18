"""Encrypt only the PNG evidence selected by the verified Virtual report."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile


MAX_FILES = 1024
MAX_PNG = 64 * 1024**2
MAX_TAR = 512 * 1024**2
MAX_ARCHIVE = MAX_TAR + 1024**2
ID = r"[a-z0-9]+(?:-[a-z0-9]+)*"
PNG = re.compile(rf"{ID}/{ID}/{ID}\.png")
AGE_HEADER = b"age-encryption.org/v1\n-> X25519 "


def _need(value, error):
    if not value:
        raise ValueError(error)


def valid_recipient(value):
    """Accept one public X25519 recipient. The age CLI also checks its checksum."""
    return isinstance(value, str) and bool(re.fullmatch(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}", value))


def _command(args, *, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL):
    try:
        return subprocess.run(args, stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL,
                              timeout=180, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError("age command failed") from None


def _new(path):
    path = Path(path).absolute()
    _need(path.parent.resolve() == path.parent and path.parent.is_dir()
          and not os.path.lexists(path), "expected a new output in an existing directory")
    return path


def _file(path, limit, *, private=False):
    path = Path(path).absolute()
    _need(path.resolve() == path, "unexpected link")
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit,
          "invalid evidence file")
    if private:
        _need(stat.S_IMODE(info.st_mode) == 0o600, "unsafe age identity permissions")
    return path


def new_key(path):
    """Generate a private identity on the build host and return only its public recipient."""
    target = _new(path)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        key = Path(tmp) / "identity"
        _command(["age-keygen", "-o", key])
        _file(key, 4096, private=True)
        public = _command(["age-keygen", "-y", key], stdout=subprocess.PIPE)
        recipient = public.decode("ascii", errors="replace").strip()
        _need(valid_recipient(recipient), "invalid public recipient")
        os.link(key, target)
    return recipient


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


def _check_age(stream):
    _need(stream.read(len(AGE_HEADER)) == AGE_HEADER, "expected age X25519 ciphertext")
    stream.seek(0)


def seal(root, expected, recipient, output):
    """Recheck the exact PNG bytes being sealed, then publish one encrypted file."""
    _need(valid_recipient(recipient), "invalid age recipient")
    entries = _entries(expected)
    target = _new(output)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp) / "screens.age"
        with tempfile.TemporaryFile(dir=tmp, buffering=0) as plain, archive.open("xb") as encrypted:
            _pack(Path(root), entries, plain)
            _command(["age", "-r", recipient], stdin=plain, stdout=encrypted)
        _file(archive, MAX_ARCHIVE)
        with archive.open("rb") as encrypted:
            _check_age(encrypted)
            digest = hashlib.file_digest(encrypted, "sha256").hexdigest()
        os.link(archive, target)
    return digest


def open_bundle(archive, expected, key, dest):
    """Authenticate and verify the whole archive before making any PNG visible."""
    target = _new(dest)
    entries = _entries(expected)
    key = _file(key, 4096, private=True)
    archive = _file(archive, MAX_ARCHIVE)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        root = Path(tmp) / "screens"
        root.mkdir(mode=0o700)
        # The child shares both file offsets. Avoid a buffered read-ahead at the header.
        with archive.open("rb", buffering=0) as encrypted, tempfile.TemporaryFile(dir=tmp, buffering=0) as plain:
            _check_age(encrypted)
            _command(["age", "-d", "-i", key], stdin=encrypted, stdout=plain)
            _unpack(plain, entries, root)
        _new(target)
        root.rename(target)
    return target
