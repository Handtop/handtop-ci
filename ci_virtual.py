"""Run the checkout's Virtual suite for one model and check its exact coverage."""

from collections import defaultdict
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess as sp
import time


ID = r"[a-z0-9]+(?:-[a-z0-9]+)*"
METRICS = {"seconds", "cpu_seconds", "peak_mib", "disk_used_mib"}
FIELDS = METRICS | {"model", "passed", "screen_sha256", "report_sha256"}


class VirtualFailure(ValueError):
    """Only report verified counts, planned identifiers and fixed failure categories."""

    def __init__(self, stage, passed=0, issues=()):
        self.issues = tuple(issues)
        self.stage = stage
        self.passed = passed
        super().__init__("Virtual " + stage + " failed")


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _groups(model, names):
    _require(re.fullmatch(ID, model) and model != "all", "invalid model")
    reports = defaultdict(list)
    seen = set()
    pattern = re.compile(re.escape(model) + "/" + ID + "/" + ID + r"\.png")
    for name in names:
        _require(pattern.fullmatch(name) and name not in seen, "invalid screenshot name")
        seen.add(name)
        folder, filename = name.rsplit("/", 1)
        reports[folder + "/report.txt"].append("Screenshot " + filename)
    _require(reports, "empty screenshot plan")
    return reports


def plan(source, work, model):
    """Return relative screenshot names and the dimensions from the selected profile."""
    source, work = Path(source).absolute(), Path(work).absolute()
    _require(source == source.resolve() and work == work.resolve()
             and source in work.parents, "invalid work directory")
    _require(re.fullmatch(ID, model) and model != "all", "invalid model")
    env = dict(PATH=os.environ["PATH"], LC_ALL="C", WORK=str(work), PYTHONDONTWRITEBYTECODE="1")
    lines = sp.check_output(
        ["bash", "tools/virtual-test.sh", "--model", model, "--all-themes", "--list"],
        cwd=source, env=env, text=True, timeout=45, stderr=sp.DEVNULL
    ).splitlines()
    match = lines and re.fullmatch(
        re.escape(model) + r" ([1-9][0-9]*)x([1-9][0-9]*) on HEADLESS-1", lines[0])
    _require(match, "missing model size")
    prefix = str(work / "screens") + "/"
    _require(all(line.startswith(prefix) for line in lines[1:]), "unexpected screenshot directory")
    names = [line[len(prefix):] for line in lines[1:]]
    _groups(model, names)
    return names, tuple(map(int, match.groups()))


def validate(result, model, expected):
    """Independently check result structure and digests against the server's saved --list."""
    expected = list(expected)
    reports = _groups(model, expected)
    _require(type(result) is dict and set(result) == FIELDS and result["model"] == model
             and type(result["passed"]) is int and result["passed"] == len(reports),
             "wrong virtual result")
    for key in METRICS:
        _require(type(result[key]) in (int, float) and 0 <= result[key] < 1e7,
                 "invalid virtual resource measurement")
    _require(result["seconds"] > 0 and result["peak_mib"] > 0, "empty measurement")
    for key, names in (("screen_sha256", expected), ("report_sha256", reports)):
        actual = result[key]
        _require(type(actual) is dict and set(actual) == set(names) and
                 all(type(h) is str and re.fullmatch("[0-9a-f]{64}", h) for h in actual.values()),
                 "incomplete virtual evidence")
    for name, lines in reports.items():
        raw = ("\n".join(lines) + "\n").encode()
        _require(result["report_sha256"][name] == hashlib.sha256(raw).hexdigest(),
                 "unexpected virtual report")


def _inspect(folder, model, expected, size):
    reports = _groups(model, expected)
    _require(folder.resolve() == folder, "invalid screens directory")
    paths = list(folder.rglob("*"))
    _require(not any(p.is_symlink() for p in paths), "symlink in screens")
    actual = {str(p.relative_to(folder).as_posix()) for p in paths
              if p.name == "report.txt" or p.suffix == ".png"}
    _require(actual == set(expected) | set(reports), "wrong output set")
    return _digests(folder, expected, reports, size)


def _digests(folder, expected, reports, size):
    shots, checks = {}, {}
    for name in expected:
        p = folder / name
        _require(p.is_file() and 32 < p.stat().st_size <= 64*1024**2, "invalid screenshot")
        with p.open("rb") as stream:
            header = stream.read(24)
            _require(header[:16] == b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
                     and struct.unpack(">II", header[16:24]) == size, "wrong screenshot size")
            stream.seek(-12, os.SEEK_END)
            _require(stream.read() == b"\0\0\0\0IEND\xaeB\x60\x82", "truncated screenshot")
            stream.seek(0)
            shots[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    for name, lines in reports.items():
        p = folder / name
        raw = ("\n".join(lines) + "\n").encode()
        _require(p.is_file() and p.stat().st_size == len(raw) and p.read_bytes() == raw,
                 "missing or flagged virtual report")
        checks[name] = hashlib.sha256(raw).hexdigest()
    return shots, checks


def _issue(folder, report, captures):
    # Names come only from --list. Never include a line or identifier read from a log.
    path = folder / report
    theme = report.split("/")[1]
    item = {"theme": theme, "reason": "invalid-output"}
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size > 65536:
        return item
    views = {line[11:-4] for line in captures}
    last = None
    for line in path.read_text(errors="replace").splitlines():
        if line in captures:
            last = line[11:-4]
        elif line.startswith("Oversized ") and last in views:
            return dict(item, view=last, reason="oversized")
        elif line.startswith("Session did not finish (status "):
            return dict(item, reason="session-incomplete")
        elif line.startswith("Failed "):
            view, sep, detail = line[7:].partition(": ")
            if not sep or view not in views:
                continue
            reason = "capture"
            if detail.startswith("no measurable window in time:"):
                reason = "no-window"
                if view == "desktop":
                    component = {
                        "no measurable window in time: swaybg": "swaybg",
                        "no measurable window in time: waybar": "waybar",
                        "no measurable window in time: swaybg, waybar": "both",
                    }.get(detail)
                    if component:
                        return dict(item, view=view, reason=reason, component=component)
            elif detail == "window sizes did not settle in time":
                reason = "unstable-window"
            elif " exited before capture completed (status " in detail:
                reason = "app-exit"
            elif detail.startswith(("screenshot dimensions", "grim did not produce")):
                reason = "bad-png"
            elif "timed out after" in detail:
                reason = "command-timeout"
            return dict(item, view=view, reason=reason)
    return item


def _completed(folder, model, names, size, issues=None):
    """Diagnostic count only. A failed session never supplies release evidence."""
    completed = 0
    for report, lines in _groups(model, names).items():
        prefix = report.removesuffix("report.txt")
        shots = [prefix + line.removeprefix("Screenshot ") for line in lines]
        try:
            if any((folder/p).resolve(strict=True) != folder/p for p in [report, *shots]):
                continue
            _digests(folder, shots, {report:lines}, size)
        except (OSError, RuntimeError, ValueError):
            if issues is not None and len(issues) < 16:
                try:
                    issues.append(_issue(folder, report, lines))
                except (OSError, RuntimeError, ValueError):
                    issues.append(dict(theme=report.split("/")[1], reason="unreadable-output"))
            continue
        completed += 1
    return completed


_EXEC = r"""
set -eu
cd "$1"
export WORK="$2" LC_ALL=C PYTHONDONTWRITEBYTECODE=1
bash tools/virtual-test.sh --model "$3" --all-themes >/dev/null
if [[ -n $4 ]]; then
    bash "$4"
fi
echo SUITE_COMPLETE
cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
awk '/^usage_usec/ {print $2}' "$cg/cpu.stat"
cat "$cg/memory.peak"
"""


def _execute(source, work, model, *, trial_script=""):
    command = ["sudo", "-n", "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
               "-p", "CPUAccounting=yes", "-p", "MemoryAccounting=yes", "-p", "RuntimeMaxSec=2700",
               "unshare", "--mount", "--propagation", "private", "--", "/bin/bash",
               "-c", _EXEC, "virtual", source, work, model, trial_script]
    free = low = shutil.disk_usage(work).free
    _require(free >= 1024**3, "insufficient Virtual scratch space")
    start = time.monotonic()
    with sp.Popen(command, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
        while proc.poll() is None:
            low = min(low, shutil.disk_usage(work).free)
            time.sleep(1)
        raw = proc.stdout.read()
        if not raw.startswith(b"SUITE_COMPLETE\n"):
            raise VirtualFailure("suite")
        if proc.returncode or not re.fullmatch(rb"SUITE_COMPLETE\n[0-9]+\n[0-9]+\n", raw):
            raise VirtualFailure("accounting")
    cpu_us, peak_bytes = map(int, raw.split()[1:])
    if not peak_bytes:
        raise VirtualFailure("accounting")
    return dict(seconds=round(time.monotonic() - start, 2), cpu_seconds=cpu_us/1e6,
                peak_mib=round(peak_bytes/2**20, 2), disk_used_mib=(free-low)//2**20)


def run(source, work, model, *, expected=None, trial_script=""):
    """Return only checked hashes and resource counts. Keep session logs off public output."""
    source, work = Path(source).absolute(), Path(work).absolute()
    names, size = plan(source, work, model)
    if expected is not None:
        _require(list(expected) == names, "virtual plan changed")
    folder = work / "screens"
    root = work / "rootfs"
    _require(root.is_dir() and not root.is_symlink() and not root.is_mount()
             and not os.path.lexists(root/"etc/handtop/model")
             and not folder.exists() and not folder.is_symlink(), "unsafe or stale virtual inputs")
    stage = "suite"
    try:
        trial_args = {"trial_script": trial_script} if trial_script else {}
        metrics = _execute(source, work, model, **trial_args)
        stage = "evidence"
        shots, checks = _inspect(folder, model, names, size)
        result = dict(model=model, passed=len(checks), screen_sha256=shots,
                      report_sha256=checks, **metrics)
        validate(result, model, names)
        return result
    except (OSError, ValueError, sp.SubprocessError) as exc:
        if isinstance(exc, VirtualFailure):
            stage = exc.stage
        issues = []
        passed = _completed(folder, model, names, size, issues)
        raise VirtualFailure(stage, passed, issues) from None
