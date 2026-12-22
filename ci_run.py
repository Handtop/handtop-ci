"""Candidate workflow entry points and shared evidence checks."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_plan
import ci_render
import ci_root
import ci_shots
import ci_update
import ci_virtual
import migrate
from migrate import need


def select(plan, ident):
    case, = [c for c in plan["cases"] if c["id"] == ident]
    return case


def validate_inputs(plan, manifest):
    kind = "release" if plan["kind"] == ci_plan.TRIAL_KIND else plan["kind"]
    need(kind in ("test", "release") and manifest["kind"] == kind
         and all(manifest[k] == plan[k] for k in ("build_id", "source", "version"))
         and ci_shots.valid_recipient(manifest["screens_recipient"]),
         "wrong candidate inputs")
    need(plan["jump"] == migrate.JUMP and len(plan["platforms"]) == 1,
         "review starting image and platform inputs")
    need(all(migrate.CASES[v][1] == d for v, d in plan["starts"].items()),
         "wrong starting image")
    need(all(p["candidate"] for p in plan["platforms"].values()), "missing root descriptor")


def load_inputs(directory):
    build = os.environ["BUILD_ID"]
    pin = os.environ["PLAN_SHA256"]
    need(re.fullmatch(migrate.ID, build) and re.fullmatch(migrate.SHA, pin), "bad inputs")
    base = f"https://github.com/{migrate.REPO}/releases/download/{build}/"
    migrate.fetch(base+"plan.json", directory/"plan.json", 262144, pin)
    plan = ci_plan.validate(json.loads((directory/"plan.json").read_bytes()), pin)
    need(plan["kind"] in ("release", "test"), "expected an original candidate plan")
    need(plan["build_id"] == build, "wrong plan")
    path = directory/"manifest.json"
    migrate.fetch(base+"manifest.json", path, 65536, plan["manifest"])
    manifest = migrate.read_manifest(path, build, plan["manifest"])
    nonce, trial_pin = (os.environ.get(key, "") for key in ("TRIAL_NONCE", "TRIAL_PLAN_SHA256"))
    if nonce or trial_pin:
        need(nonce and trial_pin, "privacy trial requires both dispatch inputs")
        need(os.environ["GITHUB_RUN_ATTEMPT"] == "1", "trial requires its first attempt")
        plan = ci_plan.validate(ci_plan.trial_plan(plan, nonce), trial_pin)
    validate_inputs(plan, manifest)
    return plan, manifest, base


def binding(plan, case, workflow, run_id, attempt):
    return dict(schema=1, id=case["id"], plan_sha256=ci_plan.digest(plan),
                manifest=plan["manifest"], build_id=plan["build_id"], source=plan["source"],
                workflow=workflow, run_id=run_id, attempt=attempt)


def validate_result(row, plan, case, workflow, run_id, attempt, screens):
    """The server supplies its own expected screen names from the pinned checkout."""
    need(plan["kind"] != ci_plan.TRIAL_KIND, "trial reports cannot pass candidate checks")
    identity = binding(plan, case, workflow, run_id, attempt)
    need(set(row) == set(identity) | {"result", "data"} and
         all(row[k] == v and type(row[k]) is type(v) for k, v in identity.items())
         and row["result"] == "PASS", "unexpected case report")
    data = row["data"]
    metrics = {"seconds", "cpu_seconds", "peak_mib", "disk_used_mib"}
    need(all(type(data[k]) in (float, int) and 0 <= data[k] < 1e7 for k in metrics)
         and data["seconds"] > 0 and data["peak_mib"] > 0 and type(data["passed"]) is int,
         "invalid metric")
    suite = case["suite"]
    if suite == "virtual":
        ci_virtual.validate(data, case["model"], screens)
    elif suite == "update":
        need(set(data) == metrics | {"checks", "checks_sha256", "exit_code", "passed",
                                     "payload_verified"}, "unexpected update output")
        ci_update.validate_update(data, plan["version"], kind=plan["kind"],
                                  expected=plan["expectations"][case["id"]])
    else:
        stock = case["stock"]
        expected = plan["expectations"][case["id"]]
        need(set(data) == metrics | {"stock", "exit_code", "passed", "checks"}
             and data["stock"] == stock and type(data["exit_code"]) is int
             and data["exit_code"] == 0 and data["passed"] == expected["count"],
             "invalid upgrade result")
        label = migrate.label(stock, plan["version"])
        text = "".join(data["checks"]) + f"{label}: {data['passed']} passed, 0 failed\n"
        need(migrate.check_log(text, stock, plan["version"], expected=expected) == data["checks"],
             "bad upgrade evidence")
    return dict(id=case["id"], result="PASS", passed=data["passed"], seconds=data["seconds"])


def fetch_source(source, manifest, migration):
    origin = migrate.checkout(source, "handtop", manifest["source"])
    if migration:
        # No tag following: a published release tag would block the local tag below.
        migrate.run("git", "fetch", "-q", "--depth=1", "--no-tags", origin,
                    "refs/tags/v0.6.2:refs/tags/v0.6.2", cwd=source)
        need(migrate.run("git", "rev-parse", "v0.6.2^{commit}", cwd=source) == migrate.HISTORIC,
             "historical installer tag")
    if manifest["kind"] == "release":
        migrate.run("git", "tag", "v"+manifest["version"], manifest["source"], cwd=source)


def diagnostic_runner(source, revision):
    """Use a reviewed test-only revision in the disposable checkout."""
    script = "tools/virtual-test.sh"
    def git(*args):
        return migrate.run("git", *args, cwd=source)

    need(re.fullmatch(migrate.COMMIT, revision), "expected a full commit ID")
    git("fetch", "-q", "--no-tags", "--depth=1", "https://github.com/Handtop/handtop.git", revision)
    need(git("rev-parse", "FETCH_HEAD^{commit}") == revision and
         git("diff", "--no-renames", "--name-only", "HEAD", revision) == script and
         git("ls-tree", revision, "--", script).startswith("100755 blob "),
         "expected only a Virtual test script change")
    git("restore", "--source=" + revision, "--worktree", "--", script)
    need(git("hash-object", "--no-filters", script) == git("rev-parse", revision + ":" + script),
         "unexpected test script bytes")


def trial_fixture(folder, plan, case):
    """Give the suite a separate assertion and fixture in the job's scratch space."""
    overlay = folder/"privacy"
    overlay.mkdir(mode=0o700)
    markers = ci_plan.trial_markers(plan, case["id"])
    (overlay/"fixture").write_text("".join(f"{key}={value}\n" for key, value in markers.items()),
                                  encoding="ascii")
    script = overlay/"assert.sh"
    script.write_text(r"""
set -euo pipefail
cd -- "${0%/*}"
test -s fixture
if ! grep -qxF 'approved=yes' fixture; then
    printf 'FAIL: private input failed validation\n' >&2
    cat fixture >&2
    (set -o noclobber; : > failed)
    exit 1
fi
""", encoding="ascii")
    return script


def execute(folder, plan, m, base, case, progress, runner=""):
    need(platform.machine() == "aarch64" and shutil.disk_usage(folder).free >= 9*1024**3,
         "runner requirements")
    suite = case["suite"]
    suite_args = {}
    if "privacy_trial" in plan:
        suite_args["trial_script"] = trial_fixture(folder, plan, case)
    source = folder/"source"
    work = source/"work"
    fetch_source(source, m, suite == "migration")
    if suite != "virtual":
        checks = ci_plan.load_expectations(source)
        need(ci_plan.select_expectations(checks, plan["cases"]) == plan["expectations"],
             "plan differs from source expectations")
        expected = plan["expectations"][case["id"]]
        migrate.fetch(base+"r1.tar", folder/"r1.tar", 256*1024**2, m["bundle"])
        migrate.unpack(folder/"r1.tar", folder/"r1", m)
    if suite in ("migration", "jump"):
        stock = case["stock"]
        migrate.checkout(folder/"apt", "handtop-apt", m["archive"])
        migrate.verify_tree(source, folder/"apt", folder/"gnupg")
        filename = migrate.image_name(stock)
        url = f"https://github.com/Handtop/handtop/releases/download/{stock}/{filename}"
        digest = plan["starts"][stock]
        migrate.fetch(url+".sha256", folder/"checksum", 4096)
        need((folder/"checksum").read_text().split() == [digest, filename], "image checksum")
        migrate.fetch(url, folder/filename, 1024**3, digest)
        data = dict(stock=stock)
        progress["stage"] = "suite"
        try:
            migrate.execute(folder, folder/filename, m["version"], data, expected=expected,
                            **suite_args)
        finally:
            progress["passed"] = data.get("passed", 0)
        return data, None
    target = plan["platforms"][case["platform"]]
    ref = target["reference"]
    progress["stage"] = "root-prepare"
    descriptor = ci_root.prepare(work, target["candidate"], m, plan["manifest"],
                                 image_sha256=target["models"][ref["model"]][ref["ram"]],
                                 reference=ref)
    progress["stage"] = "suite"
    if suite == "virtual":
        expected, size = ci_virtual.plan(source, work, case["model"])
        if runner:
            diagnostic_runner(source, runner)
            need(ci_virtual.plan(source, work, case["model"]) == (expected, size),
                 "diagnostic changed the original capture plan")
        return ci_virtual.run(source, work, case["model"], expected=expected, **suite_args), expected
    need(suite == "update", "unknown suite")
    return ci_update.run_update(source, work, folder/"r1", m, descriptor, expected=expected,
                                **suite_args), None


def aggregate(directory, plan, workflow, run_id, attempt):
    rows = []
    for case in plan["cases"]:
        name = case["id"]
        path = directory / f"case-{name}-{attempt}" / "report.json"
        if not path.is_file():
            continue
        try:
            need(path.stat().st_size < 131072, "large report")
            row = json.loads(path.read_bytes())
            # The release collector also checks screenshot coverage against its own plan.
            screens = row["data"].get("screen_sha256")
            rows.append(validate_result(row, plan, case, workflow, run_id, attempt, screens))
        except Exception:
            rows.append(dict(id=name, result="FAIL"))
    return ci_render.report(plan, ci_plan.digest(plan), rows, workflow=workflow, run_id=run_id,
                            kind=plan["kind"],
                            attempt=attempt, created_at=os.environ["BUILD_CREATED_AT"],
                            complete=os.environ.get("MATRIX_RESULT") == "success")


STAGES = ("inputs", "root-prepare", "suite", "accounting", "evidence")


def failure(row, progress, error):
    stage = getattr(error, "stage", progress["stage"])
    count = getattr(error, "passed", progress["passed"])
    report = dict(row, result="FAIL", stage=stage if stage in STAGES else "suite",
                  passed=count if type(count) is int and 0 <= count < 10**6 else 0)
    if isinstance(error, ci_virtual.VirtualFailure) and error.issues:
        report["virtual_issues"] = list(error.issues)
    return report


def record_job_metrics(path, scratch):
    """Sample through report generation, before uploading the measured report."""
    (scratch/"privacy-stop").touch()
    end = time.monotonic() + 10
    sample = scratch/"privacy-metrics.json"
    while not sample.is_file():
        need(time.monotonic() < end, "missing whole-job resource samples")
        time.sleep(0.2)
    need(0 < sample.stat().st_size <= 4096, "invalid resource sample size")
    metrics = json.loads(sample.read_bytes())
    need(type(metrics) is dict and set(metrics) == {"min_free_mib", "peak_memory_mib", "samples"},
         "unexpected resource fields")
    free, peak, count = (metrics[key] for key in ("min_free_mib", "peak_memory_mib", "samples"))
    need(type(free) is int and 0 <= free < 10**7
         and type(peak) in (float, int) and 0 < peak < 10**7
         and type(count) is int and 2 <= count <= 10_000, "invalid resource values")
    report = json.loads(path.read_bytes())
    report["job_resources"] = dict(min_free_mib=free, peak_memory_mib=peak, samples=count)
    path.write_text(json.dumps(report), encoding="ascii")


def dispatch_matrix(plan, selection):
    """Keep the signed-off plan and its digest intact during a partial diagnostic."""
    matrix = ci_plan.matrix(plan)
    if selection == "0":
        return matrix
    need(selection == "1" and plan["kind"] == "test", "expected a development trial")
    cases = [c for c in matrix["include"] if c["suite"] == "virtual"]
    need(len(cases) == 1, "expected one virtual case")
    return {"include": cases}


def main(op):
    need(os.environ["GITHUB_REPOSITORY"] == migrate.REPO and
         os.environ["GITHUB_REF"] == "refs/heads/main" and
         os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch", "unexpected run")
    if op == "metrics":
        need(os.environ.get("TRIAL_NONCE"), "expected a privacy trial")
        record_job_metrics(Path("report.json"), Path(os.environ["RUNNER_TEMP"]))
        return
    workflow = os.environ["GITHUB_SHA"]
    run_id, attempt = int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])
    folder = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
    try:
        plan, manifest, base = load_inputs(folder)
    except Exception:
        print("::error::Input verification failed before any suite ran.")
        raise
    selection = os.environ.get("VIRTUAL_ONLY", "0")
    matrix = dispatch_matrix(plan, selection)
    runner = os.environ.get("VIRTUAL_RUNNER", "")
    if runner:
        need(selection == "1" and re.fullmatch(migrate.COMMIT, runner),
             "test revisions require a partial Virtual diagnostic")
    if op == "matrix":
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print("cases=" + json.dumps(matrix, separators=(",", ":")), file=output)
    elif op == "case":
        case = select(plan, os.environ["CASE_ID"])
        need(case in matrix["include"], "case outside dispatch")
        row = binding(plan, case, workflow, run_id, attempt)
        progress = dict(stage="inputs", passed=0)
        try:
            data, expected = execute(folder, plan, manifest, base, case, progress, runner)
            progress.update(stage="evidence", passed=data["passed"])
            full = dict(row, result="PASS", data=data)
            validate_result(full, plan, case, workflow, run_id, attempt, expected)
            if case["suite"] == "virtual":
                ci_shots.seal(folder/"source/work/screens", data["screen_sha256"],
                              manifest["screens_recipient"], Path.cwd()/"screens.age")
        except Exception as exc:
            info = failure(row, progress, exc)
            if runner:
                info["diagnostic_runner"] = runner
            if plan["kind"] == ci_plan.TRIAL_KIND:
                info["trial_injected"] = (folder/"privacy/failed").is_file()
            Path("report.json").write_text(json.dumps(info))
            print("::error::Failed during", info["stage"], "after", info["passed"], "checks")
            raise
        if runner:
            # A diagnostic report cannot satisfy the full collector's exact schema.
            full["diagnostic_runner"] = runner
        Path("report.json").write_text(json.dumps(full))
    elif op == "summary":
        need(selection == "0", "partial diagnostics cannot summarize a candidate")
        data = aggregate(Path("reports"), plan, workflow, run_id, attempt)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(ci_render.summary(data))
        need(data["result"] == "PASS", "incomplete or failed")
    else:
        raise ValueError("unknown operation")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        # Never send subprocess output, raw tracebacks or host data to Actions logs.
        sys.exit("::error::The candidate check did not complete successfully.")
