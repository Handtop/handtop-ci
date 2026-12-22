"""Build public summaries from verified collector rows. No repository writes."""
from datetime import datetime
import math
import re

from ci_plan import TRIAL_KIND, case_index, digest, matches, need, validate

REPO = "https://github.com/Handtop/handtop-ci"
HARDWARE = "https://github.com/Handtop/handtop/blob/main/ports/README.md#models"
BEGIN = "<!-- handtop-ci:begin -->"
END = "<!-- handtop-ci:end -->"
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"


def _positive(number):
    return type(number) is int and 0 < number < 2**63


def report(plan, expected_sha, rows, *, workflow, run_id, attempt, created_at,
           kind="release", complete=True, workflow_ok=True):
    """Render a verified run, with trusted build creation time supplied in UTC.

    The caller authenticates the execution, assets and suite evidence first.
    Only selected primitive fields are published. Missing reports remain
    visible on terminal runs, even when every available result passed.
    """
    validate(plan, expected_sha)
    need(matches(r"[0-9a-f]{40}", workflow) and _positive(run_id) and _positive(attempt)
         and matches(UTC, created_at) and type(complete) is bool and type(workflow_ok) is bool and
         kind in ("release", "pilot", "test", TRIAL_KIND), "invalid workflow identity")
    datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ")
    need(kind == plan["kind"] or (kind == "pilot" and plan["kind"] == "release"),
         "plan and report kind disagree")
    found = case_index(plan, rows)
    cases = []
    for case in plan["cases"]:
        row = found.get(case["id"])
        if row is None:
            cases.append(dict(case, result="MISSING", passed=0, seconds=0))
            continue
        result = row.get("result")
        passed, seconds = row.get("passed", 0), row.get("seconds", 0)
        need(result in ("PASS", "FAIL", "SKIPPED", "CANCELLED", "TIMED_OUT")
             and type(passed) is int and 0 <= passed < 10**8 and type(seconds) in (int, float)
             and 0 <= seconds < 10**7 and math.isfinite(seconds), "invalid report values")
        need(result != "PASS" or (passed > 0 and seconds > 0), "empty passing case")
        cases.append(dict(case, result=result, passed=passed, seconds=seconds))
    states = {c["result"] for c in cases}
    result = "PASS"
    if not complete or not workflow_ok or states != {"PASS"}:
        result = "FAIL" if states & {"FAIL", "TIMED_OUT"} else "INCOMPLETE"
    return dict(schema=1, workflow=workflow, run_id=run_id, attempt=attempt, plan=plan,
                plan_sha256=expected_sha, created_at=created_at, kind=kind, complete=complete,
                result=result, cases=cases, workflow_ok=workflow_ok)


def _check(data):
    # Reject edited serialized reports including Markdown in generated fields.
    rows = [r for r in data["cases"] if r["result"] != "MISSING"]
    fields = ("workflow", "run_id", "attempt", "created_at", "kind", "complete", "workflow_ok")
    clean = report(data["plan"], data["plan_sha256"], rows, **{k: data[k] for k in fields})
    need(digest(clean) == digest(data), "summary differs from verified fields")


def _run(data):
    return f"{REPO}/actions/runs/{data['run_id']}/attempts/{data['attempt']}"


def _coverage(data):
    cases = data["cases"]
    passed = sum(c["result"] == "PASS" for c in cases)
    platforms = data["plan"]["platforms"]
    count = sum(len(p["models"]) for p in platforms.values())
    return f"{passed}/{len(cases)} jobs passed across {count} model profiles"


def summary(data):
    """Render a Markdown summary for the Actions run."""
    _check(data)
    plan = data["plan"]
    lines = [
        f"## Handtop {plan['version']} · {data['kind']} · {data['result']}",
        "",
        f"[Run {data['run_id']}, attempt {data['attempt']}]({_run(data)}) · {_coverage(data)}",
        "",
        f"Build `{plan['build_id']}` · {data['created_at']}",
        "",
        f"Source `{plan['source']}` · CI `{data['workflow']}`",
        "",
        f"Plan `{data['plan_sha256']}` · {plan['reason']} · {plan['policy']}",
    ]
    for key, platform in sorted(plan["platforms"].items()):
        ref = platform["reference"]
        lines.extend(["", f"### {key} · kernel {platform['kernel']}", "",
                      f"Reference image · {ref['model']} · {ref['ram']}", "",
                      "| Suite | Model | From | Outcome | Checks passed | Seconds |",
                      "|---|---|---|---|---:|---:|"])
        for row in data["cases"]:
            if row["platform"] == key:
                lines.append(f"| {row['suite']} | {row['model'] or 'All'} | {row['stock'] or '—'} "
                             f"| {row['result']} | {row['passed']} | {row['seconds']:.2f} |")
        lines.extend(["", "Build inventory", "", "| Model | RAM | Image SHA-256 |",
                      "|---|---|---|"])
        for model, variants in sorted(platform["models"].items()):
            for ram, sha in sorted(variants.items()):
                lines.append(f"| {model} | {ram} | `{sha}` |")
    lines.extend(["", f"See [hardware support]({HARDWARE}) for device testing.", ""])
    return "\n".join(lines)


def _previous(body):
    """Accept only the complete generated block, even when checking a reviewed README."""
    match = re.fullmatch(
        rf"\n<!-- build ({UTC}) ([1-9][0-9]*) ([1-9][0-9]*) -->\n"
        r"## Latest candidate · (?:PASS|FAIL|INCOMPLETE)\n\n"
        r"Handtop [0-9]+\.[0-9]+\.[0-9]+ · `ci-[0-9a-f]{32}` · \1\n\n"
        r"[0-9]+/[1-9][0-9]* jobs passed across [1-9][0-9]* model profiles · "
        + re.escape(f"[Full results]({REPO}/actions/runs/") + r"\2/attempts/\3"
        + re.escape(f") · [Hardware support]({HARDWARE})\n"), body)
    need(match, "unrecognized existing README results")
    datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%SZ")
    return match[1], int(match[2]), int(match[3])


def _parts(readme):
    if BEGIN not in readme and END not in readme:
        return readme, "", ""
    need(readme.count(BEGIN) == readme.count(END) == 1, "ambiguous README markers")
    before, _, rest = readme.partition(BEGIN)
    body, end, after = rest.partition(END + "\n")
    need(end and (not before or before.endswith("\n")) and body.startswith("\n")
         and body.endswith("\n"), "invalid README markers")
    return before, body, after


def manual(readme):
    """Preserve all bytes outside the single generated section."""
    before, body, after = _parts(readme)
    if body not in ("", "\n"):
        _previous(body)
    return before + after


def refresh(readme, data):
    """Return proposed contents. The publisher must use a compare-and-swap write."""
    _check(data)
    if not data["complete"] or data["kind"] != "release":
        return readme
    before, body, after = _parts(readme)
    need(not before or before.endswith("\n"), "README must end in a newline")
    plan = data["plan"]
    stamp = data["created_at"]
    run_id, attempt = data["run_id"], data["attempt"]
    section = (
        f"\n<!-- build {stamp} {run_id} {attempt} -->\n"
        f"## Latest candidate · {data['result']}\n\n"
        f"Handtop {plan['version']} · `{plan['build_id']}` · {stamp}\n\n"
        f"{_coverage(data)} · [Full results]({_run(data)}) · [Hardware support]({HARDWARE})\n"
    )
    if body not in ("", "\n"):
        previous = _previous(body)
        if (stamp, run_id, attempt) < previous:
            return readme
        need((stamp, run_id, attempt) != previous or section == body, "conflicting rerun data")
    return before + BEGIN + section + END + "\n" + after
