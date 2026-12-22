"""Compute hosted jobs from a reviewed policy and verified build inventory.

Record digest(plan) independently before dispatch. A report must never choose
the expected policy, cases or digest, even when replaying an older run.
"""
from copy import deepcopy
import hashlib
import json
import re


MIGRATIONS = ("v0.4.0", "v0.4.1")
DEFAULT_REFERENCE = {"platform": "h700", "model": "rg35xx-h", "ram": "DDR4"}
# Starting images were released for this device, independently of the current build target.
STOCK_PLATFORM, STOCK_MODEL = "h700", "rg35xx-h"
SHA256 = r"[0-9a-f]{64}"
IDENTIFIER = r"[a-z0-9]+(?:-[a-z0-9]+)*"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9]{12}\.g[0-9a-f]{7,40})?"
TRIAL_BUILD = "ci-e22dddfddb6e498396000fa4d11a81ff"
TRIAL_KIND = "privacy-trial"
TRIAL_MODELS = {"rg35xx-h", "rg35xx-sp", "rg40xx-v", "rgcubexx"}
TRIAL_NONCE = r"[0-9a-f]{32}"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _check_expectations(checks):
    need(type(checks) is dict and checks, "missing test expectations")
    for name, rule in checks.items():
        need(matches(rf"update-{IDENTIFIER}|jump-v[0-9]+\.[0-9]+\.[0-9]+", name)
             or name in {f"migration-{v}" for v in MIGRATIONS}, "unknown expectation")
        need(type(rule) is dict and set(rule) == {"count", "sha256"}
             and type(rule["count"]) is int and 1 <= rule["count"] <= 4096
             and matches(SHA256, rule["sha256"]), "invalid test expectation")


def load_expectations(repo):
    """Read data from the verified source checkout without executing its code."""
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate expectation field")
        return result

    path = repo.absolute() / "tools/ci-expectations.json"
    need(path.resolve() == path and path.is_file() and 0 < path.stat().st_size <= 65536,
         "invalid expectations file")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    need(type(data) is dict and set(data) == {"schema", "checks"}
         and type(data["schema"]) is int and data["schema"] == 1, "bad expectations schema")
    _check_expectations(data["checks"])
    return data["checks"]


def select_expectations(checks, cases):
    """Policy chooses coverage. The source may also cover dormant migrations and other platforms."""
    _check_expectations(checks)
    required = [case["id"] for case in cases if case["suite"] != "virtual"]
    need(all(name in checks for name in required), "missing required test expectation")
    need(all(not name.startswith("jump-") or name in required for name in checks),
         "unexpected jump expectation")
    return {name: checks[name].copy() for name in required}


def selected_migrations(policy="current", reason="release", affected=()):
    """Only the reviewed, verified replacement can retire routine migrations."""
    need(policy in ("current", "replacement-verified"), "unknown bridge policy")
    need(reason in ("release", "bridge-change", "r4"), "unknown test reason")
    need(isinstance(affected, (tuple, list)) and all(v in MIGRATIONS for v in affected)
         and len(set(affected)) == len(affected), "invalid affected migrations")
    need((reason == "r4") == bool(affected), "specify affected migrations only for targeted work")
    if policy == "current" or reason == "bridge-change":
        return MIGRATIONS
    return tuple(v for v in MIGRATIONS if v in affected)


def digest(plan):
    raw = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def check_version(kind, source, version):
    need(kind in ("release", "test") and matches(r"[0-9a-f]{40}", source)
         and matches(VERSION, version), "invalid build version")
    need(("+" in version) == (kind == "test"), "version and build kind disagree")
    if kind == "test":
        need(source.startswith(version.split(".g")[-1]), "version and source disagree")


def check_reference(ref):
    need(type(ref) is dict and set(ref) == {"platform", "model", "ram"} and
         matches(IDENTIFIER, ref["platform"]) and matches(IDENTIFIER, ref["model"]) and
         matches(r"[A-Z0-9]+", ref["ram"]), "invalid image reference")


def check_platforms(platforms, kind="release"):
    need(type(platforms) is dict and platforms, "missing platform inventory")
    need(kind in ("release", "test") and (kind != "test" or len(platforms) == 1),
         "invalid build scope")
    seen = set()
    for name, entry in platforms.items():
        need(matches(IDENTIFIER, name) and type(entry) is dict and
             set(entry) == {"kernel", "packages", "candidate", "models", "reference"},
             "invalid platform")
        need(matches(r"[0-9][a-zA-Z0-9.+-]*", entry["kernel"]) and
             matches(SHA256, entry["packages"]) and
             (entry["candidate"] is None or matches(SHA256, entry["candidate"])),
             "invalid platform inputs")
        models = entry["models"]
        need(type(models) is dict and models, "missing models")
        for model, rams in models.items():
            need(matches(IDENTIFIER, model) and model not in seen and type(rams) is dict and
                 rams, "bad model inventory")
            seen.add(model)
            for ram, image in rams.items():
                need(matches(r"[A-Z0-9]+", ram) and matches(SHA256, image), "bad image inventory")
        ref = entry["reference"]
        check_reference(ref)
        need(ref["platform"] == name and ref["ram"] in models.get(ref["model"], {}),
             "reference image absent from platform inventory")
        if kind == "test":
            need(len(models) == len(models[ref["model"]]) == 1, "test needs one reference image")


def make_plan(*, build_id, source, version, manifest, platforms, expectations, kind="release",
              policy="current", reason="release", affected=(), jump="v0.6.3", starts=None,
              privacy_trial=None):
    """manifest binds r1 and platforms bind the image and root inputs.

    'candidate' may be null for planning before export. A job using the root
    must verify the descriptor against a trusted digest before execution.
    """
    need(matches(r"ci-[0-9a-f]{32}", build_id) and matches(SHA256, manifest), "invalid build identity")
    trial = kind == TRIAL_KIND
    if trial:
        need(matches(TRIAL_NONCE, privacy_trial) and build_id == TRIAL_BUILD and version == "0.6.4"
             and policy == "current" and reason == "release" and jump == "v0.6.3",
             "invalid privacy trial")
    else:
        need(privacy_trial is None, "privacy trial field requires a trial plan")
    check_version("release" if trial else kind, source, version)
    check_platforms(platforms, "release" if trial else kind)
    if trial:
        need(set(platforms) == {STOCK_PLATFORM}
             and set(platforms[STOCK_PLATFORM]["models"]) == TRIAL_MODELS, "wrong trial matrix")
    need(STOCK_PLATFORM in platforms, "missing upgrade platform")
    migrations = selected_migrations(policy, reason, affected)
    need(matches(r"v[0-9]+\.[0-9]+\.[0-9]+", jump) and jump not in MIGRATIONS,
         "invalid jump image")
    stocks = (*migrations, jump)
    if starts is None:
        from migrate import CASES
        need(all(v in CASES for v in stocks), "missing reviewed starting image")
        starts = {v: CASES[v][1] for v in stocks}
    need(type(starts) is dict and set(starts) == set(stocks) and
         all(matches(SHA256, value) for value in starts.values()), "wrong starting images")
    cases = []
    for stock in stocks:
        suite = "jump" if stock == jump else "migration"
        cases.append(dict(id=f"{suite}-{stock}", suite=suite, platform=STOCK_PLATFORM,
                          model=STOCK_MODEL, stock=stock))
    for platform in sorted(platforms):
        cases.append(dict(id=f"update-{platform}", suite="update", platform=platform,
                          model="", stock=""))
        for model in sorted(platforms[platform]["models"]):
            cases.append(dict(id=f"virtual-{platform}-{model}", suite="virtual",
                              platform=platform, model=model, stock=""))
    need(len({c["id"] for c in cases}) == len(cases), "case ID collision")
    plan = dict(schema=2, kind=kind, build_id=build_id, source=source, version=version, manifest=manifest,
                platforms=deepcopy(platforms), starts=starts.copy(), policy=policy, reason=reason,
                affected=sorted(affected), jump=jump, cases=cases,
                expectations=select_expectations(expectations, cases))
    if trial:
        plan["privacy_trial"] = privacy_trial
    return plan


def validate(plan, expected_sha):
    """Recompute required cases from the exact plan saved before dispatch."""
    need(type(plan) is dict and matches(SHA256, expected_sha)
         and digest(plan) == expected_sha, "untrusted plan")
    fields = {"build_id", "kind", "source", "version", "manifest", "platforms", "starts", "policy",
              "reason", "affected", "jump", "expectations"}
    if plan.get("kind") == TRIAL_KIND:
        fields.add("privacy_trial")
    need(set(plan) == fields | {"schema", "cases"} and type(plan["schema"]) is int,
         "bad plan fields")
    need(make_plan(**{key: plan[key] for key in fields}) == plan, "bad plan or required cases")
    return plan


def trial_plan(plan, nonce):
    need(plan["kind"] == "release", "expected the verified release candidate")
    validate(plan, digest(plan))
    trial = dict(plan, kind=TRIAL_KIND, privacy_trial=nonce)
    return validate(trial, digest(trial))


def trial_markers(plan, case_id):
    need(plan["kind"] == TRIAL_KIND and matches(TRIAL_NONCE, plan["privacy_trial"])
         and any(c["id"] == case_id for c in plan["cases"]), "unknown trial case")
    suffix = hashlib.sha256((plan["privacy_trial"] + "/" + case_id).encode("ascii")).hexdigest()[:20]
    return {"home": "/home/privacy-" + suffix, "host": "privacy-" + suffix + ".invalid",
            "email": "privacy+" + suffix + "@example.invalid"}


def matrix(plan):
    """Return Actions matrix data for an already validated plan."""
    return {"include": deepcopy(plan["cases"])}


def case_index(plan, rows):
    """Require exactly one result per job. Never infer requirements from reports."""
    ids = {case["id"] for case in plan["cases"]}
    index = {}
    for row in rows:
        need(type(row) is dict and isinstance(row.get("id"), str)
             and row["id"] in ids and row["id"] not in index, "unexpected or duplicate case")
        index[row["id"]] = row
    return index


def require_pass(plan, expected_sha, rows, *, kind="release"):
    """Coverage check after the caller verifies run identity and suite evidence."""
    index = case_index(validate(plan, expected_sha), rows)
    need(plan["kind"] == kind, "wrong build kind for coverage check")
    need(len(index) == len(plan["cases"]) and all(r.get("result") == "PASS"
         for r in index.values()), "missing or unsuccessful case")
    return index
