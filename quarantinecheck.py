#!/usr/bin/env python3
"""QuarantineCheck: repo-native flaky-test detection + quarantine gate.

Parses JUnit XML runs tagged with commit SHA, detects same-SHA pass+fail
(strong flake evidence), and evaluates a quarantine manifest (owner, reason
and expiry required). Quarantined tests still run; only their failures are
non-blocking, and expired quarantine fails loudly. No test data leaves the
repo/CI: there is no server, account, or upload.

QuarantineCheck is free MIT-licensed software for public, private and
commercial use alike. There is no licence gate: no feature, run or exit
code depends on having a key.

An optional supporter key can be checked offline (Ed25519 verification in
pure Python; stdlib has no Ed25519) purely as proof of entitlement to
optional paid support. A missing, expired or invalid supporter key never
blocks, degrades or meters the tool.
"""
from __future__ import annotations
import argparse, base64, glob, hashlib, json, os, sys
from collections import defaultdict
from datetime import date
from pathlib import Path
from xml.etree import ElementTree as ET

# ---------------------------------------------------------------- JUnit core

# Earlier failed attempts of a retried test within the same run (Maven
# Surefire, Gradle Test Retry). Each one is a failure on the same commit;
# the testcase's own <failure>/<error>/<skipped> still gives the final outcome.
RETRY_FAILURE_TAGS = ("rerunFailure", "rerunError", "flakyFailure", "flakyError")

def parse_junit(path, sha, run_id):
    root = ET.parse(path).getroot()
    out = []
    for tc in root.iter("testcase"):
        classname = tc.get("classname")
        name = tc.get("name", "")
        if classname:
            name = f"{classname}::{name}"
        # Prior attempts come first so the final outcome stays the latest record.
        for child in tc:
            if child.tag in RETRY_FAILURE_TAGS:
                out.append({"test": name, "sha": sha, "run": run_id, "status": "fail"})
        status = "pass"
        if tc.find("failure") is not None or tc.find("error") is not None:
            status = "fail"
        elif tc.find("skipped") is not None:
            status = "skip"
        out.append({"test": name, "sha": sha, "run": run_id, "status": status})
    return out

def detect(records):
    by = defaultdict(set); counts = defaultdict(lambda: defaultdict(int))
    shas = defaultdict(set)
    for r in records:
        by[(r["test"], r["sha"])].add(r["status"])
        counts[r["test"]][r["status"]] += 1
        shas[r["test"]].add(r["sha"])
    flakes = {}
    for (test, sha), statuses in by.items():
        if {"pass", "fail"} <= statuses:
            flakes.setdefault(test, []).append(sha)
    return {t: {"same_sha_flakes": sorted(s), "counts": dict(counts[t]),
                "flake_rate": round(len(s) / max(1, len(shas[t])), 3)}
            for t, s in sorted(flakes.items())}

def _index_quarantine(manifest):
    quarantine, duplicates, problems = {}, set(), []
    if not isinstance(manifest, dict):
        return quarantine, duplicates, ["manifest must be a JSON object"]
    entries = manifest.get("quarantine", [])
    if not isinstance(entries, list):
        return quarantine, duplicates, ["quarantine must be a list"]
    for position, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            problems.append(f"quarantine entry {position}: expected an object")
            continue
        test = entry.get("test")
        if not isinstance(test, str) or not test.strip():
            problems.append(f"quarantine entry {position}: missing or invalid test")
            continue
        if test in quarantine:
            problems.append(f"{test}: duplicate quarantine entry at position {position}")
            duplicates.add(test)
            continue
        quarantine[test] = entry
    return quarantine, duplicates, problems

def evaluate(records, manifest, today=None, warn_days=14):
    today = date.fromisoformat(today or date.today().isoformat())
    flakes = detect(records)
    quarantine, invalid, problems = _index_quarantine(manifest)
    expiring, suppressed, blocking = [], [], []
    for test, q in quarantine.items():
        if test in invalid:
            continue
        for field in ("owner", "reason"):
            if not q.get(field):
                problems.append(f"{test}: quarantine missing {field}")
                invalid.add(test)
        exp = q.get("expires")
        if exp is None or exp == "":
            problems.append(f"{test}: quarantine missing expires")
            invalid.add(test)
            continue
        try:
            expiry = date.fromisoformat(exp)
        except (TypeError, ValueError):
            problems.append(f"{test}: invalid expires date {exp!r}; expected an ISO date")
            invalid.add(test)
            continue
        days = (expiry - today).days
        if days < 0:
            problems.append(f"{test}: quarantine expired {exp} (owner {q.get('owner','?')})")
            invalid.add(test)
        elif days <= warn_days and test not in invalid:
            expiring.append({"test": test, "expires": exp,
                             "owner": q.get("owner", "?"), "days_left": days})
    latest = {}
    for r in records:
        latest[r["test"]] = r["status"]
    for test, status in latest.items():
        if status != "fail":
            continue
        if test in quarantine and test not in invalid:
            suppressed.append(test)
        else:
            blocking.append(test)
    # Removal candidate: quarantined, never proven flaky in these records,
    # and no failure at all (a consistently failing test is a real bug,
    # not a candidate for un-quarantining).
    failed = {r["test"] for r in records if r["status"] == "fail"}
    healthy = [t for t in quarantine if t not in invalid and t not in flakes and t not in failed]
    return {"flakes": flakes, "blocking_failures": sorted(blocking),
            "suppressed_quarantined_failures": sorted(suppressed),
            "quarantine_problems": problems,
            "quarantine_expiring_soon": sorted(expiring, key=lambda e: e["expires"]),
            "quarantine_removal_candidates": sorted(healthy)}

def order_runs(runs):
    """Return runs oldest first.

    The last record for a test decides whether it blocks, so run order must
    be chronology. Callers supply runs oldest first. When every run id is a
    number (GitHub run ids are), sort them so passing them newest first
    cannot invert the verdict.
    """
    runs = list(runs)
    if runs and all(str(run_id).isdigit() for _, run_id, _ in runs):
        return sorted(runs, key=lambda run: int(run[1]))
    return runs

# ------------------------------------------------------------- Markdown summary

def _esc(s):
    return str(s).replace("|", "\\|")

def render_summary(result, manifest=None, supporter_status=None, licence_status=None):
    """Markdown suitable for $GITHUB_STEP_SUMMARY or a PR comment body."""
    quarantine, duplicates, _ = _index_quarantine(manifest or {})
    flakes = result["flakes"]
    blocking = result["blocking_failures"]
    suppressed = result["suppressed_quarantined_failures"]
    problems = result["quarantine_problems"]
    verdict = "❌ Blocking failures" if blocking else (
        "⚠️ Quarantine problems" if problems else "✅ No blocking failures")
    lines = ["## QuarantineCheck", "",
             f"**{verdict}** — {len(flakes)} proven flaky, "
             f"{len(blocking)} blocking, {len(suppressed)} suppressed by quarantine.", ""]
    # licence_status is a deprecated alias for supporter_status.
    status = supporter_status if supporter_status is not None else licence_status
    if status:
        lines += [f"> Supporter status: {status}", ""]
    if flakes:
        lines += ["### Proven flaky (passed and failed on the same commit)", "",
                  "| Test | Flake rate | Pass | Fail | Same-SHA evidence | Quarantined |",
                  "|---|---|---|---|---|---|"]
        for test, f in flakes.items():
            q = quarantine.get(test)
            qtxt = (f"yes — {q.get('owner','?')}, expires {q.get('expires','?')}"
                    if q and test not in duplicates else "no")
            lines.append(f"| `{_esc(test)}` | {f['flake_rate']:.0%} | "
                         f"{f['counts'].get('pass',0)} | {f['counts'].get('fail',0)} | "
                         f"{', '.join(s[:12] for s in f['same_sha_flakes'])} | {_esc(qtxt)} |")
        lines.append("")
    if blocking:
        lines += ["### Blocking failures (not quarantined)", ""]
        lines += [f"- `{t}`" for t in blocking] + [""]
    if suppressed:
        lines += ["### Suppressed by quarantine (still running, non-blocking)", ""]
        for t in suppressed:
            q = quarantine.get(t, {})
            lines.append(f"- `{t}` — owner {q.get('owner','?')}, "
                         f"expires {q.get('expires','?')}: {q.get('reason','')}")
        lines.append("")
    if problems:
        lines += ["### Quarantine problems", ""] + [f"- ⚠️ {p}" for p in problems] + [""]
    expiring = result.get("quarantine_expiring_soon", [])
    if expiring:
        lines += ["### Quarantine expiring soon", ""]
        lines += [f"- `{e['test']}` expires {e['expires']} "
                  f"({e['days_left']}d left, owner {e['owner']})" for e in expiring] + [""]
    removal = result.get("quarantine_removal_candidates", [])
    if removal:
        lines += ["### Removal candidates (quarantined, no failures in these runs)", ""]
        lines += [f"- `{t}` — consider removing from quarantine" for t in removal] + [""]
    if not (flakes or blocking or suppressed or problems):
        lines += ["No flaky tests detected in these runs.", ""]
    lines += ["<sub>QuarantineCheck runs entirely in your CI — no test data is uploaded.</sub>"]
    return "\n".join(lines) + "\n"

# ------------------------------------------------- Ed25519 verify (pure Python)
# RFC 8032 verification with extended twisted-Edwards coordinates.
# Verify-only: no secret material, so timing side channels are not a concern.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)

def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point not on curve")
    return x

_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
if _BX & 1:
    _BX = _Q - _BX
_B = (_BX, _BY, 1, (_BX * _BY) % _Q)  # extended (X, Y, Z, T)
_IDENTITY = (0, 1, 1, 0)

def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P; X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _Q
    B = ((Y1 + X1) * (Y2 + X2)) % _Q
    C = (2 * _D * T1 * T2) % _Q
    Dd = (2 * Z1 * Z2) % _Q
    E, F, G, H = (B - A) % _Q, (Dd - C) % _Q, (Dd + C) % _Q, (B + A) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)

def _ed_double(P):
    X1, Y1, Z1, _ = P
    A = X1 * X1 % _Q; B = Y1 * Y1 % _Q; C = 2 * Z1 * Z1 % _Q
    Dd = (-A) % _Q
    E = ((X1 + Y1) ** 2 - A - B) % _Q
    G = (Dd + B) % _Q; F = (G - C) % _Q; H = (Dd - B) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)

def _scalarmult(P, e):
    Q = _IDENTITY
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_double(P)
        e >>= 1
    return Q

def _decode_point(data):
    if len(data) != 32:
        raise ValueError("bad point length")
    bits = int.from_bytes(data, "little")
    y = bits & ((1 << 255) - 1)
    sign = (bits >> 255) & 1
    if y >= _Q:
        raise ValueError("y out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    return (x, y, 1, x * y % _Q)

def _points_equal(P, Q):
    # Compare in affine terms without inversion: x1/z1 == x2/z2, y1/z1 == y2/z2
    return ((P[0] * Q[2] - Q[0] * P[2]) % _Q == 0
            and (P[1] * Q[2] - Q[1] * P[2]) % _Q == 0)

def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        R = _decode_point(signature[:32])
        A = _decode_point(public_key)
        S = int.from_bytes(signature[32:], "little")
        if S >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(),
                           "little") % _L
        return _points_equal(_scalarmult(_B, S), _ed_add(R, _scalarmult(A, h)))
    except (ValueError, ArithmeticError):
        return False

# ------------------------------------------------------- Supporter key (optional)
# A supporter key only proves entitlement to optional paid support. It is
# never required to use this MIT-licensed tool, in any repository, and its
# absence/expiry/invalidity never affects functionality or the exit code.
# Key format: QC1.<base64url(payload-json)>.<base64url(ed25519-signature)>
# Payload: {"org": "github-org-or-*", "plan": "supporter", "expires": "YYYY-MM-DD",
#           "issued": "YYYY-MM-DD", "id": "short-id"}
# (Keys issued under the retired "private" plan name still verify, as
# supporter entitlement only.)
# The public key below is Axion Ventures' supporter-key signing public key.
# The matching private seed is never shipped in this repository.
SUPPORTER_PUBLIC_KEY_HEX = "de9fa70c0e118013dac59007567bb2d7a30bf279428a669ace3b63c39710faf3"
LICENCE_PUBLIC_KEY_HEX = SUPPORTER_PUBLIC_KEY_HEX  # deprecated alias

def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_supporter_key(key, org=None, today=None, public_key_hex=None):
    """Return (entitled, message, payload) for an optional supporter key.

    Offline; no network calls. ``entitled`` speaks only to paid-support
    entitlement -- callers must not gate any functionality on it.
    """
    today = today or date.today().isoformat()
    if not key:
        return False, "no supporter key provided", None
    parts = key.strip().split(".")
    if len(parts) != 3 or parts[0] != "QC1":
        return False, "malformed supporter key (expected QC1.<payload>.<signature>)", None
    try:
        payload_bytes = _b64d(parts[1]); signature = _b64d(parts[2])
        # Reject non-canonical base64 (trailing padding bits must be zero),
        # so flipping the last character cannot still verify.
        canon = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
        if canon(payload_bytes) != parts[1] or canon(signature) != parts[2]:
            return False, "malformed supporter key (non-canonical encoding)", None
        payload = json.loads(payload_bytes)
    except Exception:
        return False, "malformed supporter key (undecodable)", None
    pub = bytes.fromhex(public_key_hex or SUPPORTER_PUBLIC_KEY_HEX)
    if not ed25519_verify(pub, payload_bytes, signature):
        return False, "supporter key signature does not verify (tampered or wrong key)", payload
    expires = payload.get("expires") or "lifetime"
    if expires != "lifetime" and expires < today:
        return False, f"supporter entitlement expired {payload.get('expires')} (org {payload.get('org')})", payload
    lic_org = payload.get("org", "")
    if org and lic_org not in ("*", org):
        return False, f"supporter key is for org '{lic_org}', not '{org}'", payload
    plan = payload.get("plan")
    plan = "supporter" if plan == "private" else plan  # retired plan name
    return True, (f"supporter entitlement valid for org '{lic_org}', "
                  f"plan {plan}, expires {expires}"), payload

def verify_licence(key, org=None, today=None, public_key_hex=None):
    """Deprecated alias for verify_supporter_key (support entitlement only)."""
    return verify_supporter_key(key, org=org, today=today,
                                public_key_hex=public_key_hex)

# ----------------------------------------------------------------------- CLI

def main(argv=None):
    ap = argparse.ArgumentParser(description="QuarantineCheck flaky-test quarantine gate")
    ap.add_argument("--run", action="append", default=[],
                    help="sha:run_id:path-to-junit.xml (repeatable; oldest first, "
                         "numeric run ids are ordered automatically)")
    ap.add_argument("--junit", action="append", default=[],
                    help="JUnit XML path or glob (repeatable); tagged with --sha")
    ap.add_argument("--sha", default=os.environ.get("GITHUB_SHA", "unknown"),
                    help="commit SHA for --junit files (default: $GITHUB_SHA)")
    ap.add_argument("--manifest", default=None, help="quarantine manifest JSON")
    ap.add_argument("--ledger-out", default=None,
                    help="write the parsed records and result as JSON here")
    ap.add_argument("--summary-out", default=None,
                    help="write Markdown summary (job summary / PR comment body) here")
    ap.add_argument("--outputs-out", default=None,
                    help="write key=value outputs here (e.g. $GITHUB_OUTPUT)")
    ap.add_argument("--fail-on", choices=["blocking", "any-flake", "never"],
                    default="blocking",
                    help="exit-code policy: blocking (default), any-flake, or never")
    ap.add_argument("--today", default=None, help="override today's date (YYYY-MM-DD)")
    # Deprecated, accepted for backward compatibility, and deliberately
    # non-blocking: the tool is free MIT for private/commercial use too.
    ap.add_argument("--private", action="store_true",
                    help="deprecated and ignored: QuarantineCheck is free (MIT) "
                         "for private/commercial use; no key is required.")
    ap.add_argument("--supporter-key",
                    default=(os.environ.get("QUARANTINECHECK_SUPPORTER_KEY")
                             or os.environ.get("QUARANTINECHECK_LICENCE")),
                    help="optional supporter key proving paid-support entitlement "
                         "(default: $QUARANTINECHECK_SUPPORTER_KEY). Never "
                         "required; never affects functionality or exit code.")
    ap.add_argument("--licence-key", dest="licence_key", default=None,
                    help="deprecated alias for --supporter-key")
    ap.add_argument("--org", default=os.environ.get("GITHUB_REPOSITORY_OWNER"),
                    help="GitHub org a supporter key should match "
                         "(default: $GITHUB_REPOSITORY_OWNER)")
    a = ap.parse_args(argv)

    runs = []
    for spec in a.run:
        parts = spec.split(":", 2)
        if len(parts) != 3 or not all(parts):
            print("QuarantineCheck: invalid --run "
                  f"{spec!r}; expected sha:run-id:path", file=sys.stderr)
            return 3
        runs.append(tuple(parts))
    for pattern in a.junit:
        for i, path in enumerate(sorted(glob.glob(pattern, recursive=True))):
            runs.append((a.sha, f"junit-{i}", path))
    records = []
    for sha, run_id, path in order_runs(runs):
        try:
            records += parse_junit(path, sha, run_id)
        except (OSError, ET.ParseError) as exc:
            print(f"QuarantineCheck: invalid JUnit file {path}: {exc}",
                  file=sys.stderr)
            return 3
    if not records:
        print("QuarantineCheck: no test records found (check --run/--junit paths)",
              file=sys.stderr)
        return 3
    if a.today is not None:
        try:
            date.fromisoformat(a.today)
        except ValueError:
            print("QuarantineCheck: invalid --today (expected YYYY-MM-DD)", file=sys.stderr)
            return 3
    manifest = {}
    if a.manifest is not None:
        try:
            manifest = json.loads(Path(a.manifest).read_text())
        except (OSError, ValueError) as exc:
            print(f"QuarantineCheck: invalid --manifest {a.manifest}: {exc}", file=sys.stderr)
            return 3
    result = evaluate(records, manifest, today=a.today)

    if a.private:
        print("QuarantineCheck: --private is deprecated and ignored; this tool "
              "is free (MIT) for private/commercial use and no key is required.",
              file=sys.stderr)
    # Supporter status is informational only. It must never influence the
    # result, the outputs or the exit code below.
    supporter_status = None
    supporter_key = a.licence_key or a.supporter_key
    if supporter_key:
        entitled, msg, _ = verify_supporter_key(supporter_key, org=a.org,
                                                today=a.today)
        supporter_status = msg if entitled else (
            f"{msg} — this affects paid-support entitlement only; "
            "QuarantineCheck remains fully functional and free (MIT).")

    if a.ledger_out:
        Path(a.ledger_out).write_text(json.dumps(
            {"records": records, "result": result}, indent=2))
    summary = render_summary(result, manifest, supporter_status)
    if a.summary_out:
        Path(a.summary_out).write_text(summary)
    if a.outputs_out:
        with open(a.outputs_out, "a") as fh:
            fh.write(f"flakes={len(result['flakes'])}\n")
            fh.write(f"blocking={len(result['blocking_failures'])}\n")
            fh.write(f"suppressed={len(result['suppressed_quarantined_failures'])}\n")
            fh.write(f"quarantine-problems={len(result['quarantine_problems'])}\n")
    print(json.dumps(result, indent=2))
    # Exit code depends only on test/quarantine results (and usage errors
    # above) -- never on supporter-key presence, validity or expiry.
    if a.fail_on == "never":
        return 0
    if result["blocking_failures"] or result["quarantine_problems"]:
        return 2
    if a.fail_on == "any-flake" and result["flakes"]:
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
