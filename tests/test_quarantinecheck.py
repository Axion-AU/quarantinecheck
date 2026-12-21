import base64, contextlib, hashlib, io, json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from quarantinecheck import (parse_junit, detect, evaluate, render_summary,
                             ed25519_verify, verify_supporter_key,
                             verify_licence, main, order_runs,
                             _B, _L, _Q, _scalarmult)

FIX = ROOT / "fixtures"

def records():
    r = []
    r += parse_junit(FIX / "run1.xml", "aaa", "1")
    r += parse_junit(FIX / "run2.xml", "aaa", "2")
    r += parse_junit(FIX / "run3.xml", "bbb", "3")
    return r

# --- test-only supporter-key signer (RFC 8032 vector key; never a real key) ---
TEST_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
TEST_PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

def _encode_point(P):
    x, y, z, _ = P
    zi = pow(z, _Q - 2, _Q)
    ax, ay = x * zi % _Q, y * zi % _Q
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")

def make_key(payload):
    h = hashlib.sha512(TEST_SEED).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    pub = _encode_point(_scalarmult(_B, a))
    msg = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    R = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    sig = R + ((r + k * a) % _L).to_bytes(32, "little")
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    return f"QC1.{b64(msg)}.{b64(sig)}"

class TestDetection(unittest.TestCase):
    def test_same_sha_detection(self):
        flakes = detect(records())
        self.assertIn("suite::flaky_login", flakes)
        self.assertNotIn("suite::real_bug", flakes)
        self.assertEqual(flakes["suite::flaky_login"]["same_sha_flakes"], ["aaa"])

    def test_quarantine_suppresses_only_quarantined(self):
        manifest = json.loads((FIX / "quarantine.json").read_text())
        res = evaluate(records(), manifest, today="2026-12-12")
        self.assertEqual(res["suppressed_quarantined_failures"], ["suite::flaky_login"])
        self.assertEqual(res["blocking_failures"], [])

    def test_expired_quarantine_fails_loudly(self):
        manifest = {"quarantine": [{"test": "suite::flaky_login", "owner": "e",
                                     "reason": "x", "expires": "2026-01-01"}]}
        res = evaluate(records(), manifest, today="2026-12-12")
        self.assertTrue(res["quarantine_problems"])
        self.assertIn("suite::flaky_login", res["blocking_failures"])

    def test_missing_owner_flagged(self):
        manifest = {"quarantine": [{"test": "suite::flaky_login", "expires": "2027-01-01"}]}
        res = evaluate(records(), manifest, today="2026-12-12")
        self.assertTrue(any("owner" in p for p in res["quarantine_problems"]))

    def test_expiring_soon_warning(self):
        manifest = {"quarantine": [{"test": "suite::flaky_login", "owner": "e",
                                     "reason": "x", "expires": "2026-12-20"}]}
        res = evaluate(records(), manifest, today="2026-12-12")
        self.assertEqual(res["quarantine_expiring_soon"][0]["days_left"], 8)

    def test_removal_candidate_only_if_never_failed(self):
        manifest = {"quarantine": [
            {"test": "suite::stable", "owner": "e", "reason": "x", "expires": "2027-01-01"},
            {"test": "suite::real_bug", "owner": "e", "reason": "x", "expires": "2027-01-01"}]}
        res = evaluate(records(), manifest, today="2026-12-12")
        self.assertEqual(res["quarantine_removal_candidates"], ["suite::stable"])

class TestManifestValidation(unittest.TestCase):
    def check_cli(self, manifest, *messages, fixture="manifest-validation.xml"):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "quarantine.json"
            file.write_text(json.dumps(manifest))
            summary = Path(tmp) / "summary.md"
            result = subprocess.run([
                sys.executable, str(ROOT / "quarantinecheck.py"),
                "--run", f"aaa:1:{FIX / fixture}",
                "--manifest", str(file), "--today", "2026-12-12",
                "--summary-out", str(summary),
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertTrue(json.loads(result.stdout)["quarantine_problems"])
            output = summary.read_text()
        for message in messages:
            self.assertIn(message, output)
        return output

    def entry(self, test="suite::case", expires="2027-01-01"):
        return {"test": test, "owner": "qa", "reason": "synthetic", "expires": expires}

    def test_manifest_must_be_an_object(self):
        for value in ([], "text", 42, None, False):
            with self.subTest(value=value):
                self.check_cli(value, "manifest must be a JSON object", fixture="passing.xml")

    def test_cli_input_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{")
            for option, value in (("--today", "2026-02-30"), ("--today", ""),
                                  ("--manifest", str(path)),
                                  ("--manifest", str(path.with_name("missing.json")))):
                with self.subTest(option=option, value=value):
                    result = subprocess.run([
                        sys.executable, str(ROOT / "quarantinecheck.py"),
                        "--run", f"aaa:1:{FIX / 'manifest-validation.xml'}",
                        option, value,
                    ], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                    self.assertIn(option, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_run_and_junit_input_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_xml = Path(tmp) / "bad.xml"
            bad_xml.write_text("not xml")
            missing = str(Path(tmp) / "missing.xml")
            cases = [
                (["--run", "not-a-run-spec"], "invalid --run"),
                (["--run", "aaa:1"], "invalid --run"),
                (["--run", "aaa::" + str(FIX / "passing.xml")], "invalid --run"),
                (["--run", f"aaa:1:{missing}"], "invalid JUnit file"),
                (["--run", f"aaa:1:{bad_xml}"], "invalid JUnit file"),
                (["--junit", str(bad_xml)], "invalid JUnit file"),
            ]
            for args, message in cases:
                with self.subTest(args=args):
                    result = subprocess.run([
                        sys.executable, str(ROOT / "quarantinecheck.py"), *args,
                    ], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 3,
                                     result.stdout + result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_invalid_dates_remain_blocking(self):
        for expires in ("2026-13-40", "TBD", "invalid-but-before-today", 17, False):
            with self.subTest(expires=expires):
                self.check_cli({"quarantine": [self.entry(expires=expires)]},
                               "invalid expires", "- `suite::case`")

    def test_duplicate_entries_do_not_suppress_failure(self):
        entry = self.entry()
        self.check_cli({"quarantine": [entry, entry]},
                       "duplicate quarantine entry", "- `suite::case`")

    def test_malformed_entries_are_reported_and_valid_entries_still_work(self):
        summary = self.check_cli({"quarantine": [
            {}, "not an entry", self.entry(test=[]), self.entry(test="suite::case_extra"),
        ]}, "missing or invalid test", "expected an object", "- `suite::case`")
        self.assertIn("- `suite::case_extra` — owner qa", summary)

    def test_problem_on_similar_test_does_not_invalidate_another_entry(self):
        summary = self.check_cli({"quarantine": [
            self.entry(), self.entry(test="suite::case_extra", expires="TBD"),
        ]}, "suite::case_extra: invalid expires", "- `suite::case_extra`")
        self.assertIn("- `suite::case` — owner qa", summary)

    def test_non_list_quarantine_is_reported(self):
        self.check_cli({"quarantine": None}, "quarantine must be a list")


class TestSummary(unittest.TestCase):
    def test_summary_sections(self):
        manifest = json.loads((FIX / "quarantine.json").read_text())
        res = evaluate(records(), manifest, today="2026-12-12")
        md = render_summary(res, manifest)
        self.assertIn("## QuarantineCheck", md)
        self.assertIn("suite::flaky_login", md)
        self.assertIn("Suppressed by quarantine", md)
        self.assertIn("No blocking failures", md)

    def test_summary_blocking_and_problems(self):
        manifest = {"quarantine": [{"test": "suite::flaky_login", "owner": "e",
                                     "reason": "x", "expires": "2026-01-01"}]}
        res = evaluate(records(), manifest, today="2026-12-12")
        md = render_summary(res, manifest, supporter_status="entitlement expired")
        self.assertIn("Blocking failures", md)
        self.assertIn("Quarantine problems", md)
        self.assertIn("expired 2026-01-01", md)
        self.assertIn("Supporter status: entitlement expired", md)

class TestSupporterKey(unittest.TestCase):
    PAYLOAD = {"org": "acme", "plan": "supporter", "issued": "2026-12-12",
               "expires": "2027-12-12", "id": "test1234"}

    def test_rfc8032_vector(self):
        pub = bytes.fromhex(TEST_PUB_HEX)
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519_verify(pub, b"", sig))
        self.assertFalse(ed25519_verify(pub, b"x", sig))

    def test_valid_key(self):
        ok, msg, payload = verify_supporter_key(make_key(self.PAYLOAD), org="acme",
                                          today="2026-12-12",
                                          public_key_hex=TEST_PUB_HEX)
        self.assertTrue(ok, msg)
        self.assertEqual(payload["org"], "acme")

    def test_tampered_payload_rejected(self):
        key = make_key(self.PAYLOAD)
        forged = dict(self.PAYLOAD, expires="2099-01-01")
        b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
        forged_key = "QC1." + b64(json.dumps(forged).encode()) + "." + key.split(".")[2]
        ok, _, _ = verify_supporter_key(forged_key, org="acme", today="2026-12-12",
                                  public_key_hex=TEST_PUB_HEX)
        self.assertFalse(ok)

    def test_tampered_signature_rejected(self):
        key = make_key(self.PAYLOAD)
        flipped = key[:-2] + ("AA" if not key.endswith("AA") else "BB")
        ok, _, _ = verify_supporter_key(flipped, org="acme", today="2026-12-12",
                                  public_key_hex=TEST_PUB_HEX)
        self.assertFalse(ok)

    def test_expired_and_wrong_org_rejected(self):
        key = make_key(self.PAYLOAD)
        self.assertFalse(verify_supporter_key(key, org="acme", today="2028-01-01",
                                        public_key_hex=TEST_PUB_HEX)[0])
        self.assertFalse(verify_supporter_key(key, org="other", today="2026-12-12",
                                        public_key_hex=TEST_PUB_HEX)[0])

    def test_missing_and_malformed(self):
        self.assertFalse(verify_supporter_key(None)[0])
        self.assertFalse(verify_supporter_key("not-a-key")[0])
        self.assertFalse(verify_supporter_key("QC1.@@@.@@@")[0])

    def test_retired_private_plan_and_licence_alias_still_verify(self):
        # Keys issued under the retired "private" plan verify as supporter
        # entitlement only, and the deprecated verify_licence alias works.
        payload = dict(self.PAYLOAD, plan="private")
        ok, msg, _ = verify_licence(make_key(payload), org="acme",
                                    today="2026-12-12",
                                    public_key_hex=TEST_PUB_HEX)
        self.assertTrue(ok, msg)
        self.assertIn("supporter entitlement", msg)

    def test_lifetime_entitlement(self):
        payload = dict(self.PAYLOAD, plan="supporter-lifetime",
                       expires="lifetime")
        ok, msg, _ = verify_supporter_key(make_key(payload), org="acme",
                                          today="2099-01-01",
                                          public_key_hex=TEST_PUB_HEX)
        self.assertTrue(ok, msg)

class TestNoLicenceGate(unittest.TestCase):
    """The tool is free MIT for private/commercial use: key status must
    never change the exit code."""
    ARGS = ["--run", "aaa:1:fixtures/run1.xml", "--run", "aaa:2:fixtures/run2.xml",
            "--run", "bbb:3:fixtures/run3.xml",
            "--manifest", "fixtures/quarantine.json", "--today", "2026-12-12"]

    def run_cli(self, extra):
        import os
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                return main(self.ARGS + extra)
        finally:
            os.chdir(cwd)

    def test_private_without_key_passes(self):
        self.assertEqual(self.run_cli(["--private", "--org", "example-org"]), 0)

    def test_invalid_supporter_key_does_not_block(self):
        self.assertEqual(self.run_cli(["--supporter-key", "not-a-key"]), 0)

    def test_deprecated_licence_key_does_not_block(self):
        self.assertEqual(self.run_cli(["--private", "--licence-key", "QC1.@@@.@@@"]), 0)

    def test_no_key_at_all_passes(self):
        self.assertEqual(self.run_cli([]), 0)

class TestFailOnPolicy(unittest.TestCase):
    """--fail-on contract: blocking (default), any-flake, never."""
    RUNS = ["--run", "aaa:1:fixtures/run1.xml", "--run", "aaa:2:fixtures/run2.xml",
            "--run", "bbb:3:fixtures/run3.xml"]

    def run_cli(self, args):
        import os
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                return main(args)
        finally:
            os.chdir(cwd)

    def test_default_blocking_fails_on_unquarantined_flake(self):
        self.assertEqual(self.run_cli(self.RUNS + ["--today", "2026-12-12"]), 2)

    def test_any_flake_fails_even_when_quarantine_suppresses(self):
        code = self.run_cli(self.RUNS + ["--manifest", "fixtures/quarantine.json",
                                          "--today", "2026-12-12",
                                          "--fail-on", "any-flake"])
        self.assertEqual(code, 2)

    def test_any_flake_passes_on_clean_run(self):
        self.assertEqual(self.run_cli(["--junit", "fixtures/passing.xml", "--sha", "aaa",
                                       "--fail-on", "any-flake"]), 0)

    def test_never_passes_despite_blocking_failure(self):
        self.assertEqual(self.run_cli(self.RUNS + ["--today", "2026-12-12",
                                                   "--fail-on", "never"]), 0)

    def test_never_passes_despite_quarantine_problems(self):
        code = self.run_cli(self.RUNS + ["--manifest", "fixtures/quarantine.json",
                                         "--today", "2100-01-01",
                                         "--fail-on", "never"])
        self.assertEqual(code, 0)

class TestRetryElements(unittest.TestCase):
    """Surefire / Gradle Test Retry style <rerun*>/<flaky*> children record
    earlier failed attempts of the same test in the same run."""
    def setUp(self):
        self.recs = parse_junit(FIX / "rerun.xml", "ccc", "1")

    def statuses(self, test):
        return [r["status"] for r in self.recs if r["test"] == test]

    def test_retry_elements_add_prior_failures_before_final_outcome(self):
        self.assertEqual(self.statuses("retry::stable"), ["pass"])
        self.assertEqual(self.statuses("retry::flaky_failure"), ["fail", "pass"])
        self.assertEqual(self.statuses("retry::flaky_error"), ["fail", "fail", "pass"])
        self.assertEqual(self.statuses("retry::rerun_failure_then_pass"), ["fail", "pass"])
        self.assertEqual(self.statuses("retry::always_fails"), ["fail", "fail"])
        self.assertEqual(self.statuses("retry::always_errors"), ["fail", "fail"])
        self.assertEqual(self.statuses("retry::skipped"), ["skip"])
        self.assertTrue(all(r["sha"] == "ccc" and r["run"] == "1" for r in self.recs))

    def test_same_run_retry_pass_is_flake_but_retry_fail_is_not(self):
        flakes = detect(self.recs)
        self.assertEqual(sorted(flakes), ["retry::flaky_error", "retry::flaky_failure",
                                          "retry::rerun_failure_then_pass"])
        self.assertEqual(flakes["retry::flaky_failure"]["same_sha_flakes"], ["ccc"])

    def test_final_outcome_decides_blocking(self):
        res = evaluate(self.recs, {}, today="2026-12-12")
        self.assertEqual(res["blocking_failures"],
                         ["retry::always_errors", "retry::always_fails"])

    def test_standard_fixtures_unchanged(self):
        self.assertEqual(len(records()), 9)


class TestRunnerFixtures(unittest.TestCase):
    """Real runners emit different JUnit shapes. These fixtures are synthetic but
    mirror what each runner actually writes, so a parser change that breaks one
    runner is caught here instead of in someone's CI."""

    def statuses(self, fixture, sha="sha-1", run="r1"):
        return {r["test"]: r["status"] for r in parse_junit(FIX / fixture, sha, run)}

    def test_pytest_nested_testsuites_and_parametrized_ids(self):
        got = self.statuses("pytest.xml")
        self.assertEqual(len(got), 5, got)
        self.assertEqual(got["tests.test_api::test_health"], "pass")
        self.assertEqual(got["tests.test_api::test_parametrize[one]"], "pass")
        self.assertEqual(got["tests.test_api::test_parametrize[two]"], "fail")
        # A skip is neither a pass nor a failure.
        self.assertEqual(got["tests.test_api::test_skipped_platform"], "skip")
        # pytest reports a broken fixture as <error>, which must block like a
        # failure rather than slip through as a pass.
        self.assertEqual(got["tests.test_api::test_fixture_error"], "fail")

    def test_vitest_keeps_the_describe_path_in_the_name(self):
        got = self.statuses("vitest.xml")
        self.assertEqual(got["src/cart.test.ts > Cart::adds an item"], "pass")
        self.assertEqual(got["src/cart.test.ts > Cart::removes an item"], "fail")
        self.assertEqual(got["src/cart.test.ts > Cart::applies a coupon"], "skip")

    def test_playwright_classname_and_name_both_survive(self):
        got = self.statuses("playwright.xml")
        self.assertEqual(len(got), 3, got)
        self.assertEqual(
            got["chromium checkout.spec.ts pays with a card::pays with a card"], "pass")
        self.assertEqual(
            got["chromium checkout.spec.ts rejects an expired card::rejects an expired card"],
            "fail")
        self.assertEqual(
            got["chromium checkout.spec.ts retries three times::retries three times"], "skip")

    def test_jest_junit_preserves_file_paths_and_full_names(self):
        result = parse_junit(FIX / "jest-junit.xml", "sha-jest", "jest-run")
        self.assertCountEqual(result, [
            {"test": "tests/unit/cart.test.js::Cart & total loads an empty cart",
             "sha": "sha-jest", "run": "jest-run", "status": "pass"},
            {"test": "tests/unit/cart.test.js::Cart & total rejects <empty> input",
             "sha": "sha-jest", "run": "jest-run", "status": "fail"},
            {"test": "tests/unit/cart.test.js::Cart & total restores saved items",
             "sha": "sha-jest", "run": "jest-run", "status": "skip"},
            {"test": "tests/integration/cart.test.js::Cart & total rejects <empty> input",
             "sha": "sha-jest", "run": "jest-run", "status": "fail"},
        ])

    def test_jest_junit_quarantine_matches_only_the_named_file(self):
        result = parse_junit(FIX / "jest-junit.xml", "sha-jest", "jest-run")
        quarantined = "tests/unit/cart.test.js::Cart & total rejects <empty> input"
        manifest = {"quarantine": [{"test": quarantined, "owner": "qa",
                                    "reason": "synthetic runner fixture",
                                    "expires": "2027-01-01"}]}
        evaluated = evaluate(result, manifest, today="2026-12-12")
        self.assertEqual(evaluated["suppressed_quarantined_failures"], [quarantined])
        self.assertEqual(evaluated["blocking_failures"],
                         ["tests/integration/cart.test.js::Cart & total rejects <empty> input"])
        self.assertEqual(evaluated["flakes"], {})
        self.assertEqual(evaluated["quarantine_problems"], [])

    def test_go_junit_report_subtests_and_cdata(self):
        got = self.statuses("go-junit-report.xml")
        self.assertEqual(got["internal/queue::TestPush"], "pass")
        self.assertEqual(got["internal/queue::TestPush/overflow"], "fail")
        self.assertEqual(got["internal/queue::TestDrain"], "skip")

    def test_missing_classname_keeps_the_test_name(self):
        got = self.statuses("no-classname.xml")
        self.assertEqual(got, {"renders_without_classname": "pass"})

    def test_empty_classname_uses_bare_name(self):
        self.assertEqual(self.statuses("empty-classname.xml"),
                         {"renders": "fail", "suite::renders": "fail"})

    def test_bare_name_quarantines_only_the_unqualified_failure(self):
        records = parse_junit(FIX / "empty-classname.xml", "sha-1", "r1")
        manifest = {"quarantine": [{"test": "renders", "owner": "web-team",
                                    "reason": "tracked in #1", "expires": "2027-01-01"}]}
        res = evaluate(records, manifest, today="2026-12-12")
        self.assertEqual(res["suppressed_quarantined_failures"], ["renders"])
        self.assertEqual(res["blocking_failures"], ["suite::renders"])

    def test_runner_fixtures_flow_through_the_gate(self):
        r = parse_junit(FIX / "pytest.xml", "sha-1", "r1")
        manifest = {"quarantine": [{"test": "tests.test_api::test_parametrize[two]",
                                    "owner": "web-team", "reason": "tracked in #1",
                                    "expires": "2027-01-01"}]}
        res = evaluate(r, manifest, today="2026-12-12")
        self.assertEqual(res["suppressed_quarantined_failures"],
                         ["tests.test_api::test_parametrize[two]"])
        # The unquarantined failure still blocks, and the skip never does.
        self.assertEqual(res["blocking_failures"],
                         ["tests.test_api::test_fixture_error"])

    def test_numeric_runs_are_ordered_oldest_first(self):
        runs = [("sha", "12", "newer.xml"), ("sha", "9", "older.xml")]
        self.assertEqual([run_id for _, run_id, _ in order_runs(runs)], ["9", "12"])
        # Non-numeric ids keep the caller's order, which is documented oldest first.
        named = [("sha", "r-new", "newer.xml"), ("sha", "r-old", "older.xml")]
        self.assertEqual(order_runs(named), named)

    def test_newest_first_run_arguments_cannot_invert_the_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            failing = Path(tmp) / "failing.xml"
            passing = Path(tmp) / "passing.xml"
            failing.write_text(
                '<testsuite><testcase classname="A" name="t1"><failure/></testcase></testsuite>')
            passing.write_text('<testsuite><testcase classname="A" name="t1"/></testsuite>')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([
                    "--run", f"sha:2:{passing}",  # newer run given first
                    "--run", f"sha:1:{failing}",  # older run given second
                ])
            self.assertEqual(code, 0, out.getvalue())
            self.assertEqual(json.loads(out.getvalue())["blocking_failures"], [])


if __name__ == "__main__":
    unittest.main()
