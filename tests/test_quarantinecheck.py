import base64, contextlib, hashlib, io, json, sys, unittest
from pathlib import Path
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from quarantinecheck import (parse_junit, detect, evaluate, render_summary,
                             ed25519_verify, verify_supporter_key,
                             verify_licence, main,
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

    def test_go_junit_report_subtests_and_cdata(self):
        got = self.statuses("go-junit-report.xml")
        self.assertEqual(got["internal/queue::TestPush"], "pass")
        self.assertEqual(got["internal/queue::TestPush/overflow"], "fail")
        self.assertEqual(got["internal/queue::TestDrain"], "skip")

    def test_missing_classname_keeps_the_test_name(self):
        got = self.statuses("no-classname.xml")
        # Current contract: the parser joins whatever attributes it has, so an
        # omitted classname yields "::name". Pinned here so changing that join
        # is a deliberate decision rather than an accident.
        self.assertEqual(got, {"::renders_without_classname": "pass"})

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


if __name__ == "__main__":
    unittest.main()
