# QuarantineCheck

**Identify flaky tests and review temporary, owned exceptions.**

QuarantineCheck is a GitHub Action (plus a dependency-free Python CLI) that
reads the JUnit XML your CI already produces. A test is only called *flaky*
when it has both passed and failed **on the same commit** — evidence, not a
statistical guess. Keep your normal test job required. The default check uses
the latest supplied outcome per test, and a valid quarantine entry can
suppress a reported failure even when no flake was proven. Every quarantine
entry requires an **owner, a reason, and an expiry
date**, and an expired quarantine fails the build loudly instead of silently
hiding a test forever.

No server, no account, no upload: your test data never leaves your CI.

**Free for everyone.** QuarantineCheck is MIT-licensed and free for public,
private and commercial use alike — every feature, no key, no metering, no
artificial limitations. Optional paid support is available (see
[Support](#support-optional)); it buys help and funds development, never
functionality you are otherwise denied.

## Quick start

Produce JUnit XML (most runners can), keep the results of each attempt, then
add this reporting step. Do not replace your required test job or neutralise
the test runner's exit status. Set `if: always()` to report after a failed test step.

```yaml
- uses: Axion-AU/quarantinecheck@fec0bbbd20ee45a786a16811a260cab84fd5c7f3
  with:
    runs: |
      ${{ github.sha }}:attempt-1:test-results/attempt-1.xml
      ${{ github.sha }}:attempt-2:test-results/attempt-2.xml
    manifest: quarantine.json
```

Or, for a single run's results:

```yaml
- uses: Axion-AU/quarantinecheck@fec0bbbd20ee45a786a16811a260cab84fd5c7f3
  with:
    junit-paths: |
      test-results/**/*.xml
    manifest: quarantine.json
```

`quarantine.json`, committed to your repo:

```json
{
  "quarantine": [
    {
      "test": "suite::flaky_login",
      "owner": "web-team",
      "reason": "Race in session fixture, tracked in #123",
      "expires": "2027-01-31"
    }
  ]
}
```

Use `classname::name` for the test ID. If the JUnit reporter omits
`classname` or leaves it empty, use just `name` without a leading `::`.

The job summary shows proven flakes, blocking vs suppressed failures,
quarantine problems, entries expiring within 14 days, and removal candidates
(quarantined tests with no failures in the runs provided).

### Producing JUnit XML

| Runner | Command |
|---|---|
| pytest | `pytest --junitxml=test-results/pytest.xml` |
| Playwright | `PLAYWRIGHT_JUNIT_OUTPUT_NAME=test-results/playwright.xml npx playwright test --reporter=junit` |
| Vitest | `npx vitest run --reporter=junit --outputFile=test-results/vitest.xml` |
| Jest | `npx jest --ci --reporters=default --reporters=jest-junit` |
| Go | `go test -json ./... \| go-junit-report > test-results/go.xml` |

For Playwright, the command above is a quick start for a project without custom
reporters. `--reporter=junit` replaces configured reporters, including any reporter
that applies quarantine rules. If JUnit is already configured, keep it and run
`npx playwright test` normally. Otherwise, add JUnit alongside the existing
reporters in `playwright.config`, or on Playwright 1.63+ use `--add-reporter=junit`.
[Playwright documents the difference between the flags](https://playwright.dev/docs/test-cli#all-options).

To *prove* flakiness you need at least two outcomes for the same commit —
e.g. a retry step, a rerun of failed jobs, or a nightly job feeding several
runs into `runs:`. A single run can report the latest result and manifest expiry, but it cannot prove flakiness.
The exception is a runner that records retries inside one JUnit file (Maven
Surefire's `<flakyFailure>`/`<flakyError>`/`<rerunFailure>`/`<rerunError>`):
each of those elements counts as a failed attempt on the same commit, so a test
that failed and then passed on retry is proven flaky from that file alone.

## Inputs and outputs

| Input | Default | Meaning |
|---|---|---|
| `junit-paths` | — | JUnit XML paths/globs, one per line (tagged with the current SHA) |
| `runs` | — | `sha:run-id:path` lines, for multi-attempt evidence |
| `manifest` | `quarantine.json` | Quarantine manifest path |
| `fail-on` | `blocking` | `blocking`, `any-flake`, or `never` |
| `supporter-key` | — | Optional supporter key (paid-support entitlement only; never required, never gates anything) |
| `private` | `false` | Deprecated, ignored — private/commercial use is free (MIT) |
| `licence-key` | — | Deprecated alias for `supporter-key` |
| `summary` | `true` | Append the Markdown summary to the job summary |

Outputs: `flakes`, `blocking`, `suppressed`, `quarantine-problems`,
`summary-path` (a Markdown file you can post as a PR comment — see below).

Exit codes: `0` pass, `2` blocking failures / quarantine problems /
(any-flake mode) proven flakes, `3` usage error (e.g. no test records found).
With `fail-on: never` the run exits `0` after processing. Exit codes never
depend on a supporter key: a missing, expired or invalid key changes nothing.

## PR comments

The summary is written to the job summary automatically. Posting it as a PR
comment is deliberately **not** built in: it needs `pull-requests: write`
permission, which many teams rightly restrict. If you want it, add a step
that posts `summary-path` with your own token policy, e.g. using
`gh pr comment "$PR" --body-file "$SUMMARY"` in a `pull_request` workflow
with `permissions: pull-requests: write`. Fork PRs get a read-only token, so
comment posting from forks needs a separate `workflow_run` design — review
the security implications before doing that.

## CLI

The CLI is the whole checker; the Action is a thin wrapper around it.

```bash
python3 quarantinecheck.py \
  --run aaa:1:fixtures/run1.xml --run aaa:2:fixtures/run2.xml \
  --manifest quarantine.json --summary-out summary.md
./demo.sh   # five scenarios with exit codes
python3 -m unittest discover -s tests
```

| Flag | Default | Meaning |
|---|---|---|
| `--run` | — | `sha:run-id:path` JUnit file (repeatable). Runs are ordered oldest first; numeric run ids are ordered automatically. |
| `--junit` | — | JUnit XML path or glob (repeatable), tagged with `--sha`. |
| `--sha` | `$GITHUB_SHA` | Commit SHA for `--junit` files. |
| `--manifest` | none | Quarantine manifest JSON. |
| `--ledger-out` | — | Write the parsed records and result as JSON here. |
| `--summary-out` | — | Write the Markdown summary here. |
| `--outputs-out` | — | Append `key=value` outputs here (e.g. `$GITHUB_OUTPUT`). |
| `--fail-on` | `blocking` | `blocking`, `any-flake` or `never`. |
| `--today` | today | Override today's date (`YYYY-MM-DD`) for expiry checks and reproducible runs. |
| `--private` | false | Deprecated and ignored; private/commercial use is free (MIT). |
| `--supporter-key` | `$QUARANTINECHECK_SUPPORTER_KEY` | Optional paid-support entitlement; never affects functionality or exit code. |
| `--licence-key` | — | Deprecated alias for `--supporter-key`. |
| `--org` | `$GITHUB_REPOSITORY_OWNER` | Org a supporter key should match. |

Python 3.9+, standard library only.

## Support (optional)

**The software is free.** QuarantineCheck is MIT-licensed for public,
private and commercial use, with the full feature set, no key required, no
per-committer/per-test/per-repo metering, and no vendor lock-in: fork it,
vendor it, or stop using it whenever you like. You never need to pay to use
it, and nothing stops working if you don't.

If it saves your team reruns and you'd like help — or simply want to fund
its development — optional **supporter/commercial support** is available
per organisation (covering every repo in that organisation):

- **A$29/month**, or **A$290/year** (two months free), cancel any time; or
- **A$790 one-off lifetime supporter** — roughly 2.7 years of the annual
  plan, for teams that prefer a single purchase over a subscription.
  "Lifetime" means for as long as QuarantineCheck is maintained; it is not
  unlimited consultancy (see scope below), and it is never needed to keep
  using the software, which stays free either way.

What support adds (genuine help, not unlocked features):

- priority triage of your issues and questions ahead of the public queue;
- hands-on help wiring up JUnit output, retries and quarantine manifests
  for your stack, and reviewing your flake/quarantine setup;
- a direct say in the roadmap, and advance notice of changes that might
  affect your workflows (all releases remain free and MIT for everyone).

Supporters receive a supporter key as proof of entitlement when asking for
help. You do **not** need to put it in CI. If you optionally pass it via the
`supporter-key` input, the summary merely notes the entitlement status; a
missing, expired or invalid key never blocks, degrades or meters the tool.

Earlier drafts described a paid licence for private use with a
`private: true` gate. That gate has been removed as inconsistent with the
MIT licence and with how we want to do business. The `private` and
`licence-key` inputs (and CLI `--private` / `--licence-key` flags) are still
accepted so existing workflows keep working, but they are deprecated,
ignored as gates, and can simply be deleted.

The checker reads test reports in your CI without uploading them. The full
feature set is free whether you buy support or not. If you'd like help with
your setup, [enquire about optional paid support](https://axionventures.com.au/quarantine-check#next-step-heading).

## What it doesn't do

- It doesn't retry tests, skip quarantined tests, or fix flakes.
- It doesn't do statistical flake scoring across different commits — a
  fail-then-pass across commits is treated as a real change, not a flake.
- It doesn't post PR comments or open issues (see above).
- History is whatever runs you feed it; there is no hosted ledger.

## Contributions

Outside engineers have merged changes into this repository after independent review. Who
they are and what landed is listed at [axionventures.com.au/contributors](https://axionventures.com.au/contributors?utm_source=github&utm_medium=referral&utm_campaign=first-external-contributions).

## Licence

MIT © Axion Ventures. See [LICENSE](LICENSE).
