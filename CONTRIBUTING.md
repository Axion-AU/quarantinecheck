# Contributing

Thanks for your interest in QuarantineCheck.

- Keep it deterministic, offline, and Python-stdlib-only. No model calls,
  no network access, and no uploading of test data.
- A test is only called flaky on evidence: a pass and a fail on the same
  commit. Prefer missing a flake over labelling a real failure as one.
- Every quarantine entry keeps an owner, a reason and an expiry date.
  Expired quarantines fail loudly; they are never silently extended.
- Add a synthetic JUnit fixture and a test for every new behaviour.
  Never commit real test data, customer data, or credentials.
- Run the test suite before opening a pull request:

  ```bash
  python3 -m unittest discover -s tests -v
  ```

- For bugs, include minimal synthetic JUnit XML and a manifest that
  reproduce the finding.
