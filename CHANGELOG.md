# Changelog

## v0.1.0 — unreleased

- JUnit tests with a missing or empty `classname` now use the bare test
  name. Update existing `::name` entries in `quarantine.json` to `name`.
  Qualified IDs such as `suite::name` are unchanged.
- Initial release: same-commit pass/fail evidence for flaky tests from
  JUnit XML, a quarantine manifest requiring an owner, reason and expiry
  date for every entry, and a Markdown job summary showing proven flakes,
  blocking versus suppressed failures, quarantine problems, entries
  expiring soon, and removal candidates.
- GitHub Action and dependency-free Python CLI. No server, account or
  upload: test data never leaves CI.
- Free MIT software for public, private and commercial use, with every
  feature included. Optional supporter/commercial support funds
  development and buys help; it never unlocks functionality.
