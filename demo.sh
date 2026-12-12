#!/usr/bin/env bash
# QuarantineCheck demo: five scenarios, no network, stdlib Python only.
set -uo pipefail
cd "$(dirname "$0")"
RUNS=(--run aaa:1:fixtures/run1.xml --run aaa:2:fixtures/run2.xml --run bbb:3:fixtures/run3.xml)

echo "=== 1. Proven flake, quarantined with owner+expiry: suppressed, exit 0 ==="
python3 quarantinecheck.py "${RUNS[@]}" --manifest fixtures/quarantine.json \
  --today 2026-12-12 --summary-out /tmp/quarantinecheck-demo-summary.md
echo "exit=$?"; echo; cat /tmp/quarantinecheck-demo-summary.md; echo

echo "=== 2. Same runs, no quarantine manifest: flake blocks, exit 2 ==="
python3 quarantinecheck.py "${RUNS[@]}" --today 2026-12-12 >/dev/null
echo "exit=$?"; echo

echo "=== 3. Quarantine expired (clock moved past expiry): fails loudly, exit 2 ==="
python3 quarantinecheck.py "${RUNS[@]}" --manifest fixtures/quarantine.json \
  --today 2100-01-01 >/dev/null
echo "exit=$?"; echo

echo "=== 4. Private/commercial use, no key (deprecated --private): free MIT, exit 0 ==="
python3 quarantinecheck.py "${RUNS[@]}" --manifest fixtures/quarantine.json \
  --today 2026-12-12 --private --org example-org >/dev/null
echo "exit=$?"; echo

echo "=== 5. Invalid/expired supporter key: still fully functional, exit 0 ==="
python3 quarantinecheck.py "${RUNS[@]}" --manifest fixtures/quarantine.json \
  --today 2026-12-12 --supporter-key not-a-valid-key --org example-org >/dev/null
echo "exit=$?"
