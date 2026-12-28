#!/usr/bin/bash -p
set -euo pipefail
unset BASH_ENV ENV CDPATH GLOBIGNORE GREP_OPTIONS
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTDOCFLAGS
export PATH="/usr/bin:/bin:${HOME}/.cargo/bin"
export LC_ALL=C

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if (($# != 0)); then
  printf 'usage: scripts/verify-evidence-validator.sh\n' >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Check the digest used to link raw soak records.
cargo test --locked --all-features -p radiata-test-support --lib ledger

# Soak emits a separate, nested schema, not the flat CI attestation.
# Check one generated record here; verify-soak.sh checks churn and lineage.
SOAK_LEDGER="$TMP/soak-ledger.ndjson"
RADIATA_SOAK_DURATION_SECS=20 \
RADIATA_SOAK_LEDGER="$SOAK_LEDGER" \
RADIATA_SOAK_COMMIT="$(git rev-parse HEAD)" \
  cargo test --locked --all-features --test soak -- --ignored --exact soak_churn_then_baseline_return
jq -se --arg commit "$(git rev-parse HEAD)" '
  length == 1 and (.[0] |
    .schema == "radiata.woooo.tech/schemas/v1/soak-attempt" and
    .commit == $commit and .predecessor == "" and .retry == "complete" and
    (.duration_secs | type == "number" and . >= 20) and
    (.baseline_return | type == "object") and .result == "pass")
' "$SOAK_LEDGER" > /dev/null || {
  printf 'invalid soak attempt record\n' >&2
  exit 1
}

printf 'VERIFY-EVIDENCE-VALIDATOR PASS\n'
