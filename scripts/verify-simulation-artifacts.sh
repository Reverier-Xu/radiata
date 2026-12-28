#!/usr/bin/bash -p
set -euo pipefail
unset BASH_ENV ENV CDPATH GLOBIGNORE RADIATA_SIM_SEED
export PATH="/usr/bin:/bin:${HOME}/.cargo/bin"

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if (($# != 0)); then
  printf 'usage: scripts/verify-simulation-artifacts.sh\n' >&2
  exit 2
fi

cargo test --locked --workspace --all-features simulation_failure_artifact_security

replay() {
  cargo test --locked -p radiata-simulation --lib \
    'simulation::network::tests::simulation_network_fault_matrix_replay_exact_seed' \
    -- --ignored --exact
}

# A configuration error must not enter matrix failure retention as seed 0.
# Retention never overwrites an existing artifact; leave prior evidence alone.
seed_zero=crates/simulation/target/radiata-failures/simulation-network-fault-matrix-matrix-run-seed-0.json
present=false
if [[ -e $seed_zero ]]; then present=true; fi
if output=$(replay 2>&1) || [[ $output != *'replay configuration: RADIATA_SIM_SEED is required'* ]]; then
  printf 'unexpected missing-seed result:\n%s\n' "$output" >&2
  exit 1
fi
if output=$(RADIATA_SIM_SEED=00 replay 2>&1) || [[ $output != *'replay configuration: RADIATA_SIM_SEED must be'* ]]; then
  printf 'unexpected invalid-seed result:\n%s\n' "$output" >&2
  exit 1
fi
if [[ $present == false && -e $seed_zero ]]; then
  printf 'configuration error produced a seed 0 failure artifact\n' >&2
  exit 1
fi
RADIATA_SIM_SEED=0 replay
RADIATA_SIM_SEED=4242 replay
