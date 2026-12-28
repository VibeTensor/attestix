#!/bin/sh
# Bring up local infrastructure, then run a command with its env (default: cargo test).
set -eu
cd "$(dirname "$0")/../.."
sh tests/infra/setup.sh "${EAS_TGZ:-/eas/ethereum-attestation-service-eas-contracts-1.8.0.tgz}"
. /tmp/infra/env
sh -c "${1:-cargo test}"
