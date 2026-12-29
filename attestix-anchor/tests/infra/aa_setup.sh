#!/bin/sh
# ERC-4337 conformance infrastructure, no real funds: one Anvil with EntryPoint v0.7
# (compiled from eth-infinitism v0.7.0, runtime placed at its canonical address),
# SimpleAccountFactory, VerifyingPaymaster and AnchorLog; the Alto bundler; and the
# test ERC-7677 paymaster. Appends to $T/env. Needs anvil, forge, cast, git, python3
# with eth-account, and Alto ($ALTO, default `alto` on PATH).
# Usage (inside the dev container, after setup.sh): sh tests/infra/aa_setup.sh
set -eu
INFRA=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$INFRA/../../.." && pwd)
T=/tmp/infra
S=$T/aa
mkdir -p $S/src $S/lib
# Anvil's published dev accounts 0-3; they only ever hold Anvil test ether.
DEV=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # gitleaks:allow (public Anvil dev key)
EXEC=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d  # gitleaks:allow (public Anvil dev key)
UTIL=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a  # gitleaks:allow (public Anvil dev key)
PMKEY=0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 # gitleaks:allow (public Anvil dev key)
EP=0x0000000071727De22E5E9d8BAf0edAc6f37da032
A=http://127.0.0.1:8548

[ -d $S/lib/aa ] || git clone -q --depth 1 --branch v0.7.0 https://github.com/eth-infinitism/account-abstraction.git $S/lib/aa
[ -d $S/lib/oz ] || git clone -q --depth 1 --branch v5.0.2 https://github.com/OpenZeppelin/openzeppelin-contracts.git $S/lib/oz

anvil --port 8548 --disable-code-size-limit --silent > /dev/null 2>&1 &
for i in $(seq 50); do cast chain-id --rpc-url $A > /dev/null 2>&1 && break; sleep 0.2; done

# The upstream v0.7 build settings (hardhat.config.ts): solc 0.8.23, 1,000,000 runs, via IR.
cat > $S/foundry.toml <<EOF
[profile.default]
src = "src"
libs = ["lib"]
solc = "0.8.23"
optimizer = true
optimizer_runs = 1000000
via_ir = true
remappings = ["aa/=lib/aa/contracts/", "@openzeppelin/contracts/=lib/oz/contracts/"]
EOF
cp "$REPO/contracts/AnchorLog.sol" $S/src/
printf 'pragma solidity ^0.8.23;\nimport "aa/core/EntryPoint.sol";\nimport "aa/samples/SimpleAccountFactory.sol";\nimport "aa/samples/VerifyingPaymaster.sol";\n' > $S/src/AA.sol
(cd $S && forge build --silent)

bc() { python3 -c "import json; print(json.load(open('$S/out/$1.sol/$1.json'))['bytecode']['object'])"; }
created() { python3 -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])'; }
deploy() { cast send --rpc-url $A --private-key $DEV --create "$1" --json | created; }

# EntryPoint at the canonical address: deploy, then copy its runtime code and the
# few storage slots its constructor set. Its SenderCreator (made by the constructor)
# is also copied to the canonical v0.7 SenderCreator address, which bundlers assume
# when they override the EntryPoint code for simulation.
TMP=$(deploy "$(bc EntryPoint)")
cast rpc --rpc-url $A anvil_setCode $EP "$(cast code --rpc-url $A $TMP)" > /dev/null
cast rpc --rpc-url $A anvil_setCode 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C \
  "$(cast code --rpc-url $A $(cast compute-address $TMP --nonce 1 | awk '{print $NF}'))" > /dev/null
for s in 0 1 2 3 4; do
  cast rpc --rpc-url $A anvil_setStorageAt $EP $(cast to-uint256 $s) "$(cast storage --rpc-url $A $TMP $s)" > /dev/null
done
FACTORY=$(deploy "$(bc SimpleAccountFactory)$(cast abi-encode 'f(address)' $EP | cut -c3-)")
PM=$(deploy "$(bc VerifyingPaymaster)$(cast abi-encode 'f(address,address)' $EP $(cast wallet address --private-key $PMKEY) | cut -c3-)")
cast send --rpc-url $A --private-key $DEV $PM "deposit()" --value 100ether > /dev/null
cast send --rpc-url $A --private-key $DEV $PM "addStake(uint32)" 86400 --value 1ether > /dev/null
AA_ANCHOR_LOG=$(deploy "$(bc AnchorLog)")

${ALTO:-alto} --entrypoints $EP --executor-private-keys $EXEC --utility-private-key $UTIL \
  --rpc-url $A --port 4337 --safe-mode false > $T/alto.log 2>&1 &
PM_KEY=$PMKEY python3 "$INFRA/paymaster.py" $A $PM $AA_ANCHOR_LOG $FACTORY 4338 > $T/paymaster.log 2>&1 &
for p in 4337 4338; do
  for i in $(seq 150); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $p), 1)" 2>/dev/null && break; sleep 0.2; done
done

cat >> $T/env <<EOF
export AA_RPC=$A BUNDLER_URL=http://127.0.0.1:4337 PAYMASTER_URL=http://127.0.0.1:4338
export AA_FACTORY=$FACTORY AA_ANCHOR_LOG=$AA_ANCHOR_LOG AA_PAYMASTER=$PM AA_RECEIPT=$T/aa_receipt.json
EOF
echo "aa infra up: EntryPoint $EP, factory $FACTORY, paymaster $PM, AnchorLog $AA_ANCHOR_LOG"
