#!/bin/sh
# ERC-4337 conformance infrastructure, no real funds: one Anvil with EntryPoint v0.7
# and v0.6 (compiled from eth-infinitism v0.7.0 and v0.6.0, runtime placed at their
# canonical addresses), a SimpleAccountFactory and VerifyingPaymaster for each, and
# AnchorLog; the Alto bundler serving both; and the test ERC-7677 paymaster.
# Appends to $T/env. Needs anvil, forge, cast, git, python3 with eth-account, and
# Alto ($ALTO, default `alto` on PATH).
# Usage (inside the dev container, after setup.sh): sh tests/infra/aa_setup.sh
set -eu
INFRA=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$INFRA/../../.." && pwd)
T=/tmp/infra
S=$T/aa
S6=$T/aa06
mkdir -p $T
# Anvil's published dev accounts 0-3; they only ever hold Anvil test ether.
DEV=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # gitleaks:allow (public Anvil dev key)
EXEC=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d  # gitleaks:allow (public Anvil dev key)
UTIL=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a  # gitleaks:allow (public Anvil dev key)
PMKEY=0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 # gitleaks:allow (public Anvil dev key)
EP=0x0000000071727De22E5E9d8BAf0edAc6f37da032
EP6=0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789
A=http://127.0.0.1:8548

anvil --port 8548 --disable-code-size-limit --silent > /dev/null 2>&1 &
for i in $(seq 50); do cast chain-id --rpc-url $A > /dev/null 2>&1 && break; sleep 0.2; done

# build DIR TAG OZ_TAG SOLC: EntryPoint, SimpleAccountFactory and VerifyingPaymaster
# from eth-infinitism TAG with its upstream settings (1,000,000 runs, via IR).
build() {
  mkdir -p $1/src $1/lib
  [ -d $1/lib/aa ] || git clone -q --depth 1 --branch $2 https://github.com/eth-infinitism/account-abstraction.git $1/lib/aa
  [ -d $1/lib/oz ] || git clone -q --depth 1 --branch $3 https://github.com/OpenZeppelin/openzeppelin-contracts.git $1/lib/oz
  printf '[profile.default]\nsrc = "src"\nlibs = ["lib"]\nsolc = "%s"\noptimizer = true\noptimizer_runs = 1000000\nvia_ir = true\nremappings = ["aa/=lib/aa/contracts/", "@openzeppelin/contracts/=lib/oz/contracts/"]\n' $4 > $1/foundry.toml
  printf 'pragma solidity ^0.8.12;\nimport "aa/core/EntryPoint.sol";\nimport "aa/samples/SimpleAccountFactory.sol";\nimport "aa/samples/VerifyingPaymaster.sol";\n' > $1/src/AA.sol
  (cd $1 && forge build --silent)
}
cp "$REPO/contracts/AnchorLog.sol" $T/AnchorLog.sol
mkdir -p $S/src && cp $T/AnchorLog.sol $S/src/
build $S v0.7.0 v5.0.2 0.8.23
build $S6 v0.6.0 v4.9.6 0.8.17

bc() { python3 -c "import json; print(json.load(open('$1/out/$2.sol/$2.json'))['bytecode']['object'])"; }
created() { python3 -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])'; }
deploy() { cast send --rpc-url $A --private-key $DEV --create "$1" --json | created; }

# place DIR EP SENDER_CREATOR: the EntryPoint at its canonical address. Deploy it, then
# copy its runtime code and the few storage slots its constructor set. Its SenderCreator
# (made by the constructor) is also copied to the canonical SenderCreator address,
# which bundlers assume when they override the EntryPoint code for simulation.
place() {
  TMP=$(deploy "$(bc $1 EntryPoint)")
  cast rpc --rpc-url $A anvil_setCode $2 "$(cast code --rpc-url $A $TMP)" > /dev/null
  cast rpc --rpc-url $A anvil_setCode $3 \
    "$(cast code --rpc-url $A $(cast compute-address $TMP --nonce 1 | awk '{print $NF}'))" > /dev/null
  for s in 0 1 2 3 4; do
    cast rpc --rpc-url $A anvil_setStorageAt $2 $(cast to-uint256 $s) "$(cast storage --rpc-url $A $TMP $s)" > /dev/null
  done
}
# factory_and_paymaster DIR EP: prints "FACTORY PAYMASTER"; the paymaster gets a deposit and stake.
factory_and_paymaster() {
  F=$(deploy "$(bc $1 SimpleAccountFactory)$(cast abi-encode 'f(address)' $2 | cut -c3-)")
  P=$(deploy "$(bc $1 VerifyingPaymaster)$(cast abi-encode 'f(address,address)' $2 $(cast wallet address --private-key $PMKEY) | cut -c3-)")
  cast send --rpc-url $A --private-key $DEV $P "deposit()" --value 100ether > /dev/null
  cast send --rpc-url $A --private-key $DEV $P "addStake(uint32)" 86400 --value 1ether > /dev/null
  echo $F $P
}
place $S $EP 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C
place $S6 $EP6 0x7fc98430eAEdbb6070B35B39D798725049088348
set -- $(factory_and_paymaster $S $EP)
FACTORY=$1 PM=$2
set -- $(factory_and_paymaster $S6 $EP6)
FACTORY6=$1 PM6=$2
AA_ANCHOR_LOG=$(deploy "$(bc $S AnchorLog)")

${ALTO:-alto} --entrypoints $EP,$EP6 --executor-private-keys $EXEC --utility-private-key $UTIL \
  --rpc-url $A --port 4337 --safe-mode false > $T/alto.log 2>&1 &
PM_KEY=$PMKEY python3 "$INFRA/paymaster.py" $A $AA_ANCHOR_LOG 4338 $EP:$PM:$FACTORY $EP6:$PM6:$FACTORY6 > $T/paymaster.log 2>&1 &
for p in 4337 4338; do
  for i in $(seq 150); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $p), 1)" 2>/dev/null && break; sleep 0.2; done
done

cat >> $T/env <<EOF
export AA_RPC=$A BUNDLER_URL=http://127.0.0.1:4337 PAYMASTER_URL=http://127.0.0.1:4338
export AA_FACTORY=$FACTORY AA_FACTORY_V06=$FACTORY6 AA_ANCHOR_LOG=$AA_ANCHOR_LOG AA_RECEIPT=$T/aa_receipt.json
EOF
echo "aa infra up: EntryPoint v0.7 and v0.6, factories $FACTORY $FACTORY6, paymasters $PM $PM6, AnchorLog $AA_ANCHOR_LOG"
