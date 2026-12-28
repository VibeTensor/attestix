#!/bin/sh
# Local conformance infrastructure, no real funds: three Anvil chains, AnchorLog
# and EAS deployed on Anvil, an OpenSSL test TSA. Writes env to $T/env.
# Usage (inside the dev container): . tests/infra/setup.sh EAS_TGZ
set -eu
INFRA=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$INFRA/../../.." && pwd)
T=/tmp/infra
mkdir -p $T
# Anvil's published dev account 0; it only ever holds Anvil test ether.
DEV=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # gitleaks:allow (public Anvil dev key)
A=http://127.0.0.1:8545

anvil --port 8545 --silent > /dev/null 2>&1 &
anvil --port 8546 --chain-id 1337 --silent > /dev/null 2>&1 &
anvil --port 8547 --silent > /dev/null 2>&1 &
for p in 8545 8546 8547; do
  for i in $(seq 50); do cast chain-id --rpc-url http://127.0.0.1:$p > /dev/null 2>&1 && break; sleep 0.2; done
done

created() { python3 -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])'; }

mkdir -p $T/forge/src && cp "$REPO/contracts/AnchorLog.sol" $T/forge/src/
(cd $T/forge && forge build --silent)
BC=$(python3 -c 'import json; print(json.load(open("/tmp/infra/forge/out/AnchorLog.sol/AnchorLog.json"))["bytecode"]["object"])')
ANCHOR_LOG=$(cast send --rpc-url $A --private-key $DEV --create "$BC" --json | created)

mkdir -p $T/eas && tar xzf "$1" -C $T/eas
art() { python3 -c "import json; print(json.load(open('$T/eas/package/artifacts/contracts/$1.sol/$1.json'))['bytecode'])"; }
REG=$(cast send --rpc-url $A --private-key $DEV --create "$(art SchemaRegistry)" --json | created)
EAS=$(cast send --rpc-url $A --private-key $DEV --create "$(art EAS)$(cast abi-encode 'f(address)' $REG | cut -c3-)" --json | created)
cast send --rpc-url $A --private-key $DEV $REG "register(string,address,bool)" \
  "bytes32 artifactHash, string artifactType, string artifactId, string issuerDid" 0x0000000000000000000000000000000000000000 true > /dev/null

python3 "$INFRA/gen_certs.py" $T/pki
python3 "$INFRA/tsa_server.py" $T/pki 8318 &
for i in $(seq 50); do python3 -c 'import socket; socket.create_connection(("127.0.0.1", 8318), 1)' 2>/dev/null && break; sleep 0.2; done

cat > $T/env <<EOF
export ANVIL_URL=$A ANVIL_URL_1337=http://127.0.0.1:8546 ANVIL_URL_SIDE=http://127.0.0.1:8547
export ANCHOR_LOG=$ANCHOR_LOG EAS_ADDR=$EAS EAS_REGISTRY=$REG
export TSA_URL=http://127.0.0.1:8318 TSA_ROOT=$T/pki/ca.crt OTHER_ROOT=$T/pki/other.crt
EOF
echo "infra up: AnchorLog $ANCHOR_LOG, EAS $EAS"
