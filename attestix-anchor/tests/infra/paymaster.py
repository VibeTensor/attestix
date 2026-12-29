"""Test ERC-7677 paymaster service for the eth-infinitism VerifyingPaymaster, v0.7 and
v0.6 (test infra only). One URL serves both; the entryPoint parameter picks one.

Sponsors only SimpleAccount.execute(ANCHOR_LOG, 0, anchor(bytes32)), plus account
creation through the test factory, on this chain, and enforces a global and a
per-UTC-day cap. The first URL path segment picks the caps: none (1000, and 1000 a
day), /daily1 (1 a day), /global1 (1 in total); each full path counts separately, so
a test run can use a fresh /daily1/<run>. The signer key comes from $PM_KEY.

Usage: paymaster.py RPC_URL ANCHOR_LOG PORT EP:PAYMASTER:FACTORY...
"""

import http.server
import json
import os
import sys
import time
import urllib.request

from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

RPC, ANCHOR_LOG, PORT = sys.argv[1], sys.argv[2].lower(), int(sys.argv[3])
EPS = {ep.lower(): (pm.lower(), f.lower()) for ep, pm, f in (a.split(":") for a in sys.argv[4:])}
V06 = "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789"
KEY = Account.from_key(os.environ["PM_KEY"])
EXECUTE = keccak(text="execute(address,uint256,bytes)")[:4]
ANCHOR = keccak(text="anchor(bytes32)")[:4]
CREATE = keccak(text="createAccount(address,uint256)")[:4]
CAPS = {"": (1000, 1000), "daily1": (1000, 1), "global1": (1, 1000)}
USED = {}
# Valid shape (low s, v = 28) so ECDSA.recover returns an address during estimation.
DUMMY_SIG = bytes.fromhex("f" * 31 + "0" * 33 + "7" + "a" * 63 + "1c")
OP06 = "(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"


def rpc(method, params):
    req = urllib.request.Request(RPC, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req).read())["result"]


CHAIN = int(rpc("eth_chainId", []), 16)


class Refused(Exception):
    pass


def b(h):
    return bytes.fromhex((h or "0x")[2:])


def n(h):
    return int(h or "0x0", 16)


def w(x):
    return x.to_bytes(32, "big")


def aw(a):
    return bytes(12) + b(a)


def check(op, ep, chain):
    if str(ep).lower() not in EPS:
        raise Refused("only EntryPoint v0.7 and v0.6 are sponsored")
    if n(chain) != CHAIN:
        raise Refused("wrong chain id")
    cd = b(op.get("callData"))
    ok = (len(cd) == 196 and cd[:4] == EXECUTE and cd[4:36] == aw(ANCHOR_LOG) and cd[36:68] == bytes(32)
          and int.from_bytes(cd[68:100], "big") == 96 and int.from_bytes(cd[100:132], "big") == 36
          and cd[132:136] == ANCHOR and cd[168:] == bytes(28))
    if not ok:
        raise Refused("not sponsored: only SimpleAccount.execute(AnchorLog, 0, anchor(bytes32))")
    factory = EPS[ep.lower()][1]
    init = b(op.get("factory")) + b(op.get("factoryData")) if op.get("factory") else b(op.get("initCode"))
    if init and (init[:20] != b(factory) or init[20:24] != CREATE):
        raise Refused("not sponsored: unknown account factory")


def charge(path):
    total_cap, day_cap = CAPS.get(path.strip("/").split("/")[0], CAPS[""])
    u = USED.setdefault(path, {"total": 0, "day": None, "today": 0})
    day = time.strftime("%Y-%m-%d", time.gmtime())
    if u["day"] != day:
        u["day"], u["today"] = day, 0
    if u["total"] >= total_cap:
        raise Refused("not sponsored: global cap reached")
    if u["today"] >= day_cap:
        raise Refused("not sponsored: daily cap reached")
    u["total"] += 1
    u["today"] += 1


def sign(h):
    return bytes(KEY.sign_message(encode_defunct(primitive=h)).signature)


def data_v07(op, pm, until):
    init = b(op.get("factory")) + b(op.get("factoryData")) if op.get("factory") else b""
    g16 = lambda k: n(op.get(k)).to_bytes(16, "big")  # noqa: E731
    h = keccak(aw(op["sender"]) + w(n(op["nonce"])) + keccak(init) + keccak(b(op["callData"]))
               + g16("verificationGasLimit") + g16("callGasLimit")
               + g16("paymasterVerificationGasLimit") + g16("paymasterPostOpGasLimit")
               + w(n(op["preVerificationGas"])) + g16("maxPriorityFeePerGas") + g16("maxFeePerGas")
               + w(CHAIN) + aw(pm) + w(until) + w(0))
    return {"paymaster": pm, "paymasterData": "0x" + (w(until) + w(0) + sign(h)).hex()}


def data_v06(op, pm, until):
    # v0.6 getHash also covers the paymaster's per-sender nonce, so ask the contract. It
    # hashes raw calldata up to paymasterAndData, ABI head offsets included, so pass a
    # placeholder of the final length.
    final = b(pm) + w(until) + w(0) + DUMMY_SIG
    t = (op["sender"], n(op["nonce"]), b(op.get("initCode")), b(op["callData"]), n(op["callGasLimit"]),
         n(op["verificationGasLimit"]), n(op["preVerificationGas"]), n(op["maxFeePerGas"]),
         n(op["maxPriorityFeePerGas"]), final, b"")
    call = keccak(text=f"getHash({OP06},uint48,uint48)")[:4] + encode([OP06, "uint48", "uint48"], [t, until, 0])
    h = b(rpc("eth_call", [{"to": pm, "data": "0x" + call.hex()}, "latest"]))
    return {"paymasterAndData": "0x" + (b(pm) + w(until) + w(0) + sign(h)).hex()}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        try:
            op, ep, chain, _ctx = req["params"]
            check(op, ep, chain)
            pm = EPS[ep.lower()][0]
            # Chain time plus a day: parallel tests mine 1000 blocks (anvil_mine), which moves
            # chain time ahead and would expire a short window under another test's op.
            until = int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16) + 86_400
            if req["method"] == "pm_getPaymasterStubData":
                stub = w(until) + w(0) + DUMMY_SIG
                result = ({"paymasterAndData": "0x" + (b(pm) + stub).hex()} if ep.lower() == V06 else
                          {"paymaster": pm, "paymasterData": "0x" + stub.hex(),
                           "paymasterVerificationGasLimit": hex(100_000), "paymasterPostOpGasLimit": "0x1"})
                result["isFinal"] = False
            elif req["method"] == "pm_getPaymasterData":
                charge(self.path)
                result = data_v06(op, pm, until) if ep.lower() == V06 else data_v07(op, pm, until)
            else:
                raise Refused("method not found")
            out = {"jsonrpc": "2.0", "id": req.get("id"), "result": result}
        except (Refused, KeyError, ValueError, TypeError) as e:
            out = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32602, "message": str(e)}}
        body = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
