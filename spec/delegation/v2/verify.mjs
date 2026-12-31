// Independent verifier for Attestix delegation v2 chains (attestix-dlg+jwt),
// written from docs/delegation-v2.md and not from the Rust core, so the shared
// vectors are checked by two implementations. Node 18+, no dependencies.
//
//   node spec/delegation/v2/verify.mjs [spec/delegation/v2/chains.json]
//
// ponytail: JSON.parse keeps the last of repeated keys; the Rust core refuses
// them. No vector has repeated keys; a full SDK needs a strict parser.

import { createHash, createPublicKey, verify as cverify } from "node:crypto";
import { readFileSync } from "node:fs";

const TYP = "attestix-dlg+jwt", REV = "attestix-rev+jwt", TOL = 60, MAX_SAFE = 2 ** 53 - 1;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const CLAIMS = ["iss", "aud", "sub", "act", "jti", "iat", "nbf", "exp", "att", "cst", "prv", "rol"];
const CST = ["max_amount", "payees", "not_after", "purpose", "budget"];

class Fail extends Error { constructor(code, hop = null) { super(code); this.code = code; this.hop = hop; } }
const fail = (code, hop = null) => { throw new Fail(code, hop); };
const eq = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
const canon = (v) => Array.isArray(v) ? v.map(canon) : v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v;

function b58(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error("b58"); n = n * 58n + BigInt(i); }
  const out = [];
  while (n > 0n) { out.unshift(Number(n % 256n)); n /= 256n; }
  for (const c of s) { if (c !== "1") break; out.unshift(0); }
  return Buffer.from(out);
}

function didKey(did) {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) throw new Error("did");
  const raw = b58(did.slice(9));
  if (raw.length === 34 && raw[0] === 0xed && raw[1] === 0x01)
    return { alg: "EdDSA", key: createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw.subarray(2)]), format: "der", type: "spki" }) };
  if (raw.length === 35 && raw[0] === 0x80 && raw[1] === 0x24)
    return { alg: "ES256", key: createPublicKey({ key: Buffer.concat([Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex"), raw.subarray(2)]), format: "der", type: "spki" }) };
  throw new Error("did");
}

const b64 = (s) => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("b64");
  const b = Buffer.from(s, "base64url");
  if (b.toString("base64url") !== s) throw new Error("b64 not canonical");
  return b;
};

function jws(token, typ) {
  const p = token.split(".");
  if (p.length !== 3) throw new Error("jws");
  const h = JSON.parse(b64(p[0]));
  if (Object.keys(h).length !== 2 || h.typ !== typ || !["EdDSA", "ES256"].includes(h.alg)) throw new Error("header");
  const c = JSON.parse(b64(p[1]));
  checkInts(c);
  const sig = b64(p[2]);
  if (sig.length !== 64) throw new Error("sig");
  return { alg: h.alg, claims: c, input: Buffer.from(`${p[0]}.${p[1]}`), sig };
}

function checkInts(v) {
  if (typeof v === "number" && (!Number.isInteger(v) || Math.abs(v) > MAX_SAFE)) throw new Error("number");
  if (v && typeof v === "object") Object.values(v).forEach(checkInts);
}

function sigOk(j, did) {
  const k = didKey(did);
  if (k.alg !== j.alg) return false;
  if (k.alg === "EdDSA") return cverify(null, j.input, k.key, j.sig);
  if (BigInt("0x" + j.sig.subarray(32).toString("hex")) > N / 2n) return false; // low S only
  return cverify("sha256", j.input, { key: k.key, dsaEncoding: "ieee-p1363" }, j.sig);
}

const money = (m) => {
  if (!m || typeof m !== "object" || !Number.isInteger(m.value) || m.value < 0 || !/^[A-Z]{3}$/.test(m.currency)) throw new Error("money");
  return m;
};

function parseHop(token) {
  const j = jws(token, TYP), c = j.claims;
  for (const k of Object.keys(c)) if (!CLAIMS.includes(k)) throw new Error("claim " + k);
  ["iss", "aud", "sub"].forEach((k) => didKey(c[k]));
  if (!["principal", "agent"].includes(c.rol)) throw new Error("rol");
  if (!Array.isArray(c.att) || c.att.length === 0) throw new Error("att");
  for (const cap of c.att) {
    if (!cap || typeof cap !== "object" || Array.isArray(cap) || Object.keys(cap).some((k) => !["action", "resource"].includes(k))) throw new Error("cap");
    if (typeof cap.action?.name !== "string" || Object.keys(cap.action).length !== 1) throw new Error("cap action");
  }
  if (c.cst !== undefined) {
    for (const k of Object.keys(c.cst)) if (!CST.includes(k)) throw new Fail("unknown_constraint");
    if (c.cst.max_amount) money(c.cst.max_amount);
    if (c.cst.budget) money(c.cst.budget);
  }
  if (c.prv !== undefined && !/^sha256:[0-9a-f]{64}$/.test(c.prv)) throw new Error("prv");
  if (Object.keys(c.act ?? {}).join() !== "sub") throw new Error("act");
  return { ...c, j };
}

const covers = (p, c) => eq(p.action, c.action) && (p.resource === undefined || eq(p.resource, c.resource));

function narrows(p = {}, c) {
  for (const [k, pv] of Object.entries(p ?? {})) {
    if (!c || !(k in c)) return "constraint_dropped";
    const cv = c[k];
    const ok = k === "max_amount" || k === "budget" ? cv.currency === pv.currency && cv.value <= pv.value
      : k === "payees" ? cv.every((x) => pv.includes(x))
      : k === "not_after" ? cv <= pv : eq(cv, pv);
    if (!ok) return "constraint_widened";
  }
  return null;
}

export function verifyChain(token, roots, revocations, now, audience) {
  const parts = token.split("~");
  if (parts.length > 64) fail("too_deep");
  const hops = [];
  parts.forEach((part, i) => {
    let h;
    try { h = parseHop(part); } catch (e) { if (e instanceof Fail) throw e; fail("malformed"); }
    const want = i ? "sha256:" + createHash("sha256").update(parts[i - 1]).digest("hex") : undefined;
    if (h.prv !== want) fail("parent_mismatch", i);
    hops.push(h);
  });
  hops.forEach((h, i) => {
    if (hops.slice(0, i).some((o) => o.jti === h.jti)) fail("repeated_jti", i);
    if (!sigOk(h.j, h.iss)) fail("bad_signature", i);
  });
  hops.forEach((h, i) => {
    if (i === 0) {
      if (h.iss !== h.sub) fail("principal_mismatch", i);
      if (!roots.includes(h.iss)) fail("untrusted_root", i);
      if (h.rol !== "principal") fail("role_mismatch", i);
      if (!eq(h.act, { sub: h.aud })) fail("actor_chain_mismatch", i);
    } else {
      const p = hops[i - 1];
      if (h.iss !== p.aud) fail("broken_link", i);
      if (h.sub !== p.sub) fail("principal_changed", i);
      if (h.rol !== "agent") fail("role_mismatch", i);
      if (!eq(h.act, { sub: h.aud })) fail("actor_chain_mismatch", i);
      if (!h.att.every((a) => p.att.some((pa) => covers(pa, a)))) fail("capability_widened", i);
      const n = narrows(p.cst, h.cst);
      if (n) fail(n, i);
      if (h.iat < p.iat || h.nbf < p.nbf || h.exp > p.exp) fail("validity_widened", i);
    }
    if (h.nbf > now + TOL || h.iat > now + TOL) fail("not_yet_valid", i);
    if (h.exp <= now) fail("expired", i);
  });
  if (audience && hops[hops.length - 1].aud !== audience) fail("audience_mismatch");
  let revoked = null;
  for (const r of revocations ?? []) {
    let j;
    try { j = jws(r, REV); } catch { continue; }
    if (!sigOk(j, j.claims.iss)) continue;
    const k = hops.findIndex((h) => h.jti === j.claims.rev);
    if (k >= 0 && hops.slice(0, k + 1).some((h) => h.iss === j.claims.iss)) revoked = revoked === null ? k : Math.min(revoked, k);
  }
  if (revoked !== null) fail("revoked", revoked);
  return hops;
}

export function checkCall(hops, request, call, now) {
  const want = { action: request.action, resource: request.resource };
  if (!hops.every((h) => h.att.some((a) => covers(a, want)))) return "capability_missing";
  for (const h of hops) {
    const c = h.cst;
    if (!c) continue;
    for (const k of ["max_amount", "budget"]) {
      if (!c[k]) continue;
      if (!call.amount) return "constraint_field_missing";
      if (call.amount.currency !== c[k].currency) return "currency_mismatch";
      if (k === "max_amount" && call.amount.value > c[k].value) return "over_limit";
    }
    if (c.payees) { if (call.payee === undefined) return "constraint_field_missing"; if (!c.payees.includes(call.payee)) return "payee_not_allowed"; }
    if (c.not_after !== undefined && now > c.not_after) return "constraint_expired";
    if (c.purpose !== undefined) { if (call.purpose === undefined) return "constraint_field_missing"; if (call.purpose !== c.purpose) return "purpose_mismatch"; }
  }
  return null;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("verify.mjs")) {
  const file = process.argv[2] ?? new URL("./chains.json", import.meta.url);
  const { vectors } = JSON.parse(readFileSync(file, "utf8"));
  let failed = 0;
  for (const v of vectors) {
    const got = { valid: true, reason_code: null };
    try {
      const hops = verifyChain(v.token, v.roots, v.revocations, v.now, v.expected_audience);
      if (v.request) { const r = checkCall(hops, v.request, v.call, v.now); got.call_allowed = r === null; got.call_reason = r; }
    } catch (e) {
      if (!(e instanceof Fail)) throw e;
      Object.assign(got, { valid: false, reason_code: e.code });
      if ("hop" in v.expect) got.hop = e.hop;
      if (v.request) { got.call_allowed = false; got.call_reason = v.expect.call_reason; }
    }
    const ok = eq(got, v.expect);
    if (!ok) failed++;
    console.log(`${ok ? "OK  " : "FAIL"} ${v.name}${ok ? "" : " got " + JSON.stringify(got) + " want " + JSON.stringify(v.expect)}`);
  }
  console.log(`${vectors.length - failed}/${vectors.length} vectors agree (node ${process.version})`);
  process.exit(failed ? 1 : 0);
}
