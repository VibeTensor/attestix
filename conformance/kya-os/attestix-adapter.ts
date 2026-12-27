/**
 * KYA-OS ConformanceAdapter backed by Attestix.
 *
 * Copied into a KYA-OS checkout's conformance/ directory by run.sh. Each method
 * forwards the vector input to bridge.py, which calls the installed Attestix.
 * A category Attestix has no verifier for throws, so the runner records it as a
 * miss ("error") rather than letting a reject-everything stub match negatives.
 */
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { readFileSync, writeFileSync } from 'node:fs';
import { filterVectorsByTier, loadVectors } from './loader.js';
import { runConformance } from './runner.js';
import type { AdapterResult, ConformanceAdapter, VectorTier } from './types.js';

const bridge = spawn(process.env.ATTESTIX_PYTHON ?? 'python3', [process.env.ATTESTIX_BRIDGE ?? 'bridge.py'], {
  stdio: ['pipe', 'pipe', 'inherit'],
});
const lines = createInterface({ input: bridge.stdout })[Symbol.asyncIterator]();

async function call(method: string, input: unknown): Promise<AdapterResult> {
  bridge.stdin.write(JSON.stringify({ method, input }) + '\n');
  const { value, done } = await lines.next();
  if (done) throw new Error('bridge exited');
  const reply = JSON.parse(value as string) as AdapterResult & { unsupported?: string };
  if (reply.unsupported) throw new Error(reply.unsupported);
  return reply;
}

const unsupported = (what: string) => async (): Promise<AdapterResult> => {
  throw new Error(`not implemented in Attestix: ${what}`);
};

const adapter: ConformanceAdapter = {
  name: `attestix ${process.env.ATTESTIX_LABEL ?? ''}`.trim(),
  verifySignedProof: unsupported('KYA-OS session and request proofs'),
  verifyDelegationChain: unsupported('not wired: delegation verification is out of scope for this run'),
  verifyStatusList: (input) => call('verifyStatusList', input),
  resolveDidKey: (input) => call('resolveDidKey', input),
  resolveDidWeb: (input) => call('resolveDidWeb', input),
  resolveDidWebvh: unsupported('did:webvh'),
  verifyCardProof: unsupported('org.kya-os/proof.v1'),
  verifyEntityCard: unsupported('Entity Card'),
  verifyAuditIntegrity: unsupported('not wired: audit-log code is out of scope for this run'),
  evaluateNegotiation: unsupported('MCP extension negotiation'),
  // verifyAgentDeployment / verifyWorkloadIdentity are optional; left out, the runner skips them.
};

const tier = (process.env.KYAOS_TIER ?? 'all') as VectorTier;
const report = await runConformance(adapter, filterVectorsByTier(loadVectors(), tier));
const manifest = JSON.parse(readFileSync(new URL('./SUITE-MANIFEST.json', import.meta.url), 'utf8'));
writeFileSync(process.env.KYAOS_OUT ?? 'report.json', JSON.stringify({ ...report, tier, manifest }, null, 2));
console.log(`${report.adapter} tier=${tier}: ${report.passed}/${report.total} passed, ${report.failed} failed, ${report.skipped} skipped`);
bridge.stdin.end();
