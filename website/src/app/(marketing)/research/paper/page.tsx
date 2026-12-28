import { AtxEyebrow } from "@/components/atx/atx-eyebrow";
import { constructMetadata } from "@/lib/utils";
import Link from "next/link";

export const metadata = constructMetadata({
  title: "Research paper",
  description:
    "The research paper behind Attestix. IEEE-format LaTeX, open-access, peer review in progress.",
});

export default function ResearchPaperPage() {
  return (
    <section className="mx-auto max-w-[760px] px-6 pb-20 pt-16">
      <Link href="/research" className="text-[14px] text-atx-ink-dim transition-colors duration-200 hover:text-atx-ink">
        &larr; Research
      </Link>
      <AtxEyebrow className="mt-8">Research paper</AtxEyebrow>
      <h1 className="mt-3 text-[clamp(34px,5vw,52px)] font-normal leading-[1.09] tracking-[-0.03em] text-atx-ink [text-wrap:balance]">
        Attestation infrastructure <span className="text-atx-accent">for AI agents</span>
      </h1>

      <div className="mt-6 flex flex-wrap items-center gap-3 text-[13px] text-atx-ink-dim">
        <span>IEEE format</span>
        <span>&middot;</span>
        <span>Open access (Apache 2.0)</span>
        <span>&middot;</span>
        <span>Peer review in progress</span>
      </div>

      <div className="mt-10 space-y-6 text-[15px] leading-[1.7] text-atx-ink-mid">
        <p>
          The paper introduces a machine-verifiable trust layer for autonomous
          AI agents. Three primitives are combined: Unified Agent Identity
          Tokens (UAIT) bridging MCP OAuth, A2A, DIDs, and API keys; W3C
          Verifiable Credentials with Ed25519Signature2020 proofs; and a
          hash-chained audit trail with optional Base L2 testnet anchoring via
          the Ethereum Attestation Service.
        </p>
        <p>
          The system is evaluated against five open standards (RFC 8032, W3C
          Verifiable Credentials 1.1, W3C DID 1.0, UCAN v0.9, MCP 1.8) through
          91 automated conformance benchmarks, and against ten EU AI Act
          articles plus Annex III and Annex V through compliance-workflow tests.
          Historical latency figures are not presented as release measurements
          because their raw samples and environment were not recorded. The{" "}
          <a href="https://github.com/VibeTensor/attestix/tree/main/benchmarks" className="underline">
            release benchmark methodology
          </a>{" "}
          defines installed-artifact comparisons and their limits.
        </p>
        <p>
          The artefact and all tests are open-source under Apache 2.0 and
          published on PyPI as the <code className="rounded-atx-xs border border-atx-line-soft bg-atx-bg-sunken px-1.5 py-0.5 font-mono-atx text-[13px] text-atx-accent">attestix</code> package, alongside an MCP server registered on the
          Model Context Protocol registry.
        </p>
      </div>

      <h2 className="mt-16 font-mono-atx text-[11px] uppercase tracking-[0.14em] text-atx-ink-dim">
        Contributions
      </h2>
      <ul className="mt-4 space-y-2 text-[14px] leading-[1.7] text-atx-ink-mid">
        <li>
          <strong className="text-atx-ink">1.</strong> A protocol-agnostic
          identity token (UAIT) that unifies MCP, A2A, DIDs, OAuth, API keys.
        </li>
        <li>
          <strong className="text-atx-ink">2.</strong> An evidence layer that
          records Article 10 to 15 inputs, enforces a profile block for systems
          the operator labels prohibited, records the provider&rsquo;s Article 43
          assessment and drafts an Annex V declaration. Articles 9, 72 and 73
          are listed in the gap analysis but cannot yet be recorded.
        </li>
        <li>
          <strong className="text-atx-ink">3.</strong> A hash-chained,
          tamper-evident audit trail verifiable offline.
        </li>
        <li>
          <strong className="text-atx-ink">4.</strong> Optional on-chain
          anchoring via EAS on Base L2 testnet with Merkle batching.
        </li>
        <li>
          <strong className="text-atx-ink">5.</strong> An MCP-native,
          open-source reference implementation validated by 585 automated
          tests at the time of writing (494 functional + 91 RFC / W3C
          conformance benchmarks). The suite has 680+ tests today.
        </li>
      </ul>

      <h2 className="mt-16 font-mono-atx text-[11px] uppercase tracking-[0.14em] text-atx-ink-dim">
        Read the full paper
      </h2>
      <div className="mt-4 flex flex-wrap gap-3">
        <Link
          href="/docs/project/research"
          className="inline-flex h-10 items-center rounded-atx-md bg-atx-accent px-5 text-[13px] font-medium text-[oklch(0.14_0.01_180)] transition-colors hover:bg-atx-accent-deep"
        >
          Read in docs
        </Link>
        <a
          href="https://github.com/VibeTensor/attestix/tree/main/paper"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex h-10 items-center rounded-atx-md border border-atx-line px-5 text-[13px] font-medium text-atx-ink transition-colors hover:border-atx-ink-dim hover:bg-atx-panel"
        >
          LaTeX source on GitHub
        </a>
      </div>
    </section>
  );
}
