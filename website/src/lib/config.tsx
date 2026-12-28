import { Icons } from "@/components/icons";

export const BLUR_FADE_DELAY = 0.15;

// Released versions, one source for the whole site: PyPI (Python core),
// npm (JavaScript SDK), and the Go, Rust, Java and R verifier SDKs.
export const ATTESTIX_RELEASES = {
  python: "0.6.0",
  npm: "0.5.1",
  sdks: "0.4.4",
} as const;

export const ATTESTIX_VERSION =
  process.env.NEXT_PUBLIC_ATTESTIX_VERSION || ATTESTIX_RELEASES.python;

export const siteConfig = {
  name: "Attestix",
  version: ATTESTIX_VERSION,
  description: "Open-source identity, signed credentials and EU AI Act evidence records for AI agents. Hash-chained audit trails that a reviewer with the trusted key can check offline.",
  cta: "Get Started",
  url: process.env.NEXT_PUBLIC_APP_URL || "https://attestix.io",
  keywords: [
    "AI Agent Identity",
    "W3C Verifiable Credentials",
    "EU AI Act Evidence Records",
    "MCP Tools",
    "Decentralized Identity",
    "Delegated Authority",
    "Blockchain Anchoring",
    "AI Attestation",
  ],
  links: {
    email: "info@vibetensor.com",
    twitter: "https://x.com/vibetensor",
    github: "https://github.com/VibeTensor/attestix",
    pypi: "https://pypi.org/project/attestix/",
    bookCall: "https://vibetensor.zohobookings.in/507834000000030006",
    docs: "/docs",
    mcpRegistry:
      "https://registry.modelcontextprotocol.io",
  },
  hero: {
    title: "Attestix",
    description:
      "The EU AI Act applies in stages, with obligations depending on your role and system classification. Attestix helps record identity, documentation, and signed audit evidence. Cryptographic integrity supports your assessment; it does not establish legal compliance.",
    cta: "pip install attestix",
    ctaDescription: "Review the current source, tests and verifier boundaries. Registry releases and hosted deployment are separate from main-branch changes.",
  },
  // Editions on /pricing. Status words match the comparison table in
  // components/atx/atx-editions-table.tsx. No paid edition has a public price.
  pricing: [
    {
      name: "Open source", status: "Available",
      price: "USD 0", frequency: "Apache 2.0",
      description: "Create and check evidence for your agents yourself. Python library, CLI, MCP and REST, with credential verifiers in six languages.",
      features: ["Identity, credentials and delegation", "Hash-chained, signed audit trail", "EU AI Act evidence records and export bundle", "Verify evidence offline"],
      cta: "Get started", ctaHref: "/docs/getting-started", dataCta: "read_docs", highlight: false,
    },
    {
      name: "Pro", status: "Early access",
      price: "Early access", frequency: "by invitation",
      description: "Record your coding-agent sessions as checkable evidence. Claude Code capture today, written into the open-core chain.",
      features: ["Everything in open source", "Claude Code capture with gap detection", "Rules that block a tool call and record the denial", "Setup help and support"],
      cta: "Request early access", ctaHref: "mailto:info@vibetensor.com?subject=Attestix%20Pro%20early%20access", dataCta: "pro_early_access", highlight: false,
    },
    {
      name: "Cloud", status: "In development",
      price: "In development", frequency: "not on sale",
      description: "The same evidence, hosted and operated for you. Not deployed yet. Start with a design-partner pilot on the open-source core.",
      features: ["Everything in open source", "Hosted dashboard, workspaces and roles (built in source)", "Managed keys, hosted storage, retention and independent witness (planned)"],
      cta: "Start a free 3-week design-partner pilot", ctaHref: "https://vibetensor.zohobookings.in/507834000000030006", dataCta: "design_partner", highlight: true,
    },
  ],
  footer: {
    socialLinks: [
      {
        icon: <Icons.github className="h-5 w-5" />,
        url: "https://github.com/VibeTensor/attestix",
      },
      {
        icon: <Icons.twitter className="h-5 w-5" />,
        url: "https://x.com/vibetensor",
      },
    ],
    linkGroups: [
      {
        title: "Resources",
        links: [
          { text: "Documentation", url: "/docs", external: false },
          { text: "Research Paper", url: "/docs/project/research", external: false },
          { text: "Blog", url: "/blog", external: false },
        ],
      },
      {
        title: "Project",
        links: [
          { text: "PyPI", url: "https://pypi.org/project/attestix/", external: true },
          { text: "MCP Registry", url: "https://registry.modelcontextprotocol.io", external: true },
          { text: "GitHub", url: "https://github.com/VibeTensor/attestix", external: true },
        ],
      },
      {
        title: "Company",
        links: [
          { text: "Pricing", url: "/pricing", external: false },
          { text: "FAQ", url: "/faq", external: false },
          { text: "Community", url: "/community", external: false },
        ],
      },
    ],
    bottomText: "Apache 2.0 License. Built by VibeTensor.",
    brandText: "ATTESTIX",
  },

  problem: {
    title: "The Problem",
    stats: [
      "Violation-specific penalty ceilings",
      "Lower applicable caps for SMEs",
      "Role-specific application dates",
    ],
    description:
      "AI governance requires evidence that teams can inspect and verify. Attestix records signed identity claims, delegated authority, and audit trails. Determine applicable EU AI Act obligations through a role- and system-specific assessment; signed records alone do not establish conformity.",
  },

  // Quotes are shown by role only. Never add names or other identifying
  // details here: this file is public and ships in the site's scripts.
  highlights: [
    {
      id: 1,
      text: "This looks great. I would love to see exactly how the anchoring layer is being used in Attestix.",
      role: "Public attestation infrastructure engineer",
      company: "Speaking in personal capacity",
      validation: "technical" as const,
      context: "On the cryptographic anchoring layer",
      event: "Direct Correspondence",
      venue: "2026",
    },
    {
      id: 2,
      text: "Very well positioned product. I was building something very similar.",
      role: "Web3 integration engineer",
      company: "Speaking in personal capacity",
      validation: "product" as const,
      context: "On Attestix positioning in the agent-identity space",
      event: "Discovery Call",
      venue: "Remote / 2026",
    },
    {
      id: 3,
      text: "Very aligned with the GenAI governance architectures I have been working on.",
      role: "Director, GenAI governance",
      company: "Enterprise AI risk practice",
      validation: "architecture" as const,
      context: "On Attestix fit with enterprise AI governance",
      event: "Direct Discussion",
      venue: "2026",
    },
    {
      id: 5,
      text: "Highly relevant to EU AI Act compliance. Focus on articles 9 to 15.",
      role: "AI privacy researcher",
      company: "European public research lab",
      validation: "research" as const,
      context: "On Attestix scope against the EU AI Act high-risk article set",
      event: "Direct Correspondence",
      venue: "2026",
    },
    {
      id: 6,
      text: "This is something even I had been working on, around AI provenance.",
      role: "Senior software engineer",
      company: "Fortune 500 transportation",
      validation: "product" as const,
      context: "On AI provenance as an enterprise need",
      event: "Direct Correspondence",
      venue: "2026",
    },
  ],

  faq: [
    {
      question: "Why does my organization need Attestix?",
      answer:
        "Attestix provides signed, machine-verifiable records for your governance and audit workflows. Verify their integrity and evaluate the underlying claims separately. EU AI Act obligations and application dates depend on your role, system classification, and the amended legislation.",
    },
    {
      question: "Who is Attestix for?",
      answer:
        "Attestix serves AI startups selling into the EU market, compliance teams preparing for EU AI Act enforcement, enterprises deploying AI agents at scale, and any developer building with the Model Context Protocol (MCP). If your AI systems need to demonstrate accountability, traceability, or regulatory compliance, Attestix provides infrastructure to record supporting evidence.",
    },
    {
      question: "How do I determine my EU AI Act obligations?",
      answer:
        "Applicable duties and sanctions depend on the infringement, your role, and system classification, with specific treatment for SMEs. Attestix helps organize evidence for an assessment; it does not provide legal advice or guarantee compliance. Review Regulation (EU) 2024/1689 as amended, including Regulation (EU) 2026/1744.",
    },
    {
      question: "What is Attestix?",
      answer:
        "Attestix is an open-source attestation infrastructure for AI agents. It covers verifiable identity, W3C credentials, delegation chains, compliance declarations, provenance tracking, reputation scoring, and blockchain anchoring across 9 modules.",
    },
    {
      question: "How do I install Attestix?",
      answer:
        'Install via pip: "pip install attestix". Then point your MCP client at the Attestix MCP server, which runs over stdio with "python -m attestix.main". Full setup takes under 5 minutes.',
    },
    {
      question: "What standards does Attestix implement?",
      answer:
        "Attestix builds on the W3C Verifiable Credentials Data Model 1.1, W3C Decentralized Identifiers (did:key, did:web), UCAN-style delegation tokens (server-signed JWTs), Ed25519 signatures (RFC 8032), and the Ethereum Attestation Service (EAS) for blockchain anchoring. Proofs are Ed25519 over Attestix's RFC 8785-style canonical JSON, so they are checked with the open-source Attestix verifiers rather than generic W3C VC verifiers.",
    },
    {
      question: "What is the current maturity level?",
      answer:
        `This site describes current main source. Check the selected package release notes and repository validation; source merges do not publish registry artifacts or establish operating acceptance.`,
    },
    {
      question: "Does Attestix work with LangChain, OpenAI Agents SDK, or CrewAI?",
      answer:
        "Yes, all three ship in the attestix package. LangChain: AttestixCallback, a BaseCallbackHandler that logs chain, tool, and LLM events to the hash-chained Attestix audit trail. OpenAI Agents SDK: AttestixAuditHook, a helper you call to log guardrail and tool decisions. CrewAI: AttestixCrewAdapter, which you call from your Task callbacks to log task start and finish. Any MCP-compatible client (for example Claude Desktop or Cursor) can also run the Attestix MCP server over stdio with python -m attestix.main.",
    },
    {
      question: "How does blockchain anchoring work?",
      answer:
        "Attestix anchors identity, credential, and audit-batch hashes to Base L2 via the Ethereum Attestation Service (EAS), on Base Sepolia testnet by default. It supports both individual anchoring and Merkle batch anchoring of audit logs for cost efficiency. Once a hash is anchored, later tampering with the record is detectable and anyone can check the attestation on-chain. Anchoring needs the [blockchain] extra and a funded wallet (EVM_PRIVATE_KEY); mainnet is selected with BASE_NETWORK.",
    },
    {
      question: "Can I use Attestix without blockchain?",
      answer:
        "Yes. Blockchain anchoring is optional. All core features (identity, credentials, delegation, compliance, provenance, reputation) work fully without any blockchain dependency.",
    },
  ],

};

export type SiteConfig = typeof siteConfig;
