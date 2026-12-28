import { type ReactNode } from "react";
import { AtxEditionsTable } from "@/components/atx/atx-editions-table";
import { AtxEyebrow } from "@/components/atx/atx-eyebrow";
import { siteConfig } from "@/lib/config";
import { constructMetadata } from "@/lib/utils";

export const metadata = constructMetadata({
	title: "Editions and pricing",
	description:
		"Attestix editions: open source (available, Apache 2.0, USD 0), Pro (early access) and Cloud (in development). Start with a free 3-week design-partner pilot for a signed LOI.",
});

type Tier = (typeof siteConfig.pricing)[number];


// Public license and implementation references, not hosted-service guarantees.
const FOREVER_FREE: { title: string; note: string }[] = [
  { title: "Apache 2.0 Python toolkit", note: "Review the repository license and release notes" },
  { title: "Credential verification profile", note: "Integrity is separate from trust, authorization and legal conformity" },
  { title: "MCP, CLI and REST interfaces", note: "Configure authentication, storage and key custody before deployment" },
];

const FAQ: { q: string; a: ReactNode }[] = [
  { q: "What is available in source?", a: <>The public Python toolkit and verifier repositories describe their current main implementations. A merge does not imply that registry packages or hosted services have been updated.</> },
  { q: "Is Attestix Cloud available?", a: <>Not yet. Attestix Cloud is in development and not on sale. There is no public price or checkout. Talk to us if you need hosting; scope, data location and terms are agreed on a call first.</> },
  { q: "How do I get Attestix Pro?", a: <>Pro is in early access, by invitation. It is not on PyPI or npm. Request early access by email and we will tell you what is available.</> },
  { q: "What is the design-partner pilot?", a: <>A free 3-week pilot on one agent workflow, in exchange for a signed non-binding LOI that names the workflow, start date, success measure and a paid next step. You get setup help, offline-checkable evidence of recorded agent actions, plus the signed grant for each delegation, and a readiness report.</> },
  { q: "Does Attestix establish compliance?", a: <>Attestix records signed evidence for governance workflows. It does not establish legal conformity, certification, issuer trust or the truth of recorded claims.</> },
  { q: "Who operates self-hosted deployments?", a: <>The operator manages authentication, storage, keys, backups, monitoring, trust and replay policy. Review the current repository documentation before production use.</> },
];

function Check() {
	return (
		<span aria-label="included" className="text-atx-ok">
			Included
		</span>
	);
}
function ctaClasses(highlight: boolean) {
	return highlight
		? "bg-atx-accent text-[oklch(0.14_0.01_180)] hover:bg-atx-accent-deep"
		: "border border-atx-line text-atx-ink hover:border-atx-ink-dim hover:bg-atx-bg-sunken";
}

function TierCard({ tier }: { tier: Tier }) {
	const cta = (
		<a
			href={tier.ctaHref}
			{...(tier.ctaHref.startsWith("http") ? { target: "_blank", rel: "noopener noreferrer" } : {})}
			data-cta={tier.dataCta}
			data-cta-location="pricing"
			className={`mt-7 inline-flex h-10 items-center justify-center rounded-2xl px-5 text-[13px] font-medium transition-colors ${ctaClasses(tier.highlight)}`}
		>
			{tier.cta} &rarr;
		</a>
	);

	return (
		<div
			className={`relative flex flex-col rounded-2xl border p-6 transition-colors ${
				tier.highlight
					? "border-atx-accent/50 bg-atx-panel-hi"
					: "border-atx-line-soft bg-atx-panel"
			}`}
		>
			<div className="flex items-center justify-between font-mono-atx text-[11px] uppercase tracking-[0.14em] text-atx-ink-dim">
				<span>{tier.name}</span>
				<span className="rounded-atx-xs border border-atx-accent/40 bg-atx-accent-soft px-2 py-0.5 text-atx-accent">
					{tier.status}
				</span>
			</div>

			<div className="mt-4 flex items-baseline gap-2">
				<div className="font-serif text-[40px] leading-none text-atx-ink">
					{tier.price}
				</div>
				<div className="font-mono-atx text-[10.5px] uppercase tracking-[0.1em] text-atx-ink-dim">
					{tier.frequency}
				</div>
			</div>

			<p className="mt-3 text-[12.5px] leading-[1.55] text-atx-ink-mid">
				{tier.description}
			</p>

			<ul className="mt-5 flex-1 space-y-2">
				{tier.features.map((feature) => (
					<li
						key={feature}
						className="flex gap-2.5 text-[12.5px] leading-[1.5] text-atx-ink-mid"
					>
						<span className="mt-1.5 block h-1 w-1 shrink-0 rounded-full bg-atx-accent" />
						{feature}
					</li>
				))}
			</ul>

			{cta}
		</div>
	);
}

const WRAP = "mx-auto w-full max-w-[1200px] px-6";
const H2 =
	"text-[32px] font-medium leading-[1.15] tracking-[-0.8px] text-atx-ink";
const LEAD = "text-[17.5px] leading-[1.6] text-atx-ink-mid";

export default function PricingPage() {
	return (
		<>
			{/* ----- Hero + tier cards ------------------------------------------- */}
			<section className="bg-atx-bg px-6 pb-20 pt-16 md:pt-20">
				<div className="mx-auto max-w-[860px] text-center">
					<AtxEyebrow>Editions and pricing</AtxEyebrow>
					<h1 className="mt-3 text-[clamp(34px,5vw,52px)] font-normal leading-[1.09] tracking-[-0.03em] text-atx-ink [text-wrap:balance]">
						Open source today.{" "}
						<span className="text-atx-accent">Pro and Cloud on the way.</span>
					</h1>
					<p className={`mx-auto mt-5 max-w-[640px] [text-wrap:balance] ${LEAD}`}>
              Open source is available under Apache 2.0 for USD 0. Pro is in early access. Cloud is in development and not on sale.
            </p>
				</div>

				<div className="mx-auto mt-12 w-full max-w-[1200px]">
					<div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
						{siteConfig.pricing.map((tier) => (
							<TierCard key={tier.name} tier={tier} />
						))}
					</div>

					<p className="mx-auto mt-6 max-w-[720px] text-center text-[13px] leading-[1.6] text-atx-ink-dim">
              There is no checkout on this page and no public price for Pro or Cloud.
            </p>
				</div>
			</section>

			{/* ----- Design-partner band ------------------------------------------ */}
			<section className="bg-atx-bg-elev px-6 py-16">
				<div className="mx-auto max-w-[860px] rounded-2xl border border-atx-accent/40 bg-atx-panel-hi p-8 text-center">
					<AtxEyebrow>Design partner</AtxEyebrow>
					<h2 className={`mt-3 ${H2}`}>Free 3-week pilot for a signed LOI.</h2>
					<p className={`mx-auto mt-4 max-w-[680px] ${LEAD}`}>
              One agent workflow, in exchange for a signed non-binding letter of intent that names the workflow, start date, success measure and a paid next step. You get setup help, offline-checkable evidence of recorded agent actions, plus the signed grant for each delegation, and a readiness report.
            </p>
					<a
						href={siteConfig.links.bookCall}
						target="_blank"
						rel="noopener noreferrer"
						data-cta="design_partner"
						data-cta-location="pricing_band"
						className={`mt-7 inline-flex h-10 items-center justify-center rounded-2xl px-5 text-[13px] font-medium transition-colors ${ctaClasses(true)}`}
					>
						Start a free 3-week design-partner pilot &rarr;
					</a>
				</div>
			</section>

			{/* ----- Editions comparison ------------------------------------------ */}
			<section id="editions" className="scroll-mt-20 bg-atx-bg py-20">
				<div className={WRAP}>
					<div className="text-center">
						<AtxEyebrow>Compare editions</AtxEyebrow>
						<h2 className={`mt-3 ${H2}`}>Open source, Pro, and Cloud</h2>
					</div>
					<div className="mt-12">
						<AtxEditionsTable />
					</div>
				</div>
			</section>

			{/* ----- OSS forever-free -------------------------------------------- */}
			<section className="bg-atx-bg-elev py-20">
				<div className={`${WRAP} text-center`}>
					<AtxEyebrow>Open-source capabilities</AtxEyebrow>
					<h2 className={`mt-3 ${H2}`}>
						Evaluate the public source and its{" "}
						<span className="text-atx-accent">documented limits.</span>
					</h2>
					<p className={`mx-auto mt-4 max-w-[760px] ${LEAD}`}>
              Review the Apache 2.0 license and current release documentation. Operators manage authentication, storage, keys, recovery, monitoring, trust and incident handling.
            </p>

					<div className="mt-12 grid gap-4 text-left sm:grid-cols-2 lg:grid-cols-3">
						{FOREVER_FREE.map((item) => (
							<div
								key={item.title}
								className="flex gap-3 rounded-2xl border border-atx-line bg-atx-panel/60 p-5 transition-colors duration-200 hover:border-atx-ink-dim"
							>
								<Check />
								<div>
									<div className="text-[15px] font-medium leading-[1.4] text-atx-ink">
										{item.title}
									</div>
									<div className="mt-1 text-[13px] leading-[1.5] text-atx-ink-dim">
										{item.note}
									</div>
								</div>
							</div>
						))}
					</div>
				</div>
			</section>

			{/* ----- FAQ --------------------------------------------------------- */}
			<section className="bg-atx-bg-elev py-20">
				<div className="mx-auto w-full max-w-[720px] px-6">
					<div className="text-center">
						<AtxEyebrow>Questions</AtxEyebrow>
						<h2 className={`mt-3 ${H2}`}>Honest answers.</h2>
					</div>

					<div className="mt-10 rounded-xl border border-atx-line bg-atx-panel/60 px-6">
						{FAQ.map((item, i) => (
							<div
								key={item.q}
								className={`py-5 ${i ? "border-t border-atx-line-soft" : ""}`}
							>
								<h3 className="text-[15px] font-medium text-atx-ink">{item.q}</h3>
								<p className="mt-2 text-[15px] leading-[1.65] text-atx-ink-mid">
									{item.a}
								</p>
							</div>
						))}
					</div>

					{/* ----- Footer compliance line ------------------------------------ */}
					<p className="mt-10 text-center text-[13px] leading-[1.6] text-atx-ink-dim">
              Attestix records signed evidence for governance workflows. It does not establish SOC 2 or ISO certification, GDPR compliance, EU AI Act conformity, trusted issuers or truth of recorded claims.
            </p>
				</div>
			</section>
		</>
	);
}
