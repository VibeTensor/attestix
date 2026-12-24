// Consent-gated product analytics. Amplitude is bundled but only fetched via
// dynamic import() after the visitor allows analytics; with no key every call
// is a no-op. Never pass personal data or typed text into events.

const KEY = process.env.NEXT_PUBLIC_AMPLITUDE_API_KEY || "";
const ZONE = process.env.NEXT_PUBLIC_AMPLITUDE_SERVER_ZONE === "EU" ? "EU" : "US";
const REPLAY_RATE = Number(process.env.NEXT_PUBLIC_AMPLITUDE_REPLAY_SAMPLE_RATE || "0.5");

export const CONSENT_KEY = "analytics-consent";
export const analyticsEnabled = KEY !== "";

type Amp = typeof import("@amplitude/analytics-browser");
let amp: Amp | null = null;
let loading: Promise<void> | null = null;

export type Consent = "granted" | "denied" | null;

export function getConsent(): Consent {
  try {
    const v = window.localStorage.getItem(CONSENT_KEY);
    return v === "granted" || v === "denied" ? v : null;
  } catch {
    return null;
  }
}

export function setConsent(v: "granted" | "denied") {
  try {
    window.localStorage.setItem(CONSENT_KEY, v);
  } catch {
    // storage blocked: choice lasts for this page view only
  }
  if (v === "granted") void startAnalytics();
  else stopAnalytics();
}

export function track(event: string, props?: Record<string, string>) {
  amp?.track(event, props);
}

function onClick(e: MouseEvent) {
  const t = e.target as Element | null;
  if (!t?.closest) return;
  const link = t.closest<HTMLAnchorElement>("a[href]");
  let host = "";
  if (link && /^https?:/.test(link.href)) host = new URL(link.href).host;
  const cta = t.closest<HTMLElement>("[data-cta]");
  if (cta) {
    track("cta_click", {
      cta: cta.dataset.cta || "unknown",
      location: cta.dataset.ctaLocation || "unknown",
      page: window.location.pathname,
      destination_host: host,
    });
  } else if (host && host !== window.location.host) {
    track("outbound_click", { destination_host: host, page: window.location.pathname });
  }
}

export function startAnalytics(): Promise<void> {
  if (!KEY) return Promise.resolve();
  if (amp) {
    amp.setOptOut(false);
    return Promise.resolve();
  }
  loading ??= (async () => {
    const [a, { sessionReplayPlugin }] = await Promise.all([
      import("@amplitude/analytics-browser"),
      import("@amplitude/plugin-session-replay-browser"),
    ]);
    a.add(
      sessionReplayPlugin({
        sampleRate: REPLAY_RATE,
        privacyConfig: { defaultMaskLevel: "medium", blockSelector: ["form"] },
      }),
    );
    a.init(KEY, {
      serverZone: ZONE,
      identityStorage: "cookie",
      trackingOptions: { ipAddress: false },
      autocapture: {
        attribution: true,
        pageViews: true,
        sessions: true,
        formInteractions: false,
        fileDownloads: true,
        elementInteractions: true,
      },
    });
    amp = a;
    // Capture phase so components that stopPropagation still count.
    document.addEventListener("click", onClick, true);
  })();
  return loading;
}

function stopAnalytics() {
  amp?.setOptOut(true);
  clearAmpStorage();
  // setOptOut persists its flag asynchronously; clear again once it has.
  window.setTimeout(clearAmpStorage, 1000);
}

function clearAmpStorage() {
  const parts = window.location.hostname.split(".");
  const domains = [""];
  for (let i = 0; i < parts.length - 1; i++) domains.push(`; domain=.${parts.slice(i).join(".")}`);
  for (const c of document.cookie.split(";")) {
    const name = c.split("=")[0].trim();
    if (!name.startsWith("AMP_")) continue;
    for (const d of domains) document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/${d}`;
  }
  try {
    for (const k of Object.keys(window.localStorage)) if (k.startsWith("AMP_")) window.localStorage.removeItem(k);
  } catch {
    // ignore
  }
}
