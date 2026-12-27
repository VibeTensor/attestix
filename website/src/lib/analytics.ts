// Page views and a few button clicks go to Amplitude over plain HTTP. There is no SDK, so there are no
// cookies, browser storage, session replay or user identity, and no IP address is attached to an event.
// With no key every call is a no-op. Never pass personal data or typed text into events.

const KEY = process.env.NEXT_PUBLIC_AMPLITUDE_API_KEY || "";

declare global {
  interface Window {
    __analyticsOff?: "choice" | "browser";
  }
}

// Runs in <head> before anything loads. It turns every analytics tool off, Cloudflare included, for
// visitors who opted out (or once clicked "No thanks") and for Global Privacy Control or Do Not Track.
export const ANALYTICS_GATE =
  "(function(){var o=null,b=navigator.globalPrivacyControl===true||navigator.doNotTrack==='1';try{o=localStorage.getItem('analytics-opt-out');if(o===null&&localStorage.getItem('analytics-consent')==='denied')o='1'}catch(e){}if(b||o==='1'){window.__analyticsOff=b?'browser':'choice';window.__cfBeacon={load:'single'}}})()";

const startedAt = Date.now();
// Lives in memory only, so it is forgotten when the page closes.
const visitId = `${startedAt}-${Math.random().toString(36).slice(2)}`;

export function track(event: string, props?: Record<string, string | undefined>) {
  if (!KEY || window.__analyticsOff) return;
  void fetch("https://api2.amplitude.com/2/httpapi", {
    method: "POST",
    keepalive: true,
    credentials: "omit",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      api_key: KEY,
      events: [
        { event_type: event, event_properties: props, device_id: visitId, session_id: startedAt, time: Date.now(), platform: "Web" },
      ],
    }),
  }).catch(() => {
    // Analytics must never break the site.
  });
}

export function trackPage() {
  const query = new URLSearchParams(window.location.search);
  track("[Amplitude] Page Viewed", {
    "[Amplitude] Page Path": window.location.pathname,
    "[Amplitude] Page Domain": window.location.hostname,
    referring_domain: document.referrer ? new URL(document.referrer).host : undefined,
    utm_source: query.get("utm_source") ?? undefined,
    utm_medium: query.get("utm_medium") ?? undefined,
    utm_campaign: query.get("utm_campaign") ?? undefined,
  });
}

// The page reloads so that every tool, Cloudflare included, starts again under the new choice.
export function setAnalyticsAllowed(allowed: boolean) {
  window.__analyticsOff = allowed ? undefined : "choice";
  // Cloudflare's script reports once more as the page unloads; drop that report too.
  if (!allowed) navigator.sendBeacon = () => true;
  try {
    window.localStorage.setItem("analytics-opt-out", allowed ? "0" : "1");
    window.location.reload();
  } catch {
    // Storage is blocked: the choice holds until this page closes.
  }
}

export function trackClick(e: MouseEvent) {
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
