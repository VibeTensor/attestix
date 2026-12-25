"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { analyticsEnabled, getConsent, setConsent, startAnalytics } from "@/lib/analytics";

// Paused: analytics is off and nothing renders this. To restore, add <AtxCookieConsent />
// to app/layout.tsx and <AtxAnalyticsChoice /> to the cookie policy.
// Analytics is off until the visitor clicks Allow. With no Amplitude key the
// bar never shows, because there is nothing to consent to.
export function AtxCookieConsent() {
  const [show, setShow] = useState(false);

  useEffect(() => {
    if (!analyticsEnabled) return;
    const c = getConsent();
    if (c === "granted") void startAnalytics();
    else if (c === null) setShow(true);
  }, []);

  const choose = (v: "granted" | "denied") => {
    setConsent(v);
    setShow(false);
  };

  if (!show) return null;

  return (
    <section
      aria-label="Analytics choice"
      className="fixed inset-x-4 bottom-4 z-[90] mx-auto max-w-[720px] rounded-atx-md border border-atx-line bg-atx-panel/95 px-5 py-3 shadow-[var(--atx-shadow-md)] backdrop-blur-md"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <p className="flex-1 text-[13px] leading-[1.6] text-atx-ink-mid">
          Allow analytics (Amplitude) to help us improve this site? Off unless you
          allow it.{" "}
          <Link href="/legal/privacy" className="text-atx-accent hover:underline">
            Privacy
          </Link>
        </p>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => choose("denied")}
            className="inline-flex h-8 items-center rounded-atx-sm border border-atx-line px-3 font-mono-atx text-[11.5px] text-atx-ink transition-colors hover:border-atx-ink-dim"
          >
            No thanks
          </button>
          <button
            type="button"
            onClick={() => choose("granted")}
            className="inline-flex h-8 items-center rounded-atx-sm bg-atx-accent px-3 font-mono-atx text-[11.5px] font-medium text-[oklch(0.14_0.01_180)] hover:bg-atx-accent-deep"
          >
            Allow
          </button>
        </div>
      </div>
    </section>
  );
}

// Lets a visitor change their mind later (shown on the cookie policy).
export function AtxAnalyticsChoice() {
  const [c, setC] = useState<string | null>(null);
  useEffect(() => setC(getConsent() ?? "not set"), []);
  if (!analyticsEnabled) return <p>Analytics is not enabled on this build.</p>;
  const pick = (v: "granted" | "denied") => {
    setConsent(v);
    setC(v);
  };
  return (
    <p>
      Your current analytics choice: <strong>{c ?? "..."}</strong>.{" "}
      <button type="button" className="underline" onClick={() => pick("denied")}>
        Turn analytics off
      </button>{" "}
      or{" "}
      <button type="button" className="underline" onClick={() => pick("granted")}>
        allow analytics
      </button>
      .
    </p>
  );
}
