"use client";

import { useEffect } from "react";
import { scrubEvent } from "@/lib/sentry-scrub";

// Loads nothing when NEXT_PUBLIC_SENTRY_DSN is unset.
export function SentryInit() {
  useEffect(() => {
    const dsn = process.env.NEXT_PUBLIC_SENTRY_DSN;
    if (!dsn) return;
    void import("@sentry/browser").then((Sentry) => {
      Sentry.init({
        dsn,
        environment: process.env.NEXT_PUBLIC_SENTRY_ENVIRONMENT || process.env.NODE_ENV,
        sendDefaultPii: false,
        tracesSampleRate: 0,
        integrations: (defaults) => defaults.filter((i) => i.name !== "Replay"),
        beforeSend: scrubEvent,
        beforeBreadcrumb: (b) => (b.category === "ui.input" ? null : b),
      });
      // Preview-only smoke test so production quota cannot be spammed via the URL.
      if (window.location.hostname.endsWith(".pages.dev") && new URLSearchParams(window.location.search).has("sentry_test")) {
        Sentry.captureException(new Error("Sentry preview test event"));
      }
    });
  }, []);
  return null;
}
