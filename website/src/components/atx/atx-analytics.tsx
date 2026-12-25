"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { setAnalyticsAllowed, trackClick, trackPage } from "@/lib/analytics";

export function AtxAnalytics() {
  const pathname = usePathname();
  useEffect(() => trackPage(), [pathname]);
  useEffect(() => {
    // Capture phase so components that stopPropagation still count.
    document.addEventListener("click", trackClick, true);
    return () => document.removeEventListener("click", trackClick, true);
  }, []);
  return null;
}

export function AtxAnalyticsSwitch() {
  const [off, setOff] = useState<"choice" | "browser" | undefined>();
  useEffect(() => setOff(window.__analyticsOff), []);
  return (
    <div className="my-6 rounded-atx-md border border-atx-line bg-atx-panel p-5">
      <label className="flex cursor-pointer items-center gap-3 text-atx-ink">
        <input
          type="checkbox"
          role="switch"
          className="h-5 w-5 shrink-0"
          checked={!off}
          disabled={off === "browser"}
          onChange={(e) => {
            setOff(e.target.checked ? undefined : "choice");
            setAnalyticsAllowed(e.target.checked);
          }}
        />
        Allow analytics in this browser
      </label>
      <p className="!mb-0 !mt-2 text-[14px] text-atx-ink-dim">
        {off === "browser"
          ? "Off, because your browser sends a Global Privacy Control or Do Not Track signal."
          : "Untick to stop all analytics here. We remember your choice in this browser."}
      </p>
    </div>
  );
}
