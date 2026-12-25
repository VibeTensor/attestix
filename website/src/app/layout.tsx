import { TailwindIndicator } from "@/components/tailwind-indicator";
import { AtxCommandPalette } from "@/components/atx/atx-command-palette";
import { AtxAnalytics } from "@/components/atx/atx-analytics";
import { SentryInit } from "@/components/sentry-init";
import { ANALYTICS_GATE } from "@/lib/analytics";
import { siteConfig } from "@/lib/config";
import { cn, constructMetadata } from "@/lib/utils";
import { RootProvider } from "fumadocs-ui/provider";
import SearchDialog from "@/components/search";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import localFont from "next/font/local";
import type { Metadata, Viewport } from "next";
import "./globals.css";

// No display serif: headings site-wide use Geist sans; the --font-serif token
// is mapped to it in globals.css so existing `font-serif` classes follow.

const jetbrainsMono = localFont({
  src: [
    { path: "./fonts/jetbrains-mono/JetBrainsMono-Regular.woff2", weight: "400", style: "normal" },
    { path: "./fonts/jetbrains-mono/JetBrainsMono-Medium.woff2", weight: "500", style: "normal" },
    { path: "./fonts/jetbrains-mono/JetBrainsMono-SemiBold.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-mono-atx",
  display: "swap",
  preload: false,
});

// Cookieless; rendered only when a real token is set. ANALYTICS_GATE can switch it off.
const CF_BEACON_TOKEN = process.env.NEXT_PUBLIC_CF_BEACON_TOKEN || "";

const homeTitle = "Attestix - Cryptographic evidence for AI agents";

export const metadata: Metadata = {
  ...constructMetadata({
    title: homeTitle,
    description: "Verifiable agent identity, signed credentials, delegation and portable governance evidence. Open source under Apache 2.0.",
    alternates: {
      canonical: siteConfig.url,
      types: {
        "application/rss+xml": `${siteConfig.url}/feed.xml`,
        "application/feed+json": `${siteConfig.url}/feed.json`,
      },
    },
  }),
  title: { default: homeTitle, template: `%s | ${siteConfig.name}` },
};

export const viewport: Viewport = {
  colorScheme: "dark",
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#4F46E5" },
    { media: "(prefers-color-scheme: dark)", color: "#0f1219" },
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`dark ${GeistSans.variable} ${GeistMono.variable} ${jetbrainsMono.variable}`}
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: ANALYTICS_GATE }} />
      </head>
      <body
        className={cn(
          "min-h-screen bg-background antialiased w-full mx-auto scroll-smooth font-sans"
        )}
      >
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:z-[100] focus:top-2 focus:left-2 focus:bg-primary focus:text-primary-foreground focus:px-4 focus:py-2 focus:rounded-md focus:text-sm focus:font-medium"
        >
          Skip to main content
        </a>
        <RootProvider
          theme={{
            attribute: "class",
            defaultTheme: "dark",
            enableSystem: false,
          }}
          search={{ SearchDialog }}
        >
          {children}
          <AtxCommandPalette />
          <AtxAnalytics />
          <SentryInit />
          <TailwindIndicator />
        </RootProvider>
        {CF_BEACON_TOKEN ? (
          <script
            defer
            src="https://static.cloudflareinsights.com/beacon.min.js"
            data-cf-beacon={JSON.stringify({ token: CF_BEACON_TOKEN })}
          />
        ) : null}
      </body>
    </html>
  );
}
