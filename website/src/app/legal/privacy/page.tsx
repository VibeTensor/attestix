import { Metadata } from "next";
import Link from "next/link";
import { AtxAnalyticsSwitch } from "@/components/atx/atx-analytics";
import { AtxEmail } from "@/components/atx/atx-email";

export const metadata: Metadata = {
  title: "Privacy Policy",
  description: "Privacy Policy for Attestix by VibeTensor Private Limited.",
};

export default function PrivacyPolicy() {
  return (
    <>
      <h1>Privacy policy</h1>
      <p className="!mt-4 text-[14px] text-atx-ink-dim">
        Last updated: December 28, 2026
      </p>

      <h2>1. Introduction</h2>
      <p>
        VibeTensor Private Limited (&quot;VibeTensor&quot;, &quot;we&quot;,
        &quot;us&quot;, or &quot;our&quot;) operates the Attestix website
        (attestix.io) and the Attestix open-source software. This
        Privacy Policy explains how we collect, use, disclose, and safeguard
        your information when you visit our website or use our services.
      </p>
      <p>
        This policy is drafted with reference to the Information Technology
        Act, 2000 and the IT (Reasonable Security Practices and Procedures and
        Sensitive Personal Data or Information) Rules, 2011, the Digital
        Personal Data Protection Act, 2023 (DPDP Act), and the General Data
        Protection Regulation (GDPR) for users in the European Economic Area.
      </p>

      <h2>2. Data controller</h2>
      <p>
        VibeTensor Private Limited is the data controller responsible for your
        personal data.
      </p>
      <ul>
        <li>
          <strong>Contact:</strong> <AtxEmail />
        </li>
        <li>
          <strong>Grievance Officer:</strong> Pavan Kumar Dubasi,
          <AtxEmail />
        </li>
      </ul>

      <h2>3. Information we collect</h2>
      <h3>3.1 Information you provide</h3>
      <ul>
        <li>
          Contact information (name, email) when you contact us via email or
          forms
        </li>
        <li>Enterprise inquiry details submitted through our contact form</li>
      </ul>
      <h3>3.2 Information collected automatically</h3>
      <ul>
        <li>
          Standard server logs (IP address, browser type, operating system,
          referring URL, pages visited, date/time of access)
        </li>
        <li>
          Website analytics (Amplitude and Cloudflare Web Analytics), described
          in section 3.5
        </li>
        <li>
          Technical error reports (Sentry) when a page breaks: browser type,
          page path and error details
        </li>
      </ul>
      <h3>3.3 Information we do NOT collect</h3>
      <ul>
        <li>
          The Attestix software runs locally on your machine. We do not collect,
          transmit, or store any data processed by the Attestix MCP tools
        </li>
        <li>
          We do not collect Sensitive Personal Data or Information (SPDI) as
          defined under IT Rules 2011
        </li>
      </ul>

      <h3>3.4 Blockchain anchoring disclosure</h3>
      <p>
        When you use the optional blockchain anchoring features, Attestix sends
        cryptographic hashes (not raw data) to the Base L2 blockchain via the
        Ethereum Attestation Service (EAS). These hashes are publicly visible
        on the Base Sepolia testnet and cannot be removed from it. No personal data or raw
        credential content is sent to the blockchain. You control whether to use
        this feature.
      </p>

      <h3 id="analytics" className="scroll-mt-24">3.5 Analytics and how to opt out</h3>
      <p>
        We measure how this website is used so we can improve it. These tools
        run on every visit. They set no cookies, record no screens or typed
        text, and we never send them your name or email address.
      </p>
      <ul>
        <li>
          <strong>Amplitude</strong> (Amplitude, Inc.): the pages you open,
          clicks on our main buttons and on links to other sites, the site or
          campaign that brought you here, and the time. A random number links
          the events of one visit and is forgotten when you close or reload the
          page. We do not attach your IP address to events. Processed in the
          United States and kept for up to 7 years
        </li>
        <li>
          <strong>Cloudflare Web Analytics</strong> (Cloudflare, Inc.): page
          address, referring site, browser and device type, country, and loading
          speed. Processed at the Cloudflare data centre near you. Reports go
          back six months
        </li>
        <li>
          <strong>Sentry</strong> (Functional Software, Inc.): error reports, as
          described above. This is not analytics. Processed in the European
          Union and kept for 90 days
        </li>
      </ul>
      <p>
        To opt out, use this switch. It stops Amplitude and Cloudflare Web
        Analytics in this browser. They are also off if your browser sends a
        Global Privacy Control or Do Not Track signal. Error reports stay on.
      </p>
      <AtxAnalyticsSwitch />

      <h2>4. Lawful basis for processing (GDPR)</h2>
      <ul>
        <li>
          <strong>Legitimate interest:</strong> Cookieless analytics (Amplitude
          and Cloudflare Web Analytics) to improve the site, and Sentry error reports to keep it
          working
        </li>
        <li>
          <strong>Consent:</strong> When you voluntarily submit your contact
          information
        </li>
        <li>
          <strong>Contractual necessity:</strong> Processing enterprise support
          inquiries
        </li>
      </ul>

      <h2>5. How we use your information</h2>
      <ul>
        <li>To respond to your inquiries and support requests</li>
        <li>To improve our website and documentation</li>
        <li>To comply with legal obligations</li>
      </ul>

      <h2>6. Data sharing and transfers</h2>
      <p>
        We do not sell your personal data. We may share data with:
      </p>
      <ul>
        <li>
          <strong>Cloudflare:</strong> For website hosting, CDN, and DDoS
          protection (data processed in multiple jurisdictions under Cloudflare
          DPA), including Cloudflare Web Analytics
        </li>
        <li>
          <strong>Amplitude:</strong> For website analytics (section 3.5)
        </li>
        <li>
          <strong>GitHub:</strong> For open-source project collaboration
          (governed by GitHub Privacy Statement)
        </li>
        <li>
          <strong>Sentry (Functional Software, Inc.):</strong> For website error
          monitoring. Error reports contain the browser type, page path and
          error details only; we do not send names, email addresses, IP
          addresses, cookies or form contents, and session recording is off
        </li>
        <li>
          <strong>Zoho Bookings:</strong> handles meeting requests
        </li>
      </ul>
      <p>
        For transfers to countries outside India or the EEA, we rely on Standard
        Contractual Clauses (SCCs) or equivalent safeguards.
      </p>

      <h2>7. Data retention</h2>
      <p>
        We retain personal data only as long as necessary for the purposes
        described above. Contact inquiries are retained for up to 2 years.
        Server logs are retained for up to 30 days.
      </p>

      <h2>8. Your rights</h2>
      <h3>Under GDPR (EEA residents)</h3>
      <ul>
        <li>Right of access</li>
        <li>Right to rectification</li>
        <li>Right to erasure</li>
        <li>Right to restrict processing</li>
        <li>Right to data portability</li>
        <li>Right to object</li>
      </ul>
      <h3>Under DPDP Act (Indian residents)</h3>
      <ul>
        <li>Right to access information about personal data</li>
        <li>Right to correction and erasure</li>
        <li>Right to grievance redressal</li>
        <li>Right to nominate</li>
      </ul>
      <p>
        To exercise any of these rights, contact us at <AtxEmail />. We
        will respond within 30 days.
      </p>

      <h2>9. Cookies</h2>
      <p>
        Our website uses strictly necessary cookies for basic functionality
        (such as theme preference). We do not set analytics or advertising
        cookies. See our{" "}
        <Link href="/legal/cookies">Cookie Policy</Link> for details.
      </p>

      <h2>10. Children&#39;s privacy</h2>
      <p>
        Our services are not directed at individuals under 18. We do not
        knowingly collect personal data from children. If you believe we have
        collected data from a minor, contact us immediately.
      </p>

      <h2>11. Security</h2>
      <p>
        We implement reasonable security practices and procedures to protect
        your data, including HTTPS encryption, security headers, and access
        controls, consistent with Rule 8 of the IT Rules 2011.
      </p>

      <h2>12. Grievance redressal</h2>
      <p>
        If you have any concerns about our data practices, please contact our
        Grievance Officer:
      </p>
      <ul>
        <li>
          <strong>Name:</strong> Pavan Kumar Dubasi
        </li>
        <li>
          <strong>Email:</strong> <AtxEmail />
        </li>
      </ul>
      <p>
        We will acknowledge your complaint within 48 hours and resolve it within
        30 days.
      </p>

      <h2>13. Changes to this policy</h2>
      <p>
        We may update this Privacy Policy from time to time. Changes will be
        posted on this page with an updated &quot;Last updated&quot; date.
      </p>
    </>
  );
}
