import { Metadata } from "next";
import Link from "next/link";
import { AtxEmail } from "@/components/atx/atx-email";

export const metadata: Metadata = {
  title: "Cookie Policy",
  description: "Cookie Policy for Attestix by VibeTensor Private Limited.",
};

export default function CookiePolicy() {
  return (
    <>
      <h1>Cookie policy</h1>
      <p className="!mt-4 text-[14px] text-atx-ink-dim">
        Last updated: December 25, 2026
      </p>

      <h2>1. What are cookies</h2>
      <p>
        Cookies are small text files stored on your device when you visit a
        website. They help the website remember your preferences and improve
        your experience.
      </p>

      <h2>2. Cookies we use</h2>
      <p>
        Attestix uses strictly necessary cookies only:
      </p>
      <table>
        <thead>
          <tr>
            <th>Cookie name</th>
            <th>Purpose</th>
            <th>Type</th>
            <th>Duration</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>theme</code>
            </td>
            <td>Stores your light/dark mode preference</td>
            <td>Strictly necessary</td>
            <td>1 year</td>
          </tr>
          <tr>
            <td>
              <code>analytics-opt-out</code> (local storage)
            </td>
            <td>Remembers your choice on the analytics switch, if you use it</td>
            <td>Strictly necessary</td>
            <td>Until you clear it</td>
          </tr>
        </tbody>
      </table>

      <h2>3. Cookies we do NOT use</h2>
      <ul>
        <li>
          <strong>Analytics cookies:</strong> Amplitude, Cloudflare Web
          Analytics and Sentry error reports set no cookies here
        </li>
        <li>
          <strong>Marketing/advertising cookies:</strong> We do not serve ads or
          track users for advertising purposes
        </li>
        <li>
          <strong>Third-party tracking cookies:</strong> We do not embed social
          media widgets or third-party scripts that set cookies
        </li>
      </ul>

      <h2>4. Cloudflare</h2>
      <p>
        Our website is served through Cloudflare, which may set a{" "}
        <code>__cf_bm</code> cookie for bot protection. This is a strictly
        necessary security cookie that expires within 30 minutes.
      </p>

      <h2>5. Managing cookies</h2>
      <p>
        You can control cookies through your browser settings. Most browsers
        allow you to:
      </p>
      <ul>
        <li>View what cookies are stored</li>
        <li>Delete individual or all cookies</li>
        <li>Block cookies from specific sites or all sites</li>
        <li>Block third-party cookies</li>
      </ul>
      <p>
        Note that disabling cookies may affect the functionality of the theme
        toggle on our website.
      </p>

      <h2>6. Turning analytics off</h2>
      <p>
        Our analytics works without cookies. You can switch it off in the{" "}
        <Link href="/legal/privacy#analytics">Privacy Policy</Link>.
      </p>

      <h2>7. Changes to this policy</h2>
      <p>
        If we introduce any new cookies, we will update this page first.
      </p>

      <h2>8. Contact</h2>
      <p>
        For questions about our cookie practices, contact us at
        <AtxEmail />.
      </p>
    </>
  );
}
