// Error monitoring only: no replay, no visit counts, no click trail, no PII, no cookies.
import type { ErrorEvent } from "@sentry/browser";

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

const stripQuery = (url?: string) => (url ? url.split(/[?#]/)[0] : url);
const scrubText = (value?: string) => (value ? value.replace(EMAIL, "[email]") : value);

export function scrubEvent(event: ErrorEvent): ErrorEvent {
  delete event.user;
  if (event.request) {
    delete event.request.cookies;
    delete event.request.headers;
    delete event.request.query_string;
    delete event.request.data;
    event.request.url = stripQuery(event.request.url);
  }
  event.message = scrubText(event.message);
  for (const ex of event.exception?.values ?? []) ex.value = scrubText(ex.value);
  event.breadcrumbs = (event.breadcrumbs ?? []).map((b) => ({
    ...b,
    message: scrubText(b.message),
    data: b.data?.url ? { ...b.data, url: stripQuery(String(b.data.url)) } : b.data,
  }));
  return event;
}
