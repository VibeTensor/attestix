"""The fetch helper connects to a resolved IP but must identify the real host."""

import httpx

from attestix.auth import ssrf


def test_certificate_is_checked_against_the_hostname(monkeypatch):
    seen = {}

    def handler(request):
        seen.update(request.extensions, url_host=request.url.host, host=request.headers["host"])
        return httpx.Response(200, json={"id": "did:web:example.com"})

    real_client = httpx.Client
    monkeypatch.setattr(ssrf, "validate_and_pin_url", lambda url: (None, ["93.184.216.34"]))
    monkeypatch.setattr(
        httpx, "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
    )
    error, payload = ssrf.fetch_json_pinned("https://example.com/did.json", max_bytes=1000)
    assert error is None and payload == {"id": "did:web:example.com"}
    assert seen["url_host"] == "93.184.216.34"
    assert seen["sni_hostname"] == seen["host"] == "example.com"
