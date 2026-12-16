import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import analyze_email, defang, lookalike_of, registrable  # noqa: E402
from report import build_markdown  # noqa: E402

S = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


def run(name):
    with open(os.path.join(S, name), "rb") as f:
        return analyze_email(f.read(), filename=name)


def names(r):
    return {i["indicator"] for i in r["indicators"]}


def test_credential_phish_is_critical():
    r = run("01_credential_phish.eml")
    assert r["level"] == "Critical"
    n = names(r)
    assert "SPF fail" in n and "DMARC fail" in n
    assert "Look-alike sender domain" in n and "Reply-To mismatch" in n
    assert "Link text shows one site but goes to another" in n
    assert "Link uses a raw IP address instead of a domain" in n
    assert r["first_public_ip"] == "203.0.113.45"


def test_invoice_has_risky_double_extension_attachment():
    r = run("02_invoice_attachment.eml")
    assert r["level"] == "Critical"
    assert r["attachments"][0]["double_extension"] and r["attachments"][0]["risky"]
    assert "Link uses punycode (look-alike characters)" in names(r)


def test_legit_newsletter_is_low():
    r = run("03_legit_newsletter.eml")
    assert r["level"] == "Low" and r["score"] == 0 and r["mitre"] == []


def test_compromised_partner_passes_auth_but_is_medium():
    r = run("04_compromised_partner.eml")
    assert r["auth"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert r["level"] == "Medium"


def test_helpers():
    assert defang("http://evil.example/a") == "hxxp://evil[.]example/a"
    assert registrable("mail.google.co.uk") == "google.co.uk"
    assert lookalike_of("contos0bank-secure.example", ["contosobank.example"]) == "contosobank.example"
    assert lookalike_of("www.contosobank.example", ["contosobank.example"]) is None


def test_headers_only_input_does_not_crash():
    raw = b"From: A <a@x.example>\nSubject: hi\nReceived: from a.example ([203.0.113.9]) by b.example; Mon, 14 Dec 2026 02:00:00 +0000\n\n"
    r = analyze_email(raw)
    assert r["from_addr"] == "a@x.example" and r["links"] == []


def test_report_contains_sections():
    md = build_markdown(run("01_credential_phish.eml"))
    for s in ("Executive summary", "Header analysis", "Link analysis", "MITRE ATT&CK", "Recommended actions"):
        assert s in md
    assert "http://" not in md  # all URLs must be defanged
