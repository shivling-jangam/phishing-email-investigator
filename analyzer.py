"""Phishing email analyzer - STATIC analysis only.
It never opens links, downloads files or runs attachments. It only reads the email text."""
import argparse
import hashlib
import ipaddress
import os
import re
from difflib import SequenceMatcher
from email import message_from_bytes, policy
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlparse

DEFAULT_TRUSTED = ["contosobank.example", "northwind.example"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
BAD_TLDS = {"top", "xyz", "click", "live", "icu", "tk", "ml", "ga", "cf", "gq"}
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".iso", ".img", ".lnk", ".html",
             ".htm", ".hta", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".one", ".svg"}
FILE_EXT_NAMES = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "txt", "csv",
                  "zip", "html", "htm", "exe"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.[a-z0-9]{2,5}$", re.I)
URGENCY = ["urgent", "immediately", "within 24 hours", "suspended", "final notice", "action required",
           "act now", "permanently", "overdue", "expire", "last warning"]
CREDS = ["verify your", "sign in", "sign-in", "log in", "login", "password", "confirm your identity",
         "validate your"]
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)

LINK_RULES = {
    "ip_host": ("Link uses a raw IP address instead of a domain", 15),
    "punycode": ("Link uses punycode (look-alike characters)", 15),
    "shortener": ("URL shortener hides the real destination", 8),
    "lookalike": ("Link domain imitates a trusted brand", 15),
    "display_mismatch": ("Link text shows one site but goes to another", 15),
    "at_sign": ("'@' trick used inside the URL", 10),
    "http": ("Unencrypted HTTP link", 5),
    "bad_tld": ("Link uses a high-abuse TLD", 5),
}


# ------------------------------------------------------------------ small helpers
def defang(text):
    """Make a URL / domain / IP safe to share: hxxp://evil[.]com"""
    return str(text).replace("http", "hxxp", 1).replace(".", "[.]") if text else ""


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_internal_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAL_NETS)


def registrable(host):
    """Rough 'main domain' (example.com from mail.example.com). Good enough for this project."""
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _variants(label):
    """Undo common look-alike tricks: 0->o, 1->l/i, 3->e, rn->m."""
    base = label.lower()
    outs = set()
    for one in ("l", "i"):
        t = base.translate(str.maketrans({"0": "o", "1": one, "3": "e", "4": "a", "5": "s"}))
        outs.add(t)
        outs.add(t.replace("rn", "m"))
    return outs


def lookalike_of(domain, trusted):
    """Return the trusted domain this domain imitates, else None."""
    domain = (domain or "").lower().strip(".")
    if not domain or is_ip(domain):
        return None
    for t in trusted:
        if domain == t or domain.endswith("." + t):
            return None  # genuinely the trusted domain
    label = registrable(domain).split(".")[0]
    for t in trusted:
        tlabel = t.split(".")[0]
        if any(tlabel in v for v in _variants(label)):
            return t
        if label != tlabel and SequenceMatcher(None, label, tlabel).ratio() >= 0.85:
            return t
    return None


def _display_host(text):
    """If a link's visible text looks like a URL/domain, return that domain."""
    t = (text or "").strip()
    if not t or " " in t:
        return None
    if re.match(r"https?://", t, re.I):
        try:
            return urlparse(t).hostname
        except ValueError:
            return None
    if t.lower().startswith("www."):
        return t.split("/")[0].lower()
    m = re.match(r"^([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/\S*)?$", t, re.I)
    if m and m.group(1).split(".")[-1].lower() not in FILE_EXT_NAMES:
        return m.group(1).lower()
    return None


class _AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


# ------------------------------------------------------------------ parts of the analysis
def collect_parts(msg):
    texts, htmls, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname, ctype = part.get_filename(), part.get_content_type()
        if fname or part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            ext = os.path.splitext((fname or "").lower())[1]
            atts.append({
                "filename": fname or "(unnamed)", "content_type": ctype, "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "risky": ext in RISKY_EXT, "double_extension": bool(DOUBLE_EXT.search(fname or "")),
            })
        elif ctype in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except Exception:
                body = (part.get_payload(decode=True) or b"").decode("utf-8", "ignore")
            (texts if ctype == "text/plain" else htmls).append(body)
    return texts, htmls, atts


def analyze_link(url, display, trusted):
    flags = []
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        p, host = None, ""
    if p:
        if is_ip(host):
            flags.append("ip_host")
        if "xn--" in host:
            flags.append("punycode")
        if host in SHORTENERS or registrable(host) in SHORTENERS:
            flags.append("shortener")
        if "@" in p.netloc:
            flags.append("at_sign")
        if p.scheme == "http":
            flags.append("http")
        if host.rsplit(".", 1)[-1] in BAD_TLDS:
            flags.append("bad_tld")
        if host and not is_ip(host) and lookalike_of(host, trusted):
            flags.append("lookalike")
        dh = _display_host(display)
        if dh and host and not is_ip(dh) and registrable(dh) != registrable(host):
            flags.append("display_mismatch")
    return {"url": url, "defanged": defang(url), "display_text": display, "host": host,
            "flags": flags, "reasons": [LINK_RULES[f][0] for f in flags]}


def extract_links(texts, htmls, trusted):
    found = {}
    for h in htmls:
        parser = _AnchorParser()
        try:
            parser.feed(h)
        except Exception:
            pass
        for href, text in parser.links:
            if href.lower().startswith(("http://", "https://")):
                found.setdefault(href, text)
    for body in texts:
        for u in URL_RE.findall(body):
            found.setdefault(u.rstrip(".,;:!?"), "")
    return [analyze_link(u, d, trusted) for u, d in found.items()]


def parse_received(msg):
    hops = []
    for raw in msg.get_all("Received", []):
        text = " ".join(str(raw).split())
        head = text.split(";")[0]
        frm = re.search(r"\bfrom\s+(\S+)", head, re.I)
        by = re.search(r"\bby\s+(\S+)", head, re.I)
        ip = None
        for cand in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", head):
            if is_ip(cand):
                ip = cand
                break
        when = None
        if ";" in text:
            try:
                when = parsedate_to_datetime(text.rsplit(";", 1)[1].strip())
            except Exception:
                when = None
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1) if by else "", "ip": ip,
                     "internal": is_internal_ip(ip) if ip else None, "_dt": when})
    hops.reverse()  # oldest first = the path the email travelled
    prev = None
    for i, h in enumerate(hops, 1):
        h["hop"] = i
        dt = h.pop("_dt")
        h["time"] = dt.isoformat() if dt else ""
        h["delay_s"] = int((dt - prev).total_seconds()) if dt and prev else None
        prev = dt or prev
    return hops


def parse_auth(msg):
    text = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    out = {}
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(r"\b%s=(\w+)" % proto, text, re.I)
        out[proto] = m.group(1).lower() if m else None
    if not out["spf"]:
        m = re.match(r"\s*(\w+)", " ".join(str(v) for v in msg.get_all("Received-SPF", [])))
        out["spf"] = m.group(1).lower() if m else "unknown"
    out["dkim"] = out["dkim"] or "unknown"
    out["dmarc"] = out["dmarc"] or "unknown"
    return out


def risk_level(score):
    return "Low" if score < 25 else "Medium" if score < 50 else "High" if score < 75 else "Critical"


VERDICTS = {
    "Low": "Likely legitimate - no strong phishing indicators found",
    "Medium": "Suspicious - verify with the sender through a known channel before acting",
    "High": "Likely phishing - do not click, reply or open attachments",
    "Critical": "Phishing - multiple strong indicators, treat as malicious",
}

ACTIONS = {
    "Low": ["No containment needed.", "If the recipient is still unsure, ask them to report it to the security team."],
    "Medium": ["Tell the recipient not to click links or open attachments yet.",
               "Confirm with the sender using a phone number or chat you already trust (not details from the email).",
               "Search the mail system for the same subject or sender to see who else received it.",
               "Re-classify as phishing or legitimate after verification."],
    "High": ["Quarantine / delete the message from all mailboxes that received it.",
             "Block the sender address, sender domain and sending IP at the mail gateway.",
             "Block the malicious URLs / domains on the proxy and DNS filter.",
             "Search proxy and DNS logs to see who clicked; reset passwords for anyone who entered credentials.",
             "If an attachment was opened, isolate the endpoint and run an EDR / antivirus scan.",
             "Report the email to the security team (and to the impersonated brand, if relevant)."],
}
ACTIONS["Critical"] = ACTIONS["High"] + ["Raise an incident ticket and keep the original .eml as evidence (record its SHA-256 hash)."]


# ------------------------------------------------------------------ main entry point
def analyze_email(raw, trusted=None, filename="email.eml"):
    trusted = [t.lower() for t in (trusted or DEFAULT_TRUSTED)]
    msg = message_from_bytes(raw, policy=policy.default)

    def h(name):
        v = msg.get(name)
        return " ".join(str(v).split()) if v is not None else ""

    from_pairs = getaddresses([h("From")]) or [("", "")]
    from_name, from_addr = from_pairs[0][0], from_pairs[0][1].lower()
    from_domain = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
    reply_to = (getaddresses([h("Reply-To")]) or [("", "")])[0][1].lower()
    return_path = h("Return-Path").strip("<> ").lower()
    mid = re.search(r"@([^>\s]+)", h("Message-ID"))
    mid_domain = mid.group(1).lower() if mid else ""
    dom = lambda a: a.rsplit("@", 1)[-1] if "@" in a else ""

    texts, htmls, atts = collect_parts(msg)
    links = extract_links(texts, htmls, trusted)
    hops = parse_received(msg)
    auth = parse_auth(msg)
    first_public = next((x["ip"] for x in hops if x["ip"] and not x["internal"]), None)

    ind = []

    def add(cat, name, detail, pts):
        ind.append({"category": cat, "indicator": name, "detail": detail, "points": pts})

    # --- authentication
    spf_pts = {"fail": 15, "softfail": 8, "none": 5, "permerror": 5, "temperror": 3}.get(auth["spf"], 0)
    if spf_pts:
        add("Authentication", "SPF " + auth["spf"], "Sending server is not authorised by the domain's SPF record", spf_pts)
    dkim_pts = {"fail": 10, "none": 6}.get(auth["dkim"], 0)
    if dkim_pts:
        add("Authentication", "DKIM " + auth["dkim"], "Message signature missing or invalid", dkim_pts)
    dmarc_pts = {"fail": 20, "none": 5}.get(auth["dmarc"], 0)
    if dmarc_pts:
        add("Authentication", "DMARC " + auth["dmarc"], "Sender domain's DMARC policy check did not pass", dmarc_pts)

    # --- sender identity
    owned = lambda d: any(d == t or d.endswith("." + t) for t in trusted)
    if from_domain:
        sq = re.sub(r"[^a-z0-9]", "", from_name.lower())
        for t in trusted:
            if t.split(".")[0] in sq and not owned(from_domain):
                add("Sender", "Brand impersonation",
                    f"Display name '{from_name}' mentions {t.split('.')[0]} but the address domain is {from_domain}", 20)
                break
        look = lookalike_of(from_domain, trusted)
        if look:
            add("Sender", "Look-alike sender domain", f"{from_domain} imitates {look}", 20)
    if reply_to and from_domain and registrable(dom(reply_to)) != registrable(from_domain):
        add("Sender", "Reply-To mismatch", f"Replies go to {reply_to}, not {from_addr}", 12)
    if return_path and from_domain and registrable(dom(return_path)) != registrable(from_domain):
        add("Sender", "Return-Path mismatch", f"Bounce address domain {dom(return_path)} differs from From domain", 5)
    if mid_domain and from_domain and registrable(mid_domain) != registrable(from_domain):
        add("Sender", "Message-ID mismatch", f"Message-ID created by {mid_domain}, not {from_domain}", 5)

    # --- links
    for code, (name, pts) in LINK_RULES.items():
        hit = [l for l in links if code in l["flags"]]
        if hit:
            shown = ", ".join(l["defanged"] for l in hit[:3])
            add("Links", name, f"{len(hit)} link(s): {shown}", pts)

    # --- attachments
    risky = [a for a in atts if a["risky"]]
    if risky:
        add("Attachments", "Risky attachment type", ", ".join(a["filename"] for a in risky), 20)
    dbl = [a for a in atts if a["double_extension"]]
    if dbl:
        add("Attachments", "Double file extension", ", ".join(a["filename"] for a in dbl) + " (looks like a document, is not)", 15)

    # --- language
    plain_html = [re.sub(r"<[^>]+>", " ", x) for x in htmls]
    body_all = (h("Subject") + " " + " ".join(texts + plain_html)).lower()
    urg = [k for k in URGENCY if k in body_all]
    if urg:
        add("Content", "Urgency / pressure language", ", ".join(urg), 8 if len(urg) >= 2 else 4)
    cred = [k for k in CREDS if k in body_all]
    if cred:
        add("Content", "Asks for credentials / sign-in", ", ".join(cred), 8)

    score = min(100, sum(i["points"] for i in ind))
    level = risk_level(score)

    # --- MITRE ATT&CK mapping (only when the email is not Low risk)
    mitre = []
    if level != "Low":
        if links:
            mitre.append(["T1566.002", "Phishing: Spearphishing Link"])
        if atts:
            mitre += [["T1566.001", "Phishing: Spearphishing Attachment"], ["T1204.002", "User Execution: Malicious File"]]
        if any(i["indicator"] in ("Brand impersonation", "Look-alike sender domain") for i in ind):
            mitre += [["T1656", "Impersonation"], ["T1583.001", "Acquire Infrastructure: Domains"]]
        if cred and links:
            mitre.append(["T1598.003", "Phishing for Information: Spearphishing Link"])
        if links:
            mitre.append(["T1204.001", "User Execution: Malicious Link (if clicked)"])

    # --- IOCs
    domains = {d for d in [from_domain, dom(reply_to), dom(return_path)] if d}
    domains |= {l["host"] for l in links if l["host"] and not is_ip(l["host"])}
    ips = {first_public} if first_public else set()
    ips |= {l["host"] for l in links if is_ip(l["host"])}
    iocs = {
        "domains": sorted(defang(d) for d in domains if not owned(d)),
        "ips": sorted(defang(i) for i in ips),
        "urls": [l["defanged"] for l in links],
        "emails": sorted({defang(a).replace("[.]", "[.]") for a in (from_addr, reply_to) if a}),
        "hashes": [f"{a['filename']}: {a['sha256']}" for a in atts],
    }

    return {
        "file": filename, "sha256": hashlib.sha256(raw).hexdigest(),
        "subject": h("Subject"), "date": h("Date"), "to": h("To"),
        "from_name": from_name, "from_addr": from_addr, "from_domain": from_domain,
        "reply_to": reply_to, "return_path": return_path, "message_id": h("Message-ID"),
        "x_mailer": h("X-Mailer"), "auth": auth, "hops": hops, "first_public_ip": first_public,
        "headers": [[k, " ".join(str(v).split())] for k, v in msg.items()],
        "links": links, "attachments": atts, "indicators": ind, "score": score, "level": level,
        "verdict": VERDICTS[level], "mitre": mitre, "actions": ACTIONS[level], "iocs": iocs,
    }


def main():
    from report import build_markdown
    ap = argparse.ArgumentParser(description="Static phishing email analyzer")
    ap.add_argument("emlfile")
    ap.add_argument("--report", metavar="DIR", help="folder to save the Markdown incident report")
    ap.add_argument("--trusted", default="", help="comma-separated trusted domains")
    a = ap.parse_args()
    trusted = [t.strip().lower() for t in a.trusted.split(",") if t.strip()] or None
    with open(a.emlfile, "rb") as f:
        r = analyze_email(f.read(), trusted, os.path.basename(a.emlfile))
    print(f"File    : {r['file']}\nSubject : {r['subject']}\nFrom    : {r['from_name']} <{r['from_addr']}>")
    print(f"SPF/DKIM/DMARC: {r['auth']['spf']} / {r['auth']['dkim']} / {r['auth']['dmarc']}")
    print(f"RISK    : {r['level']} ({r['score']}/100) - {r['verdict']}\n\nIndicators:")
    for i in sorted(r["indicators"], key=lambda x: -x["points"]):
        print(f"  +{i['points']:>2}  [{i['category']}] {i['indicator']}")
    if a.report:
        os.makedirs(a.report, exist_ok=True)
        out = os.path.join(a.report, os.path.splitext(r["file"])[0] + "_report.md")
        with open(out, "w") as f:
            f.write(build_markdown(r))
        print(f"\nReport saved to {out}")


if __name__ == "__main__":
    main()
