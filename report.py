"""Builds the Markdown phishing incident report (the portfolio deliverable)."""
from datetime import datetime


def _esc(s):
    return str(s).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def _table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


MEANING = {
    "pass": "Sender is authorised",
    "fail": "NOT authorised - likely spoofed",
    "softfail": "Probably not authorised",
    "none": "No record / no signature",
    "unknown": "Not present in the headers",
}


def build_markdown(r, analyst_notes="", analyst="Your Name"):
    now = datetime.now()
    case_id = f"PH-{now:%Y%m%d}-{r['sha256'][:6].upper()}"
    top = sorted(r["indicators"], key=lambda i: -i["points"])[:3]
    top_txt = "; ".join(i["indicator"] for i in top) or "none"
    L = []
    L.append(f"# Phishing Investigation Report\n")
    L.append(_table(["Field", "Value"], [
        ["Case ID", case_id], ["Date of analysis", f"{now:%Y-%m-%d}"], ["Analyst", analyst],
        ["Evidence file", r["file"]], ["Evidence SHA-256", r["sha256"]]]))

    L.append("\n## 1. Executive summary\n")
    L.append(f"The email **\"{r['subject']}\"** from `{r['from_addr']}` was assessed as **{r['level']} risk** "
             f"(score {r['score']}/100).\n\n**Verdict:** {r['verdict']}.\n\n**Main findings:** {top_txt}.")

    L.append("\n## 2. Email details\n")
    L.append(_table(["Field", "Value"], [
        ["Subject", r["subject"]], ["Date", r["date"]], ["To", r["to"]],
        ["From (display name)", r["from_name"]], ["From (address)", r["from_addr"]],
        ["Reply-To", r["reply_to"] or "(none)"], ["Return-Path", r["return_path"] or "(none)"],
        ["Message-ID", r["message_id"]], ["X-Mailer", r["x_mailer"] or "(none)"]]))

    L.append("\n## 3. Header analysis\n\n### 3.1 Email authentication\n")
    L.append(_table(["Check", "Result", "Meaning"],
                    [[p.upper(), r["auth"][p], MEANING.get(r["auth"][p], "")] for p in ("spf", "dkim", "dmarc")]))
    L.append("\n### 3.2 Path the email travelled (oldest hop first)\n")
    if r["hops"]:
        L.append(_table(["Hop", "From", "By", "IP", "Internal?", "Time", "Delay (s)"],
                        [[h["hop"], h["from"], h["by"], h["ip"] or "", "yes" if h["internal"] else ("no" if h["ip"] else ""),
                          h["time"], "" if h["delay_s"] is None else h["delay_s"]] for h in r["hops"]]))
        L.append(f"\nFirst public sending IP: `{r['first_public_ip'] or 'not found'}`")
    else:
        L.append("No Received headers found.")

    L.append("\n## 4. Link analysis (links were NOT opened)\n")
    if r["links"]:
        L.append(_table(["Link (defanged)", "Text shown to the user", "Findings"],
                        [[l["defanged"], l["display_text"], "; ".join(l["reasons"]) or "no issues found"] for l in r["links"]]))
    else:
        L.append("No links found.")

    L.append("\n## 5. Attachment analysis (attachments were NOT opened)\n")
    if r["attachments"]:
        L.append(_table(["File", "Type", "Size (bytes)", "SHA-256", "Findings"],
                        [[a["filename"], a["content_type"], a["size"], a["sha256"],
                          "; ".join(x for x, f in (("risky file type", a["risky"]), ("double extension", a["double_extension"])) if f) or "none"]
                         for a in r["attachments"]]))
    else:
        L.append("No attachments.")

    L.append("\n## 6. Indicators of compromise (IOCs)\n")
    io = r["iocs"]
    for title, key in (("Sender addresses", "emails"), ("Domains", "domains"), ("IP addresses", "ips"),
                       ("URLs", "urls"), ("File hashes", "hashes")):
        L.append(f"**{title}:** " + (", ".join(f"`{x}`" for x in io[key]) if io[key] else "none"))
        L.append("")

    L.append("## 7. MITRE ATT&CK mapping\n")
    L.append(_table(["ID", "Technique"], r["mitre"]) if r["mitre"] else "Not applicable (low risk).")

    L.append("\n## 8. Risk assessment\n")
    L.append(_table(["Category", "Indicator", "Detail", "Points"],
                    [[i["category"], i["indicator"], i["detail"], i["points"]] for i in sorted(r["indicators"], key=lambda x: -x["points"])])
             if r["indicators"] else "No risk indicators found.")
    L.append(f"\n**Total score: {r['score']}/100 -> {r['level']}**")

    L.append("\n## 9. Recommended actions\n")
    L += [f"{n}. {a}" for n, a in enumerate(r["actions"], 1)]

    L.append("\n## 10. Analyst notes\n")
    L.append(analyst_notes.strip() or "_Add your own observations here: what you checked by hand, what surprised you, what you would do next._")

    L.append("\n## 11. Lessons learned\n")
    L.append("- Check the real sender address and the Reply-To, not just the display name.\n"
             "- Hover over links (or inspect them as text) and compare the real destination with the text shown.\n"
             "- Passing SPF/DKIM/DMARC does not prove an email is safe: a compromised account passes all three.\n"
             "- Report suspicious emails instead of deleting them, so others can be protected.")
    return "\n".join(L) + "\n"
