# Phishing Investigation Report

| Field | Value |
|---|---|
| Case ID | PH-20261216-0D9AB2 |
| Date of analysis | 2026-12-16 |
| Analyst | Your Name |
| Evidence file | 02_invoice_attachment.eml |
| Evidence SHA-256 | 0d9ab2b8da7c5a8da89b50034a326f04064ad9d990d65c13b8ac0988b0eb8a30 |

## 1. Executive summary

The email **"Invoice 1187 overdue - payment required"** from `accounts@northwind-payroll.example` was assessed as **Critical risk** (score 100/100).

**Verdict:** Phishing - multiple strong indicators, treat as malicious.

**Main findings:** DMARC fail; Brand impersonation; Look-alike sender domain.

## 2. Email details

| Field | Value |
|---|---|
| Subject | Invoice 1187 overdue - payment required |
| Date | Sun, 13 Dec 2026 21:40:25 +0000 |
| To | finance@example.org |
| From (display name) | Northwind Accounts |
| From (address) | accounts@northwind-payroll.example |
| Reply-To | billing.desk@quick-invoice-pay.example |
| Return-Path | billing@northwind-payroll.example |
| Message-ID | &lt;7d92e1@smtp-out.northwind-payroll.example&gt; |
| X-Mailer | (none) |

## 3. Header analysis

### 3.1 Email authentication

| Check | Result | Meaning |
|---|---|---|
| SPF | softfail | Probably not authorised |
| DKIM | fail | NOT authorised - likely spoofed |
| DMARC | fail | NOT authorised - likely spoofed |

### 3.2 Path the email travelled (oldest hop first)

| Hop | From | By | IP | Internal? | Time | Delay (s) |
|---|---|---|---|---|---|---|
| 1 | [192.168.1.44] | smtp-out.northwind-payroll.example | 192.168.1.44 | yes | 2026-12-13T21:40:25+00:00 |  |
| 2 | smtp-out.northwind-payroll.example | mx.example.org | 198.51.100.77 | no | 2026-12-13T21:40:31+00:00 | 6 |

First public sending IP: `198.51.100.77`

## 4. Link analysis (links were NOT opened)

| Link (defanged) | Text shown to the user | Findings |
|---|---|---|
| hxxp://xn--payrll-7ya[.]example/portal |  | Link uses punycode (look-alike characters); Unencrypted HTTP link |

## 5. Attachment analysis (attachments were NOT opened)

| File | Type | Size (bytes) | SHA-256 | Findings |
|---|---|---|---|---|
| Invoice_2026-1187.pdf.html | text/html | 67 | 8fc0c8198d37ff6c540095d7cfdccb4114db8556846f923538aa1a285e8bbab0 | risky file type; double extension |

## 6. Indicators of compromise (IOCs)

**Sender addresses:** `accounts@northwind-payroll[.]example`, `billing[.]desk@quick-invoice-pay[.]example`

**Domains:** `northwind-payroll[.]example`, `quick-invoice-pay[.]example`, `xn--payrll-7ya[.]example`

**IP addresses:** `198[.]51[.]100[.]77`

**URLs:** `hxxp://xn--payrll-7ya[.]example/portal`

**File hashes:** `Invoice_2026-1187.pdf.html: 8fc0c8198d37ff6c540095d7cfdccb4114db8556846f923538aa1a285e8bbab0`

## 7. MITRE ATT&CK mapping

| ID | Technique |
|---|---|
| T1566.002 | Phishing: Spearphishing Link |
| T1566.001 | Phishing: Spearphishing Attachment |
| T1204.002 | User Execution: Malicious File |
| T1656 | Impersonation |
| T1583.001 | Acquire Infrastructure: Domains |
| T1598.003 | Phishing for Information: Spearphishing Link |
| T1204.001 | User Execution: Malicious Link (if clicked) |

## 8. Risk assessment

| Category | Indicator | Detail | Points |
|---|---|---|---|
| Authentication | DMARC fail | Sender domain's DMARC policy check did not pass | 20 |
| Sender | Brand impersonation | Display name 'Northwind Accounts' mentions northwind but the address domain is northwind-payroll.example | 20 |
| Sender | Look-alike sender domain | northwind-payroll.example imitates northwind.example | 20 |
| Attachments | Risky attachment type | Invoice_2026-1187.pdf.html | 20 |
| Links | Link uses punycode (look-alike characters) | 1 link(s): hxxp://xn--payrll-7ya[.]example/portal | 15 |
| Attachments | Double file extension | Invoice_2026-1187.pdf.html (looks like a document, is not) | 15 |
| Sender | Reply-To mismatch | Replies go to billing.desk@quick-invoice-pay.example, not accounts@northwind-payroll.example | 12 |
| Authentication | DKIM fail | Message signature missing or invalid | 10 |
| Authentication | SPF softfail | Sending server is not authorised by the domain's SPF record | 8 |
| Content | Urgency / pressure language | immediately, overdue | 8 |
| Content | Asks for credentials / sign-in | sign in | 8 |
| Links | Unencrypted HTTP link | 1 link(s): hxxp://xn--payrll-7ya[.]example/portal | 5 |

**Total score: 100/100 -> Critical**

## 9. Recommended actions

1. Quarantine / delete the message from all mailboxes that received it.
2. Block the sender address, sender domain and sending IP at the mail gateway.
3. Block the malicious URLs / domains on the proxy and DNS filter.
4. Search proxy and DNS logs to see who clicked; reset passwords for anyone who entered credentials.
5. If an attachment was opened, isolate the endpoint and run an EDR / antivirus scan.
6. Report the email to the security team (and to the impersonated brand, if relevant).
7. Raise an incident ticket and keep the original .eml as evidence (record its SHA-256 hash).

## 10. Analyst notes

_Add your own observations here: what you checked by hand, what surprised you, what you would do next._

## 11. Lessons learned

- Check the real sender address and the Reply-To, not just the display name.
- Hover over links (or inspect them as text) and compare the real destination with the text shown.
- Passing SPF/DKIM/DMARC does not prove an email is safe: a compromised account passes all three.
- Report suspicious emails instead of deleting them, so others can be protected.
