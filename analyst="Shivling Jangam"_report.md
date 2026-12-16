# Phishing Investigation Report

| Field | Value |
|---|---|
| Case ID | PH-20261216-8890BF |
| Date of analysis | 2026-12-16 |
| Analyst | Your Name |
| Evidence file | 01_credential_phish.eml |
| Evidence SHA-256 | 8890bf36785fad08cc11727be51e1ee7b39656d658b1b642d131da5c20ffca3c |

## 1. Executive summary

The email **"URGENT: Unusual sign-in detected - verify your account within 24 hours"** from `alerts@contos0bank-secure.example` was assessed as **Critical risk** (score 100/100).

**Verdict:** Phishing - multiple strong indicators, treat as malicious.

**Main findings:** DMARC fail; Brand impersonation; Look-alike sender domain.

## 2. Email details

| Field | Value |
|---|---|
| Subject | URGENT: Unusual sign-in detected - verify your account within 24 hours |
| Date | Mon, 14 Dec 2026 02:14:09 +0000 |
| To | customer@example.org |
| From (display name) | Contoso Bank Security |
| From (address) | alerts@contos0bank-secure.example |
| Reply-To | helpdesk.recovery@mailbox-support.example |
| Return-Path | bounce@mailer-7731.bulkrelay.example |
| Message-ID | &lt;a81f3c@mailer-7731.bulkrelay.example&gt; |
| X-Mailer | PHPMailer 5.2.14 |

## 3. Header analysis

### 3.1 Email authentication

| Check | Result | Meaning |
|---|---|---|
| SPF | fail | NOT authorised - likely spoofed |
| DKIM | none | No record / no signature |
| DMARC | fail | NOT authorised - likely spoofed |

### 3.2 Path the email travelled (oldest hop first)

| Hop | From | By | IP | Internal? | Time | Delay (s) |
|---|---|---|---|---|---|---|
| 1 | localhost | mailer-7731.bulkrelay.example | 10.5.5.12 | yes | 2026-12-14T02:14:09+00:00 |  |
| 2 | mailer-7731.bulkrelay.example | mx.example.org | 203.0.113.45 | no | 2026-12-14T02:14:12+00:00 | 3 |

First public sending IP: `203.0.113.45`

## 4. Link analysis (links were NOT opened)

| Link (defanged) | Text shown to the user | Findings |
|---|---|---|
| hxxp://contos0bank-secure[.]example/verify/login[.]php?id=8841 | https://www.contosobank.example/secure/login | Unencrypted HTTP link; Link domain imitates a trusted brand; Link text shows one site but goes to another |
| hxxp://198[.]51[.]100[.]23/contoso/update | Update your password | Link uses a raw IP address instead of a domain; Unencrypted HTTP link |

## 5. Attachment analysis (attachments were NOT opened)

No attachments.

## 6. Indicators of compromise (IOCs)

**Sender addresses:** `alerts@contos0bank-secure[.]example`, `helpdesk[.]recovery@mailbox-support[.]example`

**Domains:** `contos0bank-secure[.]example`, `mailbox-support[.]example`, `mailer-7731[.]bulkrelay[.]example`

**IP addresses:** `198[.]51[.]100[.]23`, `203[.]0[.]113[.]45`

**URLs:** `hxxp://contos0bank-secure[.]example/verify/login[.]php?id=8841`, `hxxp://198[.]51[.]100[.]23/contoso/update`

**File hashes:** none

## 7. MITRE ATT&CK mapping

| ID | Technique |
|---|---|
| T1566.002 | Phishing: Spearphishing Link |
| T1656 | Impersonation |
| T1583.001 | Acquire Infrastructure: Domains |
| T1598.003 | Phishing for Information: Spearphishing Link |
| T1204.001 | User Execution: Malicious Link (if clicked) |

## 8. Risk assessment

| Category | Indicator | Detail | Points |
|---|---|---|---|
| Authentication | DMARC fail | Sender domain's DMARC policy check did not pass | 20 |
| Sender | Brand impersonation | Display name 'Contoso Bank Security' mentions contosobank but the address domain is contos0bank-secure.example | 20 |
| Sender | Look-alike sender domain | contos0bank-secure.example imitates contosobank.example | 20 |
| Authentication | SPF fail | Sending server is not authorised by the domain's SPF record | 15 |
| Links | Link uses a raw IP address instead of a domain | 1 link(s): hxxp://198[.]51[.]100[.]23/contoso/update | 15 |
| Links | Link domain imitates a trusted brand | 1 link(s): hxxp://contos0bank-secure[.]example/verify/login[.]php?id=8841 | 15 |
| Links | Link text shows one site but goes to another | 1 link(s): hxxp://contos0bank-secure[.]example/verify/login[.]php?id=8841 | 15 |
| Sender | Reply-To mismatch | Replies go to helpdesk.recovery@mailbox-support.example, not alerts@contos0bank-secure.example | 12 |
| Content | Urgency / pressure language | urgent, immediately, within 24 hours, suspended, permanently | 8 |
| Content | Asks for credentials / sign-in | verify your, sign-in, login, password | 8 |
| Authentication | DKIM none | Message signature missing or invalid | 6 |
| Sender | Return-Path mismatch | Bounce address domain mailer-7731.bulkrelay.example differs from From domain | 5 |
| Sender | Message-ID mismatch | Message-ID created by mailer-7731.bulkrelay.example, not contos0bank-secure.example | 5 |
| Links | Unencrypted HTTP link | 2 link(s): hxxp://contos0bank-secure[.]example/verify/login[.]php?id=8841, hxxp://198[.]51[.]100[.]23/contoso/update | 5 |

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
