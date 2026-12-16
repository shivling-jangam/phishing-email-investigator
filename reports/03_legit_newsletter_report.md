# Phishing Investigation Report

| Field | Value |
|---|---|
| Case ID | PH-20261216-80BD19 |
| Date of analysis | 2026-12-16 |
| Analyst | Your Name |
| Evidence file | 03_legit_newsletter.eml |
| Evidence SHA-256 | 80bd19b912bf90e24d93edfe0784cb45eebd7759dd96b9c5a7dbd1db504f2829 |

## 1. Executive summary

The email **"Your December statement is ready"** from `news@contosobank.example` was assessed as **Low risk** (score 0/100).

**Verdict:** Likely legitimate - no strong phishing indicators found.

**Main findings:** none.

## 2. Email details

| Field | Value |
|---|---|
| Subject | Your December statement is ready |
| Date | Mon, 14 Dec 2026 08:00:01 +0000 |
| To | customer@example.org |
| From (display name) | Contoso Bank Newsletter |
| From (address) | news@contosobank.example |
| Reply-To | (none) |
| Return-Path | news@contosobank.example |
| Message-ID | &lt;n-1214@mail.contosobank.example&gt; |
| X-Mailer | (none) |

## 3. Header analysis

### 3.1 Email authentication

| Check | Result | Meaning |
|---|---|---|
| SPF | pass | Sender is authorised |
| DKIM | pass | Sender is authorised |
| DMARC | pass | Sender is authorised |

### 3.2 Path the email travelled (oldest hop first)

| Hop | From | By | IP | Internal? | Time | Delay (s) |
|---|---|---|---|---|---|---|
| 1 | app01.contosobank.example | mail.contosobank.example | 10.20.0.5 | yes | 2026-12-14T08:00:01+00:00 |  |
| 2 | mail.contosobank.example | mx.example.org | 192.0.2.25 | no | 2026-12-14T08:00:04+00:00 | 3 |

First public sending IP: `192.0.2.25`

## 4. Link analysis (links were NOT opened)

| Link (defanged) | Text shown to the user | Findings |
|---|---|---|
| hxxps://www[.]contosobank[.]example/statements | View statement | no issues found |

## 5. Attachment analysis (attachments were NOT opened)

No attachments.

## 6. Indicators of compromise (IOCs)

**Sender addresses:** `news@contosobank[.]example`

**Domains:** none

**IP addresses:** `192[.]0[.]2[.]25`

**URLs:** `hxxps://www[.]contosobank[.]example/statements`

**File hashes:** none

## 7. MITRE ATT&CK mapping

Not applicable (low risk).

## 8. Risk assessment

No risk indicators found.

**Total score: 0/100 -> Low**

## 9. Recommended actions

1. No containment needed.
2. If the recipient is still unsure, ask them to report it to the security team.

## 10. Analyst notes

_Add your own observations here: what you checked by hand, what surprised you, what you would do next._

## 11. Lessons learned

- Check the real sender address and the Reply-To, not just the display name.
- Hover over links (or inspect them as text) and compare the real destination with the text shown.
- Passing SPF/DKIM/DMARC does not prove an email is safe: a compromised account passes all three.
- Report suspicious emails instead of deleting them, so others can be protected.
