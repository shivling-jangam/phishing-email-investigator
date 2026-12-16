# Phishing Investigation Report

| Field | Value |
|---|---|
| Case ID | PH-20261216-7BC7D3 |
| Date of analysis | 2026-12-16 |
| Analyst | Your Name |
| Evidence file | 04_compromised_partner.eml |
| Evidence SHA-256 | 7bc7d3a27d1931338a0ac35c17f6598c248c314dde4fedbc5469867001ab9a34 |

## 1. Executive summary

The email **"Shared: Q4 budget review"** from `priya.nair@partnerfirm.example` was assessed as **Medium risk** (score 27/100).

**Verdict:** Suspicious - verify with the sender through a known channel before acting.

**Main findings:** Link text shows one site but goes to another; Asks for credentials / sign-in; Urgency / pressure language.

## 2. Email details

| Field | Value |
|---|---|
| Subject | Shared: Q4 budget review |
| Date | Tue, 15 Dec 2026 09:30:00 +0000 |
| To | analyst@example.org |
| From (display name) | Priya Nair |
| From (address) | priya.nair@partnerfirm.example |
| Reply-To | (none) |
| Return-Path | priya.nair@partnerfirm.example |
| Message-ID | &lt;q4share-889@mail.partnerfirm.example&gt; |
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
| 1 | mail.partnerfirm.example | mx.example.org | 192.0.2.88 | no | 2026-12-15T09:30:12+00:00 |  |

First public sending IP: `192.0.2.88`

## 4. Link analysis (links were NOT opened)

| Link (defanged) | Text shown to the user | Findings |
|---|---|---|
| hxxps://docs-share-review[.]example/view?file=Q4 | https://partnerfirm.example/docs/Q4.pdf | Link text shows one site but goes to another |

## 5. Attachment analysis (attachments were NOT opened)

No attachments.

## 6. Indicators of compromise (IOCs)

**Sender addresses:** `priya[.]nair@partnerfirm[.]example`

**Domains:** `docs-share-review[.]example`, `partnerfirm[.]example`

**IP addresses:** `192[.]0[.]2[.]88`

**URLs:** `hxxps://docs-share-review[.]example/view?file=Q4`

**File hashes:** none

## 7. MITRE ATT&CK mapping

| ID | Technique |
|---|---|
| T1566.002 | Phishing: Spearphishing Link |
| T1598.003 | Phishing for Information: Spearphishing Link |
| T1204.001 | User Execution: Malicious Link (if clicked) |

## 8. Risk assessment

| Category | Indicator | Detail | Points |
|---|---|---|---|
| Links | Link text shows one site but goes to another | 1 link(s): hxxps://docs-share-review[.]example/view?file=Q4 | 15 |
| Content | Asks for credentials / sign-in | sign in | 8 |
| Content | Urgency / pressure language | action required | 4 |

**Total score: 27/100 -> Medium**

## 9. Recommended actions

1. Tell the recipient not to click links or open attachments yet.
2. Confirm with the sender using a phone number or chat you already trust (not details from the email).
3. Search the mail system for the same subject or sender to see who else received it.
4. Re-classify as phishing or legitimate after verification.

## 10. Analyst notes

_Add your own observations here: what you checked by hand, what surprised you, what you would do next._

## 11. Lessons learned

- Check the real sender address and the Reply-To, not just the display name.
- Hover over links (or inspect them as text) and compare the real destination with the text shown.
- Passing SPF/DKIM/DMARC does not prove an email is safe: a compromised account passes all three.
- Report suspicious emails instead of deleting them, so others can be protected.
