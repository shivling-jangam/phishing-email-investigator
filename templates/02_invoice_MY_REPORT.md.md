# Phishing Investigation Report (blank template)

| Field | Value |
|---|---|
| Case ID | PH-YYYYMMDD-001 |
| Date of analysis | 16-12-2026|
| Analyst | Shivling Jangam|
| Evidence file | |
| Evidence SHA-256 | (run `shasum -a 256 file.eml` on a Mac) |

## 1. Executive summary
Who sent it, what it wants, how risky it is, and your verdict in 3-4 sentences.

## 2. Email details
Subject, date, From (name + address), Reply-To, Return-Path, Message-ID.

## 3. Header analysis
- SPF / DKIM / DMARC results and what they mean
- Path the email travelled (Received headers, oldest first) and the first public IP
- Anything that does not match (From vs Reply-To vs Return-Path)

## 4. Link analysis (do not open links)
Table: defanged URL | text shown | what is wrong with it.

## 5. Attachment analysis (do not open files)
File name, type, SHA-256, why it is risky.

## 6. Indicators of compromise (IOCs)
Sender addresses, domains, IPs, URLs, file hashes (all defanged).

## 7. MITRE ATT&CK mapping
Technique ID and name for each behaviour you saw.

## 8. Risk assessment
Low / Medium / High / Critical and the reasons.

## 9. Recommended actions
Containment, eradication, recovery, prevention.

## 10. Lessons learned
What users should look out for next time.
