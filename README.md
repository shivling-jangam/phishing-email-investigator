# 🎣 Phishing Email Investigator

🔴 **Live demo:** [Open the app] (https://phishing-email-investigator-apuvlrq3uuttzlya4qo3rm.streamlit.app)

A beginner-friendly SOC project: investigate a suspicious email like a Tier-1 analyst.
It reads an email file (`.eml`), checks the sender and headers, reviews the links **without opening them**,
scores the risk, maps it to MITRE ATT&CK and writes an incident report.

```
Sample email  ->  Header review  ->  Assess risk  ->  Incident report
```

## What it checks
| Area | Examples |
|---|---|
| Authentication | SPF, DKIM, DMARC results |
| Sender identity | Display-name brand impersonation, look-alike domains, Reply-To / Return-Path / Message-ID mismatch |
| Path | Received hops, first public IP, delay between hops |
| Links | Text vs real destination, IP-address links, punycode, shorteners, `@` tricks, http, risky TLDs |
| Attachments | Risky types, double extensions (`invoice.pdf.html`), SHA-256 hashes |
| Language | Urgency and credential-request wording |

## Safe by design
Static analysis only. Nothing is opened, downloaded or executed. Samples use reserved `.example` domains.

## Sample emails
| File | Story | Expected result |
|---|---|---|
| `01_credential_phish.eml` | Fake bank alert, failed SPF/DMARC, look-alike domain, IP link | Critical |
| `02_invoice_attachment.eml` | Fake overdue invoice, `.pdf.html` attachment, punycode link | Critical |
| `03_legit_newsletter.eml` | Genuine newsletter, everything passes | Low |
| `04_compromised_partner.eml` | Authentication passes but the link is deceptive | Medium |

## Run it
```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python generate_samples.py      # optional: recreate the samples
python analyzer.py samples/01_credential_phish.eml --report reports
pytest
streamlit run app.py
```

## Project structure
```
phishing-email-investigator/
├── app.py                 # Streamlit dashboard + header viewer
├── analyzer.py            # parsing and detection logic (also a CLI)
├── report.py              # builds the Markdown incident report
├── generate_samples.py    # creates the safe sample emails
├── samples/               # .eml files
├── reports/               # generated incident reports (portfolio deliverable)
├── templates/             # blank report template
├── docs/                  # manual checklist and screenshots
└── tests/                 # pytest tests
```

## Screenshots
_Add screenshots here: `![summary](docs/summary.png)`_

## Future improvements
- Look up URLs / hashes with the VirusTotal API
- WHOIS domain age check
- Batch-analyse a whole folder of emails
- Link the sending IP with the SOC Log Analyzer project

## Disclaimer
Educational project. Scores are simple heuristics, not a replacement for a real email security gateway.

## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
