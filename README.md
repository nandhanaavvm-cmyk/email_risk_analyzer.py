---

## 📧 Task 3: Email Risk Analyzer

### Description
A Python security scanner that inspects email metadata and body content to identify common phishing indicators and social engineering tactics, classifying messages by risk level.

### Key Features
* **Urgency Detection:** Flags high-pressure phrases designed to rush the recipient (e.g., `"account suspended"`, `"verify now"`, `"within 24 hours"`).
* **Sensitive Information Prompts:** Detects requests for passwords, OTPs, banking details, or card credentials.
* **URL Inspection:** Extracts embedded links and checks for URL shorteners (`bit.ly`, `tinyurl`) or deceptive login/verification paths.
* **Sender Domain Check:** Flags senders using generic public email providers (`gmail.com`, `yahoo.com`) while posing as official support or banking entities.

### Prerequisites
* Python 3.x (uses only the built-in `re` module — no external libraries required)

### How to Run
```bash
python email_risk_analyzer.py
