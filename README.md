# VEILMARK — Private Browser-Based PII Sanitizer

**VEILMARK** is a self-contained, browser-based Personal Identifiable Information (PII) detection, redaction, and pseudonymization application. It empowers privacy officers, developers, and compliance teams to clean sensitive text and datasets locally before sharing, auditing, or ingestion into Large Language Models (LLMs).

---

## 🛡️ Privacy Guarantee

- **100% Client-Side Processing**: All file ingestion, regex matching, Luhn validation, redaction logic, and file generation execute entirely in the browser's JavaScript engine.
- **Zero Network Transmission**: No user data, files, or telemetry are ever sent to any remote server, backend API, cloud service, or third-party logger.
- **Air-Gap Compatible**: Can be run offline by opening `index.html` directly or serving via an isolated local intranet.

---

## 🔍 Supported PII Categories & Detection Rules

| Category | Format Criteria | False Positive Safeguards & Algorithmic Validation |
| :--- | :--- | :--- |
| **Credit Card** | 13–19 digits. Formatted with spaces (`4532 0151 1283 0366`), hyphens, or continuous. Supports Visa, Mastercard, Amex, Discover, RuPay. | **Luhn Checksum Algorithm** required. Random sequences failing Luhn are discarded. |
| **Email Address** | Standard RFC 5322 compatible (`local@domain.tld`). | Boundary-aware; strips trailing sentence punctuation (e.g. periods, commas). |
| **IP Address** | IPv4 (`192.168.1.1`) and IPv6 (standard 8-group and compressed `::` notations). | Guards against software version numbers (e.g. `v1.2.3.4`) and URI paths. |
| **Indian PAN** | 10-character alphanumeric (`[A-Z]{5}[0-9]{4}[A-Z]`). | Word boundary enforcement; supports all entity designations (Individual `P`, Company `C`, etc.). |
| **Aadhaar Number** | 12-digit Indian National ID. Formatted as 4-4-4 (`2345 6789 0124`) or continuous. | First digit must be 2–9 per UIDAI specifications. Continuous 12-digit candidates are validated with the **Verhoeff checksum algorithm**. |
| **Phone Number** | Indian (+91, 10-digit mobile starting with 6–9) and International formats (E.164, US `+1 (555) 019-2834`). | Bounded digit lengths (10–15 digits). Protected against dates (e.g. `2026-11-27`) and timestamps. |

---

## 🔀 Deterministic Overlap Resolution

When text spans match multiple patterns (e.g., a 16-digit credit card containing a substring that resembles a 10-digit phone number):
1. Candidate spans are sorted by **start position** ascending.
2. For matching start positions, **longer spans** take precedence.
3. If lengths are equal, a **strict category priority hierarchy** is applied:
   $$\text{Credit Card} > \text{Email} > \text{IP Address} > \text{PAN} > \text{Aadhaar} > \text{Phone}$$
4. Overlapping intervals are filtered greedily so that **each character is redacted at most once**.

---

## 🎭 Redaction Modes

1. **Full Mask**: Replaces each detected entity with `[REDACTED]`.
2. **Partial Mask**: Preserves vital verification context while concealing sensitive content:
   - Credit Card: `•••• •••• •••• 0366` (last 4 preserved)
   - Aadhaar: `•••• •••• 0124` (last 4 preserved)
   - Phone: `+91 ••••• •4321` or `•••-•••-4321` (country code and last 4 preserved)
   - Email: `r***r@fintechsolutions.co.in` (first & last username chars + domain preserved)
   - PAN: `AB*****4F` (entity class & checksum preserved)
   - IP Address: `192.168.*.*` (network prefix preserved)
3. **Consistent Pseudonymization**: Assigns deterministic session placeholders (`EMAIL_01`, `PHONE_01`, `CARD_01`, `PAN_01`, `AADHAAR_01`, `IP_01`).
   - Identical normalized values receive the **exact same placeholder** across the entire document.
   - Preserves relational consistency across rows and paragraphs.

---

## 🚀 Quick Start

### Option 1: Direct File Open
Double-click `index.html` in your file explorer. It runs locally in modern browsers (Chrome, Edge, Firefox, Safari) without requiring any build step or package installation.

### Option 2: Local HTTP Server
```bash
# From repository root:
python -m http.server 8088
# Then navigate to: http://localhost:8088/
```

---

## 🧪 Running Automated Tests

The application includes two automated test suites:

```bash
# 1. Detection Engine, Luhn & Overlap Tests
node test_suite.js

# 2. End-to-End DOM, UI, File Handling & Zero-Leak Audit Log Tests
node test_app_dom.js
```

---

## ⚠️ Detection Limitations

- **Phonetic / Written Numbers**: Spoken-style words (e.g., *"nine eight seven six..."*) are not parsed by the regex engine.
- **Non-Standard Proprietary Identifiers**: Custom corporate employee badges or foreign government IDs without published standards require custom pattern definitions.
- **OCR Errors**: Typos in scanned credit card digits will intentionally fail the Luhn checksum and will not be masked to prevent false positives.
