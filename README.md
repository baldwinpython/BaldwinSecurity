# 🛡️ BALDWIN WEB SECURITY PRO

**Version 1.6.0 — Defensive Website Assessment & CVE Research**

BALDWIN WEB SECURITY PRO is a single-file Python desktop application for non-destructive website security assessment and defensive vulnerability research. It helps security learners, researchers, and administrators inspect basic website security signals, research known CVEs, review public vulnerability references, and prepare assessment reports.

> **Authorization required:** Use the scanner only against websites and systems you own or are explicitly authorized to assess.

## Features

- **Homepage assessment:** Makes a bounded HTTP(S) request to the target homepage and records the response status and final URL.
- **Security-header review:** Checks common browser security headers, including HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- **Page and technology indicators:** Extracts page title, forms, password fields, external script references, generator metadata, and server-related header indicators.
- **TLS inspection:** Collects TLS version, cipher, and certificate subject, issuer, and expiry information when HTTPS is used.
- **NVD CVE research:** Searches the NVD CVE API by CVE identifier or product keyword and displays available CVSS information and references.
- **CVE intelligence:** Checks the CISA Known Exploited Vulnerabilities catalog, classifies NVD references, and optionally queries locally installed SearchSploit metadata.
- **Public PoC research:** Searches public ExploitBin, GitHub repository, and web-index sources; lets the user inspect available metadata and retrieve selected text for review.
- **Read-only source review:** Shows retrieved third-party text and heuristic review flags. Retrieved content is treated as untrusted and is not executed by BALDWIN.
- **Local AI review (optional):** Integrates with a locally running Ollama instance for defensive, static triage. The application restricts the Ollama endpoint to loopback addresses and rejects cloud model tags.
- **Reports:** Creates assessment report drafts and exports reports as HTML, JSON, or TXT.

## Requirements

- Python 3.9 or newer.
- Tkinter (usually provided by the operating system's `python3-tk` package on Debian-based Linux).
- Internet access for NVD, CISA, GitHub, ExploitBin, and public web-index research.
- Optional: SearchSploit for local Exploit-DB metadata lookup.
- Optional: Ollama and a locally downloaded model for local AI review.

The scanner itself uses Python's standard library; no third-party Python packages are required for its core functions.

## Installation

### Parrot OS / Debian / Ubuntu

```bash
sudo apt update
sudo apt install python3 python3-tk git -y
```

Download or clone this repository, then enter its directory:

```bash
git clone https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
cd YOUR-REPOSITORY
```

### Run

```bash
python3 BaldwinSecurity_v1.6.0.py
```

If Tkinter is missing, install the operating-system package `python3-tk` and try again.

## Basic usage

1. Start BALDWIN using the command above.
2. Enter an `https://` or `http://` website URL that is within your authorized scope.
3. Run the website assessment and review the collected response, page, header, and TLS information.
4. Review findings individually. Treat them as indicators that may require manual verification.
5. Open the CVE research area and search by a CVE ID (for example, `CVE-2021-44228`) or a product keyword.
6. Select a CVE to review its description, available CVSS data, references, and exploit-intelligence information.
7. If researching public PoC references, inspect the source metadata first. Retrieve text only when needed; it is displayed for read-only review and is never executed by BALDWIN.
8. Optionally configure local Ollama for a defensive static review of retrieved text.
9. Generate and export the report as HTML, JSON, or TXT.

## Optional integrations

### SearchSploit

If `searchsploit` is installed and available in `PATH`, BALDWIN can query its local Exploit-DB metadata for a selected CVE. BALDWIN does not run the returned exploit.

### Ollama (local AI)

Install Ollama separately and download a model locally. Example:

```bash
ollama pull qwen2.5:3b
```

Start the Ollama service, then use the application's Local AI settings. The default local endpoint is:

```text
http://127.0.0.1:11434
```

Only a loopback endpoint is accepted by the application. The model must already be installed locally; cloud model tags are rejected. Model availability and performance depend on the computer.

## Important limitations

- The website assessment requests the target homepage; it is **not** a full-site crawler or an authenticated application test.
- Technology detection relies on observable indicators such as response headers and HTML metadata. Indicators can be absent, hidden, or misleading.
- A CVE search result does **not** prove that the target is vulnerable. Confirm the exact product, version, configuration, and affected conditions using vendor advisories and authoritative references.
- CISA KEV membership indicates that CISA lists a CVE as known exploited; absence from KEV does not prove that it has never been exploited.
- Public PoC search results may be unofficial, incomplete, outdated, malicious, or unrelated. Verify provenance and licensing.
- Static review flags are heuristic signals, not proof that source code is safe or malicious.
- Local AI output can be inaccurate and must be reviewed by a qualified person.
- Provider APIs and public search services may impose rate limits or become unavailable.

## Security and responsible use

BALDWIN is intended for authorized, defensive assessment and education. Do not use it to scan systems without permission. Treat all third-party PoC material as untrusted. Do not execute retrieved source code on production systems. Review exported reports before sharing them and remove sensitive information where appropriate.

## Project files

```text
BALDWIN-WEB-SECURITY-PRO-v1.6.0/
├── BaldwinSecurity_v1.6.0.py
├── README.md
├── README_AR.md
├── requirements.txt
├── SECURITY.md
├── LICENSE-NOTICE.txt
└── .gitignore
```

## Version

- Application: BALDWIN WEB SECURITY PRO
- Version: 1.6.0
- Implementation: Single-file Python desktop application
- GUI: Tkinter
- Runtime Python dependencies: Standard library only

## Disclaimer

This software is provided for educational and defensive security purposes. It is supplied without warranty. The user is responsible for obtaining authorization, complying with applicable laws, and independently validating all findings.
