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

Install the required system packages:

```bash
sudo apt update
sudo apt install python3 python3-tk git -y
```

Clone the official BALDWIN repository:

```bash
git clone https://github.com/baldwinpython/BaldwinSecurity.git
cd BaldwinSecurity
```

### Run

Start the application:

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

Only a loop
