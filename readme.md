# HNDL Scanner

HNDL Scanner is a Python prototype for assessing TLS and certificate configuration risks relevant to **harvest-now, decrypt-later (HNDL)** attacks. An HNDL attacker may collect encrypted traffic today and attempt to decrypt it later if a sufficiently capable quantum computer becomes available. The tool helps administrators inventory selected cryptographic settings and prioritize migration planning; it is not a penetration-testing suite or a certification of quantum safety.

## What it checks

For a hostname or IP address and TLS port, the scanner:

1. Checks whether plain HTTP is reachable on port 80 and whether HTTPS is reachable on the selected port.
2. Attempts TLS 1.0, 1.1, 1.2, and 1.3 handshakes to identify supported versions and observe negotiated TLS and cipher information.
3. Probes a fixed list of legacy or weak cipher suites.
4. Validates the server certificate and inspects available details, including validity dates, DNS Subject Alternative Names, signature hash, public-key type, and key size.
5. Applies rule-based checks to produce findings, category risk scores, and recommendations referencing NIST guidance.

The required data-secrecy period is an input to the heuristic severity and scoring logic. It helps prioritize findings based on how long information needs confidentiality; it is not a prediction of when a cryptographically relevant quantum computer will exist.

## Requirements

- Python 3.10 or later
- Git
- Nmap is optional and is only needed for the shell wrapper's optional reconnaissance step

## Installation

From the project directory:

```bash
python3 -m venv .venv
```

Activate the virtual environment:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the Streamlit dashboard

```bash
streamlit run app.py
```

Open the local address printed by Streamlit. Enter an authorized hostname or IP address, the TLS port (default `443`), and the required secrecy period (default `10` years), then select **Run scan**. Results are presented in tabs for the overview, findings, TLS and cipher details, certificate information, recommendations, and raw JSON.

Scans run from the machine hosting the dashboard, so that machine must be able to reach the target.

## Run from the command line

Run the Python scanner directly:

```bash
python scan.py example.com
```

Options:

```text
python scan.py <hostname-or-ip> [--port PORT] [--secrecy-year YEARS] [--verbose]
```

For example:

```bash
python scan.py example.com --port 443 --secrecy-year 10
```

Without `--verbose`, the JSON result is written to `results/hndl_scan_results.txt`; a findings summary is printed when findings are present. With `--verbose`, the full JSON is printed to the terminal instead.

### Optional shell wrapper and Nmap

The wrapper can run an Nmap port/TLS reconnaissance step before the Python scanner:

```bash
mkdir -p results
bash start.sh example.com --port 443 --secrecy-years 10
```

It asks whether to run Nmap; answer `n` to skip it. To use the Nmap step, install Nmap and answer `y`. The wrapper's options are `--port`, `--secrecy-years`, and `--verbose`. Nmap performs active network probes, and the script stores terminal output under `results/`.

## Understanding results

- **Findings** include a category, severity, confidence, explanatory detail, and available evidence.
- **Risk scores** are heuristic category scores from 10 to 100; higher values indicate greater concern. A score of 10 means no scored finding was produced for that category, not that the endpoint is quantum-safe.
- **Unassessed** means the available probe evidence was insufficient to assign a score. Treat unknown or inconclusive results as a reason to investigate, not as evidence of safety.
- **Recommendations** are rule-based suggestions tied to detected findings. They cite relevant NIST publications and post-quantum cryptography standards where applicable.

The guidance references sources including NIST SP 800-52 Rev. 2 (TLS configuration), SP 800-57 Part 1 Rev. 5 (key management), SP 800-131A (cryptographic algorithm transitions), IR 8547 (transition to post-quantum cryptography), and FIPS 203, 204, and 205 (ML-KEM, ML-DSA, and SLH-DSA). References provide context for recommendations; the scanner does not determine regulatory compliance.

## Limitations

- This is a prototype using a fixed set of probes and heuristic rules, not a comprehensive vulnerability scanner.
- Python's standard `ssl` interface does not expose the negotiated TLS 1.3 key-share group through the information used here. TLS 1.3 post-quantum or hybrid key exchange may therefore be reported as unavailable or undetermined.
- Key exchange for some TLS 1.2 connections is inferred from cipher-suite names; exact negotiated groups are not comprehensively enumerated.
- The weak-cipher probe list and finding rules cover only selected cases. The scanner does not assess the OWASP Top 10 or general application vulnerabilities.
- Nmap is an optional shell-wrapper step; it is not integrated into the Streamlit dashboard.
- A successful or low-risk scan is not proof that traffic is protected against future quantum attacks. Validate results with additional tools and a broader cryptographic inventory.

## Authorized use

Only scan systems that you own or have explicit permission to assess. Scanning creates network connections and may trigger monitoring or security controls. You are responsible for complying with applicable laws, policies, and rules of engagement.
