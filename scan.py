import argparse
import json

# My modules
from risk import evaluate_quantum_risk
from scanner_helpers import check_certificate, check_tls_version, default_http, default_https, probe_weak_ciphers


def main():
    # Parse CLI
    parser = argparse.ArgumentParser(description=("HNDL Quantum Vulnerability Scanner - Audits web endpoints for cryptographic risks."))
    parser.add_argument("hostname", type=str, help="Target hostname or IP address to scan (e.g. google.com).")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port to scan (default: 443).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output for the handshake.")
    args = parser.parse_args()

    # Start scanning
    print(
        f">> [STARTING] Starting HAVEST NOW DECRYPT LATER vulnerability scan for {args.hostname}:{args.port}",
        ">> [INFO] Scanning HNDL vulnerabilities...",
        sep="\n",
    )

    result = {
        "host": args.hostname,
        "port": args.port,
        "http": default_http(args),
        "https": default_https(args),
        "tls_versions": check_tls_version(args),
        "certificate": check_certificate(args),
        "ciphers": probe_weak_ciphers(args),
        "findings": [],
    }
    result["findings"] = evaluate_quantum_risk(args, result)

    # Done
    if args.verbose:
        print(
            f">> [COMPLETED] HNDL vulnerability scan completed for {args.hostname}:{args.port}",
            ">> [COMPLETED] Scan results:", json.dumps(result, indent=2), sep="\n"
        )

    else:
        print(
            f">> [COMPLETED] HNDL vulnerability scan completed for {args.hostname}:{args.port}",
            ">> [COMPLETED] See the scan results in hndl_scan_results.json for details.", sep="\n"
        )

        try:
            with open("hndl_scan_results.json", "w") as f:
                json.dump(result, f, indent=2)
        except Exception as e:
            print(f">> [ERROR] Failed to write scan results to hndl_scan_results.json: {e}")

        # Prints only findings
        if result["findings"]:
            print(">> [COMPLETED] Findings summary:", json.dumps(result["findings"], indent=2), sep="\n")
    return result


if __name__ == "__main__":
    main()
