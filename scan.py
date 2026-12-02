import argparse, json, os

# My modules
from recommend import risk_recommend
from risk import evaluate_quantum_risk, score_risks
from scanner_helpers import check_certificate, check_tls_version, default_http, default_https, probe_weak_ciphers


def run_scan(h, p=443, sy=10, v=False):
    """Run a scan and return structured results (for both CLI and Streamlit)"""
    if sy < 0:
        raise ValueError("Secrecy year must be a non-negative integer.")

    args = argparse.Namespace(hostname=h, port=p, secrecy_year=sy, verbose=v)
    result = {
        "host": h,
        "port": p,
        "http": default_http(args),
        "https": default_https(args),
        "tls_versions": check_tls_version(args),
        "certificate": check_certificate(args),
        "ciphers": probe_weak_ciphers(args)
    }
    result["findings"] = evaluate_quantum_risk(args, result)
    result["risk_scores"] = score_risks(sy, result["findings"])
    result["recommendations"] = risk_recommend(result["findings"])
    return result


def main():
    """Main function from CLI"""
    parser = argparse.ArgumentParser(description=("HNDL Quantum Vulnerability Scanner - Audits web endpoints for cryptographic risks."))
    parser.add_argument("hostname", type=str, help="Target hostname or IP address to scan (e.g. google.com).")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port to scan (default: 443).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output for the handshake.")
    parser.add_argument("-sy", "--secrecy-year", type=int, default=10, help="Duration of data secrecy (default: 10 years).")
    args = parser.parse_args()

    if args.secrecy_year < 0:
        print(">> [ERROR] Secrecy year must be a non-negative integer.")
        return

    # Start scanning
    print(
        f">> [STARTING] Starting HAVEST NOW DECRYPT LATER vulnerability scan for {args.hostname}:{args.port}",
        ">> [INFO] Scanning HNDL vulnerabilities...",
        sep="\n",
    )

    result = run_scan(args.hostname, args.port, args.secrecy_year, args.verbose)

    # Done
    if args.verbose:
        print(
            f">> [COMPLETED] HNDL vulnerability scan completed for {args.hostname}:{args.port}",
            ">> [COMPLETED] Scan results:", json.dumps(result, indent=2), sep="\n"
        )

    else:
        print(
            f">> [COMPLETED] HNDL vulnerability scan completed for {args.hostname}:{args.port}",
            ">> [COMPLETED] See the scan results in hndl_scan_results.txt for details.", sep="\n"
        )

        try:
            os.makedirs("./results", exist_ok=True)
            with open("./results/hndl_scan_results.txt", "w") as f:
                json.dump(result, f, indent=2)
        except Exception as e:
            print(f">> [ERROR] Failed to write scan results to hndl_scan_results.txt: {e}")

        # Prints only findings
        if result["findings"]:
            print(">> [COMPLETED] Findings summary:", json.dumps(result["findings"], indent=2), sep="\n")
            print("\n>> [COMPLETED] Risk scores summary:", json.dumps(result["risk_scores"], indent=2), sep="\n")
            print("\n>> [COMPLETED] Recommendations summary:", json.dumps(result["recommendations"], indent=2), sep="\n")
    return result


if __name__ == "__main__":
    main()
