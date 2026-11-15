def evaluate_quantum_risk(addr, results):
    """Evaluate confirmed TLS, cipher, and certificate findings."""
    findings = []
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")

    for version in results["tls_versions"]:
        if version["supported"] and version["name"] in ("TLS 1.0", "TLS 1.1"):
            findings.append({
                "type": "obsolete_tls_version",
                "severity": "high",
                "detail": (f"The obsolete TLS version {version['name']} is supported")
            })

    weak_cipher_names = {"AES128-SHA", "AES256-SHA", "DES-CBC3-SHA", "RC4-MD5", "RC4-SHA"}
    for cipher in results["ciphers"]["supported"]:
        if cipher["cipher"] in weak_cipher_names:
            findings.append({
                "type": "weak_cipher",
                "severity": "medium",
                "detail": f"The weak cipher {cipher['cipher']} is supported"
            })

    for cipher in results["ciphers"]["rejected"]:
        if cipher["status"] in ("inconclusive", "unreachable", "error"):
            findings.append({
                "type": "weak_cipher_unknown",
                "severity": "unknown",
                "detail": f"Cannot determine if the weak cipher {cipher['cipher']} is supported due to {cipher['reason']}"
            })

    certificate = results.get("certificate") or {}
    if certificate.get("trusted") is False:
        findings.append({
            "type": "untrusted_certificate",
            "severity": "medium",
            "detail": "The server's certificate is not trusted",
        })

    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
    return findings
