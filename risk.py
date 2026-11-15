def evaluate_quantum_risk(addr, results):
    """Evaluate confirmed TLS, cipher, and certificate findings."""
    findings = []
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")

    for version in results["tls_versions"]:
        facts = version.get("facts") or {}
        key_exchange = facts.get("key_exchange") or {}

        if key_exchange.get("name") == "RSA":
            findings.append({
                "category": "key_exchange",
                "type": "rsa_key_transport",
                "severity": "high",
                "detail": f"{version['name']} uses RSA key transport. Classical forward secrecy is not present"
            })

        if key_exchange.get("name") in ("ECDHE", "DHE"):
            findings.append({
                "category": "key_exchange",
                "type": "classical_forward_secrecy",
                "severity": "informational",
                "detail": f"{version['name']} uses {key_exchange['name']}; classical forward secrecy is present"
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
            "category": "certificate",
            "type": "untrusted_certificate",
            "severity": "medium",
            "detail": "The server's certificate is not trusted",
        })

    certificate_details = certificate.get("certificate_details") or {}
    if certificate_details.get("expired"):
        findings.append({
            "category": "certificate",
            "type": "expired_certificate",
            "severity": "high",
            "detail": "The server's certificate is expired",
        })
    if certificate_details.get("not_yet_valid"):
        findings.append({
            "category": "certificate",
            "type": "certificate_not_yet_valid",
            "severity": "high",
            "detail": "The server's certificate is not yet valid",
        })
    if not certificate_details.get("san_dns_names"):
        findings.append({
            "category": "certificate",
            "type": "missing_dns_san",
            "severity": "medium",
            "detail": "The server's certificate has no DNS Subject Alternative Name",
        })
    if certificate_details.get("signature_algorithm", "").lower() == "sha1":
        findings.append({
            "category": "certificate",
            "type": "weak_certificate_signature",
            "severity": "high",
            "detail": "The certificate uses a SHA-1 signature",
        })
    if (
        certificate_details.get("public_key_type") == "RSA"
        and (certificate_details.get("public_key_size") or 0) < 2048
    ):
        findings.append({
            "category": "certificate",
            "type": "small_rsa_certificate_key",
            "severity": "high",
            "detail": "The certificate RSA key is smaller than 2048 bits",
        })

    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
    return findings
