def evaluate_quantum_risk(addr, results):
    """Evaluate confirmed TLS, cipher, and certificate findings."""
    findings = []
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")

    # =========================================================
    # Eval TLS VERSIONS
    # =========================================================
    for version in results["tls_versions"]:
        facts = version.get("facts") or {}
        key_exchange = facts.get("key_exchange") or {}

        if version.get("supported") is True and version.get("name") in ("TLS 1.0", "TLS 1.1"):
            findings.append({
                "category": "protocol",
                "type": "legacy_tls",
                "severity": "high",
                "confidence": "confirmed",
                "evidence": {"tls_version": version["name"]},
                "detail": f"{version['name']} is enabled and should be disabled"
            })

        if key_exchange.get("name") == "RSA":
            findings.append({
                "category": "key_exchange",
                "type": "rsa_key_transport",
                "severity": "high",
                "confidence": key_exchange["confidence"],
                "evidence": {
                    "tls_version": facts.get("tls_version"),
                    "cipher": facts.get("cipher_name"),
                    "key_exchange": key_exchange
                },
                "detail": f"{version['name']} uses RSA key transport. Classical forward secrecy is not present"
            })
            findings.append({
                "category": "post_quantum",
                "type": "classical_key_exchange",
                "severity": "high",
                "confidence": "confirmed",
                "evidence": {"key_exchange": "RSA"},
                "detail": "The negotiated key exchange is classical and provides no post-quantum protection"
            })

        if key_exchange.get("name") in ("ECDHE", "DHE"):
            findings.append({
                "category": "key_exchange",
                "type": "classical_forward_secrecy",
                "severity": "informational",
                "confidence": key_exchange["confidence"],
                "evidence": {
                    "tls_version": facts.get("tls_version"),
                    "cipher": facts.get("cipher_name"),
                    "key_exchange": key_exchange
                },
                "detail": f"{version['name']} uses {key_exchange['name']}; classical forward secrecy is present"
            })
            findings.append({
                "category": "post_quantum",
                "type": "classical_key_exchange",
                "severity": "informational",
                "confidence": "confirmed",
                "evidence": {"key_exchange": key_exchange["name"]},
                "detail": f"The negotiated {key_exchange['name']} key exchange is classical, not post-quantum or hybrid"
            })

        if key_exchange.get("status") == "unavailable":
            findings.append({
                "category": "post_quantum",
                "type": "key_exchange_not_determined",
                "severity": "unknown",
                "confidence": "unavailable",
                "evidence": {
                    "tls_version": facts.get("tls_version"),
                    "cipher": facts.get("cipher_name"),
                    "key_exchange": key_exchange
                },
                "detail": "Python ssl does not expose the negotiated TLS 1.3 key-exchange group; PQC/hybrid support is not determined"
            })

        if key_exchange.get("status") == "unknown":
            findings.append({
                "category": "key_exchange",
                "type": "key_exchange_unknown",
                "severity": "unknown",
                "confidence": "unknown",
                "evidence": {
                    "tls_version": facts.get("tls_version"),
                    "cipher": facts.get("cipher_name"),
                    "key_exchange": key_exchange,
                },
                "detail": "The cipher name does not identify the negotiated key exchange",
            })

    # =========================================================
    # Eval CIPHERS
    # =========================================================
    weak_cipher_names = {"AES128-SHA", "AES256-SHA", "DES-CBC3-SHA", "RC4-MD5", "RC4-SHA"}
    for cipher in results["ciphers"]["supported"]:
        if cipher["cipher"] in weak_cipher_names:
            findings.append({
                "category": "cipher",
                "type": "weak_cipher",
                "severity": "medium",
                "confidence": "confirmed",
                "evidence": {"cipher": cipher["cipher"]},
                "detail": f"The weak cipher {cipher['cipher']} is supported"
            })

    for cipher in results["ciphers"]["rejected"]:
        if cipher["status"] in ("inconclusive", "unreachable", "error"):
            findings.append({
                "category": "cipher",
                "type": "weak_cipher_unknown",
                "severity": "unknown",
                "confidence": "unknown",
                "evidence": {
                    "cipher": cipher["cipher"],
                    "probe_status": cipher["status"],
                    "reason": cipher["reason"]
                },
                "detail": f"Cannot determine if the weak cipher {cipher['cipher']} is supported due to {cipher['reason']}"
            })

    # =========================================================
    # Eval CERTIFICATE
    # =========================================================
    certificate = results.get("certificate") or {}
    if certificate.get("trusted") is False:
        findings.append({
            "category": "certificate",
            "type": "untrusted_certificate",
            "severity": "medium",
            "confidence": "confirmed",
            "evidence": {"trusted": False},
            "detail": "The server's certificate is not trusted"
        })

    certificate_details = certificate.get("certificate_details") or {}
    if certificate_details.get("expired"):
        findings.append({
            "category": "certificate",
            "type": "expired_certificate",
            "severity": "high",
            "confidence": "confirmed",
            "evidence": {"not_valid_after": certificate_details.get("not_valid_after")},
            "detail": "The server's certificate is expired"
        })

    if certificate_details.get("not_yet_valid"):
        findings.append({
            "category": "certificate",
            "type": "certificate_not_yet_valid",
            "severity": "high",
            "confidence": "confirmed",
            "evidence": {"not_valid_before": certificate_details.get("not_valid_before")},
            "detail": "The server's certificate is not yet valid"
        })

    if certificate_details and not certificate_details.get("san_dns_names"):
        findings.append({
            "category": "certificate",
            "type": "missing_dns_san",
            "severity": "medium",
            "confidence": "confirmed",
            "evidence": {"san_dns_names": []},
            "detail": "The server's certificate has no DNS Subject Alternative Name"
        })

    if certificate_details.get("signature_algorithm", "").lower() == "sha1":
        findings.append({
            "category": "certificate",
            "type": "weak_certificate_signature",
            "severity": "high",
            "confidence": "confirmed",
            "evidence": {"signature_algorithm": certificate_details["signature_algorithm"]},
            "detail": "The certificate uses a SHA-1 signature"
        })

    if certificate_details.get("public_key_type") == "RSA" and (certificate_details.get("public_key_size") or 0) < 2048:
        findings.append({
            "category": "certificate",
            "type": "small_rsa_certificate_key",
            "severity": "high",
            "confidence": "confirmed",
            "evidence": {
                "public_key_type": "RSA",
                "public_key_size": certificate_details["public_key_size"],
            },
            "detail": "The certificate RSA key is smaller than 2048 bits",
        })

    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
    return findings
