def evaluate_quantum_risk(addr, results):
    """Evaluate confirmed TLS, cipher, and certificate findings."""

    # Set severity levels based on the secrecy duration
    H_SEVERITY = "high"
    M_SEVERITY = "medium"
    L_SEVERITY = "low"

    if addr.secrecy_year < 5:
        H_SEVERITY = "medium"
        M_SEVERITY = "low"
        L_SEVERITY = "informational"

    if addr.secrecy_year > 10:
        H_SEVERITY = "critical"
        M_SEVERITY = "high"
        L_SEVERITY = "medium"
    
    findings = []
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")
    print(f">> [INFO] Secrecy duration: {addr.secrecy_year} years")


    # =========================================================
    # Eval TLS VERSIONS
    # =========================================================
    for version in results["tls_versions"]:
        facts = version.get("facts") or {}
        key_exchange = facts.get("key_exchange") or {}

        if version.get("supported") and version.get("name") in ("TLS 1.0", "TLS 1.1"):
            findings.append({
                "category": "protocol",
                "type": "legacy_tls",
                "severity": H_SEVERITY,
                "confidence": "confirmed",
                "evidence": {"tls_version": version["name"]},
                "detail": f"{version['name']} is enabled and should be disabled",
            })

        if key_exchange.get("name") == "RSA":
            findings.append({
                "category": "key_exchange",
                "type": "rsa_key_transport",
                "severity": H_SEVERITY,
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
                "severity": H_SEVERITY,
                "confidence": "confirmed",
                "evidence": {"key_exchange": "RSA"},
                "detail": "The negotiated key exchange is classical and provides no post-quantum protection"
            })

        if key_exchange.get("name") in ("ECDHE", "DHE"):
            findings.append({
                "category": "key_exchange",
                "type": "classical_forward_secrecy",
                "severity": L_SEVERITY,
                "confidence": key_exchange["confidence"],
                "evidence": {
                    "tls_version": facts.get("tls_version"),
                    "cipher": facts.get("cipher_name"),
                    "key_exchange": key_exchange
                },
                "detail": f"{version['name']} uses {key_exchange['name']} | classical forward secrecy is present, but no post-quantum protection is provided"
            })
            findings.append({
                "category": "post_quantum",
                "type": "classical_key_exchange",
                "severity": L_SEVERITY,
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
                "detail": "Python ssl does not expose the negotiated TLS 1.3 key-exchange group | PQC/hybrid support is not determined"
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
                "severity": M_SEVERITY,
                "confidence": "confirmed",
                "evidence": {"cipher": cipher["cipher"]},
                "detail": f"The quantum-vulnerable cipher {cipher['cipher']} is supported"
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
            "severity": M_SEVERITY,
            "confidence": "confirmed",
            "evidence": {"trusted": False},
            "detail": "The server's certificate is not trusted"
        })

    certificate_details = certificate.get("certificate_details") or {}
    if certificate_details.get("expired"):
        findings.append({
            "category": "certificate",
            "type": "expired_certificate",
            "severity": H_SEVERITY,
            "confidence": "confirmed",
            "evidence": {"not_valid_after": certificate_details.get("not_valid_after")},
            "detail": "The server's certificate is expired"
        })

    if certificate_details.get("not_yet_valid"):
        findings.append({
            "category": "certificate",
            "type": "certificate_not_yet_valid",
            "severity": H_SEVERITY,
            "confidence": "confirmed",
            "evidence": {"not_valid_before": certificate_details.get("not_valid_before")},
            "detail": "The server's certificate is not yet valid"
        })

    if certificate_details and not certificate_details.get("san_dns_names"):
        findings.append({
            "category": "certificate",
            "type": "missing_dns_san",
            "severity": M_SEVERITY,
            "confidence": "confirmed",
            "evidence": {"san_dns_names": []},
            "detail": "The server's certificate has no DNS Subject Alternative Name"
        })

    if certificate_details.get("signature_algorithm", "").lower() == "sha1":
        findings.append({
            "category": "certificate",
            "type": "weak_certificate_signature",
            "severity": H_SEVERITY,
            "confidence": "confirmed",
            "evidence": {"signature_algorithm": certificate_details["signature_algorithm"]},
            "detail": "The certificate uses a SHA-1 signature"
        })

    if certificate_details.get("public_key_type") == "RSA" and (certificate_details.get("public_key_size") or 0) < 2048:
        findings.append({
            "category": "certificate",
            "type": "small_rsa_certificate_key",
            "severity": H_SEVERITY,
            "confidence": "confirmed",
            "evidence": {
                "public_key_type": "RSA",
                "public_key_size": certificate_details["public_key_size"],
            },
            "detail": "The certificate RSA key is smaller than 2048 bits",
        })

    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
    return findings


def score_risks(secrecy_year, findings):
    """Score the risks based on the secrecy duration and findings."""
    CATEGORIES = ("key_exchange", "cipher", "certificate", "protocol")
    SCORES = {
        "protocol": {"legacy_tls": 100},
        "cipher": {"weak_cipher": 90},
        "key_exchange": {
            "rsa_key_transport": 100,
            "classical_forward_secrecy": 80,
        },
        "certificate": {
            "untrusted_certificate": 100,
            "expired_certificate": 100,
            "certificate_not_yet_valid": 100,
            "missing_dns_san": 80,
            "weak_certificate_signature": 75,
            "small_rsa_certificate_key": 75,
        }
    }
    SECERCY_BIAS = None

    # Set bias based on secrecy duration
    if secrecy_year < 5:
        SECERCY_BIAS = -50
    elif secrecy_year > 10:
        SECERCY_BIAS = 0
    else:
        SECERCY_BIAS = -25

    category_scores = {}
    category_findings = {}
    category_unknown = {}

    # Create skeleton structure
    for cat in CATEGORIES:
        category_scores[cat] = []
        category_findings[cat] = []
        category_unknown[cat] = []

    # Loop through findings
    for finding in findings:
        category = finding.get("category")
        finding_type = finding.get("type")

        if category not in category_scores:
            continue

        score = SCORES.get(category, {}).get(finding_type)
        if score is None:
            category_unknown[category].append(finding)
            continue

        score += SECERCY_BIAS
        category_scores[category].append(score)
        category_findings[category].append(finding)

    risk_scores = {}

    for cat in CATEGORIES:
        score = category_scores[cat]

        if score:
            risk_scores[cat] = {
                "score": max(score),
                "status": "assessed",
                "basis": [f.get("detail") for f in category_findings[cat]]
            }
        elif category_unknown[cat]:
            risk_scores[cat] = {
                "score": None,
                "status": "unassessed",
                "basis": [f.get("detail") for f in category_unknown[cat]]
            }
        else:
            risk_scores[cat] = {
                "score": 10,
                "status": "assessed",
                "basis": []
            }

    return risk_scores