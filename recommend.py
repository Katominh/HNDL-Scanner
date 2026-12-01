cert_info = "Using ML-DSA-44 or ML-DSA composites for long-term security is recommended."
more_info = "For more information, refer to NIST's implementation guidance (SP 800-52 Rev. 2)."

NIST = {
    "legacy_tls": [
        "Upgrade to TLS 1.2 or higher with FIPS-based cipher suites.",
        "Consider using post-quantum cryptography (PQC) for long-term security.",
        more_info
    ],
    "weak_cipher": [
        "For more post-quantum resilient ciphers, consider using approved TLS 1.3 Cipher Suites.",
        "Examples include AES-GCM, AES-CTR, AES-CBC, or ChaCha20-Poly1305.",
        more_info
    ],
    "rsa_key_transport": [
        "Transition to key exchange methods that provide classical forward secrecy (e.g., ECDHE).",
        "Consider using post-quantum key exchange methods such as lattice-based ML-KEM models for long-term security.",
        "Use ML-KEM-512, ML-KEM-768, and ML-KEM-1024 in addition to ECDHE for hybrid key exchange (X25519MLKEM768).",
        more_info
    ],
    "classical_forward_secrecy": [
        "Ensure that forward secrecy is enabled for all supported cipher suites.",
        "For more post-quantum resilient ciphers, consider integrating lattice-based ML-KEM models.",
        more_info
    ],
    "classical_key_exchange": [
        "Consider using post-quantum key exchange methods such as ML-KEM.",
        more_info
    ],
    "untrusted_certificate": [
        "Obtain a valid certificate from a trusted Certificate Authority (CA).",
        "Verify the certificate's validity and trustworthiness before use.",
        cert_info,
        more_info
    ],
    "expired_certificate": [
        "Renew the expired certificate.",
        "Ensure that the new certificate is valid and trusted.",
        cert_info,
        more_info
    ],
    "certificate_not_yet_valid": [
        "Ensure the certificate's validity period is correct and matches the current date.",
        "Check the system clock and time zone settings to ensure they are accurate.",
        cert_info,
        more_info
    ],
    "missing_dns_san": [
        "Add the appropriate DNS Subject Alternative Names (SANs) to the certificate.",
        "Ensure that the certificate covers all necessary domain names and subdomains.",
        "For stronger post-quantum security, consider using DNSSEC and encrypted DNS transports with post-quantum key exchange methods.",
        more_info
    ],
    "weak_certificate_signature": [
        "Use a stronger signature algorithm (e.g., SHA-256 or higher).",
        cert_info,
        more_info
    ],
    "small_rsa_certificate_key": [
        "Use a larger RSA key size (e.g., 2048 bits or higher).",
        cert_info,
        more_info
    ]
}

def risk_recommend(findings):
    """Generate NIST recommendations based on the findings."""

    recom = {}
    for finding in findings:
        if finding["type"] in NIST:
            recom[finding["type"]] = NIST[finding["type"]]
        else:
            recom[finding["type"]] = "No specific recommendation available for this finding."

    return recom