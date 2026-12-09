certificate_pqc_info = (
    "Plan certificate-signature migration to a NIST-standardized post-quantum "
    "signature scheme, such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or "
    "an approved hybrid signature profile when required and interoperable."
)
nist_52_info = (
    "Reference: NIST SP 800-52 Rev. 2, Guidelines for the Selection, "
    "Configuration, and Use of Transport Layer Security (TLS) Implementations."
)
nist_57_info = (
    "Reference: NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key "
    "Management: General."
)
nist_131a_info = (
    "Reference: NIST SP 800-131A, Transitioning the Use of Cryptographic "
    "Algorithms and Key Lengths."
)
nist_ir_8547_info = (
    "Reference: NIST IR 8547, Transition to Post-Quantum Cryptography "
    "Standards; inventory, test, and migrate quantum-vulnerable systems."
)
fips_pqc_info = (
    "Reference: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 "
    "(SLH-DSA)."
)

NIST = {
    "legacy_tls": [
        "Disable TLS 1.0 and TLS 1.1; require TLS 1.2 or TLS 1.3.",
        "Configure TLS 1.2 with approved AEAD cipher suites and ECDHE ephemeral key agreement.",
        "Prefer TLS 1.3 and monitor the cryptographic module and platform for post-quantum or hybrid key-establishment support.",
        nist_52_info,
        nist_131a_info,
        nist_ir_8547_info
    ],
    "weak_cipher": [
        "Remove static-RSA, export, RC4, DES/3DES, CBC, and SHA-1-based cipher suites.",
        "Use TLS 1.3 AEAD suites with AES-GCM or ChaCha20-Poly1305.",
        "For TLS 1.2 compatibility, allow only approved AEAD suites with ECDHE and disable legacy key transport.",
        nist_52_info,
        nist_131a_info
    ],
    "rsa_key_transport": [
        "Disable RSA key transport and require ephemeral ECDHE key agreement.",
        "Use ECDHE with a standards-approved elliptic-curve group and enable forward secrecy for every session.",
        "For long-term confidentiality, plan a hybrid classical-and-ML-KEM key-establishment deployment where supported, rather than relying only on classical ECDHE.",
        "Follow the ML-KEM-512, ML-KEM-768, or ML-KEM-1024 parameter set appropriate to the required security strength.",
        nist_57_info,
        nist_ir_8547_info,
        fips_pqc_info
    ],
    "classical_forward_secrecy": [
        "Ensure that all supported suites use ephemeral key agreement and provide forward secrecy.",
        "Maintain classical ECDHE as an interim measure while creating an ML-KEM migration and compatibility plan.",
        "Test hybrid key-establishment deployments using standards-conforming implementations before broad production use.",
        nist_57_info,
        nist_ir_8547_info,
        fips_pqc_info
    ],
    "classical_key_exchange": [
        "Inventory the negotiated classical key-establishment mechanism and the required confidentiality period.",
        "Begin migration planning to approved hybrid or post-quantum key establishment using ML-KEM as specified in FIPS 203.",
        "Use the new mechanism with care, following cryptographic-module, implementation, interoperability, and key-management guidance.",
        nist_57_info,
        nist_ir_8547_info,
        fips_pqc_info
    ],
    "untrusted_certificate": [
        "Obtain a valid certificate from a trusted Certificate Authority (CA).",
        "Verify the certificate chain, trust anchor, hostname, validity period, and revocation status.",
        "Inventory and update weak or obsolete certificate-signature mechanisms as part of the PQC migration.",
        nist_52_info,
        nist_57_info,
        nist_ir_8547_info
    ],
    "expired_certificate": [
        "Renew the expired certificate.",
        "Ensure that the replacement is valid, issued from an approved trust chain, and covers the required service names.",
        "Validate the certificate-signature algorithm and public-key strength against current NIST transition guidance.",
        nist_52_info,
        nist_57_info,
        nist_131a_info
    ],
    "certificate_not_yet_valid": [
        "Ensure the certificate's validity period is correct and matches the current date.",
        "Check the system clock and time zone settings to ensure they are accurate.",
        "Reissue the certificate if the displayed validity interval was issued incorrectly.",
        nist_52_info,
        nist_57_info
    ],
    "missing_dns_san": [
        "Add the appropriate DNS Subject Alternative Names (SANs) to the certificate.",
        "Ensure that the certificate covers all necessary domain names and subdomains.",
        "Validate hostname coverage and certificate-chain behavior before deployment.",
        nist_52_info,
        nist_57_info
    ],
    "weak_certificate_signature": [
        "Replace SHA-1 and other weak certificate signatures with an approved secure signature algorithm.",
        "Use a SHA-256 or stronger hash as appropriate for the approved RSA, ECDSA, or EdDSA certificate profile.",
        certificate_pqc_info,
        nist_52_info,
        nist_131a_info,
        nist_ir_8547_info,
        fips_pqc_info
    ],
    "small_rsa_certificate_key": [
        "Replace RSA keys smaller than 2048 bits with at least a 2048-bit RSA key.",
        "For a 128-bit security-strength target, evaluate transition to at least a 3072-bit RSA key or an approved 256-bit elliptic-curve alternative.",
        "Plan certificate migration to standards-conforming ML-DSA or SLH-DSA signatures, or an approved hybrid profile, under NIST IR 8547.",
        nist_57_info,
        nist_131a_info,
        nist_ir_8547_info,
        fips_pqc_info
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