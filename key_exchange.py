def infer_key_exchange(cipher_name, tls_version):
    """Infer key exchange only where the cipher name is sufficient."""
    if tls_version == "TLSv1.3":
        return {
            "name": None,
            "status": "unavailable",
            "reason": "Python ssl does not expose the negotiated TLS 1.3 group",
        }

    if cipher_name.startswith("ECDHE-"):
        return {
            "name": "ECDHE",
            "status": "inferred",
            "reason": None,
        }

    if cipher_name.startswith("DHE-"):
        return {
            "name": "DHE",
            "status": "inferred",
            "reason": None,
        }

    if cipher_name.startswith("RSA-") or cipher_name in {"AES128-SHA","AES256-SHA"}:
        return {
            "name": "RSA",
            "status": "inferred",
            "reason": None,
        }

    return {
        "name": None,
        "status": "unknown",
        "reason": "Cipher name does not identify the key exchange",
    }

def get_tls_facts(ssock):
    """Return facts negotiated by a successful TLS connection."""
    cipher_name, cipher_protocol, cipher_bits = ssock.cipher()
    tls_version = ssock.version()

    return {
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "cipher_protocol": cipher_protocol,
        "cipher_bits": cipher_bits,
        "key_exchange": infer_key_exchange(
            cipher_name,
            tls_version,
        ),
    }