def get_tls_facts(ssock):
    """Return facts negotiated by a successful TLS connection."""
    cipher_name, cipher_protocol, cipher_bits = ssock.cipher()
    tls_version = ssock.version()

    return {
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "cipher_protocol": cipher_protocol,
        "cipher_bits": cipher_bits,
        "key_exchange": infer_key_exchange(cipher_name, tls_version)
    }


def infer_key_exchange(cipher_name, tls_version):
    """Return structured key-exchange facts from the available handshake data."""
    base = {
        "name": None,
        "group": None, # The exact algorithm used (I'll leave this for now)
        "status": None,
        "reason": None,
        "confidence": None,
        "forward_secrecy": None,
        "quantum_resistant": None,
        "hybrid": None,
    }

    if tls_version == "TLSv1.3":
        base["status"] = "unavailable"
        base["reason"] = "Python ssl does not expose the negotiated TLS 1.3 group"
        base["confidence"] = "unknown"
        return base

    if cipher_name.startswith("ECDHE-"):
        base["name"] = "ECDHE"
        base["status"] = "inferred"
        base["confidence"] = "high"
        base["forward_secrecy"] = True
        base["quantum_resistant"] = False
        base["hybrid"] = False
        return base

    if cipher_name.startswith("DHE-"):
        base["name"] = "DHE"
        base["status"] = "inferred"
        base["confidence"] = "high"
        base["forward_secrecy"] = True
        base["quantum_resistant"] = False
        base["hybrid"] = False
        return base

    if cipher_name.startswith("TLS_RSA_") or cipher_name.startswith("RSA-") or cipher_name in {"AES128-SHA", "AES256-SHA"}:
        base["name"] = "RSA"
        base["status"] = "inferred"
        base["confidence"] = "high"
        base["forward_secrecy"] = False
        base["quantum_resistant"] = False
        base["hybrid"] = False
        return base

    # Otherwise 
    base["status"] = "unknown"
    base["reason"] = "Cipher name does not identify the key exchange"
    base["confidence"] = "unknown"
    return base