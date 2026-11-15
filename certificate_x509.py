from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa


def check_key_type_size(cert):
    """Check the public key type and size of a certificate."""
    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    elif isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 456
    else:
        return "Unknown", None


def inspect_cer(cert_der):
    """Inspect a DER-encoded certificate and return its details."""
    cert = x509.load_der_x509_certificate(cert_der)
    key_type, key_size = check_key_type_size(cert)
    not_valid_before = cert.not_valid_before_utc
    not_valid_after = cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    details = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": str(cert.serial_number),
        "not_valid_before": not_valid_before.isoformat(),
        "not_valid_after": not_valid_after.isoformat(),
        "not_yet_valid": now < not_valid_before,
        "expired": now > not_valid_after,
        "signature_algorithm": cert.signature_hash_algorithm.name,
        "public_key_type": key_type,
        "public_key_size": key_size,
        "san_dns_names": check_san(cert),
    }
    return details


def check_san(cert):
    """Check the Subject Alternative Name (SAN) extension of a certificate."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []