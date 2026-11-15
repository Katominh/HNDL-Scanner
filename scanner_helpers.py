import socket, ssl, warnings
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

# =============================================================================================
# CORE FUNCTION SCANS
# =============================================================================================
def default_http(addr):
    """Check if the server supports weak HTTP connections."""
    base = {"status": None, "supported": None, "port": 80}

    try:
        with socket.create_connection((addr.hostname, 80), timeout=5):
            print(f">> [INFO] {addr.hostname} supports weak HTTP on port 80.")
            return {
                "status": "supported",
                "supported": True,
                "reason": None,
                "port": 80,
            }
        
    except Exception as e:
        result = err_result(base, e)
        print_err(addr, "HTTP probe", result, e)
        return result


def default_https(addr):
    """Check if the server supports HTTPS connections."""
    base = {"status": None, "supported": None, "port": addr.port}

    try:
        with tls_connect(addr.hostname, addr.port):
            print(f">> [INFO] {addr.hostname} supports HTTPS on port {addr.port}.")
            return {
                "status": "supported",
                "supported": True,
                "reason": None,
                "port": addr.port,
            }
        
    except Exception as e:
        result = err_result(base, e)
        print_err(addr, "HTTPS probe", result, e)
        return result


def check_tls_version(addr):
    """Check which TLS versions are supported by the server."""
    supported_versions = []
    versions = [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ]

    for name, version in versions:
        base = {
            "name": name,
            "version": None,
            "status": None,
            "supported": None,
            "cipher": None,
        }

        try:
            with tls_connect(addr.hostname, addr.port, tls_version=version) as ssock:
                supported_versions.append({
                    "name": name,
                    "version": ssock.version(),
                    "supported": True,
                    "status": "supported",
                    "reason": None,
                    "cipher": ssock.cipher()[0],
                })
                print(f">> [INFO] {addr.hostname}:{addr.port} supports {ssock.version()}")

        except Exception as e:
            result = err_result(base, e)
            print_err(addr, f"{name} probe", result, e)
            supported_versions.append(result)

    return supported_versions


def check_certificate(addr):
    """Retrieve and inspect the server certificate."""
    base = {
        "status": None,
        "trusted": None,
        "details": None,
        "key_type": None,
        "key_size": None,
    }

    try:
        with tls_connect(addr.hostname, addr.port, verification_mode=ssl.CERT_REQUIRED) as ssock:
            # Get the certificate in human-readable format
            cert_der = ssock.getpeercert(binary_form=True)
            print(f">> [INFO] Certificate for {addr.hostname}:{addr.port} found.")
            cert_info = dict(base)
            cert_info["status"] = "valid"
            cert_info["trusted"] = True
            cert_info["details"] = ssl.DER_cert_to_PEM_cert(cert_der)

            if addr.verbose:
                print(f"-- [VERBOSE] Certificate details:\n{cert_info['details']}")

            # Inspect the public key type and size
            try:
                cert = x509.load_der_x509_certificate(cert_der)
                public_key = cert.public_key()

                if isinstance(public_key, rsa.RSAPublicKey):
                    cert_info["key_type"] = "RSA"
                    cert_info["key_size"] = public_key.key_size
                elif isinstance(public_key, ec.EllipticCurvePublicKey):
                    cert_info["key_type"] = "EC"
                    cert_info["key_size"] = public_key.key_size
                elif isinstance(public_key, ed25519.Ed25519PublicKey):
                    cert_info["key_type"] = "Ed25519"
                    cert_info["key_size"] = 256
                elif isinstance(public_key, ed448.Ed448PublicKey):
                    cert_info["key_type"] = "Ed448"
                    cert_info["key_size"] = 456
                else:
                    cert_info["key_type"] = type(public_key).__name__
                return cert_info

            # Unique handling for certificate parsing errors
            except ValueError as e:
                result = err_result(base, e, cert=True, cert_parse=True)
                print_err(addr, "certificate parsing", result, e)
                return result
            
    except Exception as e:
        result = err_result(base, e, cert=True)
        print_err(addr, "certificate check", result, e)
        return result


def probe_weak_ciphers(addr):
    """Probe legacy cipher suites and preserve uncertain results."""
    supported_ciphers = []
    rejected_ciphers = []
    weak_ciphers = [
        "AES128-SHA",
        "AES256-SHA",
        "DES-CBC3-SHA",
        "RC4-MD5",
        "RC4-SHA",
        "ECDHE-RSA-DES-CBC3-SHA",
        "ECDHE-RSA-AES128-SHA",
        "ECDHE-RSA-AES256-SHA",
    ]

    for cipher in weak_ciphers:
        base = {"cipher": cipher, "status": None}
        try:
            with tls_connect(addr.hostname, addr.port, cipher=cipher):
                print(
                    f">> [INFO] {addr.hostname}:{addr.port} supports weak cipher: {cipher}")
                supported_ciphers.append(dict(base, status="supported", reason=None))

        except Exception as e:
            result = err_result(base, e)
            rejected_ciphers.append(result)
            print_err(addr, f"cipher {cipher} probe", result, e)

    return {
        "supported": supported_ciphers,
        "rejected": rejected_ciphers,
    }


# =============================================================================================
# CONVENIENCE FUNCTION
# =============================================================================================
def tls_connect(hostname, port, tls_version=None, verification_mode=ssl.CERT_NONE, cipher=None):
    """Create a TLS connection with optional version, verification, or cipher."""
    context = ssl.create_default_context()

    # Set verification mode & cipher
    context.check_hostname = (verification_mode == ssl.CERT_REQUIRED)
    context.verify_mode = verification_mode

    if cipher is not None:
        context.set_ciphers(cipher)

    if tls_version is not None:
        with warnings.catch_warnings(): # Suppress warnings for older TLS versions
            warnings.simplefilter("ignore", category=DeprecationWarning)
            context.minimum_version = tls_version
            context.maximum_version = tls_version

    sock = socket.create_connection((hostname, port), timeout=5)
    try:
        return context.wrap_socket(sock, server_hostname=hostname)
    except Exception:
        sock.close()
        raise

# =============================================================================================
# ERROR HANDLING
# =============================================================================================
def print_err(addr, operation, result, error):
    """Log a classified failure when user choose verbose output."""
    if addr.verbose:
        print(f"-- [VERBOSE] {addr.hostname}:{addr.port} {operation}: {result['reason']}: {error}")


def err_result(base, error, cert=False, cert_parse=False):
    """Add shared failure fields to a probe-specific result."""
    status, supported, reason = classify_err(error, cert, cert_parse)
    result = dict(base)
    result["status"] = status
    result["supported"] = supported
    result["reason"] = reason
    result["detail"] = str(error) or None

    # Specifically for cert checks
    if cert:
        if reason == "certificate_validation_failed":
            result["trusted"] = supported
        else:
            result["trusted"] = None
            
    return result


def classify_err(error, cert=False, cert_parse=False):
    """Return a status and reason for a failed probe."""
    # For certs
    if cert_parse:
        return "invalid", None, "certificate_parsing_failed"
    if cert and isinstance(error, ssl.SSLCertVerificationError):
        return "invalid", False, "certificate_validation_failed"

    # For TLS/HTTP probes
    if isinstance(error, (socket.timeout, TimeoutError)):
        return "inconclusive", None, "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "unreachable", None, "connection_refused"
    if isinstance(error, socket.gaierror):
        return "unreachable", None, "name_resolution_failed"
    if isinstance(error, ConnectionResetError):
        return "inconclusive", None, "connection_reset"
    if isinstance(error, ssl.SSLError):
        return "not_supported", False, "tls_negotiation_failed"

    # For others
    return "error", None, "unexpected_error"
