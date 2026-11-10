import socket, ssl
import argparse, warnings
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448


def main():
    # Parse user arguments
    parser = argparse.ArgumentParser(description=(
        "HNDL Quantum Vulnerability Scanner - Audits web endpoints for"
        "cryptographic risks."
    ))
    parser.add_argument("hostname", type=str, help="Target hostname or IP address to scan (e.g. google.com).")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port to scan (default: 80, 443).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output for the handshake.")
    args = parser.parse_args()
    
    # Start the scan
    print(
        f">> [STARTING] Starting HAVEST NOW DECRYPT LATER vulnerability scan for {args.hostname}:{args.port}",
        ">> [INFO] Scanning HNDL vulnerabilities...", 
        sep="\n"
    )
    
    # To-Do checklist
    http = default_http(args)
    https = default_https(args)
    tls = check_tls_version(args)
    cert = check_certificate(args)
    ciphers = probe_weak_ciphers(args)
    quantum = evaluate_quantum_risk(args, [http, https, tls, cert, ciphers])


def default_http(addr):
    try:
        with socket.create_connection((addr.hostname, 80), timeout=5):
            print(f">> [INFO] {addr.hostname} supports weak HTTP on port 80.")
            return True
            
    except (socket.timeout, TimeoutError) as e:
        if addr.verbose:
            print(f"-- [VERBOSE] {addr.hostname}:80 connection timed out over HTTP")
            
    except Exception as e:
        if addr.verbose:
            print(f"** [ERROR] Could not connect to {addr.hostname}:80 over HTTP: {e}")
    
    return False

def default_https(addr):
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((addr.hostname, 443), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
            print(f">> [INFO] {addr.hostname} supports {ssock.version()} over HTTPS on port 443.")
            return True
            
    except (socket.timeout, TimeoutError) as e:
        if addr.verbose:
            print(f"-- [VERBOSE] {addr.hostname}:443 connection timed out")
            
    except ssl.SSLError as e:
        if addr.verbose:
            print(f"-- [VERBOSE] SSL error occurred while connecting to {addr.hostname}:443: {e}")
    except Exception as e:
        if addr.verbose:
            print(f"** [ERROR] Could not connect to {addr.hostname}:443: {e}")
    
    return False


# Check if TLS versions + Looking for TLS 1.3
def check_tls_version(addr):
    supported_versions = []
    versions = [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ]
    
    # Check each version attempt
    for name, ver in versions:
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Hide deprecation warnings for TLS 1.0 + 1.1
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=DeprecationWarning)
                context.minimum_version = ver
                context.maximum_version = ver


            with socket.create_connection((addr.hostname, 443), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
                supported_versions.append(ssock.version())
                print(f">> [INFO] {addr.hostname}:443 supports {ssock.version()}")
        
        except (socket.timeout, TimeoutError) as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:443 connection timed out for {name}")

        except ConnectionResetError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:443 connection was reset for {name}: {e}")
                
        except ssl.SSLError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:443 does not support {name}: {e}")

        except Exception as e:
            if addr.verbose:
                print(f"** [ERROR] Could not check {name} for {addr.hostname}:443: {e}")

    return supported_versions


# Check the certificate of the server
def check_certificate(addr):
    cert_info = {}
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((addr.hostname, addr.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
            cert_der = ssock.getpeercert(binary_form=True)
            print(f">> [INFO] Certificate for {addr.hostname}:{addr.port} found.")
            result = ssl.DER_cert_to_PEM_cert(cert_der)
            cert_info['cert'] = result

            if addr.verbose:
                print(f"-- [VERBOSE] Certificate details:\n{result}")

            cert = x509.load_der_x509_certificate(cert_der)
            public_key = cert.public_key()

                
    except (socket.timeout, TimeoutError) as e:
        if addr.verbose:
            print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection timed out for certificate check")

    except ConnectionResetError as e:
        if addr.verbose:
            print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection was reset during certificate check: {e}")

    except ssl.SSLError as e:
        if addr.verbose:
            print(f"-- [VERBOSE] SSL error occurred during certificate check: {e}")

    except Exception as e:
        if addr.verbose:
            print(f"** [ERROR] Could not retrieve certificate for {addr.hostname}:{addr.port}: {e}")

    return cert_info


# Check for weak HNDL ciphers
def probe_weak_ciphers(addr):
    supported_ciphers = []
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
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_ciphers(cipher)

            with socket.create_connection((addr.hostname, addr.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
                print(f">> [INFO] {addr.hostname}:{addr.port} supports weak cipher: {cipher}")
                supported_ciphers.append(cipher)
        
        except (socket.timeout, TimeoutError) as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection timed out for cipher {cipher}")

        except ConnectionResetError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection was reset for cipher {cipher}: {e}")
                
        except ssl.SSLError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} does not support weak cipher {cipher}: {e}")

        except Exception as e:
            if addr.verbose:
                print(f"** [ERROR] Could not check weak cipher {cipher} for {addr.hostname}:{addr.port}: {e}")
    return supported_ciphers


# Quantum risk evaluation logic
def evaluate_quantum_risk(addr, results):
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")
    # liboqs 
    # placeholder for now
    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
            
if __name__ == "__main__":
    main()