import socket, ssl
import argparse, warnings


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
    
    # Checklist
    default_connect(args)
    check_tls_version(args)
    check_certificate(args)
    probe_weak_ciphers(args)
    evaluate_quantum_risk(args)

def default_connect(addr):
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((addr.hostname, addr.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
            print(f">> [INFO] Successfully connected to {addr.hostname}:{addr.port} using {ssock.version()}")
            return True
            
    except (socket.timeout, TimeoutError) as e:
        if addr.verbose:
            print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection timed out")
            
    except ssl.SSLError as e:
        if addr.verbose:
            print(f"-- [VERBOSE] SSL error occurred while connecting to {addr.hostname}:{addr.port}: {e}")
    except Exception as e:
        if addr.verbose:
            print(f"** [ERROR] Could not connect to {addr.hostname}:{addr.port}: {e}")
    
    return False

# Check if TLS versions + Looking for TLS 1.3
def check_tls_version(addr):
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

            with socket.create_connection((addr.hostname, addr.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
                print(f">> [INFO] {addr.hostname}:{addr.port} supports {ssock.version()}")
        
        except (socket.timeout, TimeoutError) as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection timed out for {name}")

        except ConnectionResetError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} connection was reset for {name}: {e}")
                
        except ssl.SSLError as e:
            if addr.verbose:
                print(f"-- [VERBOSE] {addr.hostname}:{addr.port} does not support {name}: {e}")

        except Exception as e:
            if addr.verbose:
                print(f"** [ERROR] Could not check {name} for {addr.hostname}:{addr.port}: {e}")

# Check the certificate of the server
def check_certificate(addr):
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((addr.hostname, addr.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=addr.hostname) as ssock:
            cert_der = ssock.getpeercert(binary_form=True)
            print(f">> [INFO] Certificate for {addr.hostname}:{addr.port} found.")
            if addr.verbose:
                print(f"-- [VERBOSE] Certificate details:\n{ssl.DER_cert_to_PEM_cert(cert_der)}")
                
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


# Check for weak HNDL ciphers
def probe_weak_ciphers(addr):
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

# Quantum risk evaluation logic
def evaluate_quantum_risk(addr):
    print(f">> [INFO] Evaluating quantum risk for {addr.hostname}:{addr.port}...")
    # liboqs 
    # placeholder for now
    print(f">> [INFO] Quantum risk evaluation completed for {addr.hostname}:{addr.port}.")
            
if __name__ == "__main__":
    main()