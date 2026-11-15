
Use this order. Do not start with `liboqs`; first make the classical TLS measurements reliable.

## Phase 0: The roles

### `ssl` module

Python’s built-in `ssl` module performs the actual TLS connection:

```python
with socket.create_connection((host, port)) as sock:
    with context.wrap_socket(sock, server_hostname=host) as tls:
        print(tls.version())
        print(tls.cipher())
```

It tells you what the website negotiated.

### `cryptography` module

`cryptography` analyzes cryptographic objects such as certificates and keys. It does not scan a website by itself.

### `liboqs` / `liboqs-python`

`liboqs` implements post-quantum algorithms. The Python wrapper is commonly imported as:

```python
import oqs
```

It is useful for:

- Testing post-quantum KEMs locally
- Testing post-quantum signatures locally
- Comparing key, ciphertext, signature, and performance sizes
- Building a lab prototype

It does **not** automatically inspect arbitrary websites. Your normal Python TLS connection will not become post-quantum merely because `oqs` is installed.

---

# Phase 1: Fix the scanner’s basic correctness

## Done

# Phase 2: Improve X.509 analysis with `cryptography`

Your current certificate code identifies RSA and EC keys, but it should collect more fields.

## Certificate fields to inspect

```python
from cryptography import x509

cert = x509.load_der_x509_certificate(cert_der)

certificate_info = {
    "subject": cert.subject.rfc4514_string(),
    "issuer": cert.issuer.rfc4514_string(),
    "serial_number": str(cert.serial_number),
    "not_before": cert.not_valid_before_utc.isoformat(),
    "not_after": cert.not_valid_after_utc.isoformat(),
    "signature_algorithm": cert.signature_hash_algorithm.name,
}
```

Check the Subject Alternative Name:

```python
try:
    san = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value

    certificate_info["dns_names"] = san.get_values_for_type(
        x509.DNSName
    )
except x509.ExtensionNotFound:
    certificate_info["dns_names"] = []
```

## Classify the public key

```python
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    ed448,
    rsa,
)

public_key = cert.public_key()

if isinstance(public_key, rsa.RSAPublicKey):
    key_type = "RSA"
    key_size = public_key.key_size
elif isinstance(public_key, ec.EllipticCurvePublicKey):
    key_type = "EC"
    key_size = public_key.key_size
elif isinstance(public_key, ed25519.Ed25519PublicKey):
    key_type = "Ed25519"
    key_size = None
elif isinstance(public_key, ed448.Ed448PublicKey):
    key_type = "Ed448"
    key_size = None
else:
    key_type = type(public_key).__name__
    key_size = None
```

## Initial certificate findings

Report these separately from HNDL findings:

- Expired certificate
- Certificate not yet valid
- Missing SAN
- SHA-1 signature
- RSA key smaller than 2048 bits
- Missing server-authentication usage
- Hostname not present in SAN

A certificate issue is not automatically an HNDL issue.

---

# Phase 3: Record the negotiated TLS facts

After the TLS connection succeeds, collect:

```python
tls_version = tls.version()
cipher_name, cipher_protocol, cipher_bits = tls.cipher()
```

Store them in the scan result.

## Interpret the results correctly

Examples:

- `TLS_RSA_WITH_AES_256_GCM_SHA384`
  - RSA key transport
  - Important HNDL concern because it lacks forward secrecy

- `ECDHE-RSA-AES256-GCM-SHA384`
  - ECDHE provides classical forward secrecy
  - RSA is used for authentication, not session-key transport

- `TLS_AES_256_GCM_SHA384`
  - TLS 1.3 symmetric cipher
  - The Python standard library may not expose the TLS 1.3 key-exchange group directly

- `X25519`
  - Classical elliptic-curve key exchange
  - Not post-quantum safe

A key distinction:

> An RSA certificate does not necessarily mean RSA key exchange is being used.

For example, an RSA certificate can authenticate an `ECDHE-RSA` handshake.

---

# Phase 4: Separate findings by category

Do not put everything into one “quantum risk” score.

Use categories such as:

```text
certificate
protocol
cipher
key_exchange
post_quantum
```

Example findings:

```text
TLS 1.0 enabled                    -> protocol / high
3DES enabled                       -> cipher / high
RSA key transport                  -> key_exchange / high HNDL
ECDHE used                         -> key_exchange / classical forward secrecy
TLS 1.3 with X25519                -> key_exchange / not post-quantum
No PQ or hybrid evidence           -> post_quantum / informational
Expired certificate                -> certificate / high
```

The scanner cannot prove that traffic was harvested. It can only identify whether recorded traffic could potentially be decrypted later.

---

# Phase 5: Add focused tests

Before adding `liboqs`, test the existing scanner with:

1. A valid modern HTTPS site
2. An invalid or expired certificate endpoint
3. A local test server with TLS 1.2
4. A local test server with TLS 1.3
5. A hostname whose certificate does not match

Tests should verify returned data, not only printed output.

---

# Phase 6: Install and understand `liboqs`

Use a virtual environment on Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install cryptography liboqs-python
```

The Python package may require a compatible native `liboqs` installation. Treat installation errors separately from scanner errors.

Check the import:

```powershell
python -c "import oqs; print(oqs.get_enabled_KEM_mechanisms())"
```

If the import fails, do not silently disable post-quantum checks. Report that the PQ capability test is unavailable.

---

# Phase 7: Use `liboqs` first as a local KEM test

A KEM—Key Encapsulation Mechanism—lets two parties establish a shared secret without transmitting that secret directly.

Basic local test:

```python
import oqs

algorithm = "ML-KEM-768"
message = b"HNDL scanner test"

with oqs.KeyEncapsulation(algorithm) as server:
    public_key = server.generate_keypair()
    ciphertext, server_secret = server.encap_secret(public_key)

    with oqs.KeyEncapsulation(algorithm) as client:
        client_secret = client.decap_secret(ciphertext)

assert server_secret == client_secret
print(f"{algorithm} KEM round trip succeeded")
```

Conceptually:

1. Server generates a public/private key pair.
2. Client uses the public key to create a ciphertext and shared secret.
3. Server decapsulates the ciphertext.
4. Both sides should produce the same shared secret.

This tests whether your environment can perform a post-quantum exchange. It does **not** prove that a website supports ML-KEM.

---

# Phase 8: Test post-quantum signatures separately

Signatures authenticate data; they do not establish an encryption key.

```python
import oqs

algorithm = "ML-DSA-65"
message = b"certificate authentication test"

with oqs.Signature(algorithm) as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)

    valid = signer.verify(message, signature, public_key)

print(f"Signature valid: {valid}")
```

This is the post-quantum equivalent of testing authentication. It is separate from the KEM test.

In the future, a certificate ecosystem might use post-quantum signatures, while a TLS handshake uses a post-quantum KEM. They solve different problems.

---

# Phase 9: Add `liboqs` to the scanner carefully

Initially, add a local capability section:

```python
def check_post_quantum_capabilities():
    import oqs

    return {
        "kem_algorithms": oqs.get_enabled_KEM_mechanisms(),
        "signature_algorithms": oqs.get_enabled_sig_mechanisms(),
    }
```

Then perform a KEM round-trip and report:

```text
Local PQ support:
- ML-KEM-768: available
- ML-DSA-65: available

Remote endpoint:
- PQ support: not determined by this Python TLS probe
```

That distinction is essential.

Do not label a remote site “post-quantum vulnerable” merely because your local machine supports `liboqs`.

---

# Recommended implementation order

1. ~~Fix port handling and repeated TLS connection logic.~~
2. ~~Return structured scan results.~~
3. ~~Collect TLS version and negotiated cipher.~~
4. ~~Improve X.509 parsing and certificate validation.~~
5. Add separate certificate, protocol, cipher, and HNDL findings.
6. Add tests against known TLS configurations.
7. Add `liboqs` installation and local KEM tests.
8. Add local post-quantum signature tests.
9. Only then investigate a PQ-capable TLS library or proxy for remote hybrid-handshake testing.

The most important architectural rule is:

> `ssl` measures the remote TLS endpoint, `cryptography` analyzes certificates and keys, and `liboqs` tests post-quantum primitives. They complement one another but are not interchangeable.