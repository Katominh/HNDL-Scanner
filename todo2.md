To make this scanner more effective, separate **ordinary TLS hygiene** from **HNDL/PQC readiness**.

## Highest-priority improvements

### 1. Report the actual key-exchange algorithm

Currently `scanner_helpers.py` records the negotiated cipher, but not the key-exchange group.

Add findings such as:

- `ECDHE` or `DHE`
- RSA key transport
- Curve/group, such as `X25519` or `secp256r1`
- Whether the exchange is classical, post-quantum, or hybrid

This is central to HNDL risk. A cipher such as AES-256 does not tell you whether the key exchange is quantum-resistant.

### 2. Distinguish certificate algorithms from key exchange

Report these separately:

```text
Certificate key: ECDSA P-256
Certificate signature: ECDSA/SHA-256
Key exchange: X25519
Traffic cipher: AES-256-GCM
```

Then assess them independently:

- Certificate key/signature: future authentication and impersonation risk
- Key exchange: future decryption of recorded sessions
- Symmetric cipher: current and future confidentiality strength

The parser in `certificate_x509.py` already provides a useful foundation.

### 3. Detect post-quantum or hybrid support

Add a result category such as:

```json
{
  "pqc_status": "not_detected",
  "key_exchange": "X25519",
  "hndl_risk": "high",
  "reason": "Classical key exchange; no post-quantum or hybrid exchange observed"
}
```

Avoid claiming “safe” merely because TLS 1.3 or AES-256 is used. TLS 1.3 improves current security but does not by itself make the key exchange post-quantum.

### 4. Add a data-lifetime risk score

HNDL matters most when data must remain secret for a long time.

Ask the user or accept a command-line option:

```text
--secrecy-years 20
```

Example:

- Public web content: low HNDL impact
- Customer records: medium
- Medical, government, financial, or strategic data: high

This makes the result useful instead of treating every endpoint identically.

### 5. Improve certificate-chain analysis

Check:

- Full chain, not only the leaf certificate
- Root and intermediate signature algorithms
- RSA key size and elliptic-curve type
- SHA-1 or other obsolete signatures
- Key-usage and extended-key-usage fields
- Certificate transparency information, where available
- Revocation status, if appropriate for the scanner’s purpose

### 6. Improve TLS probing accuracy

In `scanner_helpers.py`:

- Prefer TLS 1.2 and TLS 1.3 as the baseline.
- Treat TLS 1.0/1.1 findings as legacy hygiene, not automatically HNDL findings.
- Preserve `unsupported`, `unreachable`, and `inconclusive` separately.
- Record the negotiated protocol, cipher, TLS group, and signature algorithm.
- Always send SNI, which the current `tls_connect` already does through `server_hostname`.
- Consider IPv6 and redirects carefully.

### 7. Make findings explain the evidence

`risk.py` should produce findings like:

```json
{
  "category": "hndl",
  "type": "classical_key_exchange",
  "severity": "high",
  "confidence": "confirmed",
  "evidence": {
    "tls_version": "TLS 1.3",
    "key_exchange": "X25519",
    "traffic_cipher": "AES-256-GCM"
  },
  "detail": "Traffic uses a classical key exchange and may be vulnerable to future harvest-and-decrypt attacks."
}
```

This is better than labeling all weak ciphers “quantum risk.”

## Important limitation

Python’s standard `ssl` module may not expose or support every post-quantum or hybrid algorithm. You may eventually need:

- A newer OpenSSL build with PQC support
- A PQC-enabled TLS library
- An external TLS scanner
- Or a specialized provider such as a hybrid TLS implementation

Do not report PQC support based only on the certificate. PQC readiness must be observed in the **negotiated handshake**.

## Suggested implementation order

1. Record negotiated protocol, cipher, key exchange, and signature details.
2. Refine certificate-chain inspection.
3. Separate TLS hygiene findings from HNDL findings.
4. Add data-retention/secrecy duration input.
5. Add PQC/hybrid detection.
6. Add focused tests for supported, rejected, and inconclusive handshakes.

The most important improvement is this:

> Make the scanner answer not only “Is HTTPS enabled?” but also “How was the session key established, and could recorded traffic be decrypted in the future?”