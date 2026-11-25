from argparse import Namespace

from key_exchange import infer_key_exchange
from risk import evaluate_quantum_risk


def test_forward_secrecy():
    result = infer_key_exchange("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2")

    assert result["name"] == "ECDHE"
    assert result["status"] == "inferred"
    assert result["forward_secrecy"] is True
    assert result["quantum_resistant"] is False
    assert result["hybrid"] is False


def test_rsa():
    result = infer_key_exchange("AES256-SHA", "TLSv1.2")

    assert result["name"] == "RSA"
    assert result["forward_secrecy"] is False


def test_tls13():
    result = infer_key_exchange("TLS_AES_256_GCM_SHA384", "TLSv1.3")

    assert result["status"] == "unavailable"
    assert result["group"] is None
    assert result["quantum_resistant"] is None


def test_unknown_cipher():
    result = infer_key_exchange("UNKNOWN-CIPHER", "TLSv1.2")

    assert result["status"] == "unknown"
    assert result["confidence"] == "unknown"


def test_legacy_tls():
    results = {
        "tls_versions": [{
            "name": "TLS 1.0",
            "supported": False,
            "status": "not_supported",
            "reason": "tls_negotiation_failed",
        }],
        "ciphers": {"supported": [], "rejected": []},
        "certificate": {}
    }

    findings = evaluate_quantum_risk(Namespace(hostname="example.com", port=443), results)

    assert not any(finding["category"] == "protocol" for finding in findings)
