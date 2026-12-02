from unittest.mock import patch

from scan import run_scan


def test_run_scan_returns_structured_results():
    with (
        patch("scan.default_http", return_value={"supported": False}),
        patch("scan.default_https", return_value={"supported": True}),
        patch("scan.check_tls_version", return_value=[]),
        patch("scan.check_certificate", return_value={}),
        patch("scan.probe_weak_ciphers", return_value={"supported": [], "rejected": []}),
        patch("scan.evaluate_quantum_risk", return_value=[]),
        patch("scan.score_risks", return_value={"key_exchange": {"score": 10}}),
    ):
        result = run_scan("example.com", 443, 10)

    assert result["host"] == "example.com"
    assert result["port"] == 443
    assert result["https"]["supported"] is True
    assert result["findings"] == []
    assert result["risk_scores"]["key_exchange"]["score"] == 10