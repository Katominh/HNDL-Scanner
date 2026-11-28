from risk import score_risks


def test_categories_default_to_10_when_no_findings():
    risk_scores = score_risks(10, [])

    assert set(risk_scores) == {"key_exchange", "cipher", "certificate", "protocol"}
    assert all(
        category_score == {"score": 10, "status": "assessed", "basis": []}
        for category_score in risk_scores.values()
    )


def test_category_with_finding_is_scored_and_other_categories_default_to_10():
    risk_scores = score_risks(10, [{
        "category": "protocol",
        "type": "legacy_tls",
        "detail": "TLS 1.0 is enabled",
    }])

    assert risk_scores["protocol"] == {
        "score": 100,
        "status": "assessed",
        "basis": ["TLS 1.0 is enabled"],
    }
    assert risk_scores["key_exchange"]["score"] == 10
    assert risk_scores["cipher"]["score"] == 10
    assert risk_scores["certificate"]["score"] == 10


def test_weak_cipher_unknown_is_recorded_as_unassessed():
    risk_scores = score_risks(10, [{
        "category": "cipher",
        "type": "weak_cipher_unknown",
        "detail": "Cipher probe was inconclusive",
    }])

    assert risk_scores["cipher"] == {
        "score": None,
        "status": "unassessed",
        "basis": ["Cipher probe was inconclusive"],
    }