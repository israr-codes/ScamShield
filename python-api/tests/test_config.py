import pytest
from pydantic import ValidationError

from app.config import Settings


def test_score_thresholds_are_loaded_from_environment_and_ordered(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_SUSPICIOUS_SCORE_THRESHOLD", "24")
    monkeypatch.setenv("SCAMSHIELD_MALICIOUS_SCORE_THRESHOLD", "76")
    settings = Settings(_env_file=None)
    assert settings.suspicious_score_threshold == 24
    assert settings.malicious_score_threshold == 76

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            suspicious_score_threshold=80,
            malicious_score_threshold=80,
        )
