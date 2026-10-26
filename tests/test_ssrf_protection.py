import pytest

from app.scanner.url_validation import validate_redirect_target, validate_url


@pytest.mark.parametrize(
    "candidate",
    [
        "http://localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "http://169.254.169.254",
        "http://10.0.0.5",
    ],
)
def test_url_validation_rejects_private_and_local_targets(candidate: str) -> None:
    with pytest.raises(ValueError):
        validate_url(candidate)


def test_redirect_validation_rejects_private_targets() -> None:
    with pytest.raises(ValueError):
        validate_redirect_target("https://example.com", "http://localhost:8000")
