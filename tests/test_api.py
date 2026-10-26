from fastapi.testclient import TestClient

from app.api.routes import app
import app.api.routes as routes

client = TestClient(app)


def test_health_check() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scan_endpoint_returns_valid_payload(monkeypatch) -> None:
    def fake_scan(raw_url: str, *, follow_redirects: bool = True):
        assert raw_url == "https://example.com"
        return {
            "scan_id": "",
            "requested_url": "https://example.com",
            "final_url": "https://example.com",
            "status_code": 200,
            "response_time_ms": 240,
            "score": 85,
            "grade": "B",
            "findings": [
                {
                    "header": "X-Content-Type-Options",
                    "status": "present",
                    "severity": "informational",
                    "message": "The header is configured correctly.",
                    "recommendation": "Keep the header value as nosniff.",
                    "example": "X-Content-Type-Options: nosniff",
                }
            ],
            "raw_headers": {"content-type": "text/html; charset=utf-8"},
            "scanned_at": "2024-01-01T00:00:00Z",
            "redirected": False,
        }

    monkeypatch.setattr(routes, "scan_target", fake_scan)

    response = client.post("/api/scan", json={"url": "https://example.com", "follow_redirects": True})
    assert response.status_code == 200
    payload = response.json()
    assert payload["grade"] == "B"
    assert payload["status_code"] == 200
    assert payload["scan_id"]
    assert payload["findings"][0]["header"] == "X-Content-Type-Options"
