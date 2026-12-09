from engine import config

SCAN = {"url": "https://sbi.bank.in"}


def test_valid_request_is_accepted(client, token):
    response = client.post("/scan", json=SCAN, headers={config.TOKEN_HEADER: token})
    assert response.status_code == 200
    assert response.json()["verdict"] == "safe"
    assert "charset=utf-8" in response.headers["content-type"]


def test_missing_token_is_rejected(client):
    assert client.post("/scan", json=SCAN).status_code == 401


def test_wrong_token_is_rejected(client):
    response = client.post("/scan", json=SCAN, headers={config.TOKEN_HEADER: "wrong"})
    assert response.status_code == 401


def test_foreign_host_is_rejected(client, token):
    headers = {config.TOKEN_HEADER: token, "Host": "evil.example:8000"}
    assert client.post("/scan", json=SCAN, headers=headers).status_code == 403


def test_website_origin_is_rejected(client, token):
    headers = {config.TOKEN_HEADER: token, "Origin": "https://evil.example"}
    assert client.post("/scan", json=SCAN, headers=headers).status_code == 403


def test_unpaired_extension_origin_is_rejected(client, token):
    # No extension ID is configured yet (Phase 5), so no browser origin is allowed.
    headers = {config.TOKEN_HEADER: token, "Origin": "chrome-extension://abcdef"}
    assert client.post("/scan", json=SCAN, headers=headers).status_code == 403


def test_url_too_long_is_rejected(client, token):
    body = {"url": "http://example.com/" + "a" * 2048}
    response = client.post("/scan", json=body, headers={config.TOKEN_HEADER: token})
    assert response.status_code == 422


def test_health_reveals_no_secrets(client, token):
    response = client.get("/health")
    assert response.status_code == 200
    assert token not in response.text
    assert response.json()["services"] == {
        "gemini": False,
        "safe_browsing": False,
        "virustotal": False,
    }
