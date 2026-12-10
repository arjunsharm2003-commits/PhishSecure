"""Phase 5: the Chrome extension's fixed ID, its manifest, its code rules and pairing."""

import base64
import hashlib
import json
import re

from engine import config

EXTENSION_DIR = config.PROJECT_ROOT / "extension"
MANIFEST = json.loads((EXTENSION_DIR / "manifest.json").read_text(encoding="utf-8"))
SCAN = {"url": "https://sbi.bank.in"}


def chrome_extension_id(public_key_base64: str) -> str:
    """How Chrome turns the manifest "key" into the extension ID: SHA-256 of the key,
    first 32 hex digits, and each digit 0-f becomes a letter a-p."""
    digest = hashlib.sha256(base64.b64decode(public_key_base64)).hexdigest()[:32]
    return "".join(chr(ord("a") + int(digit, 16)) for digit in digest)


def test_extension_id_matches_manifest_key():
    assert chrome_extension_id(MANIFEST["key"]) == config.EXTENSION_ID


def test_manifest_permissions_are_exactly_the_documented_ones():
    # docs/tech-stack.md. Changing these needs the founder's approval (CLAUDE.md).
    assert MANIFEST["manifest_version"] == 3
    assert sorted(MANIFEST["permissions"]) == ["scripting", "storage", "tabs", "webNavigation"]
    assert sorted(MANIFEST["host_permissions"]) == ["<all_urls>", "http://127.0.0.1:8000/*"]


def test_extension_code_follows_the_safety_rules():
    for path in EXTENSION_DIR.glob("*.*"):
        if path.suffix not in {".js", ".html"}:
            continue
        code = path.read_text(encoding="utf-8")
        # No HTML injection and no code from strings.
        # (".innerHTML" with the dot = real use; the bare word may appear in comments.)
        assert not re.search(r"\.(inner|outer)HTML|insertAdjacentHTML", code), path.name
        assert not re.search(r"\beval\(|new Function\(", code), path.name
        # No remote scripts / CDNs (MV3 rule): every <script src> is a local file.
        for src in re.findall(r"<script[^>]*src=\"([^\"]+)\"", code):
            assert "//" not in src, f"{path.name} loads remote script {src}"
        # The only server the extension may talk to is the engine on this PC.
        for url in re.findall(r"https?://[^\s\"'`)]+", code):
            assert url.startswith("http://127.0.0.1:8000"), f"{path.name} mentions {url}"


def test_new_install_allows_only_our_extension_origin():
    assert config.allowed_origins() == [f"chrome-extension://{config.EXTENSION_ID}"]


def test_old_config_without_extension_id_gets_it_filled_in(tmp_path, monkeypatch):
    # Installs from Phases 1-4 saved "extension_id": "" (which allows no browser origin).
    monkeypatch.setenv("PHISHSECURE_DATA_DIR", str(tmp_path))
    (tmp_path / "config.json").write_text(
        json.dumps({"api_token": "a" * 64, "extension_id": ""}), encoding="utf-8"
    )
    config._load_app_config.cache_clear()
    assert config.api_token() == "a" * 64  # the existing token is kept
    assert config.allowed_origins() == [f"chrome-extension://{config.EXTENSION_ID}"]
    saved = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert saved["extension_id"] == config.EXTENSION_ID


def test_our_extension_origin_is_accepted(client, token):
    headers = {config.TOKEN_HEADER: token, "Origin": f"chrome-extension://{config.EXTENSION_ID}"}
    response = client.post("/scan", json=SCAN, headers=headers)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == (
        f"chrome-extension://{config.EXTENSION_ID}"
    )


def test_pair_check_accepts_only_the_right_token(client, token):
    assert client.get("/pair-check", headers={config.TOKEN_HEADER: token}).json() == {
        "paired": True
    }
    assert client.get("/pair-check").status_code == 401
    assert client.get("/pair-check", headers={config.TOKEN_HEADER: "b" * 64}).status_code == 401


def test_pair_check_rejects_websites(client, token):
    headers = {config.TOKEN_HEADER: token, "Origin": "https://evil.example"}
    assert client.get("/pair-check", headers=headers).status_code == 403


def test_gmail_content_script_runs_only_on_show_original():
    # Phase 6: one content script, only on Gmail's "Show original" page (view=om).
    assert MANIFEST["content_scripts"] == [
        {
            "matches": ["https://mail.google.com/*"],
            "include_globs": ["*view=om*"],
            "js": ["shared.js", "gmail_original.js"],
            "css": ["gmail_banner.css"],
            "run_at": "document_idle",
        }
    ]
    code = (EXTENSION_DIR / "gmail_original.js").read_text(encoding="utf-8")
    # It asks the background for an email check only, and never calls the engine itself.
    assert re.findall(r'type: "(\w+)"', code) == ["checkEmail"]
    assert "fetch(" not in code


def test_background_accepts_check_email_only_from_show_original():
    code = (EXTENSION_DIR / "background.js").read_text(encoding="utf-8")
    assert 'page.hostname === "mail.google.com"' in code
    assert 'page.searchParams.get("view") === "om"' in code
    assert "if (!isFromOurPages(sender))" in code  # content scripts get nothing else
