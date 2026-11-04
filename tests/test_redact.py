from app.redact import redact, safe_url


def test_credentials_and_onion_links_are_removed():
    raw = "dump user@boots.com:SecretPass123\npassword=hunter2\nhttp://abc.onion/leak"
    cleaned = redact(raw)
    assert "SecretPass123" not in cleaned
    assert "hunter2" not in cleaned
    assert "user@boots.com" not in cleaned
    assert ".onion" not in cleaned
    assert "[redacted credential]" in cleaned
    assert safe_url("http://abc.onion/leak") == ""
    assert safe_url("https://www.ransomware.live/id/1").startswith("https://")
