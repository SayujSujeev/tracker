from app.extractor import extract_iocs, is_global_ip, refang


SAMPLE = """
See hxxps://malicious-login[.]example-phish[.]com/a and user@corp.test is not used.
Contact analyst@corp-mail.com about 203.0.113.10 and 2001:db8::1.
sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
md5 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CVE-2024-21762 was discussed with LockBit.
rule Demo_Rule { condition: true }
"""


def test_refang_and_extract_types():
    text = refang("hxxps://evil[.]com")
    assert text.startswith("https://evil.com")
    found = {item.ioc_type: item.normalized for item in extract_iocs(SAMPLE, malware=["LockBit"], actors=["LockBit"])}
    assert found["url"].startswith("https://malicious-login.example-phish.com")
    assert found["domain"]
    assert found["email"] == "analyst@corp-mail.com"
    assert found["ipv4"] == "203.0.113.10"
    assert found["ipv6"] == "2001:db8::1"
    assert found["sha256"].startswith("0123456789abcdef")
    assert found["md5"] == "a" * 32
    assert found["cve"] == "CVE-2024-21762"
    assert found["yara"] == "demo_rule"
    assert found["malware_family"] == "lockbit"
    assert not is_global_ip("203.0.113.10")
    assert is_global_ip("8.8.8.8")


def test_hash_is_not_split_into_md5():
    text = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    types = [item.ioc_type for item in extract_iocs(text)]
    assert types.count("sha256") == 1
    assert "md5" not in types


def test_official_domain_is_denied():
    text = "https://starbucks.com/account and starbucks-login.com"
    found = extract_iocs(text, deny_hosts={"starbucks.com"})
    domains = {item.normalized for item in found if item.ioc_type == "domain"}
    assert "starbucks.com" not in domains
    assert "starbucks-login.com" in domains
