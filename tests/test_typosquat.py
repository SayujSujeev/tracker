from app.typosquat import classify_domain, generate_candidates


def test_examples_are_generated_and_classified():
    starbucks = generate_candidates("Starbucks", ["starbucks.com"], limit=20)
    boots = generate_candidates("Boots", ["boots.com"], limit=20)
    hm = generate_candidates("H&M", ["hm.com"], limit=20)
    alshaya = generate_candidates("Alshaya", ["alshaya.com"], limit=20)
    assert "starbucks-login.com" in starbucks
    assert "boots-security-check.com" in boots
    assert "hm-secure-login.com" in hm
    assert "alshaya-vpn-login.com" in alshaya
    official = classify_domain("starbucks.com", brand_name="Starbucks", official_domains=["starbucks.com"])
    lookalike = classify_domain("starbucks-login.com", brand_name="Starbucks", official_domains=["starbucks.com"])
    assert official.classification == "legitimate"
    assert lookalike.classification == "suspicious"
    assert lookalike.confidence >= 0.7
    malicious = classify_domain(
        "starbucks-login.com",
        brand_name="Starbucks",
        official_domains=["starbucks.com"],
        reputation={"malicious": 6},
    )
    assert malicious.classification == "malicious"
