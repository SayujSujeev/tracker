from app.risk import band, score_brand, score_cve


def test_brand_score_explains_every_point():
    result = score_brand(
        darkweb_mentions=2,
        malicious_domains=1,
        suspicious_domains=1,
        incidents=1,
        critical_iocs=1,
        max_actor_sophistication=5,
    )
    assert result.score == sum(factor.points for factor in result.factors)
    assert result.level == band(result.score)
    assert "Dark web" in result.summary()
    assert result.level in {"informational", "low", "medium", "high", "critical"}


def test_kev_does_not_double_count_exploitation():
    listed = score_cve(cvss=9.8, kev=True, ransomware=True, exploited=True)
    names = {factor.name: factor.points for factor in listed.factors}
    assert names["CISA KEV listing"] == 25
    assert names["Exploitation report outside KEV"] == 0
    assert listed.level == "critical"


def test_zero_signals_are_informational():
    result = score_brand(
        darkweb_mentions=0,
        malicious_domains=0,
        suspicious_domains=0,
        incidents=0,
        critical_iocs=0,
        max_actor_sophistication=0,
    )
    assert result.score == 0
    assert result.level == "informational"
