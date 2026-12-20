from filter.utils import drop_covered_domains, exception_hosts, split_plain_domains, whole_domain_hosts

SPYWARE = "https://lists.example/spyware.txt"
BASE = "https://lists.example/base.txt"


def entry(domain, source=BASE):
    return (domain, f"||{domain}^", source)


def test_common_domains_stay_with_potential_trackers():
    radar = {"popular-tracker.example": {"prevalence": 0.02}, "rare.example": {"prevalence": 0.0001}}
    result = split_plain_domains([entry("popular-tracker.example"), entry("rare.example")], radar, 0.005, [SPYWARE])

    assert result["common"] == {"||popular-tracker.example^"}
    assert result["ads"] == ["rare.example"]


def test_domains_are_sorted_by_source_and_kept_once():
    result = split_plain_domains(
        [entry("ads.example"), entry("pixel.example", SPYWARE), entry("both.example", SPYWARE), entry("both.example")],
        {}, 0.005, [SPYWARE])

    assert result["ads"] == ["ads.example", "both.example"]
    assert result["tracking"] == ["pixel.example"]


def test_wildcards_and_invalid_hosts_are_skipped():
    result = split_plain_domains([entry("*.wild.example"), entry("*two-gun.pages.dev"), entry("ok.example"),
                                  entry("1.2.3.4"), entry("bad_host.example")], {}, 0.005, [SPYWARE])

    assert result["ads"] == ["ok.example"]


def test_subdomains_of_a_blocked_domain_are_dropped():
    kept = drop_covered_domains(["ads.example", "cdn.ads.example", "x.y.ads.example", "other.example"], set())

    assert kept == ["||ads.example^", "||other.example^"]


def test_domains_blocked_by_another_section_or_allowed_are_dropped():
    kept = drop_covered_domains(["a.example", "sub.b.example", "c.example", "d.example"],
                                blocked={"a.example", "b.example"}, allowed={"c.example"})

    assert kept == ["||d.example^"]


def test_whole_domain_and_exception_hosts():
    assert whole_domain_hosts(["||ads.example^", "||ads.example^$third-party", "||x.example/path"]) == {"ads.example"}
    assert exception_hosts(["@@||good.example^", "@@||only.example^$domain=site.example", "@@||t.example^$third-party"]) \
        == {"good.example", "t.example"}
