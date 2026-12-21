import pytest
import requests

from filter import utils
from filter.checks import REQUIRED_SECTIONS, ListCheckFailed, check_list, section_counts


def build_list(counts):
    """A list with the given number of rules in each section."""
    lines = ["! Title: test"]
    for name, count in counts.items():
        lines += ["!", f"! {name}.txt", "!"] + [f"||rule{i}.{name}.example^" for i in range(count)]
    return "\n".join(lines) + "\n"


FULL = {name: 100 for name in REQUIRED_SECTIONS}


class FakeResponse:
    def __init__(self, text, status=200):
        self.text, self.status = text, status

    def raise_for_status(self):
        if self.status >= 400:
            raise requests.HTTPError(f"{self.status}")


@pytest.fixture(autouse=True)
def fresh_downloads(monkeypatch):
    monkeypatch.setattr(utils, "_downloads", {})
    monkeypatch.setattr(utils.time, "sleep", lambda seconds: None)


def test_a_source_that_keeps_failing_stops_the_build(monkeypatch):
    def fail(url, timeout):
        raise requests.ConnectionError("timed out")
    monkeypatch.setattr(utils.requests, "get", fail)

    with pytest.raises(utils.SourceUnavailable):
        utils.fetch_url("https://lists.example/list.txt")


def test_an_empty_download_counts_as_a_failure(monkeypatch):
    monkeypatch.setattr(utils.requests, "get", lambda url, timeout: FakeResponse("  \n"))

    with pytest.raises(utils.SourceUnavailable):
        utils.fetch_url("https://lists.example/list.txt")


def test_a_failed_attempt_is_retried(monkeypatch):
    answers = [requests.ConnectionError("blip"), FakeResponse("||ads.example^")]

    def get(url, timeout):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(utils.requests, "get", get)

    assert utils.fetch_url("https://lists.example/list.txt") == "||ads.example^"


def test_each_source_is_downloaded_once_per_build(monkeypatch):
    calls = []
    monkeypatch.setattr(utils.requests, "get", lambda url, timeout: calls.append(url) or FakeResponse('{"a": 1}'))

    utils.fetch_url("https://lists.example/data.json")
    assert utils.fetch_url("https://lists.example/data.json", json_mode=True) == {"a": 1}
    assert len(calls) == 1


def test_a_complete_list_passes():
    summary = check_list(build_list(FULL), build_list(FULL))
    assert len(summary) == len(REQUIRED_SECTIONS)


def test_an_empty_section_fails():
    counts = {**FULL, "misc": 0}
    with pytest.raises(ListCheckFailed, match="misc is missing or empty"):
        check_list(build_list(counts))


def test_a_missing_section_fails():
    counts = {name: n for name, n in FULL.items() if name != "easyprivacy_general"}
    with pytest.raises(ListCheckFailed, match="easyprivacy_general"):
        check_list(build_list(counts))


def test_a_section_that_shrinks_sharply_fails():
    with pytest.raises(ListCheckFailed, match="script shrank from 100 to 50"):
        check_list(build_list({**FULL, "script": 50}), build_list(FULL))


def test_normal_day_to_day_changes_pass():
    check_list(build_list({**FULL, "script": 90, "misc": 120}), build_list(FULL))


def test_section_counts_ignore_comments_and_blank_lines():
    text = "! Title\n!\n! misc.txt\n!\n||a.example^\n\n! a comment\n||b.example^\n"
    assert section_counts(text) == {"misc": 2}


# "!#if" and "!#include" in uBlock Origin and AdGuard lists

from filter import utils as list_utils


def test_directives_follow_adnante(monkeypatch):
    assert list_utils.directive_true("env_chromium && !env_mobile")
    assert not list_utils.directive_true("env_firefox")
    assert not list_utils.directive_true("(adguard_app_ios || adguard_ext_safari)")
    assert list_utils.directive_true("(!adguard_app_windows && !adguard_app_mac)")
    assert not list_utils.directive_true("cap_html_filtering")


def test_includes_are_inlined_and_if_blocks_applied(monkeypatch):
    files = {
        "https://lists.example/f/main.txt": "a\n!#include part.txt\n!#if env_mobile\n!#include mobile.txt\n!#endif\nz",
        "https://lists.example/f/part.txt": "b\n!#if env_firefox\nfirefox-only\n!#else\nc\n!#endif",
        "https://lists.example/f/mobile.txt": "mobile-only",
    }
    monkeypatch.setattr(list_utils, "_downloads", dict(files))

    assert list_utils.fetch_url("https://lists.example/f/main.txt").splitlines() == ["a", "b", "c", "z"]


def test_own_rules_are_read_from_the_repository_and_win(monkeypatch):
    from filter.cosmetics import cosmetic_filter
    from filter.filter import OWN_RULES
    monkeypatch.setattr(utils, "_downloads", {"https://list.example/a.txt": "youtube.com##ytd-ad-slot-renderer\nsite.example##.ad\n"})
    rules = cosmetic_filter([(OWN_RULES, "ads"), ("https://list.example/a.txt", "annoyances")])
    assert "youtube.com##ytd-ad-slot-renderer" in rules["ads"]["specific"]
    # Kept once, in the part of the first source that has it
    assert "youtube.com##ytd-ad-slot-renderer" not in rules["annoyances"]["specific"]
    assert "site.example##.ad" in rules["annoyances"]["specific"]


def test_a_missing_repository_file_stops_the_build(monkeypatch):
    monkeypatch.setattr(utils, "_downloads", {})
    with pytest.raises(utils.SourceUnavailable):
        utils.fetch_url("rules/missing.txt")


def test_hiding_rules_chrome_cannot_use_are_left_out(monkeypatch):
    from filter.cosmetics import cosmetic_filter
    monkeypatch.setattr(utils, "_downloads", {"https://list.example/a.txt": "\n".join([
        "abcnews.com##.navigation--has-subnav {top:0;}",
        "example.com##body[class]:shadow(div[id])",
        "example.com##.ad",
        'example.com##div[data-x="{a}"]',
    ])})
    rules = cosmetic_filter([("https://list.example/a.txt", "ads")])["ads"]["specific"]
    assert rules == ['example.com##.ad', 'example.com##div[data-x="{a}"]']


def test_standin_filters_are_kept_when_the_extension_has_the_file():
    from filter.network import standin_rules
    kept = standin_rules(
        redirects={
            "||imasdk.googleapis.com/js/sdkloader/ima3.js$script,redirect=google-ima.js",
            "||ads.example^$image,redirect=1x1.gif:5",
            "||pop.example^$script,redirect=popads.net.js",          # no such stand-in
        },
        redirect_rules={
            "||brightline.tv^$3p,xhr,redirect-rule=noop.json",       # blocked elsewhere
            "||other.example^$xhr,redirect-rule=noop.json",          # not blocked: uBlock wouldn't redirect it
        },
        blocked={"||brightline.tv^"})
    assert kept == [
        "||ads.example^$image,redirect=1x1.gif:5",
        "||brightline.tv^$3p,xhr,redirect=noop.json",
        "||imasdk.googleapis.com/js/sdkloader/ima3.js$script,redirect=google-ima.js",
    ]



def test_badfilter_switches_off_the_same_filter_in_any_spelling():
    targets = utils.badfilter_targets([
        "||ads.example^$3p,xhr,badfilter\n/1.gif?$badfilter\n||site.example^$domain=b.com|a.com,badfilter\n",
    ])
    lines = [
        "! comment",
        "||ads.example^$xmlhttprequest,third-party",        # same filter, other spelling and order
        "||ads.example^$third-party",                         # different options: kept
        "/1.gif?",
        "/1.gif?$image",                                      # different options: kept
        "||site.example^$domain=a.com|b.com",
        "example.com##/1.gif?",                               # a hiding rule, never touched
    ]
    kept, dropped = utils.drop_badfiltered(lines, targets)
    assert dropped == ["||ads.example^$xmlhttprequest,third-party", "/1.gif?", "||site.example^$domain=a.com|b.com"]
    assert kept == ["! comment", "||ads.example^$third-party", "/1.gif?$image", "example.com##/1.gif?"]


def test_badfilter_lines_in_hiding_rules_are_not_targets():
    assert utils.badfilter_targets(["example.com##.ad$badfilter\n! ||x^$badfilter\n"]) == set()


def test_hide_switches_are_collected_once():
    from filter.network import hide_switches
    found = hide_switches([
        "@@||tvtoday.de^$ghide\n@@||a.example^$generichide,domain=a.example\n||ads.example^$generichide\n",
        "@@||tvtoday.de^$ghide\n@@||b.example^$script\nexample.com#@#.ad\n@@||c.example^$elemhide\n",
    ])
    assert found == ["@@||a.example^$generichide,domain=a.example", "@@||c.example^$elemhide", "@@||tvtoday.de^$ghide"]


def test_tracking_tags_are_collected_once_without_ones_elsewhere():
    from filter.network import tracking_tags
    found = tracking_tags([
        "$removeparam=fbclid\n||shop.example^$removeparam=ref\n@@||needs.example^$removeparam\n"
        "||api.example^$xhr,removeparam=ad\n||ads.example^\nexample.com##.removeparam\n! $removeparam=x\n",
        "$removeparam=fbclid\n$queryprune=gclid\n",
    ], elsewhere=["||api.example^$xhr,removeparam=ad"])
    assert found == ["$queryprune=gclid", "$removeparam=fbclid", "@@||needs.example^$removeparam", "||shop.example^$removeparam=ref"]
