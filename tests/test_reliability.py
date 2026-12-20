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
