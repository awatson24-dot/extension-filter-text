# Checks a freshly built list before it replaces the published one. A source that changed
# its format, or a section marker that was renamed, shows up as an empty or shrunken section.
import re

HEADER = re.compile(r"^!\s*([\w.-]+)\.txt\b")

# Sections that must never be empty. The small ones (newsletters, anti-adblock third-party)
# are left out, since a few lines coming and going there is normal.
REQUIRED_SECTIONS = [
    "easylist_cookie_general_block", "easylist_cookie_specific_block", "easylist_cookie_thirdparty",
    "easyprivacy_general", "easyprivacy_specific", "adult_third_party", "adult_specific_block",
    "general_third_party", "script", "misc", "custom_tracking_pattern", "social_general_block",
    "anti_adblock_blocklist", "general_allowlist",
    "ads_hide", "cookie_hide", "newsletter_hide", "social_hide", "annoyance_hide",
    "ad_servers", "tracking_servers", "ad_standins", "hide_switches", "url_tracking",
]

# The new list may not lose more than this share of the previous list's rules, overall or in
# any required section
MAX_SHRINK = 0.25


class ListCheckFailed(Exception):
    """The built list looks broken, so it is not published."""


def section_counts(text):
    """Rules per "! name.txt" section, ignoring comments and blank lines."""
    counts, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        header = HEADER.match(line)
        if header:
            current = header.group(1)
            counts.setdefault(current, 0)
        elif line and not line.startswith("!") and current:
            counts[current] += 1
    return counts


def check_list(text, previous_text=None):
    """Raises ListCheckFailed if the list is broken. Returns a summary, one line per section."""
    counts = section_counts(text)
    problems = [f"section {name} is missing or empty" for name in REQUIRED_SECTIONS if not counts.get(name)]

    if previous_text:
        before = section_counts(previous_text)
        total_now, total_before = sum(counts.values()), sum(before.values())
        if total_before and total_now < total_before * (1 - MAX_SHRINK):
            problems.append(f"the list shrank from {total_before} to {total_now} rules")
        for name in REQUIRED_SECTIONS:
            if before.get(name) and counts.get(name, 0) < before[name] * (1 - MAX_SHRINK):
                problems.append(f"section {name} shrank from {before[name]} to {counts.get(name, 0)} rules")

    if problems:
        raise ListCheckFailed("; ".join(problems))
    return [f"{count:8d}  {name}" for name, count in counts.items()]
