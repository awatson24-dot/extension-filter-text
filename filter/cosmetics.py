import re

from .utils import fetch_url

# Hiding rules are written in sections by what they hide, so the extension can turn parts
# of the list on and off ("Cookie banners", "Social widgets", ...). Every part's rules are
# also listed in this order in the file.
HIDE_PARTS = {
    'ads': 'ads_hide',
    'cookies': 'cookie_hide',
    'newsletters': 'newsletter_hide',
    'social': 'social_hide',
    'annoyances': 'annoyance_hide',
    'adult': 'adult_hide',
    'anti_adblock': 'anti_adblock_hide',
}

# "! *** easylist:fanboy-addon/fanboy_social_general_hide.txt ***" or "! easylist_cookie_general_hide.txt"
SECTION_MARKER = re.compile(r'^!\s*(?:\*\*\*\s*)?(?:[\w-]+:)?([\w./-]+\.txt)')


# Syntax a Chrome extension can't use: HTML filtering (##^), rules for some paths only
# (:matches-path) and XPath. Left out rather than carried as dead weight.
# Also AdGuard's CSS rules ("##.nav {top:0}") and :shadow(), which uBlock's syntax and Chrome
# don't have: the extension can't use them, so they only take up room
UNSUPPORTED = re.compile(r'#@?#\^|:matches-path\(|:xpath\(|#@?#[^+].*\s\{[^}]*\}\s*$|:shadow\(')


def part_for_section(name):
    """The part a source list's section belongs to, from its file name."""
    name = name.lower()
    if 'cookie' in name:
        return 'cookies'
    if 'newsletter' in name:
        return 'newsletters'
    if 'social' in name:
        return 'social'
    if any(word in name for word in ('annoyance', 'notifications', 'agegate')):
        return 'annoyances'
    if 'adult' in name:
        return 'adult'
    if 'antiadblock' in name or 'anti_adblock' in name:
        return 'anti_adblock'
    return 'ads'


def cosmetic_filter(sources):
    """Hiding rules from each source, by part.

    sources: [(url, part)], where part None means the source has sections to sort by.
    Returns {part: {'general': [...], 'specific': [...], 'allow': [...]}}; a rule found in
    several sources is kept once, in the first part it was found in.
    """
    parts = {part: {'general': set(), 'specific': set(), 'allow': set()} for part in HIDE_PARTS}
    seen = set()

    for url, fixed_part in sources:
        content = fetch_url(url)
        part = fixed_part or 'ads'

        for line in content.splitlines():
            marker = SECTION_MARKER.match(line)
            if marker and fixed_part is None:
                part = part_for_section(marker.group(1))
                continue
            if line.startswith('!') or line in seen or UNSUPPORTED.search(line):
                continue

            if line.startswith('##'):
                kind = 'general'
            elif '##' in line:
                kind = 'specific'
            elif '#@#' in line:
                kind = 'allow'
            else:
                continue

            seen.add(line)
            parts[part][kind].add(line)

    return {part: {kind: sorted(lines) for kind, lines in kinds.items()} for part, kinds in parts.items()}
