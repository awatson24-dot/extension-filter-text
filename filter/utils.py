from urllib.parse import urljoin
import json
import os
import time

import requests
import re #pattern


class SourceUnavailable(Exception):
    """A source list could not be downloaded. The build stops rather than publish a list without it."""


# Each source is downloaded once per build, so every step sees the same copy
_downloads = {}

all_network_types = []
def annotate_modifier(line, force_third_party=False):
    line = line.strip()
    if not line or line.startswith('!'):
        return line

    if '$' in line:
        filter_part, mods = line.split('$', 1)
        if force_third_party and 'third-party' not in mods:
            mods += ',third-party'
        return f"{filter_part}${mods}"

    is_domain_bound = line.startswith('||') or line.startswith('|http')
    modifier, rtype = '', None

    ext_map = {
        'image': ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico'),
        'script': ('.js',),
        'stylesheet': ('.css',),
        'font': ('.woff', '.woff2', '.ttf', '.otf'),
        'media': ('.mp4', '.webm', '.mp3', '.ogg', '.m4a'),
    }

    for key, exts in ext_map.items():
        if line.endswith(exts):
            modifier = key
            break

    if not modifier and ('?' in line or 'track' in line or 'collect' in line):
        modifier = 'xmlhttprequest'

    if force_third_party or not is_domain_bound:
        modifier = f"{modifier},third-party" if modifier else "third-party"

    return f"{line}${modifier}" if modifier else line

def add_missing_modifier(filter_string: str):
    parts = filter_string.split('$')

    if len(parts) == 1:
        return parts[0] + '$third-party,cookie'

    # Split and normalize modifiers
    modifiers = [m.strip() for m in parts[1].split(',')]

    # Add missing ones
    if 'cookie' not in modifiers:
        modifiers.append('cookie')
    if 'third-party' not in modifiers:
        modifiers.append('third-party')

    return parts[0] + '$' + ','.join(modifiers)

def convert_all_document_everything(filter_string: str) -> tuple:
    line = filter_string.split('$')[0]

    # adds document
    document_line = f'{line}$document'

    # adds popups
    popup_line = f'{line}$popup'

    #adds everything else
    regular = f'{line}'

    return document_line, popup_line, regular

def convert_denyallow_filter_to_exceptions(filter_string: str):
    if '$' not in filter_string:
        return []

    placeholder, mods = filter_string.split('$', 1)
    modifiers = mods.split(',')

    allow_list = next((m for m in modifiers if m.startswith('denyallow=')), None)
    domain_mod = next((m for m in modifiers if m.startswith('domain=')), None)
    other_mods = [m for m in modifiers if not m.startswith('denyallow=') and not m.startswith('domain=')]

    allow_set = set()
    block_set = set()
    if allow_list and domain_mod:
        allowed_domains = allow_list[len("denyallow="):].split('|')
        final_mods = ','.join(other_mods + [domain_mod])

        for domain in allowed_domains:
            base = f"@@||{domain}^"
            rule = f"{base}${final_mods}" if final_mods else base
            allow_set.add(rule)

        # Reconstructed base rule (without denyallow)
        base_rule = f"{placeholder}${final_mods}"
        block_set.add(base_rule)

    return allow_set, block_set

def fetch_url(url, json_mode=False, attempts=3, timeout=60):
    """Downloads a source, retrying a few times. Raises SourceUnavailable if it fails or comes back
    empty, so a slow or broken source stops the build instead of silently leaving its rules out."""
    if url not in _downloads and not url.startswith(('http://', 'https://')):
        # A file in this repository, such as rules/own.txt
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), url)
        try:
            with open(path, encoding='utf-8') as f:
                _downloads[url] = f.read()
        except OSError as e:
            raise SourceUnavailable(f"{url} could not be read: {e}")
    if url not in _downloads:
        last_error = None
        for attempt in range(1, attempts + 1):
            try:
                res = requests.get(url, timeout=timeout)
                res.raise_for_status()
                if not res.text.strip():
                    raise SourceUnavailable(f"{url} returned an empty file")
                _downloads[url] = res.text
                break
            except (requests.RequestException, SourceUnavailable) as e:
                last_error = e
                print(f"[!] Attempt {attempt} to fetch {url} failed: {e}")
                if attempt < attempts:
                    time.sleep(5 * attempt)
        else:
            raise SourceUnavailable(f"Could not download {url}: {last_error}")

    text = _downloads[url]
    if not json_mode:
        return preprocess(text, url)
    try:
        return json.loads(text)
    except ValueError as e:
        raise SourceUnavailable(f"{url} is not valid JSON: {e}")

# What AD-Nante is, for "!#if" blocks in uBlock Origin and AdGuard lists: a Chromium MV3
# extension that understands uBlock's syntax and works like uBlock Origin Lite. Anything not
# named here (Firefox, Safari, mobile, AdGuard apps, HTML filtering...) is false.
LIST_ENV = {
    'env_chromium': True, 'env_mv3': True, 'cap_user_stylesheet': True,
    'ext_ublock': True, 'ext_ubol': True,
}
_DIRECTIVE_TOKEN = re.compile(r'!|&&|\|\||\(|\)|[A-Za-z_][\w-]*')
MAX_INCLUDE_DEPTH = 3


def directive_true(expression, env=LIST_ENV):
    """Evaluates the condition of "!#if": names, !, &&, || and parentheses."""
    tokens = _DIRECTIVE_TOKEN.findall(expression)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def either():
        value = both()
        while peek() == '||':
            take()
            value = both() or value
        return value

    def both():
        value = single()
        while peek() == '&&':
            take()
            value = single() and value
        return value

    def single():
        token = take() if peek() else None
        if token == '!':
            return not single()
        if token == '(':
            value = either()
            if peek() == ')':
                take()
            return value
        return bool(env.get(token, False)) if token else False

    return either() if tokens else False


def preprocess(text, url, depth=0):
    """Applies "!#if / !#else / !#endif" for AD-Nante (see LIST_ENV), and replaces
    "!#include file.txt" with that file, fetched beside the list."""
    out = []
    stack = []   # whether each open block is active
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('!#if'):
            stack.append(directive_true(stripped[4:]) and all(stack))
            continue
        if stripped.startswith('!#else'):
            if stack:
                parent = all(stack[:-1])
                stack[-1] = parent and not stack[-1]
            continue
        if stripped.startswith('!#endif'):
            if stack:
                stack.pop()
            continue
        if not all(stack):
            continue
        if stripped.startswith('!#include'):
            name = stripped[len('!#include'):].strip()
            if depth < MAX_INCLUDE_DEPTH and name and '..' not in name:
                child = urljoin(url, name)
                out.append(preprocess(_download_only(child), child, depth + 1))
            continue
        out.append(line)
    return '\n'.join(out)


def _download_only(url):
    fetch_url(url)
    return _downloads[url]


def further_remove(list1: list, list2: set):
    return {
        line for line in list1
        if line.split('$', 1)[0] not in list2
    }

def get_filter(line):
    parts = line.split('$', 1)

    potential_domain = parts[0]

    url_filter, req_domain = '', []

    if potential_domain.startswith('||'):

        without_prefix = potential_domain[2:]

        if without_prefix.endswith('^'):
            domain_only = without_prefix[:-1]
            url_filter = f"||{domain_only}" if domain_only.endswith('/') else f"||{domain_only}/"

        elif '^*' in without_prefix:
            domain_only, funny_part = without_prefix.split('^*')
            req_domain.append(domain_only)
            url_filter = funny_part

        else:
            domain_only, path = without_prefix.split('/', 1)
            req_domain.append(domain_only)
            url_filter = f"/{path}"

    elif potential_domain.startswith('|'):
        url_filter = potential_domain[1:]

    return url_filter, req_domain, parts[1].split(',') if len(parts) > 1 else []

def remove_redundant_filters(filters) -> tuple:
    popup_patterns = set()
    cleaned_filters = set()

    for rule in filters:
        if '$popup' in rule:
            base = re.sub(r'\$(popup|document).*', '', rule)
            popup_patterns.add(base.strip())


    for rule in filters:
        if '$document' in rule or '$all' in rule:
            base = re.sub(r'\$(popup|document|all).*', '', rule).strip()
            if base in popup_patterns:
                continue  # skip redundant $document
        cleaned_filters.add(rule)

    return separate_filters(cleaned_filters)

def replace_doc_modifier(line):
    if '$' in line:
        before, modifiers = line.split('$', 1)
        # Replace standalone 'doc' safely
        modifiers = re.sub(r'(^|,)\s*doc(?=,|$)', r'\1document', modifiers)

        mods = modifiers.split(',')

        if 'document' in mods and 'popup' in mods:
            mods.remove('document')

        return f"{before}${','.join(mods)}"
    else:
        return line  # no modifiers, return as-is

def separate_filters(filters) -> tuple:
    every_filters = set()
    doc_filters = set()

    for rule in filters:
        if re.search(r"\$.*\bdocument\b", rule):
            doc_filters.add(rule)
        else:
            every_filters.add(rule)

    return every_filters, doc_filters



VALID_HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*")


def split_plain_domains(entries, tracker_data, min_prev, tracking_sources=()):
    """Sorts plain "||domain^" rules, given as (domain, line, source url), into:
    common   - DuckDuckGo sees the domain on at least min_prev of sites
    tracking - from a tracking source list (AdGuard Spyware)
    ads      - everything else (ad servers, popunder and scam domains)
    A domain is only kept once, in the first group it fits."""
    common, tracking, ads = set(), set(), set()
    for domain, line, source in entries:
        domain = domain.lower()
        # Wildcards ("||*.example.com^") and other non-hostnames can't go in a domain list
        if not VALID_HOSTNAME.fullmatch(domain):
            continue
        prevalence = (tracker_data.get(domain) or {}).get('prevalence') or 0
        if prevalence >= min_prev:
            common.add(f"||{domain}^")
        elif source in tracking_sources:
            tracking.add(domain)
        else:
            ads.add(domain)
    tracking -= ads
    return {
        'common': common,
        'ads': sorted(ads),
        'tracking': sorted(tracking),
    }


def parent_domains(domain):
    """'a.b.example.com' -> ['b.example.com', 'example.com', 'com']"""
    parts = domain.split('.')
    return ['.'.join(parts[i:]) for i in range(1, len(parts))]


def drop_covered_domains(domains, blocked, allowed=()):
    """Domains whose rule would do nothing: a parent domain is already blocked (by this list or
    another section), or the list has an exception for exactly that domain. Returns the rest as
    "||domain^" lines, sorted."""
    keep_set = set(domains)
    allowed = set(allowed)
    kept = []
    for domain in sorted(keep_set):
        if domain in allowed or domain in blocked:
            continue
        if any(parent in keep_set or parent in blocked for parent in parent_domains(domain)):
            continue
        kept.append(f"||{domain}^")
    return kept


def whole_domain_hosts(lines):
    """Hosts blocked outright by a plain "||host^" line."""
    hosts = set()
    for line in lines:
        m = re.fullmatch(r"\|\|([a-z0-9.-]+)\^", line.strip())
        if m:
            hosts.add(m.group(1).lower())
    return hosts


def exception_hosts(lines):
    """Hosts with a plain "@@||host^" exception."""
    hosts = set()
    for line in lines:
        m = re.fullmatch(r"@@\|\|([a-z0-9.-]+)\^(\$[a-z0-9,~-]*)?", line.strip())
        if m and not (m.group(2) and 'domain=' in m.group(2)):
            hosts.add(m.group(1).lower())
    return hosts


# ---- $badfilter: a filter that switches another one off ----
#
# "||ads.example^$third-party,badfilter" cancels "||ads.example^$third-party", in any list. List
# maintainers use it to retire a filter that breaks sites, often from another list than the
# one that has it (uBlock's unbreak.txt cancels EasyList filters, for instance).

# Option spellings that mean the same thing
OPTION_ALIASES = {
    '3p': 'third-party', '1p': 'first-party', '~3p': '~third-party', '~1p': '~first-party',
    'xhr': 'xmlhttprequest', '~xhr': '~xmlhttprequest', 'doc': 'document', 'frame': 'subdocument',
    '~frame': '~subdocument', 'css': 'stylesheet', '~css': '~stylesheet', 'ghide': 'generichide',
    'ehide': 'elemhide', 'from': 'domain',
}


def _is_network_filter(line):
    return bool(line) and not line.startswith(('!', '[')) and not re.search(r'#[@?$%]?#|#@?\$#|#%#', line)


def filter_key(line):
    """A network filter in one spelling: options in order, aliases resolved, badfilter left out."""
    line = line.strip()
    if '$' not in line:
        return line
    pattern, options = line.rsplit('$', 1)
    normalized = set()
    for option in options.split(','):
        option = option.strip()
        if not option or option == 'badfilter':
            continue
        name, eq, value = option.partition('=')
        name = OPTION_ALIASES.get(name, name)
        if eq and name in ('domain', 'to', 'denyallow'):
            value = '|'.join(sorted(value.split('|')))
        normalized.add(name + eq + value)
    return pattern + ('$' + ','.join(sorted(normalized)) if normalized else '')


def badfilter_targets(texts):
    """The filters the $badfilter lines in texts switch off, as filter_key()s."""
    targets = set()
    for text in texts:
        for line in text.splitlines():
            line = line.strip()
            if _is_network_filter(line) and '$' in line and 'badfilter' in line.rsplit('$', 1)[1].split(','):
                targets.add(filter_key(line))
    return targets


def drop_badfiltered(lines, targets):
    """lines without the network filters that targets switch off. Returns (kept, dropped)."""
    kept, dropped = [], []
    for line in lines:
        if targets and _is_network_filter(line.strip()) and filter_key(line) in targets:
            dropped.append(line)
        else:
            kept.append(line)
    return kept, dropped
