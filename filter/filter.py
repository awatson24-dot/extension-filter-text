# Builds adnante-filter.txt from the source lists below. Run from the repository root:
#   python -m filter.filter
import os
import re
import sys

from datetime import datetime
from .network import network_dynamic, just_anti_adblock
from .cookies import cookies_rules, cookie_static
from .cosmetics import cosmetic_filter, HIDE_PARTS
from .utils import further_remove, add_missing_modifier, SourceUnavailable, drop_covered_domains, \
    whole_domain_hosts, exception_hosts, fetch_url, badfilter_targets, drop_badfiltered
from .network import UNBREAK_LIST, hide_switches, tracking_tags
from .checks import check_list, ListCheckFailed

url_dict = {
        "phishing" : "https://malware-filter.gitlab.io/malware-filter/phishing-filter-agh.txt",
        "malicious" : "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh.txt"
        }

# AdGuard Base in uBlock Origin's syntax: AdGuard's own (#%#//scriptlet, $jsonprune...) can't run
# in AD-Nante. From AdGuard's GitHub copy, since filters.adtidy.org turns away busy clients.
ADGUARD_BASE = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/ublock/filters/2.txt"
UBLOCK = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/"
OWN_RULES = "rules/own.txt"
ANTI_ADBLOCK = "https://easylist-downloads.adblockplus.org/antiadblockfilters.txt"
COOKIE_MONSTER = "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt"
# AdGuard URL Tracking filter: tracking tags ($removeparam) taken off addresses. From AdGuard's
# GitHub copy, like AdGuard Base.
URL_TRACKING = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/ublock/filters/17_optimized.txt"

# collection of different filter lists including AdGuard, Fanboy, uBlockOrigin uAssets and Yokoffing's filter lists.
# network_dynamic reads these by position: [1] is Fanboy Ultimate, and exceptions come from the
# last three, so new sources go in the middle.
filter_lists = [
    ADGUARD_BASE,
    "https://www.fanboy.co.nz/r/fanboy-ultimate.txt",
    UBLOCK + "filters.txt",
    UBLOCK + "privacy.txt",
    UBLOCK + "quick-fixes.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
    "https://fanboy.co.nz/fanboy-antifonts.txt",
    "https://raw.githubusercontent.com/yokoffing/filterlists/refs/heads/main/block_third_party_fonts.txt",
    "https://raw.githubusercontent.com/theel0ja/CrapBlock/master/block-googlefonts.txt"
]

# Hiding rules: (url, part). Fanboy Ultimate is sorted by its own sections; AdGuard's
# annoyance filters are taken one by one, so cookie notices and widgets land in their parts.
cosmetics = [
    # AD-Nante's own hiding rules, first so they win over the same rule elsewhere
    (OWN_RULES, "ads"),
    ("https://www.fanboy.co.nz/r/fanboy-ultimate.txt", None),
    # uBlock Origin's own lists and AdGuard Base hold the site fixes (scriptlets) for YouTube
    # and other sites that fight blockers; unbreak.txt holds exceptions for sites lists break
    (UBLOCK + "filters.txt", "ads"),
    (UBLOCK + "quick-fixes.txt", "ads"),
    (UBLOCK + "privacy.txt", "ads"),
    (UBLOCK + "unbreak.txt", "ads"),
    (ADGUARD_BASE, "ads"),
    ("https://easylist-downloads.adblockplus.org/antiadblockfilters.txt", "anti_adblock"),
    ("https://filters.adtidy.org/extension/ublock/filters/18_optimized.txt", "cookies"),        # Cookie Notices
    ("https://filters.adtidy.org/extension/ublock/filters/19_optimized.txt", "annoyances"),     # Popups
    ("https://filters.adtidy.org/extension/ublock/filters/20_optimized.txt", "annoyances"),     # Mobile App Banners
    ("https://filters.adtidy.org/extension/ublock/filters/21_optimized.txt", "annoyances"),     # Other Annoyances
    ("https://filters.adtidy.org/extension/ublock/filters/22_optimized.txt", "social"),         # Widgets
    ("https://raw.githubusercontent.com/yokoffing/filterlists/refs/heads/main/annoyance_list.txt", "annoyances"),
]

custom_js_patterns = [
    # Logging & Tracking
    re.compile(r"/log(\?|[/?_.-]|$)", re.IGNORECASE),
    re.compile(r"/log(_event)?\.?(js|gif)?$", re.IGNORECASE),
    re.compile(r"/fp_204(\?|$)", re.IGNORECASE),
    re.compile(r"/track(ers?|_event)?(\.js)?", re.IGNORECASE),
    re.compile(r"/tracking(\.js)", re.IGNORECASE),
    re.compile(r"/trace(\.js)?", re.IGNORECASE),
    re.compile(r"/event(s)?(\.js)?", re.IGNORECASE),
    re.compile(r"/collect(\.js)?", re.IGNORECASE),
    re.compile(r"/beacon(\.js)?", re.IGNORECASE),
    re.compile(r"/metrics(\.js)?", re.IGNORECASE),
    re.compile(r"/telemetry(\.js)?", re.IGNORECASE),
    re.compile(r"/measure(\.js)?", re.IGNORECASE),
    re.compile(r"[/?_.-]hit(\.js)", re.IGNORECASE),
    re.compile(r"/ping(\?|[/?_.-]|$)", re.IGNORECASE),

    # Pixels, Conversions, Impressions
    re.compile(r"/(pixel|impression|conversion)\.gif", re.IGNORECASE),
    re.compile(r"/fb_pixel", re.IGNORECASE),

    # Ad scripts and redirections
    re.compile(r"/pagead/", re.IGNORECASE),
    re.compile(r"/(ad(frame|s|server|sense)|banner(s)?)(\.js)", re.IGNORECASE),
    re.compile(r"/(redir(ect)?|out|exit)(\.php)?([/?#]|$)", re.IGNORECASE),

    # Click tracking
    re.compile(r"/click([/?#]|$|\.(gif|php|js))", re.IGNORECASE),

    # Social trackers
    re.compile(r"/(linkedin|twitter)\.js", re.IGNORECASE),

    # Google/Analytics
    re.compile(r"/(ga|gtm|analytics|stat(s))(\.js)", re.IGNORECASE),
    re.compile(r"/jslog", re.IGNORECASE),

    # A/B Testing / Personalization
    re.compile(r"/(ab_test|split(_test)?|experiment)\.js", re.IGNORECASE),

    # Consent / Subscription / Email
    re.compile(r"/(subscribe(_form)?|email_capture|consent_manager|cookie(consent|_banner)?)\.js", re.IGNORECASE),
    re.compile(r"/verify/", re.IGNORECASE),

    # Popups / Interstitials / Layers
    re.compile(r"/(pop|layer|interstitial)\.js", re.IGNORECASE),

    # Fingerprinting and advanced tracking
    re.compile(r"/(fingerprint|client_hints|device_info|browser_fingerprint)\.js", re.IGNORECASE),

    # SDKs, Libraries, Initializers
    re.compile(r"/(init|sdk)\.js", re.IGNORECASE),
    re.compile(r"/js/ads", re.IGNORECASE),

    # Suspicious short scripts (x.js, t.js, s.js)
    re.compile(r"/[xts]\.js$", re.IGNORECASE),

    # common in malware/obfuscation
    re.compile(r"/[a-z0-9]{10,}\.js$", re.IGNORECASE),
]

valid_jsons = {
    "duckduckgo" : "https://raw.githubusercontent.com/duckduckgo/tracker-radar/refs/heads/main/build-data/generated/domain_summary.json",
    "urlhaus_db" : "https://urlhaus.abuse.ch/downloads/json_online/"
}

OUTPUT = "adnante-filter.txt"
PUBLISHED = os.path.join("public", "adnante-filter.txt")


def gen_filter(output=OUTPUT):
    # global set for all domain
    master_domain = set()

    dynamic_rules = network_dynamic(lists=filter_lists, patterns=custom_js_patterns, json_dict=valid_jsons,
                                    domains= master_domain, min_prev= 0.005)

    # get cookie filters from Fanboy Cookie Monster
    remove_cookies = cookies_rules(url= COOKIE_MONSTER)

    third_cookies = remove_cookies.get('third_party_cookies')

    # get cosmetic filters from Fanboy Ultimate List
    all_cosmetics = cosmetic_filter(cosmetics)

    # remove cookie repetition from dynamic rules
    dynamic_rules['3p'] = [item for item in dynamic_rules.get('3p') if item not in remove_cookies.get('third_party_cookies')]
    dynamic_rules['pattern'] = [item for item in dynamic_rules.get('pattern') if item not in remove_cookies.get('dynamic_cookies')]
    dynamic_rules['scripts'] = [item for item in dynamic_rules.get('scripts') if item not in remove_cookies.get('dynamic_cookies')]

    everything = further_remove(list1= dynamic_rules['misc'], list2= master_domain)

    # gets anti-block filters
    remove_anti = just_anti_adblock(url= ANTI_ADBLOCK)

    # updates the modifiers for third-party cookies
    third_cookies = [add_missing_modifier(f) for f in third_cookies]

    # Ad and tracking servers, minus any already blocked by a parent domain or by another
    # section, and any the list makes an exception for
    blocked_elsewhere = whole_domain_hosts(
        list(master_domain) + [line for key in ('general_tracking', 'specific_tracking', 'adult_3p', 'adult_specific',
                                                '3p', 'scripts', 'pattern', 'general_social_block')
                               for line in dynamic_rules.get(key)])
    allowed = exception_hosts(list(dynamic_rules.get('allow')) + list(remove_anti.get('allow_anti')))
    ad_servers = drop_covered_domains(dynamic_rules['ad_servers'], blocked_elsewhere, allowed)
    tracking_servers = drop_covered_domains(dynamic_rules['tracking_servers'],
                                            blocked_elsewhere | {line[2:-1] for line in ad_servers}, allowed)

    # Written beside the output first, and only moved into place once the build is complete
    with open(output + ".tmp", "w", encoding= "utf-8") as f:
        f.write('! Title: ADNante Filter List\n')
        f.write('! Description: A compilation of commonly used block list in one file to comply with limits\n')
        f.write('! Homepage: https://github.com/awatson24-dot/extension-filter-text\n')
        f.write('! Licence: GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html)\n')
        f.write('!   Sources and their licences: https://github.com/awatson24-dot/extension-filter-text/blob/main/NOTICE.md\n')
        f.write('! Sources: EasyList, EasyPrivacy, Fanboy lists and the Adblock Warning Removal List\n')
        f.write('!   (The EasyList authors, https://easylist.to/), AdGuard filters, uBlock Origin filters,\n')
        f.write("!   yokoffing's filter lists, CrapBlock, URLhaus (abuse.ch)\n")
        f.write(f"! Updated: {datetime.now().strftime('%c')} (Daily Frequency)\n")
        f.write('!\n! easylist_cookie_general_block.txt\n!\n')
        f.write('\n'.join(remove_cookies.get('dynamic_cookies')) + '\n')
        f.write('!\n! easylist_cookie_specific_block.txt\n!\n')
        f.write('\n'.join(remove_cookies.get('specific_block')) + '\n')
        f.write('!\n! easylist_cookie_thirdparty.txt\n!\n')
        f.write('\n'.join(third_cookies) + '\n')
        f.write('!\n! easyprivacy_general.txt \n!\n')
        f.write('\n'.join(dynamic_rules.get('general_tracking')) + '\n')
        f.write('!\n! easyprivacy_specific.txt \n!\n')
        f.write('\n'.join(dynamic_rules.get('specific_tracking')) + '\n')
        f.write('!\n! adult_third_party.txt \n!\n')
        f.write('\n'.join(dynamic_rules.get('adult_3p')) + '\n')
        f.write('!\n! adult_specific_block.txt \n!\n')
        f.write('\n'.join(dynamic_rules.get('adult_specific')) + '\n')
        f.write('!\n! general_third_party.txt includes xmlhttprequest \n!\n')
        f.write('\n'.join(dynamic_rules.get('3p')) + '\n')
        f.write('!\n! potential_trackers.txt contains trackers that are outside\n!\n')
        f.write('\n'.join(sorted( master_domain )) + '\n')
        f.write('!\n! ad_servers.txt: ad, popunder and scam domains blocked outright\n!\n')
        f.write('\n'.join(ad_servers) + '\n')
        f.write('!\n! tracking_servers.txt: tracking domains blocked outright (AdGuard Tracking Protection)\n!\n')
        f.write('\n'.join(tracking_servers) + '\n')
        f.write('!\n! script.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('scripts')) + '\n')
        f.write('!\n! misc.txt contains fonts, popups, media, images, sub- and document, all remaining resource types\n!\n')
        f.write('\n'.join(sorted( everything )) + '\n')
        f.write('!\n! ad_standins.txt: ad files swapped for harmless stand-ins the extension ships ($redirect)\n!\n')
        f.write('\n'.join(dynamic_rules.get('standins')) + '\n')
        f.write('!\n! custom_tracking_pattern.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('pattern')) + '\n')
        f.write('!\n! newsletter_general_block.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('general_newsletter')) + '\n')
        f.write('!\n! fanboy_newsletter_specific_block.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('specific_newsletter')) + '\n')
        f.write('!\n! social_general_block.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('general_social_block')) + '\n')
        f.write('!\n! anti_adblock_blocklist.txt\n!\n')
        f.write('\n'.join(remove_anti.get('block_anti')) + '\n')
        f.write('!\n! anti_adblock_third_party.txt\n!\n')
        f.write('\n'.join(remove_anti.get('third_anti')) + '\n')
        f.write('!\n! anti_adblock_allowlist.txt\n!\n')
        f.write('\n'.join(remove_anti.get('allow_anti')) + '\n')
        f.write('!\n! general_allowlist.txt\n!\n')
        f.write('\n'.join(dynamic_rules.get('allow')) + '\n')
        # Tracking tags in links, without the $removeparam filters already in other sections
        written = [line for key in dynamic_rules for line in dynamic_rules[key] if isinstance(line, str)]
        f.write('!\n! url_tracking.txt: tracking tags taken off addresses ($removeparam, AdGuard URL Tracking)\n!\n')
        f.write('\n'.join(tracking_tags([fetch_url(URL_TRACKING)], elsewhere=written)) + '\n')
        f.write('!\n! hide_switches.txt: sites where hiding rules hide real content ($generichide, $elemhide)\n!\n')
        f.write('\n'.join(hide_switches(fetch_url(url) for url in
                                         filter_lists + [UNBREAK_LIST, ANTI_ADBLOCK, OWN_RULES])) + '\n')
        # Hiding rules, one section per part: rules for every site, then site-specific
        # rules, then exceptions
        for part, section in HIDE_PARTS.items():
            rules = all_cosmetics[part]
            f.write(f'!\n! {section}.txt\n!\n')
            f.write(''.join(line + '\n' for kind in ('general', 'specific', 'allow') for line in rules[kind]))

    # Filters a $badfilter line in any network source switches off, wherever they ended up
    sources = filter_lists + [UNBREAK_LIST, ANTI_ADBLOCK, COOKIE_MONSTER, OWN_RULES, URL_TRACKING]
    targets = badfilter_targets(fetch_url(url) for url in sources)
    with open(output + ".tmp", encoding="utf-8") as f:
        lines = f.read().splitlines()
    kept, dropped = drop_badfiltered(lines, targets)
    with open(output + ".tmp", "w", encoding="utf-8") as f:
        f.write('\n'.join(kept) + '\n')
    print(f"[i] {len(dropped)} filters switched off by $badfilter ({len(targets)} $badfilter lines)")

    os.replace(output + ".tmp", output)


def main():
    try:
        gen_filter(OUTPUT)
        with open(OUTPUT, encoding="utf-8") as f:
            new_text = f.read()
        previous_text = None
        if os.path.exists(PUBLISHED):
            with open(PUBLISHED, encoding="utf-8") as f:
                previous_text = f.read()
        for line in check_list(new_text, previous_text):
            print(line)
    except (SourceUnavailable, ListCheckFailed) as e:
        # The published list stays as it was; the workflow run fails and shows this message
        print(f"[!] Build stopped, nothing published: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
