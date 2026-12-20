# extension-filter-text
filter text for google extension

## Licence

GNU General Public License v3.0, see [LICENSE](LICENSE). The list is compiled from other filter lists; see [NOTICE.md](NOTICE.md) for every source and its licence.

## Building

The list is built daily by `.github/workflows/python-app.yml` and published to `public/adnante-filter.txt`. If a source can't be downloaded, or the new list fails its checks (an empty section, or a sharp drop in rules, see `filter/checks.py`), the run fails and the previous list stays published.

To build locally:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q tests
.venv/bin/python -m filter.filter   # writes adnante-filter.txt
```
