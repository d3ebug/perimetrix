# Notice

PERIMETRIX is a modified version of **reNgine** 3.0.2.

- reNgine: https://github.com/yogeshojha/rengine
- Author: Yogesh Ojha and the reNgine contributors
- License: GNU General Public License v3.0, in [LICENSE](LICENSE)

PERIMETRIX is distributed under the same license. Under GPL-3.0 section 5, this file
records that the work was modified and when:

| Date | Change |
| --- | --- |
| 2026-12-27 | Added DNS intelligence, TLS analysis, email security posture (BIMI, DANE), cloud asset discovery and third-party intelligence, and a new interface theme |
| 2026-12-27 | Renamed the product to PERIMETRIX. See [docs/PERIMETRIX_MIGRATION.md](docs/PERIMETRIX_MIGRATION.md) |

PERIMETRIX is not endorsed by or affiliated with the reNgine project. "reNgine" is the
name of the upstream project and is used here only to credit it.

Names that stay from reNgine on purpose:

- Detection identifiers stored with findings: the scanner value `rengine`, check IDs
  such as `rengine-dangling-cname`, and the `rengine` author on built-in checks.
- The Burp Suite extension, shipped as the unchanged `rengine-connector` jar.
- The Python package names (`rengine-api`, `rengine-shared`, `rengine-tools`,
  `rengine-worker`), which the lock files pin.
- The upstream release history in CHANGELOG.md and the past advisories in
  .github/SECURITY.md.

Bundled tools such as nuclei, httpx, dnsx, tlsx and subfinder keep their own licenses.
The vendor and cloud catalogs in `shared/definitions/intel.py` were written for this
project and copy no third-party data file.
