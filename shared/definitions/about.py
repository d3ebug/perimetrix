"""Where the project publishes its releases, documentation and issues."""

from __future__ import annotations

import os
import re

# PERIMETRIX is built from a fork of reNgine (github.com/yogeshojha/rengine). Its
# releases are not upstream's, so the update check and the issue link point at the
# repository set in PERIMETRIX_REPOSITORY (owner/name), and stay off without one.
REPOSITORY = os.environ.get("PERIMETRIX_REPOSITORY", "").strip()
REPOSITORY_URL = f"https://github.com/{REPOSITORY}" if REPOSITORY else ""
# the upstream documentation, which describes the same scanner
DOCUMENTATION_URL = "https://rengine.wiki"
ISSUE_URL = (
    f"{REPOSITORY_URL}/issues/new?template=bug_report.yaml" if REPOSITORY else ""
)
UPSTREAM_REPOSITORY_URL = "https://github.com/yogeshojha/rengine"

_RELEASE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$")


def release_url(version: str) -> str | None:
    """The GitHub release of a tagged version, None for any other build."""
    if not REPOSITORY or not _RELEASE.match(version):
        return None
    return f"{REPOSITORY_URL}/releases/tag/v{version}"
