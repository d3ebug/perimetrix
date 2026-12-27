# PERIMETRIX migration

This document records how reNgine 3.0.2 (with the intelligence additions) was renamed
PERIMETRIX, what changed, what was kept on purpose and how to go back.

- Product: PERIMETRIX
- Category: External Attack Surface Management and Application Security Intelligence Platform
- Tagline: Discover. Correlate. Validate. Protect.
- Upstream: reNgine by Yogesh Ojha, GPL-3.0, https://github.com/yogeshojha/rengine
- Checkpoint before the rename: git tag `pre-perimetrix`

## Method

1. A git tag, `pre-perimetrix`, marks the tree before any change.
2. Every reference was listed first: 1,216 matches of `rengine` (any case) in 160 files,
   excluding `.git`, `node_modules`, build output and lock files.
3. Each match was classed as brand text to change, an identifier to change with a
   fallback, or an identifier to keep. Nothing was replaced globally. Changes were made
   from explicit per-file rules, each of which had to match, or nothing was written.
4. Detection content was checked against the checkpoint after the change
   (see Fingerprint integrity).
5. The full backend suite, the deployment suite, the web app tests, type check and build
   were run after the change.

After the change, 643 matches remain. Each one is in a group listed under What stays.

## What changed

### Web app
- Product name, page titles, login page with the tagline, About dialog, user menu,
  onboarding, error page and stage list read PERIMETRIX.
- The dashboard heading reads PERIMETRIX Security Dashboard.
- New logo and favicon: a guarded perimeter (four corner brackets) around one asset.
  Drawn for PERIMETRIX, in `frontend/src/lib/components/icons/brand-mark.svelte`.
- `app.html` carries the application name, description, theme colour and a default title.
- About credits reNgine with a link to the upstream repository. Report an issue shows
  only when a release repository is set.
- Browser settings move from `rengine:*` to `perimetrix:*` keys on the first page load,
  once per key. A value already saved under the new key wins.
- The 2FA backup codes download is named `perimetrix-backup-codes.txt`.
- The package is named `perimetrix-frontend`.

### API, worker and services
- API root message, shutdown log, `APP_NAME`, TOTP issuer, chat command list, "Open in"
  links in chats and issue trackers, channel connection text, report theme author.
- AI prompts for Ask and Investigate name PERIMETRIX.
- Scan User-Agent `PERIMETRIX/3.0`, egress User-Agent `Mozilla/5.0 (compatible; PERIMETRIX/3.0)`,
  proxy hand-off User-Agent and form boundary. The old scan User-Agent pointed at
  rengine.wiki; the new one names no URL. A WAF allow rule keyed on the old string needs
  updating.
- Redis keys `perimetrix:sse_events` and `perimetrix:scan-worker:*`, Celery app name
  `perimetrix`. These are transient: the event channel and worker presence fill again
  within seconds of the start.
- First admin defaults: user `perimetrix`, `admin@perimetrix.local`, default password
  `perimetrix@123`. Both `perimetrix@123` and the old `rengine@123` are refused as the
  seed password outside debug.
- MCP: server name `perimetrix`, result key `open_in_perimetrix`, stdio token variable
  `PERIMETRIX_MCP_TOKEN` (the old `RENGINE_MCP_TOKEN` is read when it is unset).
- Releases and the update check read `PERIMETRIX_REPOSITORY` (owner/name). Without it the
  check reports the build as unsupported and makes no request. The documentation link
  stays on rengine.wiki, the upstream documentation of the same scanner.

### Database
- One migration, `9a4d7e2b6c31`, after `7c3e91ab5d20`. It sets `instance_name` to
  PERIMETRIX only where it is exactly the reNgine default, and its downgrade does the
  reverse. No table, column, index or constraint changes. Scans, findings, users,
  assets and settings are not touched.

### Deployment
- The CLI is `deploy/perimetrix`, installed as `bin/perimetrix` and linked as
  `perimetrix`. `deploy/rengine` and `bin/rengine` are links to it, so an older CLI that
  updates to this release, and the `rengine` command, keep working.
- Environment variables and `.env` keys take the `PERIMETRIX_` prefix:

| Before | After | Old name still read |
| --- | --- | --- |
| `RENGINE_IMAGE` | `PERIMETRIX_IMAGE` | yes, by the compose file; the installer and CLI rename the key in `.env` |
| `RENGINE_TAG` | `PERIMETRIX_TAG` | yes, by the compose file and the API; renamed in `.env` |
| `RENGINE_SRC` | `PERIMETRIX_SRC` | yes, by the compose file and the API; renamed in `.env` |
| `RENGINE_HOST` | `PERIMETRIX_HOST` | renamed in `.env` |
| `RENGINE_ADMIN_PASSWORD` | `PERIMETRIX_ADMIN_PASSWORD` | yes, by `install.sh` |
| `RENGINE_BACKUP_PASSPHRASE` | `PERIMETRIX_BACKUP_PASSPHRASE` | yes, by `scripts/backup.sh` |
| `RENGINE_MCP_TOKEN` | `PERIMETRIX_MCP_TOKEN` | yes, by the MCP stdio server |
| `RENGINE_UID`, `RENGINE_VERSION` (build args) | `PERIMETRIX_UID`, `PERIMETRIX_VERSION` | no, build time only |
| `RENGINE_URL`, `RENGINE_USER`, ... (dev scripts) | `PERIMETRIX_*` | no, developer scripts only |

- A `.env` key is renamed with its value kept. Where both names exist, the new one wins
  and the old line is removed.
- New installs: directory `/opt/perimetrix` (root) or `~/perimetrix`, compose project
  `perimetrix`, database user and name `perimetrix`.
- Existing installs: the installer finds `/opt/rengine` or `~/rengine` when the new
  directory does not exist, and keeps its compose project (`rengine3`), database user
  and name (`rengine`) and volumes. Network, volume and collision checks use the stored
  compose project, and a new install refuses to start over either project's volume.
- Container user `perimetrix` with the same UID and GID, 10001, so file ownership on
  volumes is unchanged. The ownership fix-up compares the UID, not the name.
- Images: `perimetrix-api`, `perimetrix-worker`, `perimetrix-frontend`, built locally
  with `install.sh --build`. A new install without `--build` or `--image` stops with a
  message, because upstream images do not hold PERIMETRIX. The compose default is the
  local prefix, not a registry name anyone could register.
- Backups are named `perimetrix-*.tar`. Snapshot lookups find both `perimetrix-*` and
  older `rengine-*` archives, and restore takes either.
- The build workflow publishes only when the repository variable `PERIMETRIX_PUBLISH` is
  `true`, to `DOCKERHUB_NAMESPACE/perimetrix-*` and `ghcr.io/GHCR_NAMESPACE/perimetrix-*`.

### Documentation and GitHub
- README rewritten for PERIMETRIX with the upstream credit at the top and an upgrade
  section for reNgine 3 installs.
- NOTICE.md records the modification under GPL-3.0 section 5.
- CONTRIBUTING, SECURITY, the bug report template, CHANGELOG, Makefile, `.env.example`,
  dev-README and the MCP and connector docs.

## What stays, and why

| Kept | Where | Why |
| --- | --- | --- |
| Scanner value `rengine` (label now PERIMETRIX) | `shared/definitions/vulnerabilities.py`, web app config | Stored on every finding and part of every built-in fingerprint |
| Check IDs `rengine-dangling-cname`, `rengine-zone-transfer`, `rengine-origin-exposed`, `rengine-default-vhost`, `rengine-foreign-site`, `rengine-unhosted-name` | stages | Stored as template IDs; triage, history and comparisons match on them |
| Fingerprint inputs and `authors=["rengine"]` | stages | A new value would make every earlier finding look new |
| Canary name `rengine-<hex>.<parent>` | `worker/app/tasks/watch.py` | A detection payload |
| JWT key derivation salt `rengine/jwt` | `api/app/core/security.py` | A new salt signs every user out and breaks issued tokens |
| Issue tracker label and marker `rengine` | `shared/definitions/issue_trackers.py` | Existing tickets are found by it |
| Webhook `source: "reNgine"` | `shared/services/notifier.py` | Receivers may filter on it |
| Compose defaults `POSTGRES_USER/DB=rengine` | compose files, `shared/config.py`, backup script | The database of an existing install was created under these names |
| Python package names `rengine-*` and egg-info paths | `pyproject.toml`, compose | Pinned in the uv lock files; renaming needs a lock refresh |
| Burp Suite extension `io.rengine.connector`, `rengine-connector-0.1.0.jar` | `clients/burp`, `binaries` | The jar is compiled; source and jar stay one build. Rebuild with `clients/burp/build.sh` to rename |
| Test database `rengine_test`, test fixture names | tests | Test data only |
| rengine.wiki links | web app, README | The upstream documentation of the same scanner |
| CHANGELOG history, past advisories, LICENSE | CHANGELOG.md, SECURITY.md, LICENSE | Upstream attribution, which GPL-3.0 requires to stay |
| `.github/FUNDING.yml` | | Points at the reNgine author; left for the repository owner to decide |

## Fingerprint integrity

`fingerprint_check.py`, in the migration package, which compares the
checkpoint with the tree:

| Item | Result | Detail |
| --- | --- | --- |
| Stages (stages/**) | unchanged | 115 files; changed: none |
| Tool parsers and clients (tools/**) | unchanged | files differing: ['tools/nuclei/parser.py']; in code beyond docstrings: none |
| Scanner values (stored on every finding) | unchanged | 4 values, e.g. RENGINE = 'rengine' |
| Scanner values in the web app | unchanged | 4 values |
| Check and template IDs (rengine-*) | unchanged | 7 IDs kept: rengine-connector-, rengine-dangling-cname, rengine-default-vhost, rengine-foreign-site, rengine-origin-exposed, rengine-unhosted-name, rengine-zone-transfer |
| Fingerprint hash inputs | unchanged | 5 inputs, e.g. `f"{Scanner.RENGINE.value}|{TEMPLATE_ID}|{link.resource_host}|{link.kind}"` |
| Built-in check author | unchanged | authors=["rengine"] |
| Canary name of the watch check | unchanged | `f"rengine-{secrets.token_hex(4)}.{parent}"` in worker/app/tasks/watch.py |
| JWT key derivation salt | unchanged | `b"rengine/jwt"` in api/app/core/security.py |
| Issue tracker label | unchanged | `TRACKER_LABEL = "rengine"` in shared/definitions/issue_trackers.py |
| Webhook source field | unchanged | `"source": "reNgine"` in shared/services/notifier.py |

The stages, where every detection and fingerprint is computed, are byte for byte the
same as at the checkpoint.

## Validation

| Check | Result |
| --- | --- |
| Backend suite (pytest, excluding tests/deploy) | 5,292 passed. 1 failed: `test_a_value_is_held_on_the_cache_instance_alone`, which fails the same way before the rename because this host runs one Redis. `test_pool_capacity` was left out: the local Postgres allows 100 connections |
| Deployment suite (tests/deploy: installer, CLI, TLS, backup, security) | 134 passed, including 9 new tests for older installs |
| Web app unit tests (vitest) | 594 passed, including 4 new tests for the saved-settings move |
| Type check (svelte-check) | 0 errors; 3 warnings, the same 3 as before the rename |
| Lint and format (ruff, eslint, prettier) | clean |
| Web app build (`npm run build`) | built |
| Database migration, upgrade and downgrade | see the table below |
| API on a copy of a database made before the rename | an account made before the rename signs in; About, intelligence overview and third parties answer with the stored data; the API and OpenAPI title read PERIMETRIX; no release link without a repository |
| Code rollback | the `pre-perimetrix` tree runs on the downgraded database: revision at its head, tests pass |
| `.env` rollback | an older `.env`, renamed by the installer and renamed back with the sed line below, is byte for byte the original |
| Docker services | not started here: this host has no Docker daemon. The compose files need Docker Compose v2, which reads the nested `${A:-${B:-c}}` defaults |

Database migration on a copy of a seeded database (one target, one scan, intelligence rows):

| Step | Revision | Instance name | Schema hash | Data hash (all other tables) | Rows |
| --- | --- | --- | --- | --- | --- |
| Copy of a seeded database, reNgine default name | 7c3e91ab5d20 | reNgine | 04469b07f7dcc18e | 6da3a37e41dc7fc5 | 1 scans, 1 users, 1 targets, 7 DNS rows, 12 vendor rows |
| alembic upgrade head | 9a4d7e2b6c31 | PERIMETRIX | 04469b07f7dcc18e | 6da3a37e41dc7fc5 | 1 scans, 1 users, 1 targets, 7 DNS rows, 12 vendor rows |
| alembic downgrade 7c3e91ab5d20 | 7c3e91ab5d20 | reNgine | 04469b07f7dcc18e | 6da3a37e41dc7fc5 | 1 scans, 1 users, 1 targets, 7 DNS rows, 12 vendor rows |
| Name set to Acme ASM, then upgrade | 9a4d7e2b6c31 | Acme ASM | 04469b07f7dcc18e | 6da3a37e41dc7fc5 | 1 scans, 1 users, 1 targets, 7 DNS rows, 12 vendor rows |
| Downgrade again | 7c3e91ab5d20 | Acme ASM | 04469b07f7dcc18e | 6da3a37e41dc7fc5 | 1 scans, 1 users, 1 targets, 7 DNS rows, 12 vendor rows |

The schema hash and the hash of every other table stay the same through each step.

## Rollback

### Code
```bash
git checkout pre-perimetrix        # or: git revert <rename commit>
```

### Database
Run the downgrade before starting the older code, from the PERIMETRIX code:
```bash
docker compose run --rm --no-deps api /app/.venv/bin/alembic downgrade 7c3e91ab5d20
```
The downgrade only sets `instance_name` back to reNgine where it is PERIMETRIX.
Skipping it leaves the name PERIMETRIX on the older code, which is harmless.

### An install
1. `sudo perimetrix backup` (or `sudo rengine backup`).
2. Run the downgrade above.
3. In `.env`, the keys `PERIMETRIX_IMAGE`, `PERIMETRIX_TAG`, `PERIMETRIX_SRC` and
   `PERIMETRIX_HOST` take their `RENGINE_` names back:
   `sed -i -E 's/^PERIMETRIX_(IMAGE|TAG|SRC|HOST)=/RENGINE_\1=/' .env`
4. From a checkout at `pre-perimetrix`: `sudo bash install.sh --build`, Keep the settings.
5. A new install made by PERIMETRIX uses the compose project and database `perimetrix`.
   Older code reads those from `.env`, so it runs on them unchanged.

Browser settings moved to `perimetrix:` keys are not moved back; the older web app
starts from its defaults for those preferences.

The rollback was tested: see Validation.
