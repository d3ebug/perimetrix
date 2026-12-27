<h1 align="center">PERIMETRIX</h1>

<h3 align="center">External Attack Surface Management and Application Security Intelligence Platform</h3>

<p align="center"><b>Discover. Correlate. Validate. Protect.</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v3.0.2-informational?&logo=none" alt="Version" />&nbsp;
  <img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0" />&nbsp;
  <img src="https://img.shields.io/badge/based%20on-reNgine%203.0.2-lightgrey" alt="Based on reNgine 3.0.2" />
</p>

PERIMETRIX is a self-hosted platform for security teams, penetration testers and bug bounty hunters. It maps the external attack surface of an organisation, finds what is exposed and vulnerable, correlates it across targets and keeps watching it.

> **Credit.** PERIMETRIX is a fork of [reNgine](https://github.com/yogeshojha/rengine) 3.0.2 by Yogesh Ojha and the reNgine contributors, released under the GNU GPL v3. The scanner, the query language, the stages and most of this code are their work. PERIMETRIX adds the intelligence views listed below and a new interface theme, and renames the product. It is not endorsed by or affiliated with the reNgine project. See [NOTICE.md](NOTICE.md).

## Contents

* [About PERIMETRIX](#about-perimetrix)
* [Features](#features)
* [Installation](#installation)
* [Managing an install](#managing-an-install)
* [Moving a reNgine 3 install to PERIMETRIX](#moving-a-rengine-3-install-to-perimetrix)
* [Documentation](#documentation)
* [Reporting a vulnerability](#reporting-a-vulnerability)
* [Credits and license](#credits-and-license)

## About PERIMETRIX

**Attack surface, not a subdomain list.** Every scan produces seven kinds of result: web assets, endpoints, services, IP addresses, vulnerabilities, software CVEs and secrets. Each kind has its own page across all targets in a project and its own tab on every scan. A target can be a domain, an IP address, an IP range, an ASN or a URL.

**Scan engines.** A scan engine is a saved set of stages: subdomain discovery, host discovery, port scanning, HTTP probing, screenshots, URL discovery, content discovery, vulnerability scanning, DAST fuzzing, secret mining and more. Each stage has its own settings, every engine can run at passive, normal or aggressive intensity, and a scan context supplies authentication headers, scope exclusions, proxies and rate limits for the target. Any stage can be overridden for a single run, and a focused rescan runs selected stages against selected assets.

**Query language.** All results are searchable with the same query syntax. `is:live tech:nginx` finds live nginx web assets, `severity:critical is:new` finds critical findings not seen in any earlier scan of the target, `port:22` finds SSH services and `cve:CVE-2024-3400` finds every asset affected by one CVE. Queries drive filters, saved rules, dashboard counts, exports and notifications.

**Correlation.** Web assets that share an IP address, certificate, page title, favicon, body hash, JARM fingerprint, technology or CDN are grouped and drawn as a graph. Links are drawn across targets in a project, and targets are related to each other by certificate, registrant, network and nameserver. Provider infrastructure such as CDN edges and shared platform hostnames is recognised and not drawn as a relation.

**Prioritisation.** Findings carry CVSS, EPSS and CISA KEV data, refreshed nightly from the feeds without a rescan. Software CVEs are inferred from fingerprinted versions against a local NVD corpus and shown as their own dimension. Every finding sits on one evidence ladder, from inferred to proven, and triage decisions carry across scans.

**Ask and Investigate.** Ask answers questions in plain words about a finding, a web asset or the whole attack surface. The model writes queries and the database counts the rows, so every number in an answer opens the rows behind it. Investigate verifies a finding with an AI agent, proposes a replay that a person approves, and saves a verdict that is searchable. Anthropic, OpenAI, Google and OpenAI-compatible servers such as Ollama are supported, with one usage ledger.

**Detections.** Beyond the vulnerability scan, PERIMETRIX reports exposed AI services and the models they list, origin servers that answer directly past a CDN, cloud storage buckets anyone can list or read, broken link hijacking, lookalike domains with a verdict for each, leaked employee and user logins from infostealer logs, subdomain takeover, zone transfer, hostname ownership, web hygiene and domain posture. Candidate targets, the domains a target links to through redirects, certificates, DNS records and leaked logins, are listed for review.

**Continuous monitoring.** Scans run once, on an interval, daily at a fixed time or on a cron expression. Tripwires are saved queries that send a notification or start a focused scan when a run produces matching rows. What's new lists everything found since the last visit, grouped by run, and Compare runs shows the difference between any two scans of a target, including what changed in the configuration between them. Timeline views show every web asset, screenshot, service and finding across the last 10, 25 or 50 runs. Monitored targets are tested daily against checks newly added to the library. Notifications go to Slack, Telegram, Microsoft Teams, email, webhooks and Apprise URLs.

**Bug bounty mode.** An instance runs in bug bounty mode or corporate mode. Bounty Hub syncs programs and scopes from HackerOne and Intigriti, imports the public program feed for Bugcrowd, Intigriti and YesWeHack, and lists the account's HackerOne reports and earnings. A program watch turns a program's scope into targets, a scan context and a schedule, then follows certificate transparency logs and probes each new in-scope name as its certificate appears.

**Integrations.** An MCP server exposes PERIMETRIX's data and scan controls to AI agents with scoped service tokens. Remote control pairs a Telegram chat with the instance for scans, findings and progress from a phone. The Burp Suite connector feeds proxy traffic into the endpoint inventory and sends findings and stored requests to Repeater, Intruder, Organizer or the site map. Findings are filed as issues in Jira Cloud, Jira Data Center, GitHub and GitLab, and the issue status is read back.

**Teams.** Each person signs in with their own account. Administrators set the projects and features of each standard user. Two-factor authentication protects sign-in, and access keys let scripts use the HTTP API.

**Reports.** PDF reports are assembled from sections such as executive summary, risk summary, findings, web assets, services, hosting, domain posture and remediation plan, styled with themes. Any result set exports as CSV, JSON or text.

## Features

* Reconnaissance
  * Subdomain discovery from passive sources, certificate transparency, wordlists and permutations
  * IP address, ASN and country enrichment without an API key
  * Netblock sweeps and reverse DNS for ASN and IP range targets
  * Port scanning with service fingerprinting and banner grabbing
  * Open ports from Shodan without a port scan
  * HTTP probing with technology, web server, TLS, CDN, WAF and favicon detection
  * URL discovery from crawling, archives and sitemaps
  * Content discovery with calibrated fuzzing
  * Virtual host discovery, zone transfer checks and subdomain takeover detection
  * Screenshot gallery with clustering of pages that look alike
  * Candidate targets from redirects, certificates, DNS records and leaked logins
* Vulnerability assessment
  * Vulnerability scanning with nuclei, planned per origin: web assets that serve one backend are scanned once and findings are confirmed on each by replay
  * Fuzzing with nuclei and dalfox
  * Out-of-band checks through a self-hosted or public interactsh server
  * Daily runs against checks newly added to the library
  * Investigate: AI verification of a finding, with a replay a person approves
  * Software CVE inference against a local NVD corpus
  * Secret mining across stored responses
  * Web hygiene checks on headers, cookies, CSP and CORS
  * Domain posture checks on SPF, DMARC, DKIM, MTA-STS, DNSSEC and CAA
  * EPSS and CISA KEV exploit intelligence, refreshed nightly
  * Evidence ladder and triage carried across scans
* Intelligence
  * DNS intelligence: how each host is served, through a CDN, a cloud provider or directly
  * TLS analysis: protocol versions, ciphers, certificate chain and a grade per endpoint
  * Email security posture: SPF, DMARC, DKIM, MTA-STS, BIMI and DANE
  * Cloud asset discovery: storage, functions, app platforms and origins exposed behind a CDN
  * Third-party intelligence: SaaS vendors and tenants from DNS, mail and verification records
* Detections
  * Exposed AI services such as Ollama and LiteLLM, and the models they list
  * Origin servers that answer directly past a CDN
  * Cloud storage buckets anyone can list or read
  * Broken link hijacking
  * Lookalike domains with a verdict for each
  * Infostealer infections from Hudson Rock
  * Mobile apps declared by a target's hosts, from Apple and Google
  * Hostname ownership checks
* Attack surface management
  * Seven result dimensions across targets and per scan
  * Query language with autocomplete and saved rules
  * Ask: questions in plain words, answered as counted rows
  * Project dashboard scoped by target, organization and tag
  * Correlation graph and cross-target links
  * Exposures from keywords, saved rules, correlation and an AI judgement
  * What's new since the last visit
  * Compare any two runs of a target
  * Timeline views across the last 10, 25 or 50 runs
  * Tripwires that notify or start a focused scan when results match
  * Recon notes anchored to assets
  * Bulk triage, selection and export
* Scanning
  * Scan engines built from stages, with a built-in engine per project
  * Passive, normal and aggressive intensity
  * Scan contexts for authentication, scope, proxies and rate limits
  * Single-run overrides and focused rescans
  * Pause, resume and cancel
  * One-off, interval, daily and cron schedules
  * Projects for separating engagements
* Bug bounty
  * Bug bounty and corporate instance modes
  * Bounty Hub with HackerOne and Intigriti sync and the public program feed
  * HackerOne reports and earnings
  * Program watches with certificate transparency monitoring
* Integrations
  * MCP server for AI agents
  * Remote control over Telegram
  * Burp Suite connector: browsed traffic in, findings and requests out
  * Issue filing into Jira Cloud, Jira Data Center, GitHub and GitLab
  * OpenAI, Anthropic, Google and OpenAI-compatible AI providers
  * Notifications on Slack, Telegram, Microsoft Teams, email, webhooks and Apprise URLs
* Reporting
  * PDF reports from configurable sections and themes
  * CSV, JSON and text exports
* Toolbox for one-off lookups: WHOIS, DNS, subdomains, HTTP probe, IP intelligence, CVE and domains by organization
* Arsenal for nuclei templates, wordlists and threat intelligence feeds
* Users and administrators with per-user project access and features
* Two-factor authentication, access keys for the HTTP API and encrypted API keys

## Installation

PERIMETRIX installs on a Linux host, local or VPS, with one script. It checks for Docker and Docker Compose v2, sizes the database for the machine, generates the secrets and starts the stack behind a Caddy proxy. PERIMETRIX images are built from the checkout:

```bash
git clone <your PERIMETRIX repository> perimetrix && cd perimetrix
sudo bash install.sh --build
```

Run without flags past `--build`, the script asks how the instance is reached. With flags it runs unattended:

```bash
sudo bash install.sh --build --domain asm.example.com --acme-email you@example.com
sudo bash install.sh --build --ip 203.0.113.10
sudo bash install.sh --build --local --ui-port 8080
sudo bash install.sh --build --domain asm.example.com --tls-cert fullchain.pem --tls-key key.pem
```

The administrator password comes from the prompt, from stdin with `--admin-password-stdin` or from `PERIMETRIX_ADMIN_PASSWORD`, and is generated when none is given. `install.sh --help` lists every option.

To pull prebuilt images instead, publish them first (the build workflow does this when the repository variables `PERIMETRIX_PUBLISH=true`, `DOCKERHUB_NAMESPACE` and `GHCR_NAMESPACE` are set) and pass the prefix: `--image ghcr.io/<owner>/perimetrix`. Set `PERIMETRIX_REPOSITORY=<owner>/<name>` for `install.sh` and the `perimetrix update` command to read releases from that repository. The update check in the web interface reads the same variable and stays off without it.

## Managing an install

After the install, the `perimetrix` command manages the instance:

```bash
sudo perimetrix status      # services and API health
sudo perimetrix logs api    # follow one service
sudo perimetrix backup      # archive the database, scan media and settings
sudo perimetrix update      # move to the latest release of PERIMETRIX_REPOSITORY
```

A backup holds the instance key. Run from a terminal, `perimetrix backup` asks for a passphrase and encrypts the archive with it.

To regain access to an account, `sudo perimetrix reset-password <username>` asks for a new password and signs the account out everywhere. `--remove-2fa` also removes two-factor authentication.

For a source install, update the checkout and run the installer again:

```bash
git pull && sudo bash install.sh --build
```

## Moving a reNgine 3 install to PERIMETRIX

Run `install.sh --build` from a PERIMETRIX checkout on the host of a reNgine 3 install and choose Keep the settings and redeploy. Take a backup with `sudo rengine backup` first.

* The install stays in its directory, `/opt/rengine` or `~/rengine`.
* The compose project keeps its name, `rengine3`, and the database keeps its user and name, so the volumes and every scan, finding, user and setting are kept.
* The `.env` keys `RENGINE_IMAGE`, `RENGINE_TAG`, `RENGINE_SRC` and `RENGINE_HOST` take their `PERIMETRIX_` names with their values. The compose file still reads the old names when the new ones are absent.
* `RENGINE_ADMIN_PASSWORD`, `RENGINE_BACKUP_PASSPHRASE` and `RENGINE_MCP_TOKEN` are still read when the new names are unset.
* `perimetrix` is the command, and `rengine` keeps working as a link to it.
* The instance name changes from reNgine to PERIMETRIX only when it was never edited.
* Settings the browser kept, such as table columns, move to their new names on the first visit.

To go back, see [docs/PERIMETRIX_MIGRATION.md](docs/PERIMETRIX_MIGRATION.md#rollback).

## Documentation

The upstream documentation at [rengine.wiki](https://rengine.wiki) describes the same scanner, engines and query language. Read `reNgine` there as PERIMETRIX, and `rengine` commands as `perimetrix`.

The rename itself is described in [docs/PERIMETRIX_MIGRATION.md](docs/PERIMETRIX_MIGRATION.md).

## Reporting a vulnerability

Report a vulnerability in PERIMETRIX to the maintainers of this repository through its Security tab, never in a public issue. A vulnerability that also affects reNgine goes to the reNgine maintainers too, through [their Security tab](https://github.com/yogeshojha/rengine/security). See [.github/SECURITY.md](.github/SECURITY.md).

## Credits and license

PERIMETRIX is built on [reNgine](https://github.com/yogeshojha/rengine) by [Yogesh Ojha](https://github.com/yogeshojha) and the reNgine contributors. reNgine 3.0 was built with Claude Code, with support from Anthropic through Claude for Open Source. To support the people who wrote the scanner, star or sponsor [reNgine](https://github.com/yogeshojha/rengine).

Contributions to PERIMETRIX follow [.github/CONTRIBUTING.md](.github/CONTRIBUTING.md), and the development setup is in [dev-README.md](dev-README.md).

PERIMETRIX is licensed under the GNU General Public License v3.0, the license of reNgine. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md). Third-party tools keep their own licenses.
