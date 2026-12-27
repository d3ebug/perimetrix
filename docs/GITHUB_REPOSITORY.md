# GitHub repository settings for PERIMETRIX

These are set on the repository page, not in code.

- **Name:** `perimetrix`
- **Description:** PERIMETRIX: External Attack Surface Management and Application Security Intelligence Platform. Discover. Correlate. Validate. Protect. Based on reNgine.
- **Website:** the address of your documentation, or leave it empty
- **Topics:** `attack-surface-management`, `easm`, `asm`, `application-security`, `appsec`, `reconnaissance`, `recon`, `bug-bounty`, `penetration-testing`, `vulnerability-scanner`, `threat-intelligence`, `dns`, `tls`, `email-security`, `cloud-security`, `third-party-risk`, `nuclei`, `self-hosted`, `security-tools`
- **Social preview:** export `.github/social-preview.svg` to a 1280 by 640 PNG and upload it under Settings, General, Social preview. GitHub does not take SVG.
- **Releases:** tag `vX.Y.Z` and name the release `PERIMETRIX vX.Y.Z`. The auto-release workflow commits as `PERIMETRIX release: <tag>`.
- **Repository variables** (Settings, Secrets and variables, Actions, Variables):
  - `PERIMETRIX_PUBLISH` = `true` to let the build workflow push images
  - `DOCKERHUB_NAMESPACE`: the Docker Hub account or organisation
  - `GHCR_NAMESPACE`: the GitHub owner in lower case
- **Secrets:** `DOCKER_USERNAME` and `DOCKER_PASSWORD` for Docker Hub
- **Installs** read releases from the repository in `PERIMETRIX_REPOSITORY` (owner/name).
- **Funding:** `.github/FUNDING.yml` still points at the reNgine author. Keep it to credit upstream, or replace or remove it.
