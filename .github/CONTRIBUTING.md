# Contributing to PERIMETRIX
[![first-timers](https://img.shields.io/badge/first--timers--only-friendly-blue.svg?style=flat-square)](https://www.firsttimersonly.com/)

Code, documentation, bug reports and feature proposals are accepted as issues and pull requests on this repository.

PERIMETRIX is a fork of [reNgine](https://github.com/yogeshojha/rengine). A bug that is also in reNgine is worth reporting there too, and a fix that applies to both is worth offering upstream.

## Bug reporting

Before submitting a bug report, check the following:

1. Search existing issues before opening a new one.
2. Include the PERIMETRIX version, the steps that trigger the error and the full error message. **Copy details** in **About PERIMETRIX** gives the version and the environment.
3. List the steps to reproduce it.

Report security vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, never in an issue.

## Feature requests
Describe the problem the feature solves and the expected result.

## Pull requests

Open an issue before starting a large change such as a new feature or a refactor.

Development setup is in [dev-README.md](../dev-README.md). Run `make lint` and `make test` before opening a pull request.

Detection content keeps its identifiers: check IDs such as `rengine-dangling-cname`, the `rengine` scanner value and the fingerprint inputs are stored with existing findings. A change to one needs a data migration. See [docs/PERIMETRIX_MIGRATION.md](../docs/PERIMETRIX_MIGRATION.md).

### First time contributors

1. Fork this repository.
2. Clone your fork and add this repository as `upstream`.
3. Pull the latest changes from `upstream` before starting.
4. Commit the change in logical steps.

## Code of Conduct

This project is released with a [Contributor Code of Conduct](CODE_OF_CONDUCT.md). Participation means agreeing to its terms.
