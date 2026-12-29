# Security policy

## Supported versions

Only the latest `dac-v*` release of project 01 (see [Releases](https://github.com/nguyenp70/ai-detection-engineering/releases)) and the `main` branch get fixes. Older releases are not patched; a fix ships as a new release.

## Scope

In scope:

- the CI and release workflows in `.github/`, including the release bundle, its checksums and its build provenance attestation;
- the code in `01-detection-as-code/` and `02-detection-translation-agent/`;
- any secret, credential or personal data committed to this repository or its history.

Out of scope:

- a detection rule that misses an attack or fires on benign activity: open a regular issue;
- vulnerabilities in third-party packages, actions or datasets: report them to their maintainers;
- the public OTRF and MITRE ATT&CK data the tests download.

## Reporting a vulnerability

Do not put vulnerability details in a public issue, pull request or discussion.

1. Open the repository's **Security** tab. If it shows **Report a vulnerability**, use it. That is GitHub's private vulnerability reporting, and only you and the maintainer see the report.
2. If that button is not there, open an issue titled "Security contact request" that says only that you have something to report, with no details. The maintainer will open a draft GitHub security advisory for it and add you to it, so the details stay private.

One person maintains this repository, so please allow time for a reply and a fix before you disclose publicly.
