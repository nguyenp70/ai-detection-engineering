# Runbook: project 01 rule releases

How to ship, roll back, retire and promote rules. Background and the reasons for each choice are in the README section [CD and rule lifecycle](README.md#cd-and-rule-lifecycle). Commands run from `01-detection-as-code/` in the project venv.

## Ship

1. Work on a branch and open a pull request. `main` accepts changes only through a pull request.
2. Wait for the required checks (`Rules, build and tests`, `Dependency audit`, `Secret scan`) and `Release bundle`.
3. In the CI run, read the changelog in the run summary and download the `dac-release-bundle` artifact. `release.json` says whether merging publishes a release (`"publish": true`) and which tag it gets.
4. Merge. The `Publish release` job on `main` tags `dac-vX.Y.Z` and publishes the release only when the bundle changed. A merge that changes no compiled query and no rule id, title, level or status publishes nothing.

To verify a release, download `dac-rules-X.Y.Z.tar.gz` and `SHA256SUMS` from the Releases page, then:

```bash
sha256sum -c SHA256SUMS              # macOS: shasum -a 256 -c SHA256SUMS
gh attestation verify dac-rules-X.Y.Z.tar.gz --repo nguyenp70/ai-detection-engineering
```

Without `gh`, open the repository's Attestations page (`https://github.com/nguyenp70/ai-detection-engineering/attestations`).

## Roll back

- **Now:** redeploy the previous release's assets. Every release stays on the Releases page.
- **Durable fix:** on a branch, `git revert <merge commit>`, then open a pull request. Merging it publishes a new version whose queries equal the earlier ones. To check, compare the query `sha256` values in the two releases' `manifest.json` files.
- Never delete or move tags or releases. Consumers and the version calculation depend on them.

## Retire a rule

In one pull request, delete:

- `rules/<rule>.yml`;
- `tests/cases/<rule>.yml`;
- its entry in `tests/replay.yml`;
- its entry in `tests/fp_budget.yml`, if it has one;
- `reports/tuning/<rule>.before.yml`, if one exists.

Then:

- regenerate the golden files and reports: `python -m dac build --out-dir tests/golden`, `python scripts/fp_report.py` and `python -m dac coverage`;
- update the rule counts in `tests/test_build.py` (16 files per target, 48 in total) and the counts in the READMEs;
- run `python -m pytest -q`.

The next release bumps the major version and lists the rule under "Removed". Earlier releases and git history keep it.

## Promote

```bash
git fetch origin main
python scripts/promote.py             # read-only: prints each rule's clean-run count and proposals
python scripts/promote.py --apply     # edits the status line of each proposed rule
```

Then create a branch, commit the edited rules, push the branch and open a pull request with the script's output (it lists the clean run URLs) in the description. The script never commits or pushes.

To demote a rule that drifts or gets noisy, set its `status` back to `experimental` in a pull request.

## Nightly failure issue

The `Nightly replay` workflow opens one issue labeled `nightly-failure` when a run on `main` fails or drifts, and comments on that issue for each later failure while it is open.

1. Open the run linked in the issue and read its summary (also in the `nightly-results` artifact).
2. Fix the cause in a pull request.
3. Close the issue. The next failure opens a new one.

GitHub disables scheduled workflows in a public repository after 60 days with no activity. Re-enable it under Actions → Nightly replay.
