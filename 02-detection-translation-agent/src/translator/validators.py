"""Run project 01's pySigma validator configuration on a candidate rule.

Same setup as project 01's tests: every validator from ``tests/sigma_validators.yml``, the
``attacktag`` validator reading the pinned ATT&CK bundle instead of downloading the latest
release, and D3FEND data never downloaded.
"""
from __future__ import annotations

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack, mitre_d3fend
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

from dac.coverage import DATA_DIR, load_pin
from translator.paths import DAC_DIR

VALIDATOR_CONFIG = DAC_DIR / "tests" / "sigma_validators.yml"


class UnpinnedDataError(RuntimeError):
    """A validator tried to load data that is not pinned (D3FEND)."""


def _no_d3fend_download() -> Any:
    raise UnpinnedDataError("a d3fend tag would make pySigma download the latest D3FEND release")


@contextmanager
def _pinned_attack_data(bundle: Path) -> Iterator[None]:
    """Point pySigma's ATT&CK data at ``bundle`` with a throwaway cache; restore it afterwards."""
    saved = (mitre_attack._custom_url, mitre_attack._custom_cache_dir, mitre_attack._cache, mitre_d3fend._get_cached_data)
    with tempfile.TemporaryDirectory(prefix="translator-pysigma-") as cache_dir:
        mitre_attack._custom_url = str(bundle)
        mitre_attack._custom_cache_dir = Path(cache_dir)
        mitre_attack._cache = None
        mitre_d3fend._get_cached_data = _no_d3fend_download
        try:
            yield
        finally:
            if mitre_attack._cache is not None:
                mitre_attack._cache.close()
            (mitre_attack._custom_url, mitre_attack._custom_cache_dir, mitre_attack._cache,
             mitre_d3fend._get_cached_data) = saved


def configured_validator(config: Path = VALIDATOR_CONFIG) -> SigmaValidator:
    """The validator set up by project 01's configuration file."""
    installed = InstalledSigmaPlugins.autodiscover().validators
    with Path(config).open(encoding="utf-8") as handle:
        return SigmaValidator.from_dict(yaml.safe_load(handle), installed)


def validation_issues(rule_yaml: str, stem: str, data_dir: Path = DATA_DIR) -> list[str]:
    """Return every pySigma validator issue for the rule, as ``<IssueClass>: <message>``.

    The rule is written to a temporary ``<stem>.yml`` so the file name validators see the name
    it will have in project 01.
    """
    pin = load_pin()
    bundle = Path(data_dir) / pin.file
    if not bundle.exists():
        return [f"ATT&CK bundle {bundle.name} not found; run python ../01-detection-as-code/scripts/fetch_datasets.py"]
    validator = configured_validator()
    with tempfile.TemporaryDirectory(prefix="translator-rule-") as scratch:
        path = Path(scratch) / f"{stem}.yml"
        path.write_text(rule_yaml, encoding="utf-8")
        with _pinned_attack_data(bundle):
            try:
                if mitre_attack.mitre_attack_version != pin.version:
                    return [f"pySigma read ATT&CK {mitre_attack.mitre_attack_version}, expected {pin.version}"]
                issues = validator.validate_rules(SigmaCollection.load_ruleset([Path(scratch)]))
            except UnpinnedDataError as error:
                return [str(error)]
        # Issue texts name the rule file; drop the temporary folder so messages hold no local path.
        folders = {f"{Path(scratch).resolve()}/", f"{scratch}/"}
        messages = []
        for issue in issues:
            message = f"{type(issue).__name__}: {issue}"
            # Longest first: on macOS /var/... is a suffix of /private/var/..., and replacing the
            # short form first would leave "/private" in the message.
            for folder in sorted(folders, key=len, reverse=True):
                message = message.replace(folder, "")
            messages.append(message)
    return messages
