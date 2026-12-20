"""Download the OTRF recordings and the ATT&CK bundle into ``data/`` and check their hashes.

    python scripts/fetch_datasets.py

For each recording in ``tests/replay.yml``: download its zip from ``source`` plus ``path`` over
HTTPS (unless the zip is already in ``data/``), check the zip against ``zip_sha256``, unzip the
JSON file named by ``file`` and check it against ``json_sha256``. A recording whose JSON is
already present is only checked. Any mismatch fails the run with exit code 1. Files already in
``data/`` are never overwritten, so a file with the wrong hash has to be deleted by hand.

The MITRE ATT&CK STIX bundle pinned in ``tests/attack_stix.yml`` is fetched the same way: from
its pinned HTTPS ``url`` to ``file``, checked against ``sha256``. ``python -m dac coverage``
needs it.

CI runs this before the tests and caches the zips. ``reports/schema.md`` has the same steps as
shell commands.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import shutil
import sys
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml

PROJECT_DIR = Path(__file__).resolve().parents[1]
REPLAY_FILE = PROJECT_DIR / "tests" / "replay.yml"
ATTACK_PIN_FILE = PROJECT_DIR / "tests" / "attack_stix.yml"
DATA_DIR = PROJECT_DIR / "data"
TIMEOUT_SECONDS = 60
PARTIAL_SUFFIX = ".part"

logger = logging.getLogger("fetch_datasets")

Download = Callable[[str, Path], None]


class DatasetError(Exception):
    """A recording could not be fetched, or does not match its recorded hash."""


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """The default handler follows redirects from HTTPS to plain HTTP; this one refuses them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _require_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _require_https(url: str) -> None:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise DatasetError(f"refusing non-HTTPS URL {url}")


def download(url: str, target: Path) -> None:
    """Write the body of ``url`` to ``target``. HTTPS only, with certificate verification."""
    _require_https(url)
    opener = urllib.request.build_opener(_HttpsOnlyRedirects)
    with opener.open(url, timeout=TIMEOUT_SECONDS) as response, target.open("wb") as handle:
        shutil.copyfileobj(response, handle)


def sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _check(path: Path, expected: str) -> None:
    actual = sha256(path)
    if actual != expected:
        raise DatasetError(f"{path.name}: SHA-256 {actual} does not match the recorded {expected}")


def _checked_write(target: Path, expected: str, write: Callable[[Path], None]) -> None:
    """Write to a ``.part`` file, check its hash, then move it to ``target``; keep nothing on failure."""
    partial = target.with_name(target.name + PARTIAL_SUFFIX)
    try:
        write(partial)
        _check(partial, expected)
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def _unzip_member(zip_path: Path, member: str) -> Callable[[Path], None]:
    def write(target: Path) -> None:
        with zipfile.ZipFile(zip_path) as archive:
            try:
                source = archive.open(member)
            except KeyError:
                raise DatasetError(f"{zip_path.name} has no member {member}") from None
            with source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)

    return write


def fetch_recording(entry: dict[str, Any], source: str, data_dir: Path, fetch: Download = download) -> str:
    """Make one recording's JSON present and verified in ``data_dir``; return what was done."""
    name = entry["file"]
    if Path(name).name != name:
        raise DatasetError(f"file must be a plain file name: {name!r}")
    json_path = data_dir / name
    if json_path.exists():
        _check(json_path, entry["json_sha256"])
        return "present"
    zip_path = data_dir / Path(entry["path"]).name
    action = "unzipped"
    if zip_path.exists():
        _check(zip_path, entry["zip_sha256"])
    else:
        url = source + entry["path"]
        _checked_write(zip_path, entry["zip_sha256"], lambda target: fetch(url, target))
        action = "downloaded"
    _checked_write(json_path, entry["json_sha256"], _unzip_member(zip_path, name))
    return action


def fetch_all(replay: dict[str, Any], data_dir: Path, fetch: Download = download) -> list[str]:
    """Fetch every recording in ``replay``; return the error message of each one that failed."""
    source = replay["source"]
    _require_https(source)
    data_dir.mkdir(parents=True, exist_ok=True)
    errors = []
    for dataset, entry in replay["datasets"].items():
        try:
            action = fetch_recording(entry, source, data_dir, fetch)
        except (DatasetError, OSError, zipfile.BadZipFile) as error:
            logger.error("%s: %s", dataset, error)
            errors.append(f"{dataset}: {error}")
            continue
        logger.info("%s: %s, SHA-256 verified", dataset, action)
    return errors


def fetch_attack_bundle(pin: dict[str, Any], data_dir: Path, fetch: Download = download) -> str:
    """Make the pinned ATT&CK bundle present and verified in ``data_dir``; return what was done."""
    name = pin["file"]
    if Path(name).name != name:
        raise DatasetError(f"file must be a plain file name: {name!r}")
    _require_https(pin["url"])
    target = data_dir / name
    if target.exists():
        _check(target, pin["sha256"])
        return "present"
    data_dir.mkdir(parents=True, exist_ok=True)
    _checked_write(target, pin["sha256"], lambda partial: fetch(pin["url"], partial))
    return "downloaded"


def fetch_bundle(pin: dict[str, Any], data_dir: Path, fetch: Download = download) -> list[str]:
    """Fetch the ATT&CK bundle; return the error message if it failed, else an empty list."""
    try:
        action = fetch_attack_bundle(pin, data_dir, fetch)
    except (DatasetError, OSError) as error:
        logger.error("ATT&CK %s bundle: %s", pin["version"], error)
        return [f"ATT&CK bundle: {error}"]
    logger.info("ATT&CK %s bundle: %s, SHA-256 verified", pin["version"], action)
    return []


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR, help="where to put the recordings")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the download and return the process exit code."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args(argv)
    with REPLAY_FILE.open(encoding="utf-8") as handle:
        replay = yaml.safe_load(handle)
    with ATTACK_PIN_FILE.open(encoding="utf-8") as handle:
        pin = yaml.safe_load(handle)
    errors = fetch_all(replay, args.data_dir)
    bundle_errors = fetch_bundle(pin, args.data_dir)
    total = len(replay["datasets"])
    if errors:
        logger.error("%d of %d recordings failed", len(errors), total)
    if errors or bundle_errors:
        return 1
    logger.info(
        "All %d recordings and the ATT&CK bundle present in %s with matching SHA-256",
        total,
        args.data_dir,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
