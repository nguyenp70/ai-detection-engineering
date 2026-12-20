"""scripts/fetch_datasets.py downloads, checks and unzips recordings, and fails on a bad hash.

No network: the download is replaced by a copy of a zip built in the test.
"""
from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "scripts" / "fetch_datasets.py"
SOURCE = "https://example.invalid/pinned/"
JSON_NAME = "recording_2020-01-01.json"
JSON_BODY = b'{"EventID": 1}\n'


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("fetch_datasets", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetch_datasets = _load_script()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeDownload:
    """Serves one zip for any URL and records the URLs asked for."""

    def __init__(self, zip_file: Path) -> None:
        self.zip_file = zip_file
        self.urls: list[str] = []

    def __call__(self, url: str, target: Path) -> None:
        self.urls.append(url)
        shutil.copyfile(self.zip_file, target)


@pytest.fixture()
def served(tmp_path: Path) -> tuple[dict[str, Any], FakeDownload]:
    """A one-recording replay file and a download that serves its zip."""
    zip_file = tmp_path / "served.zip"
    with zipfile.ZipFile(zip_file, "w") as archive:
        archive.writestr(JSON_NAME, JSON_BODY)
    replay = {
        "source": SOURCE,
        "datasets": {
            "recording": {
                "file": JSON_NAME,
                "path": "datasets/atomic/windows/x/host/recording.zip",
                "zip_sha256": _digest(zip_file.read_bytes()),
                "json_sha256": _digest(JSON_BODY),
            }
        },
    }
    return replay, FakeDownload(zip_file)


def test_downloads_checks_and_unzips(tmp_path: Path, served: tuple[dict[str, Any], FakeDownload]) -> None:
    replay, fake = served
    data = tmp_path / "data"
    assert fetch_datasets.fetch_all(replay, data, fake) == []
    assert fake.urls == [SOURCE + "datasets/atomic/windows/x/host/recording.zip"]
    assert (data / JSON_NAME).read_bytes() == JSON_BODY
    assert {path.name for path in data.iterdir()} == {JSON_NAME, "recording.zip"}


def test_present_files_are_not_downloaded_again(tmp_path: Path, served: tuple[dict[str, Any], FakeDownload]) -> None:
    replay, fake = served
    data = tmp_path / "data"
    fetch_datasets.fetch_all(replay, data, fake)
    (data / JSON_NAME).unlink()
    # The cached zip is checked and unzipped again, without a download.
    assert fetch_datasets.fetch_all(replay, data, fake) == []
    assert fetch_datasets.fetch_all(replay, data, fake) == []
    assert len(fake.urls) == 1
    assert (data / JSON_NAME).read_bytes() == JSON_BODY


@pytest.mark.parametrize("field", ["zip_sha256", "json_sha256"])
def test_hash_mismatch_fails_and_keeps_nothing(
    tmp_path: Path, served: tuple[dict[str, Any], FakeDownload], field: str
) -> None:
    replay, fake = served
    replay["datasets"]["recording"][field] = "0" * 64
    data = tmp_path / "data"
    [error] = fetch_datasets.fetch_all(replay, data, fake)
    assert "does not match" in error
    expected = ["recording.zip"] if field == "json_sha256" else []
    assert sorted(path.name for path in data.iterdir()) == expected


def test_existing_file_with_wrong_hash_is_kept(tmp_path: Path, served: tuple[dict[str, Any], FakeDownload]) -> None:
    replay, fake = served
    data = tmp_path / "data"
    data.mkdir()
    (data / JSON_NAME).write_bytes(b"edited\n")
    [error] = fetch_datasets.fetch_all(replay, data, fake)
    assert "does not match" in error
    assert (data / JSON_NAME).read_bytes() == b"edited\n"
    assert fake.urls == []


def test_refuses_plain_http(tmp_path: Path) -> None:
    with pytest.raises(fetch_datasets.DatasetError):
        fetch_datasets.download("http://example.invalid/x.zip", tmp_path / "x.zip")


def test_replay_source_is_a_pinned_https_commit() -> None:
    with (PROJECT_DIR / "tests" / "replay.yml").open(encoding="utf-8") as handle:
        source = yaml.safe_load(handle)["source"]
    assert re.fullmatch(r"https://raw\.githubusercontent\.com/OTRF/Security-Datasets/[0-9a-f]{40}/", source)
