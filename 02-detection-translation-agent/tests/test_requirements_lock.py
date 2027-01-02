"""Project 02's requirements.txt is the hash-pinned lock compiled from requirements.in, and it is up to date.

requirements.in holds the top-level pins. pip-compile writes every direct and transitive
dependency to requirements.txt with its hashes and a ``# via`` note naming what needs it. These
tests read both files offline: a top-level pin that was added, removed or changed without
recompiling the lock fails here, and CI's ``pip install --require-hashes`` and ``pip check``
catch a lock whose hashes or dependencies are wrong. Project 02 runs project 01's code in its
own venv, so every pin shared with ../01-detection-as-code/requirements.in must have the same
version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
INPUT_FILE = PROJECT_DIR / "requirements.in"
DAC_INPUT_FILE = PROJECT_DIR.parent / "01-detection-as-code" / "requirements.in"
# Packages project 01's code imports; 02 must pin each one, at 01's version.
SHARED_WITH_DAC = {
    "duckdb", "pysigma", "pysigma-backend-sqlite", "pysigma-backend-splunk",
    "pysigma-backend-elasticsearch", "pysigma-pipeline-sysmon", "pyyaml",
}
LOCK_FILE = PROJECT_DIR / "requirements.txt"
COMPILE_COMMAND = (
    "pip-compile --allow-unsafe --generate-hashes --output-file=requirements.txt "
    "--strip-extras requirements.in"
)
FROM_INPUT = "-r requirements.in"
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)")
HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")


@dataclass
class LockEntry:
    version: str
    hashes: list[str] = field(default_factory=list)
    via: list[str] = field(default_factory=list)


def canonical(name: str) -> str:
    """Normalize a package name as PEP 503 does, so `PyYAML` and `pyyaml` match."""
    return re.sub(r"[-_.]+", "-", name).lower()


def read_input(path: Path = INPUT_FILE) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        match = PIN.match(line)
        assert match and match.end() == len(line), f"{path.name}: not an exact pin: {line!r}"
        pins[canonical(match[1])] = match[2]
    return pins


def read_lock() -> dict[str, LockEntry]:
    entries: dict[str, LockEntry] = {}
    current: LockEntry | None = None
    in_via = False
    for line in LOCK_FILE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if match := PIN.match(line):
            current = entries.setdefault(canonical(match[1]), LockEntry(match[2]))
            in_via = False
        elif current is None or not line.startswith(" "):
            current, in_via = None, False
        elif stripped.startswith("--hash="):
            current.hashes += HASH.findall(stripped)
        elif stripped == "# via":
            in_via = True
        elif stripped.startswith("# via "):
            current.via.append(stripped.removeprefix("# via ").strip())
        elif in_via and stripped.startswith("#   "):
            current.via.append(stripped.removeprefix("#").strip())
    return entries


def test_lock_header_records_the_compile_command() -> None:
    header = LOCK_FILE.read_text(encoding="utf-8").split("\n\n", 1)[0]
    assert f"#    {COMPILE_COMMAND}\n" in header + "\n"


def test_every_top_level_pin_is_in_the_lock_at_the_same_version() -> None:
    pins, lock = read_input(), read_lock()
    assert pins
    assert {name: lock[name].version if name in lock else None for name in pins} == pins


def test_every_locked_package_has_a_hash() -> None:
    lock = read_lock()
    assert lock
    assert [name for name, entry in lock.items() if not entry.hashes] == []


def test_lock_has_no_package_that_nothing_needs() -> None:
    """A top-level pin removed from requirements.in, or left behind by a removed parent, fails."""
    pins, lock = read_input(), read_lock()
    from_input = {name for name, entry in lock.items() if FROM_INPUT in entry.via}
    assert from_input == set(pins)
    unknown = {name: entry.via for name, entry in lock.items()
               if any(parent != FROM_INPUT and canonical(parent) not in lock for parent in entry.via)}
    assert unknown == {}

    reachable = set(from_input)
    changed = True
    while changed:
        changed = False
        for name, entry in lock.items():
            if name not in reachable and any(canonical(parent) in reachable for parent in entry.via):
                reachable.add(name)
                changed = True
    assert set(lock) - reachable == set()


def test_shared_pins_match_project_01() -> None:
    """02 runs 01's code in its own venv, so both projects must pin the same versions."""
    pins, dac_pins = read_input(), read_input(DAC_INPUT_FILE)
    assert SHARED_WITH_DAC - set(pins) == set()
    shared = set(pins) & set(dac_pins)
    assert {name: pins[name] for name in shared} == {name: dac_pins[name] for name in shared}
