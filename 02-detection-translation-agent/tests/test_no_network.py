"""The pipeline code opens no network connections: no network module is imported anywhere.

This is the code half of the data rule (public or synthetic data only, nothing sent out). The
agents run inside Kiro; this package only reads and writes the run folder.
"""
from __future__ import annotations

import ast
from pathlib import Path

import translator

PACKAGE_DIR = Path(translator.__file__).resolve().parent
NETWORK_MODULES = {"socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib"}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
        elif isinstance(node, ast.Call) and getattr(node.func, "id", None) == "__import__":
            modules.update(arg.value for arg in node.args if isinstance(arg, ast.Constant) and isinstance(arg.value, str))
    return modules


def test_package_has_source_files() -> None:
    assert len(list(PACKAGE_DIR.rglob("*.py"))) >= 5


def test_no_network_module_is_imported() -> None:
    found = {
        path.relative_to(PACKAGE_DIR).as_posix(): sorted(
            module for module in _imported_modules(path) if module.split(".")[0] in NETWORK_MODULES
        )
        for path in sorted(PACKAGE_DIR.rglob("*.py"))
    }
    assert {name: modules for name, modules in found.items() if modules} == {}


def test_the_scan_catches_a_network_import(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text("import json\nfrom urllib.request import urlopen\n__import__('socket')\n", encoding="utf-8")
    assert {module.split(".")[0] for module in _imported_modules(sample)} & NETWORK_MODULES == {"urllib", "socket"}
