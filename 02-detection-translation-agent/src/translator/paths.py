"""Filesystem locations used by the pipeline, all derived from this file's location."""
from __future__ import annotations

from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
REPO_DIR = PROJECT_DIR.parent
DAC_DIR = REPO_DIR / "01-detection-as-code"
RUNS_DIR = PROJECT_DIR / "runs"
AGENTS_DOC_DIR = PROJECT_DIR / "agents"
TEMPLATES_DIR = PROJECT_DIR / "templates"
RULEBOOK_FILE = PROJECT_DIR / "rulebook.md"
KIRO_WORKFLOWS_DIR = REPO_DIR / ".kiro" / "workflows"
KIRO_AGENTS_DIR = REPO_DIR / ".kiro" / "agents"
# Synthetic example artifacts shipped with the package (tests and the dry run use them).
EXAMPLES_DIR = Path(__file__).resolve().parent / "examples"
