"""Read the machine-readable YAML blocks of the template and rulebook Markdown files."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

# A fenced block that opens with ```yaml on its own line; ```text examples are not parsed.
YAML_FENCE = re.compile(r"^```yaml[ \t]*\n(.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)


def yaml_blocks(path: Path) -> list[Any]:
    """Return the parsed content of every fenced ``yaml`` block in the Markdown file, in order."""
    text = Path(path).read_text(encoding="utf-8")
    return [yaml.safe_load(match.group(1)) for match in YAML_FENCE.finditer(text)]
