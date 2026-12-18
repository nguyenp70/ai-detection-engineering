"""Each Sigma value modifier compiles to DuckDB SQL with Sigma's matching semantics.

Sigma string matching is case-insensitive, except ``re`` (case-sensitive unless
the ``i`` flag is set) and ``cased``. Each case below lists command lines that
must match and command lines that must not.
"""
from __future__ import annotations

import duckdb
import pytest

from dac.compile import compile_rule_text
from dac.runner import run_query

RULE_TEMPLATE = """
title: Modifier test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    {selection}
  condition: selection
"""

CASES = [
    pytest.param(
        "CommandLine: 'whoami /all'",
        ["whoami /all", "WHOAMI /ALL"],
        ["whoami /all extra", "xwhoami /all"],
        id="exact-match",
    ),
    pytest.param(
        "CommandLine: ['net user', 'net group']",
        ["NET USER", "net group"],
        ["net localgroup"],
        id="value-list-is-or",
    ),
    pytest.param(
        "CommandLine|contains: '-EncodedCommand'",
        ["powershell.exe -encodedcommand ZQBjAGgAbwA=", "pwsh -ENCODEDCOMMAND x"],
        ["powershell.exe -Command Get-Date"],
        id="contains",
    ),
    pytest.param(
        "CommandLine|startswith: 'certutil'",
        ["CertUtil -urlcache -f http://example.test/a", "certutil.exe -decode a b"],
        ["cmd /c certutil -urlcache"],
        id="startswith",
    ),
    pytest.param(
        "CommandLine|endswith: '\\lsass.dmp'",
        ["procdump -ma lsass C:\\Temp\\LSASS.DMP"],
        ["procdump -ma lsass C:\\Temp\\lsass.dmp.bak", "C:\\Temp/lsass.dmp"],
        id="endswith-with-backslash",
    ),
    pytest.param(
        "CommandLine|contains|all: ['reg', 'save', 'hklm\\sam']",
        ["reg.exe SAVE HKLM\\SAM C:\\Temp\\sam.save"],
        ["reg.exe save HKLM\\SYSTEM C:\\Temp\\system.save", "reg query HKLM\\SAM"],
        id="contains-all",
    ),
    pytest.param(
        "CommandLine: 'schtasks*/create*'",
        ["SCHTASKS /Create /TN x /TR y"],
        ["schtasks /query"],
        id="wildcard-star",
    ),
    pytest.param(
        "CommandLine: 'wevtutil cl ?ecurity'",
        ["wevtutil cl Security"],
        ["wevtutil cl Ssecurity", "wevtutil cl System"],
        id="wildcard-question-mark",
    ),
    pytest.param(
        "CommandLine|contains: '100%_done'",
        ["copy 100%_done.txt"],
        ["copy 100xxdone.txt", "copy 100%Xdone.txt"],
        id="sql-wildcards-in-value-are-literal",
    ),
    pytest.param(
        "CommandLine|contains: \"it's\"",
        ["echo it's here"],
        ["echo its here"],
        id="single-quote-in-value",
    ),
    pytest.param(
        "CommandLine|re: 'rundll32(\\.exe)?\\s+\\S+,#?\\d+'",
        ["rundll32.exe payload.dll,#1", "rundll32 x.dll,2"],
        ["RUNDLL32 x.dll,2", "rundll32.exe shell32.dll,Control_RunDLL"],
        id="re-is-case-sensitive",
    ),
    pytest.param(
        "CommandLine|re|i: 'mshta\\s+https?://'",
        ["MSHTA http://example.test/a.hta", "mshta https://example.test/b"],
        ["mshta.exe vbscript:Close(Execute(1))"],
        id="re-with-i-flag",
    ),
    pytest.param(
        "CommandLine|re: 'it''s\\d'",
        ["echo it's1"],
        ["echo its1"],
        id="re-single-quote",
    ),
    pytest.param(
        "CommandLine|cased: 'Invoke-*'",
        ["Invoke-Mimikatz"],
        ["invoke-mimikatz"],
        id="cased",
    ),
]


@pytest.fixture()
def connection() -> duckdb.DuckDBPyConnection:
    connection = duckdb.connect()
    connection.execute("CREATE TABLE events (CommandLine VARCHAR)")
    return connection


@pytest.mark.parametrize(("selection", "should_match", "should_not_match"), CASES)
def test_modifier_semantics(
    connection: duckdb.DuckDBPyConnection,
    selection: str,
    should_match: list[str],
    should_not_match: list[str],
) -> None:
    connection.executemany(
        "INSERT INTO events VALUES (?)", [[line] for line in should_match + should_not_match]
    )
    [query] = compile_rule_text(RULE_TEMPLATE.format(selection=selection), "events")

    matched = {row[0] for row in run_query(connection, query)}

    assert matched == set(should_match), query
