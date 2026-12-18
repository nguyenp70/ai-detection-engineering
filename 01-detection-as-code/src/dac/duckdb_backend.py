"""pySigma backend that emits DuckDB SQL.

It reuses the sqlite backend and overrides the parts where DuckDB differs or
where the sqlite output does not follow Sigma semantics:

* Sigma string matching is case-insensitive. DuckDB ``LIKE`` and ``=`` are
  case-sensitive, so every string comparison uses ``ILIKE``.
* DuckDB has no ``REGEXP`` operator. Regexes use ``regexp_matches``, which is an
  unanchored search, like Sigma's ``re``. Sigma regexes are case-sensitive
  unless the ``i`` flag is set, which becomes an inline ``(?i)`` prefix. DuckDB
  string literals do not treat backslash as an escape, so the base class's
  quote doubling is the only escaping a regex needs.
* DuckDB ``GLOB`` has no ``ESCAPE`` clause, so the ``cased`` modifier uses a
  case-sensitive ``LIKE`` instead.
* In Sigma a missing field does not match, so ``not filter`` is true for an
  event without the filter's field. In SQL, comparing NULL gives NULL and
  ``NOT NULL`` is still NULL, which drops the row. The base class wraps every
  negated expression in ``null_safe_expression``. Here that is
  ``COALESCE(..., FALSE)``, because DuckDB needs a boolean, not sqlite's ``0``.
* ``modifier_mode = "pysigma"`` keeps pySigma's own ``windash`` expansion (only
  a dash or slash at the start of a word) and leaves ``re|startswith`` and
  ``re|endswith`` alone. The sqlite backend's default ``sigma`` mode rewrites
  both, which would change what the rules match.
"""
from __future__ import annotations

from typing import ClassVar

from sigma.backends.sqlite import sqliteBackend
from sigma.conditions import ConditionFieldEqualsValueExpression
from sigma.conversion.state import ConversionState
from sigma.types import SigmaString

ILIKE_EXPRESSION = "{field} ILIKE '{value}' ESCAPE '\\'"


class DuckDBBackend(sqliteBackend):
    """Convert Sigma rules into DuckDB SQL queries."""

    name: ClassVar[str] = "DuckDB backend"
    modifier_mode = "pysigma"

    startswith_expression: ClassVar[str] = "{field} ILIKE '{value}%' ESCAPE '\\'"
    endswith_expression: ClassVar[str] = "{field} ILIKE '%{value}' ESCAPE '\\'"
    contains_expression: ClassVar[str] = "{field} ILIKE '%{value}%' ESCAPE '\\'"
    wildcard_match_expression: ClassVar[str] = ILIKE_EXPRESSION
    wildcard_match_str_expression: ClassVar[str] = ILIKE_EXPRESSION

    re_expression: ClassVar[str] = "regexp_matches({field}, '{regex}')"

    case_sensitive_match_expression: ClassVar[str] = "{field} LIKE {value} ESCAPE '\\'"

    null_safe_expression: ClassVar[str] = "COALESCE({expr}, FALSE)"

    def convert_value_str(
        self,
        s: SigmaString,
        state: ConversionState,
        no_quote: bool = False,
        glob_wildcards: bool = False,
    ) -> str:
        """Always use LIKE wildcards, because ``cased`` is emitted as LIKE, not GLOB."""
        return super().convert_value_str(s, state, no_quote=no_quote, glob_wildcards=False)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Convert ``field = 'value'`` with case-insensitive matching.

        The parent class uses ``=`` for values without wildcards, which is
        case-sensitive. ILIKE with every special character escaped is an exact,
        case-insensitive match.
        """
        if not cond.value.contains_special():
            return ILIKE_EXPRESSION.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(cond.value, state, no_quote=True),
            )
        return super().convert_condition_field_eq_val_str(cond, state)
