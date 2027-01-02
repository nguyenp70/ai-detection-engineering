"""pySigma processing pipelines that adapt Sigma rules to a dataset's field names.

The synthetic test events use Sigma's own field names in one table per log source, so they
need no pipeline. OTRF Security-Datasets put every event of a recording in one table with the
field names its log shipper (NXLog) wrote. The OTRF pipeline does two things:

* renames Sigma fields whose OTRF name differs, and
* adds the Channel and EventID conditions that select a log source's events from the mixed
  table, because without them a process_creation rule would also search registry, network
  and PowerShell events.

The field names are documented in ``reports/schema.md``.

Linux rules have no OTRF recording. ``linux_pipeline`` compiles them for a table of synthetic
Linux events with Sigma's own field names, so it maps nothing and only fails closed.
"""

from __future__ import annotations

from dataclasses import replace

from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
    RuleFailureTransformation,
)

from dac.events import LINUX_PRODUCT, SCHEMAS

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_CHANNEL = "Security"

# Sigma field name -> OTRF column name, only where they differ. NXLog writes the event
# provider (Provider_Name in Sigma) as SourceName. Sysmon fields keep their Sigma names.
OTRF_FIELD_MAPPING: dict[str, str] = {
    "Provider_Name": "SourceName",
}

# Conditions that select each supported log source's events from an OTRF table, keyed like
# ``dac.events.SCHEMAS``. process_creation uses Sysmon event 1 only. Security event 4688 is
# also process creation, but with different field names (NewProcessName, ParentProcessName)
# and no OriginalFileName, and adding it would count each process twice.
OTRF_LOGSOURCES: dict[str, tuple[LogsourceCondition, dict[str, str | int]]] = {
    "process_creation": (
        LogsourceCondition(category="process_creation", product="windows"),
        {"Channel": SYSMON_CHANNEL, "EventID": 1},
    ),
    "process_access": (
        LogsourceCondition(category="process_access", product="windows"),
        {"Channel": SYSMON_CHANNEL, "EventID": 10},
    ),
    "registry_set": (
        LogsourceCondition(category="registry_set", product="windows"),
        {"Channel": SYSMON_CHANNEL, "EventID": 13},
    ),
    "security": (
        LogsourceCondition(service="security", product="windows"),
        {"Channel": SECURITY_CHANNEL},
    ),
}


def otrf_pipeline() -> ProcessingPipeline:
    """Return the pipeline that compiles rules for an OTRF Security-Datasets table."""
    # pySigma binds each condition object to one pipeline and refuses a second, so every
    # processing item gets fresh copies instead of the shared ones in OTRF_LOGSOURCES.
    logsource_conditions = [replace(condition) for condition, _ in OTRF_LOGSOURCES.values()]
    items = [
        ProcessingItem(
            identifier="otrf_field_mapping",
            transformation=FieldMappingTransformation(OTRF_FIELD_MAPPING),
        ),
        # Fail closed: a rule for an unlisted log source would otherwise search every event.
        ProcessingItem(
            identifier="otrf_unsupported_logsource",
            transformation=RuleFailureTransformation(
                "Log source not supported by the OTRF pipeline"
            ),
            rule_conditions=logsource_conditions,
            rule_condition_linking=any,
            rule_condition_negation=True,
        ),
    ]
    # Added after the field mapping, so these conditions already use OTRF column names.
    items += [
        ProcessingItem(
            identifier=f"otrf_logsource_{key}",
            transformation=AddConditionTransformation(dict(conditions)),
            rule_conditions=[replace(logsource)],
        )
        for key, (logsource, conditions) in OTRF_LOGSOURCES.items()
    ]
    return ProcessingPipeline(name="OTRF Security-Datasets", priority=20, items=items)


def otrf_columns() -> dict[str, str]:
    """Return every OTRF column, with its SQL type, that a rule compiled for OTRF can reference.

    These are the mapped names of all fields in ``dac.events.SCHEMAS`` plus the fields used
    by the log source conditions.
    """
    columns = {
        OTRF_FIELD_MAPPING.get(field, field): sql_type
        for schema in SCHEMAS.values()
        for field, sql_type in schema.items()
    }
    columns.setdefault("Channel", "VARCHAR")
    columns.setdefault("EventID", "INTEGER")
    return columns


def linux_pipeline() -> ProcessingPipeline:
    """Return the pipeline for Linux rules: no field mapping, and only Linux process_creation.

    Any other log source fails, because there is no Linux schema for it and the rule would
    otherwise compile against columns that do not exist.
    """
    return ProcessingPipeline(
        name="Linux process_creation",
        priority=20,
        items=[
            ProcessingItem(
                identifier="linux_unsupported_logsource",
                transformation=RuleFailureTransformation(
                    "Log source not supported by the Linux pipeline"
                ),
                # A fresh condition per call, because pySigma binds a condition to one pipeline.
                rule_conditions=[
                    LogsourceCondition(category="process_creation", product=LINUX_PRODUCT)
                ],
                rule_condition_negation=True,
            ),
        ],
    )
