"""Detection-authoring pipeline: four Kiro agents turn a request into a tested Sigma rule.

The agents (spec, overlap, author, validate) write JSON and YAML artifacts into a run folder
under ``runs/``. This package owns the run folder, the artifact schemas and the code-side gates
the agents call through ``python -m translator``.
"""
