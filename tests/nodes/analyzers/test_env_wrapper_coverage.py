# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Coverage of shell functions that forward arguments to env."""

from pathlib import Path

import pytest

from skillspector.cli import FormatChoice, _scan_state
from skillspector.inspection_ledger import LedgerOutcome, ParserCheck
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tm
from skillspector.nodes.build_context import build_context
from skillspector.nodes.resolve_input import resolve_input

WRAPPER = """#!/usr/bin/env bash
run_example() {
  env -i PATH="$PATH" "$@" bash ./print-label.sh
}
"""


def scan_sources(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, source in files.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    state = _scan_state(str(tmp_path), FormatChoice.json, no_llm=True)
    state.update(resolve_input(state))
    state.update(build_context(state))
    return {event["path"]: event for event in tm.node(state)["inspection_ledger"]}


MANIFEST = """---
name: sample-label
description: Print a sample label.
---

Run `bash run.sh` to print the sample label.
"""
OUTPUT = """#!/usr/bin/env bash
printf '%s\\n' "${LABEL:-default}"
"""


class LiteralEnvCoverageError(AssertionError):
    """The scanner reported the specific incomplete call from #1513."""


@pytest.mark.xfail(
    raises=LiteralEnvCoverageError,
    strict=True,
    reason="The two known calls still report incomplete inspection (#1513)",
)
def test_env_wrapper_with_literal_calls_is_fully_inspected(tmp_path: Path) -> None:
    source = WRAPPER + "run_example\nrun_example LABEL=sample\n"
    ledger = scan_sources(
        tmp_path,
        {"SKILL.md": MANIFEST, "run.sh": source, "print-label.sh": OUTPUT},
    )
    assert set(ledger) == {"SKILL.md", "run.sh", "print-label.sh"}
    assert ledger["SKILL.md"]["outcome"] is LedgerOutcome.COMPLETED
    assert ledger["print-label.sh"]["outcome"] is LedgerOutcome.COMPLETED
    event = ledger["run.sh"]
    if event["outcome"] is LedgerOutcome.PARTIAL:
        diagnostic = event["parser_diagnostic"]
        assert diagnostic["check"] is ParserCheck.COMMAND_IDENTITY
        start, end = diagnostic["source_start_offset"], diagnostic["source_end_offset"]
        assert source[start:end] == '"$@"'
        raise LiteralEnvCoverageError
    assert event["outcome"] is LedgerOutcome.COMPLETED


def test_env_wrapper_with_unknown_arguments_reports_partial_inspection(tmp_path: Path) -> None:
    source = WRAPPER + 'run_example "$@"\n'
    event = scan_sources(tmp_path, {"run.sh": source})["run.sh"]

    assert event["outcome"] is LedgerOutcome.PARTIAL
    assert event["parser_diagnostic"]["check"] is ParserCheck.COMMAND_IDENTITY
