"""Public contract tests for VEX statements and document lifecycles."""

from __future__ import annotations

import pytest

from vexdoc import (
    advance_document,
    normalize_product,
    open_document,
    parse_timestamp,
    resolve_status,
    validate_statement,
)


def raw_statement(
    status,
    timestamp,
    justification=None,
    vuln="CVE-2026-1111",
    product="pkg:npm/left-pad@1.3.0",
):
    entry = {"vuln": vuln, "status": status, "timestamp": timestamp, "product": product}
    if justification is not None:
        entry["justification"] = justification
    return entry


def statement(*args, **kwargs):
    return validate_statement(raw_statement(*args, **kwargs))


def document(statements=None):
    return {
        "id": "vex-2026-001",
        "author": "psirt@example.test",
        "statements": statements or [raw_statement("affected", "2026-01-01T00:00:00Z")],
    }


def test_timestamps_must_be_real_utc_instants() -> None:
    assert parse_timestamp("2026-01-01T00:00:00Z") == 1767225600
    with pytest.raises(ValueError):
        parse_timestamp("2026-02-30T00:00:00Z")
    with pytest.raises(ValueError):
        parse_timestamp("2019-12-31T23:59:59Z")


def test_products_are_lowercase_and_sorted() -> None:
    assert (
        normalize_product("pkg:npm/left-pad@1.3.0?zz=2&aa=1")
        == "pkg:npm/left-pad@1.3.0?aa=1&zz=2"
    )
    with pytest.raises(ValueError):
        normalize_product("pkg:NPM/left-pad@1.3.0")
    with pytest.raises(ValueError):
        normalize_product("pkg:npm/left-pad@1.3.0?aa=1&aa=2")


def test_resolution_prefers_the_newest_statement() -> None:
    statements = [
        statement("affected", "2026-01-01T00:00:00Z"),
        statement("fixed", "2026-03-01T00:00:00Z"),
    ]
    resolved = resolve_status(statements, "CVE-2026-1111", "pkg:npm/left-pad@1.3.0")
    assert resolved["status"] == "fixed"
    assert resolved["timestamp"] == parse_timestamp("2026-03-01T00:00:00Z")
    ambiguous = [
        statement("fixed", "2026-03-01T00:00:00Z"),
        statement("affected", "2026-03-01T00:00:00Z"),
    ]
    with pytest.raises(ValueError):
        resolve_status(ambiguous, "CVE-2026-1111", "pkg:npm/left-pad@1.3.0")


def test_statements_pin_ids_and_justifications() -> None:
    with pytest.raises(ValueError):
        statement("fixed", "2026-01-01T00:00:00Z", vuln="cve-2026-1111")
    with pytest.raises(ValueError):
        statement("not_affected", "2026-01-01T00:00:00Z")
    good = statement(
        "not_affected",
        "2026-01-01T00:00:00Z",
        justification="vulnerable_code_not_in_execute_path",
    )
    assert good["justification"] == "vulnerable_code_not_in_execute_path"
    with pytest.raises(ValueError):
        statement("under_investigation", "2026-01-01T00:00:00Z", justification="nope")


def test_documents_advance_one_stage_at_a_time() -> None:
    session = open_document(document())
    with pytest.raises(ValueError):
        advance_document(session, "published", 1900000000)
    assert session["stage"] == "draft"
    reviewed = advance_document(session, "reviewed", "alice")
    assert reviewed["stage"] == "reviewed"
    assert reviewed["reviews"] == ["alice"]
    with pytest.raises(ValueError):
        advance_document(reviewed, "draft")
    assert reviewed["stage"] == "reviewed"