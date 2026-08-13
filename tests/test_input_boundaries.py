from __future__ import annotations

from pathlib import Path

import pytest

from verifiable_evidence_capsule import build_capsule, verify_capsule
from verifiable_evidence_capsule.core import (
    MAX_JSON_INTEGER_DIGITS,
    MAX_JSON_NESTING,
    _strict_json_loads,
)


def test_non_string_external_root_fails_closed(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("bounded\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)

    result = verify_capsule(capsule, expected_root=123)  # type: ignore[arg-type]

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "INVALID_EXPECTED_ROOT"


def test_overflowing_json_number_blocks_claim_evaluation(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "value.json").write_text('{"value":1e400}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "finite-number",
                "statement": "The value is finite.",
                "source": "value.json",
                "pointer": "/value",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "BLOCKED"
    assert result["claim_results"][0]["reason"] == "SOURCE_NOT_VALID_JSON"


def test_json_integer_limit_is_explicit_and_deterministic() -> None:
    accepted = "9" * MAX_JSON_INTEGER_DIGITS
    rejected = "9" * (MAX_JSON_INTEGER_DIGITS + 1)

    assert _strict_json_loads(accepted) == int(accepted)
    with pytest.raises(ValueError, match="exceeds the VEC v1 limit"):
        _strict_json_loads(rejected)


def test_json_nesting_limit_is_explicit_and_deterministic() -> None:
    accepted = "[" * MAX_JSON_NESTING + "0" + "]" * MAX_JSON_NESTING
    rejected = "[" * (MAX_JSON_NESTING + 1) + "0" + "]" * (MAX_JSON_NESTING + 1)

    assert _strict_json_loads(accepted)
    with pytest.raises(ValueError, match="nesting exceeds the Python reference limit"):
        _strict_json_loads(rejected)


def test_maximum_json_integer_is_supported_in_claims(tmp_path: Path) -> None:
    maximum_digits = 10 ** (MAX_JSON_INTEGER_DIGITS - 1)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "value.json").write_text(
        f'{{"value":{maximum_digits}}}\n',
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "maximum-integer",
                "statement": "The value is the maximum-length VEC v1 integer.",
                "source": "value.json",
                "pointer": "/value",
                "operator": "eq",
                "expected": maximum_digits,
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "SUPPORTED"


def test_oversized_json_integer_blocks_claim_evaluation(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    oversized = "9" * (MAX_JSON_INTEGER_DIGITS + 1)
    (evidence / "value.json").write_text(f'{{"value":{oversized}}}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "bounded-integer",
                "statement": "The integer is inside the VEC v1 domain.",
                "source": "value.json",
                "pointer": "/value",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0] == {
        "id": "bounded-integer",
        "status": "BLOCKED",
        "reason": "SOURCE_NOT_VALID_JSON",
    }


def test_builder_rejects_oversized_expected_integer_before_output(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "value.json").write_text('{"value":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"

    with pytest.raises(ValueError, match="INVALID_CLAIM_EXPECTED_VALUE"):
        build_capsule(
            evidence,
            capsule,
            claims=[
                {
                    "id": "oversized-expected",
                    "statement": "The value equals an oversized integer.",
                    "source": "value.json",
                    "pointer": "/value",
                    "operator": "eq",
                    "expected": 10**MAX_JSON_INTEGER_DIGITS,
                }
            ],
        )

    assert not capsule.exists()
