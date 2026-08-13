from __future__ import annotations

from pathlib import Path

from verifiable_evidence_capsule import build_capsule, verify_capsule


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
