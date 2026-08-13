from __future__ import annotations

import json
from pathlib import Path

from verifiable_evidence_capsule import build_capsule, verify_capsule


def test_build_then_verify_minimal_capsule(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text(
        json.dumps({"accuracy": 0.75}) + "\n",
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"

    built = build_capsule(evidence, capsule)
    verified = verify_capsule(capsule)

    assert built == {
        "format": "VEC_BUILD_RESULT_V1",
        "status": "BUILT",
        "root": built["root"],
        "files": 1,
        "claims": 0,
    }
    assert "integrity" not in built
    assert built["root"] == verified["root"]
    assert verified == {
        "format": "VEC_VERIFICATION_RESULT_V1",
        "integrity": "VALID",
        "root": built["root"],
        "files_verified": 1,
        "claims_adjudicated": 0,
        "claim_results": [],
        "errors": [],
    }


def test_modified_evidence_fails_closed_with_stable_error(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "result.json").write_text('{"passed":true}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    (capsule / "evidence" / "result.json").write_text(
        '{"passed":false}\n',
        encoding="utf-8",
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "EVIDENCE_BYTES_MISMATCH"
    assert result["errors"] == [
        {
            "code": "EVIDENCE_BYTES_MISMATCH",
            "path": "evidence/result.json",
            "message": "evidence bytes differ from the manifest",
        }
    ]


def test_undeclared_file_fails_closed(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "result.txt").write_text("bounded\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    (capsule / "surprise.txt").write_text("undeclared\n", encoding="utf-8")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNDECLARED_FILE"
    assert result["errors"][0]["path"] == "surprise.txt"


def test_claims_are_adjudicated_from_anchored_json_values(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text(
        json.dumps({"accuracy": 0.91, "failed_cases": 2}) + "\n",
        encoding="utf-8",
    )
    claims = [
        {
            "id": "accuracy-floor",
            "statement": "Accuracy is at least 0.90 in this evidence file.",
            "source": "metrics.json",
            "pointer": "/accuracy",
            "operator": "gte",
            "expected": 0.90,
        },
        {
            "id": "zero-failures",
            "statement": "No cases failed in this evidence file.",
            "source": "metrics.json",
            "pointer": "/failed_cases",
            "operator": "eq",
            "expected": 0,
        },
    ]
    capsule = tmp_path / "capsule"

    build_capsule(evidence, capsule, claims=claims)
    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claims_adjudicated"] == 2
    assert result["claim_results"] == [
        {
            "id": "accuracy-floor",
            "status": "SUPPORTED",
            "observed": 0.91,
            "operator": "gte",
            "expected": 0.90,
        },
        {
            "id": "zero-failures",
            "status": "NOT_SUPPORTED",
            "observed": 2,
            "operator": "eq",
            "expected": 0,
        },
    ]


def test_missing_claim_source_is_blocked_without_invalidating_integrity(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "missing-field",
                "statement": "A missing value is one.",
                "source": "metrics.json",
                "pointer": "/missing",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "BLOCKED"
    assert result["claim_results"][0]["reason"] == "JSON_POINTER_NOT_FOUND"


def test_claim_definition_is_committed_by_the_capsule_root(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":0.9}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "score-floor",
                "statement": "Score reaches the declared floor.",
                "source": "metrics.json",
                "pointer": "/score",
                "operator": "gte",
                "expected": 0.8,
            }
        ],
    )
    registry_path = capsule / "claims" / "registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    registry[0]["expected"] = 0.95
    registry_path.write_text(json.dumps(registry) + "\n", encoding="utf-8")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "EVIDENCE_BYTES_MISMATCH"
    assert result["errors"][0]["path"] == "claims/registry.json"


def test_external_root_pin_detects_wholesale_capsule_replacement(tmp_path: Path) -> None:
    first_evidence = tmp_path / "first-evidence"
    first_evidence.mkdir()
    (first_evidence / "result.txt").write_text("first\n", encoding="utf-8")
    first_capsule = tmp_path / "first-capsule"
    trusted_root = build_capsule(first_evidence, first_capsule)["root"]

    replacement_evidence = tmp_path / "replacement-evidence"
    replacement_evidence.mkdir()
    (replacement_evidence / "result.txt").write_text("replacement\n", encoding="utf-8")
    replacement_capsule = tmp_path / "replacement-capsule"
    build_capsule(replacement_evidence, replacement_capsule)

    self_consistent = verify_capsule(replacement_capsule)
    pinned = verify_capsule(replacement_capsule, expected_root=trusted_root)

    assert self_consistent["integrity"] == "VALID"
    assert pinned["integrity"] == "INVALID"
    assert pinned["error_code"] == "EXPECTED_ROOT_MISMATCH"
    assert pinned["expected_root"] == trusted_root


def test_json_boolean_is_not_equal_to_json_number(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "value.json").write_text('{"value":true}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "typed-equality",
                "statement": "Boolean true equals the number one.",
                "source": "value.json",
                "pointer": "/value",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "NOT_SUPPORTED"


def test_json_pointer_array_index_with_leading_zero_is_blocked(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "values.json").write_text('{"values":["zero","one"]}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "leading-zero-index",
                "statement": "An invalid array index must not resolve.",
                "source": "values.json",
                "pointer": "/values/01",
                "operator": "eq",
                "expected": "one",
            }
        ],
    )

    result = verify_capsule(capsule)

    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "BLOCKED"
    assert result["claim_results"][0]["reason"] == "JSON_POINTER_NOT_FOUND"
