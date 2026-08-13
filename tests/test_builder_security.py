from __future__ import annotations

import os
from pathlib import Path

import pytest

from verifiable_evidence_capsule import build_capsule


def test_builder_rejects_unsafe_claim_source_before_writing_capsule(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"

    with pytest.raises(ValueError, match="UNSAFE_CLAIM_SOURCE"):
        build_capsule(
            evidence,
            capsule,
            claims=[
                {
                    "id": "escape",
                    "statement": "Read outside the evidence tree.",
                    "source": "../outside.json",
                    "pointer": "/secret",
                    "operator": "eq",
                    "expected": 1,
                }
            ],
        )

    assert not capsule.exists()


def test_builder_rejects_duplicate_claim_ids_before_writing_capsule(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    claim = {
        "id": "same-id",
        "statement": "Score is one.",
        "source": "metrics.json",
        "pointer": "/score",
        "operator": "eq",
        "expected": 1,
    }

    with pytest.raises(ValueError, match="DUPLICATE_CLAIM_ID"):
        build_capsule(evidence, capsule, claims=[claim, claim])

    assert not capsule.exists()


def test_builder_rejects_malformed_json_pointer_before_writing_capsule(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"

    with pytest.raises(ValueError, match="INVALID_JSON_POINTER"):
        build_capsule(
            evidence,
            capsule,
            claims=[
                {
                    "id": "bad-pointer",
                    "statement": "Malformed pointer must not be accepted.",
                    "source": "metrics.json",
                    "pointer": "/bad~2escape",
                    "operator": "eq",
                    "expected": 1,
                }
            ],
        )

    assert not capsule.exists()


def test_builder_rejects_output_inside_evidence_tree(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("bounded\n", encoding="utf-8")
    capsule = evidence / "capsule"

    with pytest.raises(ValueError, match="CAPSULE_INSIDE_EVIDENCE_TREE"):
        build_capsule(evidence, capsule)

    assert not capsule.exists()


def test_builder_rejects_symlinked_source_when_supported(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("must not be copied\n", encoding="utf-8")
    try:
        os.symlink(outside, evidence / "linked.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable for this account")
    capsule = tmp_path / "capsule"

    with pytest.raises(ValueError, match="LINK_OR_REPARSE_POINT"):
        build_capsule(evidence, capsule)

    assert not capsule.exists()
