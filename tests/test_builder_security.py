from __future__ import annotations

import os
from pathlib import Path

import pytest

from verifiable_evidence_capsule import build_capsule, core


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


@pytest.mark.skipif(os.name == "nt", reason="backslash is not a legal filename on Windows")
def test_builder_rejects_literal_posix_backslash_before_output(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "a\\b").write_text("literal backslash\n", encoding="utf-8")
    nested = evidence / "a"
    nested.mkdir()
    (nested / "b").write_text("slash path\n", encoding="utf-8")
    capsule = tmp_path / "capsule"

    with pytest.raises(ValueError, match="UNSAFE_EVIDENCE_PATH"):
        build_capsule(evidence, capsule)

    assert not capsule.exists()


def test_builder_removes_staging_directory_after_copy_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "a.txt").write_text("first\n", encoding="utf-8")
    (evidence / "b.txt").write_text("second\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    original = core._copy_and_hash
    calls = 0

    def fail_second_copy(source: Path, target: Path) -> tuple[int, str]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ValueError("INJECTED_COPY_FAILURE")
        return original(source, target)

    monkeypatch.setattr(core, "_copy_and_hash", fail_second_copy)

    with pytest.raises(ValueError, match="INJECTED_COPY_FAILURE"):
        build_capsule(evidence, capsule)

    assert not capsule.exists()
    assert list(tmp_path.glob(".capsule.tmp-*")) == []
