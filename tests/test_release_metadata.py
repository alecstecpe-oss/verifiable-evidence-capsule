from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tools.build_release_metadata import build_release_metadata


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_release_metadata_uses_sibling_basenames_and_exact_digests(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "verifiable_evidence_capsule-0.1.1-py3-none-any.whl"
    sdist = dist / "verifiable_evidence_capsule-0.1.1.tar.gz"
    wheel.write_bytes(b"wheel-bytes")
    sdist.write_bytes(b"sdist-bytes")
    release = tmp_path / "release"
    commit = "a" * 40
    example_root = "b" * 64

    statement_path, checksums_path = build_release_metadata(
        dist,
        release,
        version="0.1.1",
        tag="v0.1.1",
        commit=commit,
        example_root=example_root,
    )

    statement = json.loads(statement_path.read_text(encoding="ascii"))
    assert statement == {
        "artifacts": [
            {"name": wheel.name, "sha256": _sha256(wheel), "size": len(b"wheel-bytes")},
            {"name": sdist.name, "sha256": _sha256(sdist), "size": len(b"sdist-bytes")},
        ],
        "commit": commit,
        "example_roots": {"minimal-valid": example_root},
        "format": "VEC_RELEASE_STATEMENT_V1",
        "tag": "v0.1.1",
        "version": "0.1.1",
    }
    checksum_lines = checksums_path.read_text(encoding="ascii").splitlines()
    assert checksum_lines == sorted(checksum_lines, key=lambda line: line.split("  ", 1)[1])
    assert {line.split("  ", 1)[1] for line in checksum_lines} == {
        wheel.name,
        sdist.name,
        statement_path.name,
    }
    for line in checksum_lines:
        expected, name = line.split("  ", 1)
        assert "/" not in name and "\\" not in name
        assert _sha256(release / name) == expected


def test_release_metadata_rejects_tag_version_mismatch(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "package.whl").write_bytes(b"wheel")
    (dist / "package.tar.gz").write_bytes(b"sdist")

    with pytest.raises(ValueError, match="does not match version"):
        build_release_metadata(
            dist,
            tmp_path / "release",
            version="0.1.1",
            tag="v0.1.2",
            commit="a" * 40,
            example_root="b" * 64,
        )
