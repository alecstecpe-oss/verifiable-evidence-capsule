from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

from verifiable_evidence_capsule import (
    build_capsule,
    verify_ecv_profile,
    write_ecv_receipt,
)


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")


def _recommit_file(capsule: Path, capsule_relative: str) -> None:
    manifest_path = capsule / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = capsule / Path(*capsule_relative.split("/"))
    raw = target.read_bytes()
    row = next(item for item in manifest["files"] if item["path"] == capsule_relative)
    row["size"] = len(raw)
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    path_bytes = capsule_relative.encode("utf-8")
    row["leaf_digest"] = hashlib.sha256(
        b"\x00"
        + struct.pack(">I", row["index"])
        + struct.pack(">I", len(path_bytes))
        + path_bytes
        + struct.pack(">Q", len(raw))
        + bytes.fromhex(row["sha256"])
    ).hexdigest()
    level = [bytes.fromhex(item["leaf_digest"]) for item in manifest["files"]]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(b"\x01" + level[index] + level[index + 1]).digest()
            for index in range(0, len(level), 2)
        ]
    root = level[0].hex()
    manifest["root"] = root
    manifest_path.write_bytes(_canonical(manifest))
    (capsule / "root.txt").write_text(root + "\n", encoding="ascii", newline="\n")


def _profile_evidence(tmp_path: Path) -> tuple[Path, dict[str, object]]:
    evidence = tmp_path / "evidence"
    profile = evidence / "ecv"
    profile.mkdir(parents=True)
    document = {
        "claim": {
            "kind": "unique-solution",
            "matrix": [["1"]],
            "rhs": ["2"],
            "solution": ["2"],
        },
        "domain": "rational-linear-system",
        "spec": "ECV/1",
    }
    result = {
        "claim_kind": "unique-solution",
        "derived": {"solution": ["2"]},
        "domain": "rational-linear-system",
        "errors": [],
        "format": "ECV_RESULT_V1",
        "spec": "ECV/1",
        "verdict": "EXACTLY_VERIFIED_IN_DOMAIN",
    }
    (profile / "input.json").write_bytes(_canonical(document))
    (profile / "result.json").write_bytes(_canonical(result))
    (profile / "checker.py").write_text(
        "from pathlib import Path\n"
        "import sys\n"
        f"EXPECTED = {result!r}\n"
        "import json\n"
        "json.loads(Path(sys.argv[1]).read_text(encoding='ascii'))\n"
        "sys.stdout.buffer.write((json.dumps(EXPECTED, ensure_ascii=True, "
        "sort_keys=True, separators=(',', ':')) + '\\n').encode('ascii'))\n",
        encoding="ascii",
        newline="\n",
    )
    return evidence, result


def test_bound_ecv_profile_replays_exact_result_after_capsule_verification(tmp_path: Path) -> None:
    evidence, expected_result = _profile_evidence(tmp_path)
    receipt = write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    root = build_capsule(evidence, capsule)["root"]

    replay = verify_ecv_profile(
        capsule,
        expected_root=root,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert receipt["format"] == "VEC_ECV_PROFILE_V1"
    assert replay == {
        "checker": {
            "artifact_sha256": receipt["checker"]["sha256"],
            "declared_version": "test-checker-1",
        },
        "ecv": {
            "claim_kind": expected_result["claim_kind"],
            "domain": expected_result["domain"],
            "spec": expected_result["spec"],
            "verdict": expected_result["verdict"],
        },
        "errors": [],
        "expected_root": root,
        "format": "VEC_ECV_PROFILE_RESULT_V1",
        "integrity": "VALID",
        "profile": "VALID",
        "replay": "MATCH",
        "root": root,
    }


def test_profile_rejects_command_without_bound_placeholders(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "unbound.py"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "UNBOUND_REPLAY_COMMAND"


def test_honest_refutation_can_replay_successfully(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    result_path = evidence / "ecv" / "result.json"
    result = json.loads(result_path.read_text(encoding="ascii"))
    result["verdict"] = "REFUTED_IN_DOMAIN"
    result_path.write_bytes(_canonical(result))
    checker = evidence / "ecv" / "checker.py"
    checker.write_text(
        "import json,sys\n"
        f"RESULT={result!r}\n"
        "sys.stdout.buffer.write((json.dumps(RESULT,ensure_ascii=True,sort_keys=True,"
        "separators=(',',':'))+'\\n').encode('ascii'))\n"
        "raise SystemExit(1)\n",
        encoding="ascii",
        newline="\n",
    )
    receipt = write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    assert receipt["result"]["exit_code"] == 1
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["profile"] == "VALID"
    assert replay["replay"] == "MATCH"
    assert replay["ecv"]["verdict"] == "REFUTED_IN_DOMAIN"


def test_external_checker_must_match_committed_checker_bytes(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    different = tmp_path / "different.py"
    different.write_text("print('forged')\n", encoding="ascii")

    replay = verify_ecv_profile(
        capsule,
        checker_path=different,
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "INVALID_ECV_PROFILE"


def test_recommitted_receipt_cannot_claim_a_different_result_digest(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    receipt_path = capsule / "evidence" / "ecv" / "receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="ascii"))
    receipt["result"]["sha256"] = "0" * 64
    receipt_path.write_bytes(_canonical(receipt))
    _recommit_file(capsule, "evidence/ecv/receipt.json")

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "INVALID_ECV_PROFILE"


def test_recommitted_receipt_with_unsafe_path_fails_closed(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    receipt_path = capsule / "evidence" / "ecv" / "receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="ascii"))
    receipt["input"]["path"] = "../input.json"
    receipt_path.write_bytes(_canonical(receipt))
    _recommit_file(capsule, "evidence/ecv/receipt.json")

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "INVALID_ECV_PROFILE"


def test_capsule_integrity_failure_prevents_checker_execution(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    (capsule / "evidence" / "ecv" / "input.json").write_bytes(b"{}\n")

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "INVALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "EVIDENCE_BYTES_MISMATCH"


def test_receipt_verdict_cannot_shadow_result_with_same_exit_code(tmp_path: Path) -> None:
    evidence, _ = _profile_evidence(tmp_path)
    result_path = evidence / "ecv" / "result.json"
    result = json.loads(result_path.read_text(encoding="ascii"))
    result["verdict"] = "ABSTAIN_OUT_OF_DOMAIN"
    result["errors"] = [
        {
            "code": "DOMAIN_PRECONDITION_NOT_MET",
            "message": "fixture abstention",
            "path": "$.claim",
        }
    ]
    result_path.write_bytes(_canonical(result))
    checker = evidence / "ecv" / "checker.py"
    checker.write_text(
        "import json,sys\n"
        f"RESULT={result!r}\n"
        "sys.stdout.buffer.write((json.dumps(RESULT,ensure_ascii=True,sort_keys=True,"
        "separators=(',',':'))+'\\n').encode('ascii'))\n"
        "raise SystemExit(1)\n",
        encoding="ascii",
        newline="\n",
    )
    write_ecv_receipt(
        evidence,
        input_path="ecv/input.json",
        result_path="ecv/result.json",
        checker_path="ecv/checker.py",
        checker_version="test-checker-1",
    )
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    receipt_path = capsule / "evidence" / "ecv" / "receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="ascii"))
    receipt["ecv"]["verdict"] = "REFUTED_IN_DOMAIN"
    receipt_path.write_bytes(_canonical(receipt))
    _recommit_file(capsule, "evidence/ecv/receipt.json")

    replay = verify_ecv_profile(
        capsule,
        checker_path=evidence / "ecv" / "checker.py",
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "INVALID_ECV_PROFILE"


def test_deeply_nested_receipt_fails_closed_without_checker_execution(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    receipt = evidence / "ecv" / "receipt.json"
    receipt.parent.mkdir(parents=True)
    receipt.write_text("[" * 1_200 + "0" + "]" * 1_200, encoding="ascii")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    checker = tmp_path / "must-not-run.py"
    checker.write_text("raise RuntimeError('executed')\n", encoding="ascii", newline="\n")

    replay = verify_ecv_profile(
        capsule,
        checker_path=checker,
        command=[sys.executable, "{checker}", "{input}"],
    )

    assert replay["integrity"] == "VALID"
    assert replay["profile"] == "INVALID"
    assert replay["replay"] == "NOT_RUN"
    assert replay["error_code"] == "INVALID_ECV_PROFILE"
