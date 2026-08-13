from __future__ import annotations

import hashlib
import json
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .core import (
    HEX_SHA256_PATTERN,
    VerificationError,
    _absolute_without_resolving,
    _capsule_relative_path,
    _is_link_or_reparse,
    _scan_regular_files,
    _strict_json_loads,
    verify_capsule,
)

PROFILE_FORMAT = "VEC_ECV_PROFILE_V1"
PROFILE_RESULT_FORMAT = "VEC_ECV_PROFILE_RESULT_V1"
RECEIPT_PATH = "ecv/receipt.json"
VERDICT_EXITS = {
    "EXACTLY_VERIFIED_IN_DOMAIN": 0,
    "REFUTED_IN_DOMAIN": 1,
    "ABSTAIN_OUT_OF_DOMAIN": 1,
    "RESOURCE_LIMIT": 1,
    "INVALID_INPUT": 2,
}


def _canonical_ascii(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _relative_evidence_path(value: object) -> str:
    path = _capsule_relative_path(value)
    rendered = path.as_posix()
    if rendered == RECEIPT_PATH:
        raise ValueError("ECV profile subjects must not overwrite the receipt")
    return rendered


def _read_evidence_subject(evidence: Path, relative: str, regular_files: set[str]) -> bytes:
    if relative not in regular_files:
        raise ValueError(f"ECV profile subject is not a regular evidence file: {relative}")
    return (evidence / Path(*relative.split("/"))).read_bytes()


def _parse_profile_subjects(
    input_raw: bytes, result_raw: bytes
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        document = _strict_json_loads(input_raw.decode("utf-8"))
        result = _strict_json_loads(result_raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("ECV profile input and result must be strict UTF-8 JSON") from error
    if (
        not isinstance(document, dict)
        or set(document) != {"spec", "domain", "claim"}
        or not isinstance(document["spec"], str)
        or not isinstance(document["domain"], str)
        or not isinstance(document["claim"], dict)
        or not isinstance(document["claim"].get("kind"), str)
    ):
        raise ValueError("ECV profile input must have the closed ECV document envelope")
    result_keys = {"format", "spec", "domain", "claim_kind", "verdict", "derived", "errors"}
    if not isinstance(result, dict) or set(result) != result_keys:
        raise ValueError("ECV profile result must have the closed ECV_RESULT_V1 envelope")
    if result.get("format") != "ECV_RESULT_V1" or result.get("verdict") not in VERDICT_EXITS:
        raise ValueError("ECV profile result format or verdict is unsupported")
    if not isinstance(result.get("derived"), dict) or not isinstance(result.get("errors"), list):
        raise ValueError("ECV profile result derived/errors fields have invalid types")
    expected_identity = (document["spec"], document["domain"], document["claim"]["kind"])
    result_identity = (result["spec"], result["domain"], result["claim_kind"])
    if expected_identity != result_identity:
        raise ValueError("ECV profile input and result identities do not match")
    if result_raw != _canonical_ascii(result):
        raise ValueError("ECV profile result must be canonical ASCII JSON followed by LF")
    return document, result


def write_ecv_receipt(
    evidence_dir: str | Path,
    *,
    input_path: str,
    result_path: str,
    checker_path: str,
    checker_version: str,
) -> dict[str, Any]:
    evidence = _absolute_without_resolving(evidence_dir)
    if not evidence.is_dir():
        raise ValueError("EVIDENCE_DIRECTORY_REQUIRED")
    if not isinstance(checker_version, str) or not checker_version.strip():
        raise ValueError("checker_version must be a non-empty string")
    subjects = {
        "input": _relative_evidence_path(input_path),
        "result": _relative_evidence_path(result_path),
        "checker": _relative_evidence_path(checker_path),
    }
    if len(set(subjects.values())) != len(subjects):
        raise ValueError("ECV profile input, result, and checker paths must be distinct")
    regular_files = _scan_regular_files(evidence)
    receipt_target = evidence / Path(*RECEIPT_PATH.split("/"))
    if receipt_target.exists():
        raise FileExistsError(f"ECV_PROFILE_RECEIPT_ALREADY_EXISTS: {receipt_target}")
    input_raw = _read_evidence_subject(evidence, subjects["input"], regular_files)
    result_raw = _read_evidence_subject(evidence, subjects["result"], regular_files)
    checker_raw = _read_evidence_subject(evidence, subjects["checker"], regular_files)
    document, result = _parse_profile_subjects(input_raw, result_raw)
    receipt = {
        "checker": {
            "declared_version": checker_version,
            "path": subjects["checker"],
            "sha256": _sha256_bytes(checker_raw),
            "size": len(checker_raw),
        },
        "ecv": {
            "claim_kind": document["claim"]["kind"],
            "domain": document["domain"],
            "format": result["format"],
            "spec": document["spec"],
            "verdict": result["verdict"],
        },
        "format": PROFILE_FORMAT,
        "input": {
            "path": subjects["input"],
            "sha256": _sha256_bytes(input_raw),
            "size": len(input_raw),
        },
        "result": {
            "exit_code": VERDICT_EXITS[result["verdict"]],
            "path": subjects["result"],
            "sha256": _sha256_bytes(result_raw),
            "size": len(result_raw),
        },
    }
    receipt_target.parent.mkdir(parents=True, exist_ok=True)
    receipt_target.write_bytes(_canonical_ascii(receipt))
    return receipt


def _profile_failure(
    capsule_result: dict[str, Any],
    code: str,
    message: str,
    *,
    replay: str = "NOT_RUN",
) -> dict[str, Any]:
    result = {
        "error_code": code,
        "errors": [{"code": code, "message": message}],
        "format": PROFILE_RESULT_FORMAT,
        "integrity": capsule_result.get("integrity", "INVALID"),
        "profile": "INVALID",
        "replay": replay,
        "root": capsule_result.get("root"),
    }
    if "expected_root" in capsule_result:
        result["expected_root"] = capsule_result["expected_root"]
    return result


def _validate_receipt(receipt: object) -> dict[str, Any]:
    if not isinstance(receipt, dict) or set(receipt) != {
        "checker",
        "ecv",
        "format",
        "input",
        "result",
    }:
        raise ValueError("receipt must have the closed VEC_ECV_PROFILE_V1 envelope")
    if receipt["format"] != PROFILE_FORMAT:
        raise ValueError("unsupported ECV profile receipt format")
    expected_fields = {
        "input": {"path", "sha256", "size"},
        "result": {"exit_code", "path", "sha256", "size"},
        "checker": {"declared_version", "path", "sha256", "size"},
        "ecv": {"claim_kind", "domain", "format", "spec", "verdict"},
    }
    for name, fields in expected_fields.items():
        if not isinstance(receipt[name], dict) or set(receipt[name]) != fields:
            raise ValueError(f"invalid ECV profile {name} record")
    paths: list[str] = []
    for name in ("input", "result", "checker"):
        record = receipt[name]
        relative = _relative_evidence_path(record["path"])
        paths.append(relative)
        if (
            not isinstance(record["sha256"], str)
            or not HEX_SHA256_PATTERN.fullmatch(record["sha256"])
            or not isinstance(record["size"], int)
            or isinstance(record["size"], bool)
            or record["size"] < 0
        ):
            raise ValueError(f"invalid ECV profile {name} digest record")
    if len(set(paths)) != 3:
        raise ValueError("ECV profile subjects must be distinct")
    ecv = receipt["ecv"]
    if (
        ecv["format"] != "ECV_RESULT_V1"
        or ecv["verdict"] not in VERDICT_EXITS
        or not all(isinstance(ecv[field], str) for field in ("spec", "domain", "claim_kind"))
        or receipt["result"]["exit_code"] != VERDICT_EXITS[ecv["verdict"]]
        or not isinstance(receipt["checker"]["declared_version"], str)
        or not receipt["checker"]["declared_version"]
    ):
        raise ValueError("invalid ECV profile semantic record")
    return receipt


def _read_bound_subject(
    capsule: Path,
    declared: set[str],
    record: dict[str, Any],
) -> bytes:
    relative = _relative_evidence_path(record["path"])
    capsule_relative = f"evidence/{relative}"
    if capsule_relative not in declared:
        raise ValueError(f"profile subject is not a declared VEC leaf: {relative}")
    raw = (capsule / Path(*capsule_relative.split("/"))).read_bytes()
    if len(raw) != record["size"] or _sha256_bytes(raw) != record["sha256"]:
        raise ValueError(f"profile subject binding mismatch: {relative}")
    return raw


def _bound_command(command: Sequence[str], checker: Path, input_path: Path) -> list[str]:
    if (
        not isinstance(command, Sequence)
        or isinstance(command, (str, bytes))
        or not command
        or any(not isinstance(token, str) or not token for token in command)
        or list(command).count("{checker}") != 1
        or list(command).count("{input}") != 1
    ):
        raise ValueError("command must contain exactly one {checker} and one {input} token")
    return [
        str(checker) if token == "{checker}" else str(input_path) if token == "{input}" else token
        for token in command
    ]


def verify_ecv_profile(
    capsule_dir: str | Path,
    *,
    checker_path: str | Path,
    command: Sequence[str],
    expected_root: str | None = None,
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    capsule_result = verify_capsule(capsule_dir, expected_root=expected_root)
    if capsule_result["integrity"] != "VALID":
        code = capsule_result.get("error_code", "CAPSULE_INTEGRITY_INVALID")
        return _profile_failure(
            capsule_result, code, "capsule integrity must be valid before replay"
        )
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or not 1 <= timeout_seconds <= 3600
    ):
        return _profile_failure(
            capsule_result,
            "INVALID_REPLAY_TIMEOUT",
            "timeout_seconds must be an integer from 1 through 3600",
        )
    capsule = _absolute_without_resolving(capsule_dir)
    try:
        manifest = _strict_json_loads((capsule / "manifest.json").read_text(encoding="utf-8"))
        declared = {row["path"] for row in manifest["files"]}
        receipt_capsule_path = f"evidence/{RECEIPT_PATH}"
        if receipt_capsule_path not in declared:
            raise ValueError("capsule does not declare the ECV profile receipt")
        receipt_raw = (capsule / Path(*receipt_capsule_path.split("/"))).read_bytes()
        receipt = _validate_receipt(_strict_json_loads(receipt_raw.decode("utf-8")))
        if receipt_raw != _canonical_ascii(receipt):
            raise ValueError("ECV profile receipt is not canonical ASCII JSON followed by LF")
        input_raw = _read_bound_subject(capsule, declared, receipt["input"])
        result_raw = _read_bound_subject(capsule, declared, receipt["result"])
        checker_leaf_raw = _read_bound_subject(capsule, declared, receipt["checker"])
        document, ecv_result = _parse_profile_subjects(input_raw, result_raw)
        expected_ecv_record = {
            "claim_kind": document["claim"]["kind"],
            "domain": document["domain"],
            "format": ecv_result["format"],
            "spec": document["spec"],
            "verdict": ecv_result["verdict"],
        }
        if receipt["ecv"] != expected_ecv_record:
            raise ValueError("receipt ECV record differs from the committed input/result")
        external_checker = _absolute_without_resolving(checker_path)
        if (
            not external_checker.is_file()
            or _is_link_or_reparse(external_checker)
            or not stat.S_ISREG(external_checker.stat().st_mode)
        ):
            raise ValueError("external checker must be a regular non-link file")
        external_checker_raw = external_checker.read_bytes()
        if external_checker_raw != checker_leaf_raw:
            raise ValueError("external checker bytes differ from the committed checker artifact")
        suffix = "".join(external_checker.suffixes)
        with tempfile.TemporaryDirectory(prefix="vec-ecv-profile-") as temporary:
            work = Path(temporary)
            replay_checker = work / f"checker{suffix}"
            replay_input = work / "input.json"
            replay_checker.write_bytes(external_checker_raw)
            replay_input.write_bytes(input_raw)
            shutil.copymode(external_checker, replay_checker)
            bound = _bound_command(command, replay_checker, replay_input)
            completed = subprocess.run(
                bound,
                cwd=work,
                check=False,
                capture_output=True,
                timeout=timeout_seconds,
            )
    except subprocess.TimeoutExpired:
        return _profile_failure(
            capsule_result,
            "ECV_REPLAY_TIMEOUT",
            "the bound checker command exceeded the replay timeout",
        )
    except (
        KeyError,
        OSError,
        TypeError,
        UnicodeError,
        ValueError,
        VerificationError,
        json.JSONDecodeError,
    ) as error:
        code = "UNBOUND_REPLAY_COMMAND" if "{checker}" in str(error) else "INVALID_ECV_PROFILE"
        return _profile_failure(capsule_result, code, str(error))

    if completed.stderr:
        return _profile_failure(
            capsule_result,
            "ECV_REPLAY_STDERR",
            "the bound checker command emitted stderr",
            replay="MISMATCH",
        )
    if completed.returncode != receipt["result"]["exit_code"]:
        return _profile_failure(
            capsule_result,
            "ECV_REPLAY_EXIT_MISMATCH",
            "the checker exit code differs from the committed receipt",
            replay="MISMATCH",
        )
    if completed.stdout != result_raw:
        return _profile_failure(
            capsule_result,
            "ECV_REPLAY_BYTES_MISMATCH",
            "the checker result bytes differ from the committed result",
            replay="MISMATCH",
        )
    result = {
        "checker": {
            "artifact_sha256": receipt["checker"]["sha256"],
            "declared_version": receipt["checker"]["declared_version"],
        },
        "ecv": {
            "claim_kind": receipt["ecv"]["claim_kind"],
            "domain": receipt["ecv"]["domain"],
            "spec": receipt["ecv"]["spec"],
            "verdict": receipt["ecv"]["verdict"],
        },
        "errors": [],
        "format": PROFILE_RESULT_FORMAT,
        "integrity": "VALID",
        "profile": "VALID",
        "replay": "MATCH",
        "root": capsule_result["root"],
    }
    if "expected_root" in capsule_result:
        result["expected_root"] = capsule_result["expected_root"]
    return result
