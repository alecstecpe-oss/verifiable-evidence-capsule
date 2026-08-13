from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import stat
import struct
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

MANIFEST_FORMAT = "VEC_MANIFEST_V1"
RESULT_FORMAT = "VEC_VERIFICATION_RESULT_V1"
TREE_ALGORITHM = "DOMAIN_SEPARATED_SHA256_PAIRWISE_V1"
CONTROL_FILES = frozenset({"manifest.json", "root.txt"})
REPARSE_POINT_ATTRIBUTE = 0x400
WINDOWS_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")
MANIFEST_KEYS = frozenset(
    {
        "format",
        "version",
        "hash_algorithm",
        "tree_algorithm",
        "root",
        "files",
        "claims_registry",
    }
)
FILE_ROW_KEYS = frozenset({"index", "path", "size", "sha256", "leaf_digest"})
CLAIM_KEYS = frozenset({"id", "statement", "source", "pointer", "operator", "expected"})
CLAIM_OPERATORS = frozenset({"eq", "gte", "gt", "lte", "lt"})
HEX_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_JSON_INTEGER_DIGITS = 640
MAX_JSON_INTEGER_MAGNITUDE = 10**MAX_JSON_INTEGER_DIGITS
MAX_JSON_NESTING = 256
COPY_CHUNK_SIZE = 1024 * 1024


class DuplicateJsonKey(ValueError):
    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(f"duplicate JSON object key: {key}")


class VerificationError(Exception):
    def __init__(self, code: str, message: str, path: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path

    def as_dict(self) -> dict[str, str]:
        error = {"code": self.code, "message": self.message}
        if self.path is not None:
            error["path"] = self.path
        return error


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKey(key)
        result[key] = value
    return result


def _reject_non_finite_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _parse_finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"JSON number is outside the finite binary64 range: {value}")
    return parsed


def _parse_bounded_int(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > MAX_JSON_INTEGER_DIGITS:
        raise ValueError(
            f"JSON integer exceeds the VEC v1 limit of {MAX_JSON_INTEGER_DIGITS} decimal digits"
        )
    return int(value)


def _check_json_nesting(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_NESTING:
                raise ValueError(
                    f"JSON nesting exceeds the Python reference limit of {MAX_JSON_NESTING} levels"
                )
        elif character in "]}":
            depth -= 1


def _strict_json_loads(text: str) -> Any:
    _check_json_nesting(text)
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )


def _capsule_relative_path(value: Any) -> Path:
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or "\x00" in value
        or value.startswith("/")
        or WINDOWS_DRIVE_PATTERN.match(value)
    ):
        raise VerificationError("UNSAFE_PATH", "path is not a safe relative POSIX path", str(value))
    parts = value.split("/")
    if any(part in {"", ".", ".."} or ":" in part for part in parts):
        raise VerificationError("UNSAFE_PATH", "path is not a safe relative POSIX path", value)
    return Path(*parts)


def _is_link_or_reparse(path: Path) -> bool:
    metadata = path.lstat()
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & REPARSE_POINT_ATTRIBUTE)


def _scan_regular_files(root: Path) -> set[str]:
    try:
        root_is_link = _is_link_or_reparse(root)
    except OSError as error:
        raise VerificationError("CAPSULE_IO_ERROR", str(error), ".") from error
    if root_is_link:
        raise VerificationError(
            "LINK_OR_REPARSE_POINT",
            "capsule roots, directories, and files must not be links or reparse points",
            ".",
        )
    files: set[str] = set()
    pending: list[tuple[Path, str]] = [(root, "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise VerificationError("CAPSULE_IO_ERROR", str(error), prefix or ".") from error
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            path = Path(entry.path)
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise VerificationError("CAPSULE_IO_ERROR", str(error), relative) from error
            attributes = getattr(metadata, "st_file_attributes", 0)
            if stat.S_ISLNK(metadata.st_mode) or attributes & REPARSE_POINT_ATTRIBUTE:
                raise VerificationError(
                    "LINK_OR_REPARSE_POINT",
                    "capsule roots, directories, and files must not be links or reparse points",
                    relative,
                )
            if stat.S_ISDIR(metadata.st_mode):
                pending.append((path, relative))
            elif stat.S_ISREG(metadata.st_mode):
                files.add(relative)
            else:
                raise VerificationError(
                    "UNSUPPORTED_FILE_TYPE",
                    "capsules may contain only regular files and directories",
                    relative,
                )
    return files


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_json_integer_domain(value: Any) -> None:
    if isinstance(value, bool) or value is None or isinstance(value, (str, float)):
        return
    if isinstance(value, int):
        if not -MAX_JSON_INTEGER_MAGNITUDE < value < MAX_JSON_INTEGER_MAGNITUDE:
            raise ValueError(
                f"JSON integer exceeds the VEC v1 limit of {MAX_JSON_INTEGER_DIGITS} decimal digits"
            )
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _validate_json_integer_domain(key)
            _validate_json_integer_domain(item)
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            _validate_json_integer_domain(item)


def _canonical_json(value: Any) -> bytes:
    _validate_json_integer_domain(value)
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _leaf_digest(index: int, relative_path: str, size: int, content_sha256: str) -> bytes:
    path_bytes = relative_path.encode("utf-8")
    return hashlib.sha256(
        b"\x00"
        + struct.pack(">I", index)
        + struct.pack(">I", len(path_bytes))
        + path_bytes
        + struct.pack(">Q", size)
        + bytes.fromhex(content_sha256)
    ).digest()


def _merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("EMPTY_EVIDENCE_SET")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(b"\x01" + level[index] + level[index + 1]).digest()
            for index in range(0, len(level), 2)
        ]
    return level[0]


def _absolute_without_resolving(path: str | Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _build_source_entries(evidence: Path) -> list[tuple[str, Path]]:
    try:
        relative_paths = sorted(_scan_regular_files(evidence))
    except (OSError, VerificationError) as error:
        code = error.code if isinstance(error, VerificationError) else "EVIDENCE_IO_ERROR"
        raise ValueError(f"{code}: evidence tree is not a regular-file tree") from error
    if not relative_paths:
        raise ValueError("EMPTY_EVIDENCE_SET")
    entries: list[tuple[str, Path]] = []
    for relative in relative_paths:
        capsule_relative = f"evidence/{relative}"
        try:
            relative_path = _capsule_relative_path(capsule_relative)
        except VerificationError as error:
            raise ValueError(f"UNSAFE_EVIDENCE_PATH: {relative}") from error
        entries.append((relative_path.as_posix(), evidence / Path(*relative.split("/"))))
    return entries


def _copy_and_hash(source: Path, target: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with source.open("rb") as source_stream, target.open("xb") as target_stream:
            while chunk := source_stream.read(COPY_CHUNK_SIZE):
                target_stream.write(chunk)
                digest.update(chunk)
                size += len(chunk)
    except OSError as error:
        raise ValueError(f"EVIDENCE_IO_ERROR: {source}") from error
    return size, digest.hexdigest()


def _validated_claims(
    claims: Sequence[Mapping[str, Any]] | None,
    declared_evidence_paths: set[str],
) -> list[dict[str, Any]]:
    registry: list[dict[str, Any]] = []
    claim_ids: set[str] = set()
    for position, raw_claim in enumerate(claims or []):
        if not isinstance(raw_claim, Mapping):
            raise ValueError(f"INVALID_CLAIM: item {position} must be an object")
        claim = dict(raw_claim)
        if set(claim) != CLAIM_KEYS:
            raise ValueError(
                f"INVALID_CLAIM_SCHEMA: item {position} must contain exactly {sorted(CLAIM_KEYS)}"
            )
        claim_id = claim["id"]
        if not isinstance(claim_id, str) or not claim_id:
            raise ValueError(f"INVALID_CLAIM_ID: item {position}")
        if claim_id in claim_ids:
            raise ValueError(f"DUPLICATE_CLAIM_ID: {claim_id}")
        claim_ids.add(claim_id)
        if not isinstance(claim["statement"], str) or not claim["statement"]:
            raise ValueError(f"INVALID_CLAIM_STATEMENT: {claim_id}")
        source = claim["source"]
        try:
            _capsule_relative_path(source)
        except VerificationError as error:
            raise ValueError(f"UNSAFE_CLAIM_SOURCE: {source}") from error
        if f"evidence/{source}" not in declared_evidence_paths:
            raise ValueError(f"CLAIM_SOURCE_NOT_DECLARED: {source}")
        pointer = claim["pointer"]
        if not _valid_json_pointer(pointer):
            raise ValueError(f"INVALID_JSON_POINTER: {claim_id}")
        operator = claim["operator"]
        if not isinstance(operator, str) or operator not in CLAIM_OPERATORS:
            raise ValueError(f"UNSUPPORTED_CLAIM_OPERATOR: {claim_id}")
        try:
            _canonical_json(claim["expected"])
        except (TypeError, ValueError) as error:
            raise ValueError(f"INVALID_CLAIM_EXPECTED_VALUE: {claim_id}") from error
        registry.append(claim)
    return registry


def build_capsule(
    evidence_dir: str | Path,
    capsule_dir: str | Path,
    *,
    claims: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    evidence = _absolute_without_resolving(evidence_dir)
    capsule = _absolute_without_resolving(capsule_dir)
    if not evidence.is_dir():
        raise ValueError("EVIDENCE_DIRECTORY_REQUIRED")
    try:
        capsule.relative_to(evidence)
    except ValueError:
        pass
    else:
        raise ValueError("CAPSULE_INSIDE_EVIDENCE_TREE")
    if capsule.exists():
        raise FileExistsError(f"CAPSULE_ALREADY_EXISTS: {capsule}")
    source_entries = _build_source_entries(evidence)
    declared_evidence_paths = {relative for relative, _ in source_entries}
    claims_registry = _validated_claims(claims, declared_evidence_paths)
    entries: list[tuple[str, Path | None, bytes | None]] = [
        (relative, source, None) for relative, source in source_entries
    ]
    if claims_registry:
        entries.append(("claims/registry.json", None, _canonical_json(claims_registry) + b"\n"))
    entries.sort(key=lambda entry: entry[0])

    capsule.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{capsule.name}.tmp-", dir=capsule.parent))
    try:
        rows: list[dict[str, Any]] = []
        digests: list[bytes] = []
        for index, (capsule_relative, source, raw) in enumerate(entries):
            target = staging / Path(*capsule_relative.split("/"))
            if source is not None:
                size, content_sha256 = _copy_and_hash(source, target)
            else:
                assert raw is not None
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                size = len(raw)
                content_sha256 = _sha256(raw)
            digest = _leaf_digest(index, capsule_relative, size, content_sha256)
            rows.append(
                {
                    "index": index,
                    "path": capsule_relative,
                    "size": size,
                    "sha256": content_sha256,
                    "leaf_digest": digest.hex(),
                }
            )
            digests.append(digest)

        root = _merkle_root(digests).hex()
        manifest = {
            "format": MANIFEST_FORMAT,
            "version": "1.0",
            "hash_algorithm": "SHA-256",
            "tree_algorithm": TREE_ALGORITHM,
            "root": root,
            "files": rows,
            "claims_registry": "claims/registry.json" if claims_registry else None,
        }
        (staging / "manifest.json").write_bytes(_canonical_json(manifest) + b"\n")
        (staging / "root.txt").write_text(root + "\n", encoding="ascii", newline="\n")
        if capsule.exists():
            raise FileExistsError(f"CAPSULE_ALREADY_EXISTS: {capsule}")
        staging.rename(capsule)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return {
        "format": "VEC_BUILD_RESULT_V1",
        "status": "BUILT",
        "root": root,
        "files": len(rows),
        "claims": len(claims_registry),
    }


def _json_pointer(document: Any, pointer: str) -> tuple[bool, Any]:
    if pointer == "":
        return True, document
    if not _valid_json_pointer(pointer):
        return False, None
    current = document
    for raw_token in pointer[1:].split("/"):
        segment = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list) and (
            segment == "0" or (segment and not segment.startswith("0") and segment.isdigit())
        ):
            index = int(segment)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _valid_json_pointer(pointer: Any) -> bool:
    if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
        return False
    index = 0
    while index < len(pointer):
        if pointer[index] == "~":
            if index + 1 >= len(pointer) or pointer[index + 1] not in {"0", "1"}:
                return False
            index += 2
        else:
            index += 1
    return True


def _is_json_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _json_equal(left: Any, right: Any) -> bool:
    if _is_json_number(left) and _is_json_number(right):
        return bool(left == right)
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(left_item, right_item)
            for left_item, right_item in zip(left, right, strict=True)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(left[key], right[key]) for key in left
        )
    return bool(left == right)


def _ordered_json_numbers(operator: str, observed: Any, expected: Any) -> bool:
    if not (_is_json_number(observed) and _is_json_number(expected)):
        raise TypeError("ordered predicates require JSON numbers")
    if operator == "gte":
        return bool(observed >= expected)
    if operator == "gt":
        return bool(observed > expected)
    if operator == "lte":
        return bool(observed <= expected)
    if operator == "lt":
        return bool(observed < expected)
    raise KeyError(operator)


def _validate_manifest_shape(manifest: Any) -> None:
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS:
        raise VerificationError(
            "INVALID_MANIFEST_SCHEMA",
            "manifest must contain exactly the VEC v1 fields",
            "manifest.json",
        )
    if not isinstance(manifest["files"], list) or not manifest["files"]:
        raise VerificationError(
            "INVALID_MANIFEST_SCHEMA",
            "manifest files must be a non-empty array",
            "manifest.json",
        )
    if not isinstance(manifest["root"], str) or not HEX_SHA256_PATTERN.fullmatch(manifest["root"]):
        raise VerificationError(
            "INVALID_MANIFEST_SCHEMA",
            "manifest root must be a lowercase SHA-256 hex digest",
            "manifest.json",
        )

    paths: list[str] = []
    for expected_index, row in enumerate(manifest["files"]):
        if not isinstance(row, dict) or set(row) != FILE_ROW_KEYS:
            raise VerificationError(
                "INVALID_MANIFEST_SCHEMA",
                "each file row must contain exactly the VEC v1 fields",
                "manifest.json",
            )
        if (
            not isinstance(row["index"], int)
            or isinstance(row["index"], bool)
            or row["index"] != expected_index
        ):
            raise VerificationError(
                "NON_CANONICAL_FILE_TABLE",
                "file indices must be contiguous and match table order",
                str(row.get("path")),
            )
        if not isinstance(row["size"], int) or isinstance(row["size"], bool) or row["size"] < 0:
            raise VerificationError(
                "INVALID_MANIFEST_SCHEMA",
                "file size must be a non-negative integer",
                str(row.get("path")),
            )
        if not isinstance(row["sha256"], str) or not HEX_SHA256_PATTERN.fullmatch(row["sha256"]):
            raise VerificationError(
                "INVALID_MANIFEST_SCHEMA",
                "file sha256 must be a lowercase SHA-256 hex digest",
                str(row.get("path")),
            )
        if not isinstance(row["leaf_digest"], str) or not HEX_SHA256_PATTERN.fullmatch(
            row["leaf_digest"]
        ):
            raise VerificationError(
                "INVALID_MANIFEST_SCHEMA",
                "leaf_digest must be a lowercase SHA-256 hex digest",
                str(row.get("path")),
            )
        _capsule_relative_path(row["path"])
        if row["path"] != "claims/registry.json" and not row["path"].startswith("evidence/"):
            raise VerificationError(
                "INVALID_LEAF_NAMESPACE",
                "leaves must be under evidence/ or be claims/registry.json",
                row["path"],
            )
        paths.append(row["path"])
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        raise VerificationError(
            "NON_CANONICAL_FILE_TABLE",
            "file paths must be unique and sorted by Unicode code point",
            "manifest.json",
        )


def _validate_claim_registry_shape(claims_registry: Any) -> None:
    if not isinstance(claims_registry, list):
        raise VerificationError(
            "INVALID_CLAIMS_REGISTRY_SCHEMA",
            "claims registry must be a JSON array",
            "claims/registry.json",
        )
    seen_ids: set[str] = set()
    for position, claim in enumerate(claims_registry):
        if not isinstance(claim, dict) or set(claim) != CLAIM_KEYS:
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_SCHEMA",
                "each claim must contain exactly the VEC v1 fields",
                f"claims/{position}",
            )
        claim_id = claim["id"]
        if not isinstance(claim_id, str) or not claim_id:
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_SCHEMA",
                "claim id must be a non-empty string",
                f"claims/{position}",
            )
        if claim_id in seen_ids:
            raise VerificationError(
                "DUPLICATE_CLAIM_ID",
                "claim ids must be unique",
                claim_id,
            )
        seen_ids.add(claim_id)
        if not isinstance(claim["statement"], str) or not claim["statement"]:
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_SCHEMA",
                "claim statement must be a non-empty string",
                claim_id,
            )
        _capsule_relative_path(claim["source"])
        pointer = claim["pointer"]
        if not _valid_json_pointer(pointer):
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_SCHEMA",
                "claim pointer must be an RFC 6901 JSON Pointer",
                claim_id,
            )
        operator = claim["operator"]
        if not isinstance(operator, str) or operator not in CLAIM_OPERATORS:
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_SCHEMA",
                "claim operator is not supported by VEC v1",
                claim_id,
            )


def _claim_result(
    claim: Mapping[str, Any],
    capsule: Path,
    declared_paths: set[str],
) -> dict[str, Any]:
    source_relative = claim["source"]
    _capsule_relative_path(source_relative)
    declared_source = f"evidence/{source_relative}"
    if declared_source not in declared_paths:
        raise VerificationError(
            "CLAIM_SOURCE_NOT_DECLARED",
            "claim source must be a declared evidence leaf",
            str(source_relative),
        )
    source = capsule / _capsule_relative_path(declared_source)
    try:
        document = _strict_json_loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return {
            "id": claim["id"],
            "status": "BLOCKED",
            "reason": "SOURCE_NOT_VALID_JSON",
        }
    found, observed = _json_pointer(document, claim["pointer"])
    if not found:
        return {
            "id": claim["id"],
            "status": "BLOCKED",
            "reason": "JSON_POINTER_NOT_FOUND",
        }
    expected = claim["expected"]
    operator = claim["operator"]
    try:
        supported = (
            _json_equal(observed, expected)
            if operator == "eq"
            else _ordered_json_numbers(operator, observed, expected)
        )
    except (KeyError, TypeError):
        return {
            "id": claim["id"],
            "status": "BLOCKED",
            "reason": "PREDICATE_NOT_EVALUABLE",
        }
    return {
        "id": claim["id"],
        "status": "SUPPORTED" if supported else "NOT_SUPPORTED",
        "observed": observed,
        "operator": operator,
        "expected": expected,
    }


def _verify_capsule(capsule_dir: str | Path) -> dict[str, Any]:
    capsule = _absolute_without_resolving(capsule_dir)
    actual_files = _scan_regular_files(capsule)
    try:
        manifest_text = (capsule / "manifest.json").read_text(encoding="utf-8")
        manifest = _strict_json_loads(manifest_text)
    except DuplicateJsonKey as error:
        raise VerificationError(
            "DUPLICATE_JSON_KEY",
            "manifest contains a duplicate JSON object key",
            str(error),
        ) from error
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise VerificationError(
            "INVALID_MANIFEST_JSON",
            "manifest.json is missing or is not strict JSON",
            "manifest.json",
        ) from error

    _validate_manifest_shape(manifest)
    expected_contract = {
        "format": MANIFEST_FORMAT,
        "version": "1.0",
        "hash_algorithm": "SHA-256",
        "tree_algorithm": TREE_ALGORITHM,
    }
    if any(manifest.get(key) != value for key, value in expected_contract.items()):
        raise VerificationError(
            "UNSUPPORTED_MANIFEST_CONTRACT",
            "manifest format, version, or algorithms are not supported by this verifier",
            "manifest.json",
        )

    declared_paths: list[str] = []
    for row in manifest["files"]:
        _capsule_relative_path(row["path"])
        declared_paths.append(row["path"])
    if len(declared_paths) != len(set(declared_paths)):
        raise VerificationError(
            "DUPLICATE_DECLARED_PATH",
            "manifest file paths must be unique",
        )
    claims_registry_path = manifest["claims_registry"]
    has_claims_registry_leaf = "claims/registry.json" in declared_paths
    if claims_registry_path is None and has_claims_registry_leaf:
        raise VerificationError(
            "CLAIMS_REGISTRY_POINTER_MISMATCH",
            "claims_registry must name the present registry leaf",
            "claims/registry.json",
        )
    if claims_registry_path is not None:
        _capsule_relative_path(claims_registry_path)
        if claims_registry_path != "claims/registry.json":
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_PATH",
                "claims_registry must be claims/registry.json or null",
                claims_registry_path,
            )
        if claims_registry_path not in declared_paths:
            raise VerificationError(
                "CLAIMS_REGISTRY_NOT_DECLARED",
                "the claims registry must be a declared Merkle leaf",
                claims_registry_path,
            )
    expected_files = set(CONTROL_FILES) | set(declared_paths)
    undeclared = sorted(actual_files - expected_files)
    if undeclared:
        raise VerificationError(
            "UNDECLARED_FILE",
            "capsule contains a file not declared by the manifest",
            undeclared[0],
        )
    digests: list[bytes] = []
    for row in manifest["files"]:
        target = capsule / _capsule_relative_path(row["path"])
        try:
            raw = target.read_bytes()
        except FileNotFoundError as error:
            raise VerificationError(
                "DECLARED_FILE_MISSING",
                "a file declared by the manifest is missing",
                row["path"],
            ) from error
        except OSError as error:
            raise VerificationError("CAPSULE_IO_ERROR", str(error), row["path"]) from error
        observed_sha256 = _sha256(raw)
        if len(raw) != row["size"] or observed_sha256 != row["sha256"]:
            raise VerificationError(
                "EVIDENCE_BYTES_MISMATCH",
                "evidence bytes differ from the manifest",
                row["path"],
            )
        digest = _leaf_digest(row["index"], row["path"], len(raw), observed_sha256)
        if digest.hex() != row["leaf_digest"]:
            raise VerificationError(
                "LEAF_DIGEST_MISMATCH",
                "evidence leaf digest differs from the manifest",
                row["path"],
            )
        digests.append(digest)
    root = _merkle_root(digests).hex()
    try:
        pinned_root = (capsule / "root.txt").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as error:
        raise VerificationError(
            "INVALID_ROOT_PIN",
            "root.txt is missing or is not ASCII",
            "root.txt",
        ) from error
    if root != manifest["root"] or pinned_root != root:
        raise VerificationError("ROOT_MISMATCH", "recomputed and declared roots differ")
    if claims_registry_path is None:
        claims_registry = []
    else:
        try:
            claims_registry = _strict_json_loads(
                (capsule / claims_registry_path).read_text(encoding="utf-8")
            )
        except DuplicateJsonKey as error:
            raise VerificationError(
                "DUPLICATE_JSON_KEY",
                "claims registry contains a duplicate JSON object key",
                str(error),
            ) from error
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise VerificationError(
                "INVALID_CLAIMS_REGISTRY_JSON",
                "claims registry is not strict JSON",
                claims_registry_path,
            ) from error
    _validate_claim_registry_shape(claims_registry)
    claim_results = [
        _claim_result(claim, capsule, set(declared_paths)) for claim in claims_registry
    ]
    return {
        "format": RESULT_FORMAT,
        "integrity": "VALID",
        "root": root,
        "files_verified": len(digests),
        "claims_adjudicated": len(claim_results),
        "claim_results": claim_results,
        "errors": [],
    }


def verify_capsule(
    capsule_dir: str | Path,
    *,
    expected_root: str | None = None,
) -> dict[str, Any]:
    normalized_expected_root: str | None = None
    try:
        if expected_root is not None:
            if not isinstance(expected_root, str):
                raise VerificationError(
                    "INVALID_EXPECTED_ROOT",
                    "expected_root must be a string containing 64 hexadecimal characters",
                )
            normalized_expected_root = expected_root.strip().lower()
            if not HEX_SHA256_PATTERN.fullmatch(normalized_expected_root):
                raise VerificationError(
                    "INVALID_EXPECTED_ROOT",
                    "expected_root must contain exactly 64 hexadecimal characters",
                )
        result = _verify_capsule(capsule_dir)
        if normalized_expected_root is not None:
            if result["root"] != normalized_expected_root:
                raise VerificationError(
                    "EXPECTED_ROOT_MISMATCH",
                    "the verified capsule root differs from the external trusted root",
                )
            result["expected_root"] = normalized_expected_root
        return result
    except VerificationError as error:
        invalid = {
            "format": RESULT_FORMAT,
            "integrity": "INVALID",
            "root": None,
            "files_verified": 0,
            "claims_adjudicated": 0,
            "claim_results": [],
            "error_code": error.code,
            "errors": [error.as_dict()],
        }
        if normalized_expected_root is not None:
            invalid["expected_root"] = normalized_expected_root
        return invalid
    except (KeyError, TypeError, IndexError, struct.error, ValueError) as error:
        wrapped = VerificationError(
            "INVALID_MANIFEST_SCHEMA",
            f"manifest does not satisfy the VEC v1 contract: {error}",
            "manifest.json",
        )
        return {
            "format": RESULT_FORMAT,
            "integrity": "INVALID",
            "root": None,
            "files_verified": 0,
            "claims_adjudicated": 0,
            "claim_results": [],
            "error_code": wrapped.code,
            "errors": [wrapped.as_dict()],
        }
