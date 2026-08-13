# VEC specification v1

Status: **experimental, version 1.0**

This document defines the directory format accepted by Verifiable Evidence Capsule v0.1. Normative terms such as MUST, MUST NOT, SHOULD, and MAY are used in their usual RFC sense.

## 1. Scope

A VEC capsule commits a finite set of regular files to a SHA-256 Merkle root. It may also carry a registry of bounded predicates over JSON evidence. The format supports deterministic offline integrity checks. It does not define signatures, identity, timestamps, empirical validity, or a trust-distribution system.

## 2. Directory layout

A capsule is a directory containing:

```text
manifest.json
root.txt
evidence/<one or more regular files>
claims/registry.json                    # optional
```

`manifest.json` and `root.txt` are control files. They are not Merkle leaves.

All regular files under `evidence/` are leaves. If present, `claims/registry.json` is also a leaf. The capsule MUST contain no other regular files. Empty directories are ignored.

The capsule root, every directory below it, and every declared file MUST be a regular directory or regular file as appropriate. Symlinks, junctions, reparse points, devices, sockets, and named pipes MUST be rejected.

## 3. Paths

Paths stored in the manifest and claim registry:

- MUST be non-empty relative POSIX paths encoded as JSON strings;
- MUST use `/` as the separator;
- MUST NOT contain `\`, NUL, an absolute-path prefix, a Windows drive prefix, `:`, an empty component, `.`, or `..`;
- are case-sensitive and Unicode-sensitive.

A claim `source` is relative to `evidence/`. For example, `metrics/run.json` refers to the declared leaf `evidence/metrics/run.json`.

Implementations SHOULD avoid producing capsules with case-folding or Unicode-normalization collisions when the capsule will move between filesystems with different name semantics.

## 4. Strict JSON

All JSON documents MUST be UTF-8 and conform to the JSON grammar.

A verifier MUST reject:

- duplicate object keys at any nesting depth;
- `NaN`, `Infinity`, and `-Infinity`;
- a fractional or exponent-form number whose IEEE 754 binary64 conversion is not finite;
- malformed UTF-8 or malformed JSON.

VEC v1 integers contain at most 640 decimal digits, excluding an optional leading minus sign. Zero counts as one digit. Implementations MUST reject a larger integer token as invalid JSON for VEC purposes, even when their host language can represent it. Number tokens containing a fraction or exponent use finite IEEE 754 binary64 values. This numeric domain is part of claim-evaluation interoperability and is independent of host-language parser limits.

The Python 0.2 reference implementation applies a 256-level resource ceiling to JSON arrays and objects before parsing. Implementations MAY use a different explicit resource ceiling; exceeding one is not evidence that any claim is false.

The reference builder writes compact JSON with object keys sorted by Unicode code point, no insignificant whitespace, and one trailing LF. A verifier does not need to require that serialization. Integrity commits to the exact bytes of the claim registry.

## 5. Manifest

`manifest.json` MUST be an object with exactly these fields:

```json
{
  "claims_registry": "claims/registry.json",
  "files": [],
  "format": "VEC_MANIFEST_V1",
  "hash_algorithm": "SHA-256",
  "root": "64 lowercase hexadecimal characters",
  "tree_algorithm": "DOMAIN_SEPARATED_SHA256_PAIRWISE_V1",
  "version": "1.0"
}
```

`claims_registry` MUST be either `null` or exactly `claims/registry.json`. When non-null, that path MUST appear in `files`.

`files` MUST be a non-empty array. Each row MUST contain exactly:

```json
{
  "index": 0,
  "leaf_digest": "64 lowercase hexadecimal characters",
  "path": "evidence/example.json",
  "sha256": "64 lowercase hexadecimal characters",
  "size": 123
}
```

Rules:

1. Rows MUST be sorted by `path` using Unicode code-point order.
2. Paths MUST be unique.
3. `index` MUST equal the zero-based array position. Boolean values are not integers.
4. `size` MUST be a non-negative JSON integer. Boolean values are not integers.
5. `sha256`, `leaf_digest`, and `root` MUST contain 64 lowercase hexadecimal characters.
6. Every listed path MUST exist as a regular file, and every regular file other than the two control files MUST be listed.

A verifier MUST reject unknown manifest fields. Future versions must use a different `format` or `version` value and explicit negotiation; v1 verifiers fail closed on unknown contracts.

## 6. Content digest

For each declared file:

```text
content_digest = SHA256(exact_file_bytes)
```

The byte length MUST equal `size`, and the lowercase hexadecimal encoding of `content_digest` MUST equal `sha256`.

## 7. Leaf digest

For row `i`, define:

```text
path_bytes = UTF8(path)
leaf = SHA256(
    0x00
    || uint32_be(i)
    || uint32_be(len(path_bytes))
    || path_bytes
    || uint64_be(size)
    || content_digest
)
```

`||` denotes byte concatenation. Lengths are byte lengths, not character counts. Integer encodings are unsigned big-endian. The lowercase hexadecimal encoding of `leaf` MUST equal `leaf_digest`.

The `0x00` prefix provides domain separation between leaves and internal nodes.

## 8. Merkle root

Start with the leaf digests in manifest order.

- A single leaf is the root.
- At each level with an odd number of nodes greater than one, duplicate the final node.
- For each pair `(left, right)`, compute:

```text
parent = SHA256(0x01 || left || right)
```

Repeat until one node remains. The `0x01` prefix separates internal nodes from leaves.

The lowercase hexadecimal root MUST match both `manifest.json.root` and the contents of `root.txt` after removal of surrounding ASCII whitespace. The reference builder writes exactly 64 lowercase hexadecimal characters followed by LF.

An empty leaf set is invalid.

## 9. External root pin

The internal copies of the root prove self-consistency, not provenance. If a caller supplies an external expected root, the verifier MUST validate it as exactly 64 hexadecimal characters (case normalization MAY be allowed) and compare it with the recomputed root.

A mismatch MUST make the verification result `INVALID`.

The expected root must come from a trust channel independent of the capsule if the caller needs protection against wholesale capsule replacement.

## 10. Claim registry

When `claims_registry` is non-null, `claims/registry.json` MUST be a JSON array. Every item MUST be an object with exactly:

```json
{
  "expected": 0.9,
  "id": "accuracy-floor",
  "operator": "gte",
  "pointer": "/accuracy",
  "source": "metrics.json",
  "statement": "Accuracy is at least 0.90."
}
```

Rules:

- `id` MUST be a non-empty string and unique within the registry.
- `statement` MUST be a non-empty string. It is descriptive and MUST NOT control evaluation.
- `source` MUST be a safe relative path whose corresponding `evidence/<source>` path is a declared leaf.
- `pointer` MUST be an RFC 6901 JSON Pointer. The empty string selects the entire JSON document.
- `operator` MUST be one of `eq`, `gt`, `gte`, `lt`, or `lte`.
- `expected` MUST be a finite JSON value.

For array traversal, JSON Pointer indices MUST use canonical base-10 form: `0` or a non-zero digit followed by digits. A token such as `01` does not select array index 1.

The registry bytes are a Merkle leaf. Changing a statement, threshold, source, pointer, operator, or claim ID without rebuilding the root invalidates the capsule.

## 11. Claim evaluation

The verifier parses each claim source as strict JSON and resolves `pointer`.

Claim statuses:

- `SUPPORTED`: the predicate evaluated to true;
- `NOT_SUPPORTED`: the predicate evaluated to false;
- `BLOCKED`: the source was not valid JSON, the pointer did not resolve, or the predicate was not evaluable for the observed types.

`eq` uses JSON-aware equality:

- numbers compare by numeric value;
- values of different JSON types are not equal;
- booleans are not numbers;
- arrays compare recursively by position;
- objects compare recursively by key and value.

`gt`, `gte`, `lt`, and `lte` accept JSON numbers only. A boolean operand blocks evaluation.

A `BLOCKED` or `NOT_SUPPORTED` claim does not make byte integrity invalid. Claim status and capsule integrity are separate dimensions.

## 12. Verification order

A fail-closed verifier SHOULD perform checks in this order:

1. confirm the capsule tree contains no links, reparse points, or unsupported file types;
2. parse the manifest as strict JSON;
3. validate the exact manifest contract and all paths;
4. compare declared and actual file inventories;
5. verify every size, content digest, and leaf digest;
6. recompute and compare internal roots;
7. parse and validate the claim registry;
8. adjudicate claims;
9. compare an external expected root, when supplied.

An implementation MAY return the first error rather than accumulate all errors.

## 13. Result model

A verifier returns `integrity: "VALID"` only after every structural and byte-level check succeeds. Any format, inventory, path, byte, digest, root, or external-pin error returns `integrity: "INVALID"`.

The reference CLI emits one ASCII-safe JSON object followed by LF. Non-ASCII strings are represented with JSON Unicode escapes so terminal encodings do not affect the protocol. It exits `0` for a valid verification and `2` for an invalid capsule or invalid command input.

## 14. Security limits

VEC v1 does not authenticate publishers and does not establish that included claims are true in the world. It does not define resource quotas or an archive extraction format. The reference implementation assumes source and capsule directories are not being mutated concurrently during build or verification. The builder rejects an output path lexically contained by its evidence directory.

See `docs/THREAT_MODEL.md` and `SECURITY.md` for operational guidance.
