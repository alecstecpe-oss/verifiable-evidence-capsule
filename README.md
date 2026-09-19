<p align="center">
  <img src="https://raw.githubusercontent.com/alecstecpe-oss/verifiable-evidence-capsule/main/docs/assets/vec-gothic-banner.png" alt="VEC v1 technical flow: declared files become domain-separated SHA-256 leaves, a Merkle root, and an optional external-root comparison" width="100%">
</p>

<h1 align="center">Verifiable Evidence Capsule</h1>

<p align="center">
  <strong>Seal the bytes. Pin the root. Replay the evidence.</strong>
</p>

<p align="center">
  <a href="https://github.com/alecstecpe-oss/verifiable-evidence-capsule/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/alecstecpe-oss/verifiable-evidence-capsule/ci.yml?branch=main&amp;style=flat-square&amp;label=CI&amp;labelColor=09090b&amp;color=f97316"></a>
  <a href="https://github.com/alecstecpe-oss/verifiable-evidence-capsule/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/alecstecpe-oss/verifiable-evidence-capsule?style=flat-square&amp;label=release&amp;labelColor=09090b&amp;color=f97316"></a>
  <a href="https://www.python.org/"><img alt="Python 3.10 or newer" src="https://img.shields.io/badge/Python-3.10%2B-f97316?style=flat-square&amp;labelColor=09090b&amp;logo=python&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-f97316?style=flat-square&amp;labelColor=09090b"></a>
</p>

<p align="center">
  <a href="spec/VEC_SPEC_V1.md">Specification</a> &middot;
  <a href="docs/THREAT_MODEL.md">Threat model</a> &middot;
  <a href="https://github.com/alecstecpe-oss/exact-claim-verifier">Companion ECV</a>
</p>

---

Verifiable Evidence Capsule (VEC) turns a directory of artifacts into a content-addressed capsule and verifies it offline. The runtime uses only the Python standard library.

A result bundle often contains files, a few metrics, and a README that says the run passed. VEC replaces that informal check with a deterministic file table, a domain-separated Merkle root, an exact inventory, and optional machine-adjudicated claims.

> [!IMPORTANT]
> **Integrity is not truth.** `VALID` means that the declared structure and bytes replay exactly under VEC v1. It does not certify that the evidence is factually true, scientifically sufficient, or honestly produced.

## The seal at a glance

| Seal the artifact | Replay offline | Keep authority bounded |
|---|---|---|
| SHA-256 file inventory plus a domain-separated Merkle root. | Deterministic verifier with no runtime dependency outside the Python standard library. | Integrity and claim adjudication remain separate: `VALID` can coexist with `NOT_SUPPORTED` or `BLOCKED`. |

## Five-minute replay

Install the local checkout:

```bash
python -m pip install -e .
```

Verify the committed example against a root supplied outside the capsule:

```bash
vec verify examples/minimal-valid \
  --expected-root 0b7c37290d8693283dfa24b0205136248ba2a93555009fd53a0b6a63eca9a9b3
```

The command exits `0` and emits one JSON object. The example contains three claims:

- `accuracy-floor` is `SUPPORTED` by the included JSON value;
- `zero-failures` is `NOT_SUPPORTED` because the observed value is 2;
- `missing-latency` is `BLOCKED` because the JSON Pointer does not resolve.

Now verify the deliberately altered copy:

```bash
vec verify examples/minimal-tampered
```

It exits `2` with a stable diagnostic:

```json
{
  "error_code": "EVIDENCE_BYTES_MISMATCH",
  "integrity": "INVALID"
}
```

The negative fixture differs only in `evidence/metrics.json`; its manifest and Merkle root remain unchanged.

## Build a capsule

Given this directory:

```text
evidence/
├── metrics.json
└── run.log
```

build a capsule with:

```bash
vec build evidence capsule
```

The builder returns `status: "BUILT"`, not `integrity: "VALID"`. Verification is a separate operation:

```bash
vec verify capsule
```

To adjudicate claims, provide a registry when building:

```bash
vec build evidence capsule --claims claims.json
```

A claim is a bounded predicate over one JSON value:

```json
[
  {
    "id": "accuracy-floor",
    "statement": "Accuracy is at least 0.90 in this evidence file.",
    "source": "metrics.json",
    "pointer": "/accuracy",
    "operator": "gte",
    "expected": 0.9
  }
]
```

VEC v1 supports `eq`, `gt`, `gte`, `lt`, and `lte`. Ordered comparisons accept JSON numbers only. `eq` is type-aware, so JSON `true` is not equal to JSON `1`.

## What `VALID` means

A `VALID` verification result establishes that, at verification time:

- every declared regular file exists and matches its size and SHA-256 digest;
- the domain-separated leaf hashes and Merkle root recompute correctly;
- `root.txt` and `manifest.json` agree with the recomputed root;
- the capsule contains no undeclared regular files;
- paths are confined to the capsule and the tree contains no symlinks or reparse points;
- the manifest and claim registry satisfy the VEC v1 contract;
- each claim result was derived from a declared JSON evidence leaf.

With `--expected-root`, `VALID` also establishes equality with that external root value.

## What `VALID` does not mean

VEC does not prove that evidence is true, that a benchmark was well designed, or that an author is who they claim to be. It does not add signatures, timestamps, or a public-key trust model.

Without an independently trusted `--expected-root`, a verifier establishes internal self-consistency. An attacker who can replace the entire capsule can also recompute its manifest and internal root. Publish or obtain the expected root through a separate trusted channel, such as a signed release, signed tag, transparency log, or authenticated registry.

`SUPPORTED` has an equally narrow meaning: the declared predicate evaluates to true against the included bytes. A fabricated metric can support a predicate about that fabricated metric. Claim adjudication is not scientific validation.

See [the threat model](docs/THREAT_MODEL.md) for the full boundary.

## Capsule layout

```text
capsule/
├── evidence/
│   └── ...
├── claims/
│   └── registry.json      # optional, included as a Merkle leaf
├── manifest.json          # file table and declared root
└── root.txt               # internal root copy
```

`manifest.json` and `root.txt` are control files, not Merkle leaves. Every evidence file and the optional claim registry are leaves. The verifier rejects any other regular file.

The normative format is [VEC specification v1](spec/VEC_SPEC_V1.md).

VEC 0.2.0 keeps the VEC v1 capsule format unchanged and adds two optional profiles: an [ECV binding/replay profile](spec/VEC_ECV_PROFILE_V1.md) and an [unsigned in-toto Statement mapping](spec/VEC_IN_TOTO_PREDICATE_V1.md).

## Status model

Integrity and claim adjudication are separate:

| Field | Value | Meaning |
|---|---|---|
| `integrity` | `VALID` | The capsule passed all structural and byte-level checks. |
| `integrity` | `INVALID` | At least one fail-closed verification check failed. |
| claim `status` | `SUPPORTED` | The bounded predicate evaluated to true. |
| claim `status` | `NOT_SUPPORTED` | The bounded predicate evaluated to false. |
| claim `status` | `BLOCKED` | The predicate could not be evaluated, for example because its JSON Pointer was absent. |

A capsule may be `VALID` while one or more claims are `NOT_SUPPORTED` or `BLOCKED`. That behavior is intentional: honest negative evidence does not corrupt the capsule.

## Python API

```python
from verifiable_evidence_capsule import build_capsule, verify_capsule

built = build_capsule("evidence", "capsule")
assert built["status"] == "BUILT"

result = verify_capsule("capsule", expected_root=built["root"])
assert result["integrity"] == "VALID"
```

Both CLI commands emit one ASCII-safe, machine-readable JSON object followed by LF. Unicode values remain lossless through JSON escapes even when the terminal uses a legacy encoding. Successful builds and valid verifications exit `0`; invalid capsules and command-input errors exit `2`.

## Bind and replay an ECV result

`VEC_ECV_PROFILE_V1` binds an ECV input, canonical result, and checker artifact as ordinary VEC evidence leaves. It then permits replay only with a caller-supplied external checker whose bytes exactly match the committed checker artifact.

```bash
vec ecv-profile receipt evidence \
  --input ecv/input.json \
  --result ecv/result.json \
  --checker ecv/checker.pyz \
  --checker-declared-version 0.2.0

vec build evidence capsule

vec ecv-profile verify \
  --checker trusted/ecv-checker.pyz \
  --expected-root "$TRUSTED_ROOT" \
  capsule -- python {checker} {input}
```

The replay command is supplied by the caller, never loaded from the capsule. `{checker}` and `{input}` are mandatory whole-token placeholders. The external checker is copied to a temporary directory only after its bytes match the committed checker digest.

`profile: VALID` and `replay: MATCH` mean that VEC integrity, receipt bindings, process exit, and exact result bytes all agree. The nested ECV verdict retains its own meaning: an honest `REFUTED_IN_DOMAIN` or `ABSTAIN_OUT_OF_DOMAIN` may be a valid replay.

VEC does not sandbox the checker, infer natural-language equivalence, or make the producer trustworthy. Use OS isolation for code execution.

## Export an unsigned in-toto Statement

```bash
vec export-intoto capsule --expected-root "$TRUSTED_ROOT" > vec.intoto.json
```

The command first verifies the capsule and maps every committed leaf plus the VEC root into an in-toto Statement v1. The output is **unsigned**: it is not a DSSE envelope, Sigstore bundle, transparency-log entry, or provenance attestation. A downstream workflow may authenticate those exact Statement bytes using its existing tooling.

See the [interoperability map](docs/INTEROPERABILITY.md) for the honest relationship to BagIt, RO-Crate, in-toto, Sigstore, and ECV.

## GitHub Action

The repository root is a composite Action that requires an external root pin:

```yaml
- uses: alecstecpe-oss/verifiable-evidence-capsule@v0.2.0
  with:
    capsule: evidence/capsule
    expected-root: ${{ vars.TRUSTED_VEC_ROOT }}
    export-intoto: "true"
    statement-path: artifacts/vec.intoto.json
```

The Action verifies byte integrity and can write the unsigned mapping. It does not sign the Statement or validate scientific truth.

## Security properties

The verifier fails closed on, among other cases:

- modified, missing, or undeclared files;
- path traversal, absolute paths, Windows drive paths, and backslash paths;
- symlinks, junctions, and other reparse points;
- duplicate JSON object keys, nesting deeper than 256 levels, integers longer than 640 decimal digits, and numbers outside the finite VEC v1 numeric domain;
- unknown format versions or algorithms;
- non-canonical file order, duplicate file paths, and non-contiguous indices;
- altered or duplicate claim definitions;
- claim sources outside the declared evidence leaves;
- mismatch with an external root pin.

Beyond the explicit JSON integer and nesting ceilings, VEC v0.2 does not impose global byte, file-count, filesystem-depth, object-width, or string-length quotas. It also does not defend against a process that mutates the filesystem concurrently with build or verification. The builder copies and hashes evidence as a stream into a sibling staging directory, then renames the completed capsule into place. It also refuses to place its output inside the evidence tree. Treat very large or actively changing untrusted trees accordingly.

## Verify a published release

Download all assets from one release into the same directory, then verify the basename-only checksum file:

```bash
sha256sum -c SHA256SUMS.txt
```

`VEC_RELEASE_STATEMENT_V1.json` binds the tag, commit, distribution digests, and committed example root. Releases from v0.1.1 onward are produced by the tag workflow with GitHub artifact attestations. With a recent GitHub CLI, verify an asset's build provenance with:

```bash
gh attestation verify verifiable_evidence_capsule-0.2.0-py3-none-any.whl \
  --repo alecstecpe-oss/verifiable-evidence-capsule
```

Checksum agreement proves equality with the published checksum list. The attestation additionally verifies the GitHub Actions build identity. Neither property establishes that evidence inside a capsule is factually true.

## Development

```bash
python -m pip install -e ".[dev]"
ruff format --check src tests tools
ruff check src tests tools
pytest
python -m build
```

The suite includes positive replay, deliberate byte tampering, wholesale replacement with an external pin, strict-JSON attacks, path traversal, claim-registry mutation, and symlink/reparse checks. Symlink creation may be skipped when the Windows account lacks the required privilege; the same tests execute on Linux and macOS CI.

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) before opening a pull request or reporting a vulnerability.

## License

MIT. See [LICENSE](LICENSE).
