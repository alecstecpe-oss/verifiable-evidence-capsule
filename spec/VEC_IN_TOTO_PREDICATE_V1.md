# VEC in-toto integrity predicate v1

Status: normative for the predicate type URL ending in `VEC_IN_TOTO_PREDICATE_V1.md` emitted by VEC package 0.2.0.

The exporter emits an **unsigned** [in-toto Statement v1](https://in-toto.io/Statement/v1). It does not create a DSSE envelope, signature, transparency-log entry, SLSA provenance claim, or Sigstore attestation.

## Subjects

Each verified VEC manifest row becomes one subject in canonical manifest order:

```json
{"digest":{"sha256":"<content digest>"},"name":"<VEC leaf path>"}
```

Subjects identify exact leaf bytes. The VEC Merkle root remains in the predicate because it additionally commits path, index, size, and tree structure.

## Predicate

The predicate contains exactly:

```json
{
  "capsuleRoot": "<64 lowercase hex>",
  "hashAlgorithm": "SHA-256",
  "integrity": "VALID",
  "manifestFormat": "VEC_MANIFEST_V1",
  "profile": "VEC_INTEGRITY_V1",
  "treeAlgorithm": "DOMAIN_SEPARATED_SHA256_PAIRWISE_V1"
}
```

The exporter MUST run ordinary VEC verification first and MUST NOT emit an in-toto Statement when integrity is invalid or an expected external root does not match. A blocked export returns `VEC_IN_TOTO_EXPORT_RESULT_V1` instead.

## Trust boundary

The Statement is a mapping artifact for interoperability. Anyone can create or modify an unsigned Statement. Downstream systems MAY wrap its exact bytes in their own authenticated in-toto, DSSE, Sigstore, or supply-chain process, but that external process defines publisher identity and signature trust.

`integrity: VALID` retains the narrow VEC meaning. It does not imply factual truth, scientific correctness, authorship, timestamp validity, or safe executability of subjects.
