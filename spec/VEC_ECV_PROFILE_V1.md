# VEC ECV profile v1

Status: normative for `VEC_ECV_PROFILE_V1` and `VEC_ECV_PROFILE_RESULT_V1` in VEC package 0.2.x.

## Scope

The profile binds one Exact Claim Verifier input, result, and checker artifact inside an ordinary VEC v1 evidence tree. It verifies capsule integrity first, checks every profile binding, and optionally replays an externally supplied checker whose bytes exactly match the committed checker artifact.

It does not make ECV a dependency of VEC, execute a command stored in the capsule, prove natural-language formalization, or authenticate the producer.

## Evidence layout

The receipt MUST be the evidence file `ecv/receipt.json`. Input, result, and checker paths are receipt-selected safe paths relative to `evidence/`; they MUST be distinct and MUST NOT name the receipt.

A canonical receipt contains exactly:

```json
{
  "checker": {
    "declared_version": "0.2.0",
    "path": "ecv/checker.pyz",
    "sha256": "...",
    "size": 123
  },
  "ecv": {
    "claim_kind": "optimal-solution-certificate",
    "domain": "rational-linear-program",
    "format": "ECV_RESULT_V1",
    "spec": "ECV/2",
    "verdict": "EXACTLY_VERIFIED_IN_DOMAIN"
  },
  "format": "VEC_ECV_PROFILE_V1",
  "input": {"path":"ecv/input.json","sha256":"...","size":123},
  "result": {"exit_code":0,"path":"ecv/result.json","sha256":"...","size":123}
}
```

The receipt MUST be compact ASCII JSON with sorted keys and exactly one LF terminator. Every path, size, and SHA-256 MUST match a declared VEC evidence leaf. `declared_version` is producer-declared metadata; the checker artifact digest is the verified identity.

The ECV input MUST use the closed `{spec,domain,claim}` envelope. The result MUST use the closed `ECV_RESULT_V1` envelope and canonical ASCII/LF serialization. Input and result `spec`, `domain`, and claim kind MUST agree. Receipt exit mapping is:

All JSON subjects and the receipt are subject to the VEC v1 strict-JSON domain. The Python 0.2 implementation additionally applies its documented 640-digit integer and 256-level nesting resource ceilings.

| Verdict | Exit |
|---|---:|
| `EXACTLY_VERIFIED_IN_DOMAIN` | 0 |
| `REFUTED_IN_DOMAIN` | 1 |
| `ABSTAIN_OUT_OF_DOMAIN` | 1 |
| `RESOURCE_LIMIT` | 1 |
| `INVALID_INPUT` | 2 |

## Replay

The replay command is caller-supplied and MUST contain exactly one token `{checker}` and one token `{input}`. No command or argument is loaded from the capsule.

The external checker MUST be a regular, non-link file and its bytes MUST equal the committed checker artifact bytes. The verifier copies those bytes and the committed input into a fresh temporary directory, substitutes the placeholders, and runs the bounded command there.

The profile is `VALID` with replay `MATCH` only when:

1. VEC integrity is `VALID`;
2. receipt and subject bindings are valid;
3. external checker bytes equal the committed checker artifact;
4. the process emits no stderr;
5. process exit equals the receipt exit;
6. stdout equals the committed result bytes exactly.

A mathematically refuted or abstaining ECV result can therefore be a valid replay. Profile validity means faithful binding and replay; it does not change the ECV verdict.

## Security boundary

The profile does not sandbox arbitrary executables. Callers MUST choose a checker they trust to execute and SHOULD use OS process, CPU, memory, and filesystem isolation for untrusted workloads. Matching a digest proves byte identity with the capsule leaf, not safety of the code.
