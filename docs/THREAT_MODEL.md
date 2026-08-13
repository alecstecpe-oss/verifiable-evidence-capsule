# Threat model

## Security goal

VEC detects changes to a finite directory of evidence when the verifier has either:

1. an unchanged manifest and internal root, which detects partial edits and accidental corruption; or
2. an independently trusted expected root, which also detects a self-consistent replacement capsule whose root changed.

The verifier treats capsule paths, manifests, claim registries, and evidence bytes as untrusted input. It fails closed on malformed contracts, unexpected files, path escape attempts, and link-based indirection.

## Assets

The verifier protects these properties:

- exact bytes and sizes of declared files;
- membership and order of the declared file set;
- the definition of every executable claim;
- consistency among content digests, leaf digests, the Merkle root, and root pins;
- confinement of reads to declared regular files inside the capsule.
- exact binding among ECV input, result, receipt, and a caller-selected checker artifact when the ECV profile is used.

## Attacker capabilities considered

The tests cover attackers who can:

- modify, delete, add, or replace files;
- edit the manifest or claim registry;
- recompute a malicious but self-consistent capsule;
- use absolute paths, `..`, Windows drive paths, backslashes, or undeclared claim sources;
- introduce duplicate JSON keys or non-finite JSON values;
- submit JSON structures deeper than the Python reference implementation's 256-level nesting ceiling;
- reorder file rows or duplicate claim IDs;
- insert symlinks, junctions, or reparse points where the host permits their creation;
- replace the entire capsule while the verifier retains an external trusted root.

## Trust boundaries

### Internal root

`manifest.json.root` and `root.txt` travel with the capsule. They detect inconsistency but are not independent trust anchors. An attacker who replaces every file can compute new internal roots.

### External root

`--expected-root` is useful only when its value came from somewhere the capsule attacker could not rewrite. A root copied from a text file inside the same untrusted download provides convenience, not independent trust.

Good distribution channels include signed releases, signed Git tags, authenticated registries, and transparency logs. VEC does not implement those channels.

### Claim evidence

A `SUPPORTED` claim means a bounded predicate evaluated to true against an included JSON value. The verifier does not know how that value was produced. It does not establish empirical validity, causal validity, benchmark quality, or scientific truth.

### Author identity

VEC v1 has no signature format and authenticates no person or organization. SHA-256 content addressing is not a substitute for a signature.

### ECV profile execution

The capsule never supplies the replay command. The caller selects an external checker; VEC requires its bytes to equal the checker artifact committed in the receipt and copies the checker/input into a fresh temporary directory before execution. This closes the profile's byte-binding claim, not the checker's safety.

VEC is not a code sandbox. A malicious checker with the expected digest can still perform any operation allowed by the host process. Run checker commands under OS resource, filesystem, and process isolation when required. `declared_version` is untrusted metadata; the SHA-256 digest is the checked byte identity.

### in-toto export

`vec export-intoto` emits an unsigned Statement only after VEC verification succeeds. The Statement provides a standards-shaped mapping, not publisher authentication. Anyone can forge an unsigned Statement; signatures, DSSE, transparency, identity, and supply-chain policy remain the responsibility of external in-toto or Sigstore tooling.

## Explicit non-goals in v0.2

- proving factual or scientific truth;
- authenticating a publisher;
- trusted timestamps;
- confidentiality or encryption;
- secure archive extraction;
- protection against denial of service from very large files, deep filesystem trees, or JSON documents that remain large within the numeric/nesting ceilings;
- protection against a local process that changes files concurrently with verification;
- recovery from a compromised Python runtime, operating system, filesystem, or SHA-256 implementation.
- safe execution of a checker merely because its digest is bound;
- creating signed in-toto attestations, Sigstore bundles, identities, or transparency-log records.

## Filesystem behavior

The reference verifier rejects symbolic links and Windows reparse points before reading declared files. It inventories the directory without following links. It accepts regular files and directories only.

There is still a time-of-check/time-of-use window between metadata checks and file reads. Do not verify a capsule in a directory writable by an untrusted concurrent process. Move it to a stable, access-controlled location first.

## Builder publication and resource use

The v0.1.1 reference builder copies and hashes evidence in bounded chunks. It writes into a uniquely named sibling staging directory and renames the directory to the requested capsule path only after all leaves, the manifest, and the root pin are complete. A handled build failure removes that staging directory; it does not promote a partial capsule.

The implementation limits JSON integers to 640 digits and JSON array/object nesting to 256 levels. It still has no built-in total-byte, file-count, filesystem-depth, string-length, object-width, or aggregate JSON-size quotas. File names and manifest rows necessarily remain in memory, and claim registries are serialized as one JSON value. Inspect the source size and run under operating-system resource limits when handling hostile input.

## Interpreting results

| Result | Safe interpretation |
|---|---|
| `VALID` without external pin | The directory is internally self-consistent under VEC v1. |
| `VALID` with external pin | The directory is internally consistent and its root equals the supplied trusted value. |
| `INVALID` | At least one fail-closed check did not pass. |
| `SUPPORTED` | The claim predicate is true for the included JSON value. |
| `NOT_SUPPORTED` | The claim predicate is false for the included JSON value. |
| `BLOCKED` | The verifier could not evaluate the predicate. |

None of these results establishes that the evidence describes the world accurately.
