# Interoperability map

VEC is not a replacement for BagIt, RO-Crate, in-toto, or Sigstore. It supplies a small offline integrity capsule with optional bounded JSON claims. Use established ecosystems where their authority is the requirement.

| Ecosystem | Primary role | Relationship to VEC |
|---|---|---|
| BagIt / RFC 8493 | Transfer-oriented package layout and payload fixity | A VEC root or capsule can be carried inside a bag, but VEC does not implement the BagIt layout or tag manifests. |
| RO-Crate | Rich research-object metadata using JSON-LD | A VEC capsule may carry an RO-Crate as evidence bytes; VEC does not interpret RO-Crate semantics or replace its metadata model. |
| in-toto | Supply-chain layouts, links, and attestations | `vec export-intoto` maps verified VEC leaves/root into an unsigned Statement v1. VEC does not sign it or assert supply-chain provenance. |
| Sigstore | Keyless signing, identity binding, transparency, and verification bundles | A caller may sign or attest a VEC root/Statement externally. VEC itself has no identity, certificate, Rekor, or signature trust model. |
| ECV | Exact adjudication of structured mathematical claims | `VEC_ECV_PROFILE_V1` binds and byte-replays ECV input/result/checker. ECV decides the bounded mathematical verdict; VEC decides byte integrity and replay binding. |

## Recommended compositions

- **Research object:** RO-Crate for metadata; VEC for exact bytes and external root pinning.
- **Transfer package:** BagIt for transport conventions; VEC as an independently verified payload or tag artifact.
- **Supply chain:** VEC exports an unsigned in-toto Statement; the build system signs/attests it using its existing in-toto or Sigstore policy.
- **Agent-generated mathematics:** ECV for exact claim adjudication; VEC ECV profile for input/result/checker byte binding and replay.

Each layer retains its own authority. Fixity is not truth; a signature is not scientific correctness; an ECV verdict is not publisher identity; VEC integrity is not execution safety.
