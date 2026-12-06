# PhiCyphe architecture

## Research premise

Cryptographic agility should survive algorithm migration, localized compromise, revocation and partial recovery. Nested Bubble Gear denotes domain boundaries; Infinite Pocket Square denotes recursive addresses; the holographic mesh denotes independently protected fragment placement; Altermath denotes typed authorized cross-domain transformations; JoyVein369 denotes external authorization authority. These names are architectural concepts, not novel cryptographic primitives.

## First Boundary: implemented

A path contains zero to eighteen base-nine digits (0..8). The empty path represents the root. Domains are created only beneath an existing active parent. Each domain carries an epoch, a state, and an external key reference. Compartment separation here is **logical**, not memory- or process-level isolation.

Capabilities are exact-domain only, with no ambient parent/sibling privilege. Delegation requires a Delegate operation, stays within the existing domain and operations, never outlives the parent and does not grant more usage than the parent's remaining allowance. Time is provided by the caller; clock authenticity and concurrency-safe usage accounting are not established.

Domain rotation increments an epoch and changes its external key reference. Rotation does not itself make quarantined domains active; restoration is intentionally denied. Hash-chain receipts are reproducible and alteration-detecting relative to a trusted checkpoint; they are not signed, externally witnessed or durable in this prototype.

## First Seal: experimental symmetric profile

A vault consumes a Mesh and exposes only read-only mesh access; all lifecycle mutations go through the vault. Each provisioned pocket receives independent OS-random AES-256 key material. Keys are private, non-clonable and ephemeral. The vault requires an active pocket and active ancestors for sealing/opening; quarantine therefore denies descendants but not siblings. Rotation invalidates the old key, with no data migration or implicit reactivation. See [FIRST-SEAL](docs/FIRST-SEAL.md) for the wire and AAD contracts.

This is not an authorization service: a caller controlling the vault has administrative and plaintext access. First Boundary capabilities remain a separate prototype, not an access gate for the vault. The fixed suite is versioned, not fully crypto-agile.

## Quantum Bridge: standalone KEM provider candidate

The separate phicyphe-kem crate exposes only a fixed ML-KEM-768 research profile through AWS-LC. It generates ephemeral keys, encodes strict version/suite/kind public frames, and yields unconfirmed secrets (including implicit rejection). It does not share the SealVault's keys or authorize pockets. Identity, transcript binding, key confirmation and reviewed composition are mandatory before connecting these boundaries. See [QUANTUM-BRIDGE](docs/QUANTUM-BRIDGE.md).

## Future trust architecture (not implemented)

1. Pluggable reviewed providers for AEAD, KEM, signatures, KDF and entropy.
2. Versioned, authenticated cipher manifests, policy profiles and downgrade protection.
3. Authenticated KEM protocol composition and ML-DSA/SLH-DSA integration through vetted libraries; hybrid constructions only following reviewed standards.
4. Durable identity issuance, revocation, replay defense and monotonic trusted time.
5. Independent process/VM/hardware domain isolation enforced by PhiOS.
6. Distributed fragment integrity, erasure coding and independently managed key shares.
7. Typed Altermath transformations with immutable scope receipts.
8. Signed or externally checkpointed evidence ledgers and redacted metadata.
9. Formally analyzed state machines, fuzzing, side-channel review, cross-platform CI and independent audit.

## Security rules

- No key derived from an address, geometrical pattern, receipt or identity string.
- No unreviewed combination of cryptographic algorithms.
- No silent algorithm downgrade or provider fallback.
- No implied authority through hierarchy or mesh adjacency.
- No reactivation based on rotation alone.
- No production security claim before implementation, independent review and adversarial evidence.
