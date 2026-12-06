# PhiCyphe

**Recursive Sovereign Cryptography research architecture.**

PhiCyphe explores compartmentalized cryptographic domains, post-quantum crypto-agility, Nested Bubble Gear, Altermath contracts, Infinite Pocket Square addressing, holographic fragment organization, and JoyVein369-style scoped authority.

> **SECURITY STATUS: EXPERIMENTAL / NOT SUITABLE FOR PROTECTING REAL SECRETS.**
> R0.2 candidate adds real AES-256-GCM authenticated encryption with ephemeral in-memory keys. It does **not** authenticate identities, provide durable key custody, implement post-quantum cryptography or secret sharing, or enforce authoritative policy. Never use real secrets.

## Operation First Boundary (R0.1)

- Nine-way recursive pocket addressing with a bounded maximum depth of 18
- Independent domain descriptors with explicit state and key references (references only, **not** secret material)
- Exact-domain capabilities with explicit subject, allowed operations, epoch, expiry and use limit
- Fail-closed delegation that cannot expand scope, lifetime, or operations
- Quarantine and key-epoch rotation; reactivation intentionally refused until a verification workflow exists
- Domain-separated SHA-256 event hash-chain verification
- A deliberately minimal threshold-availability predicate
- Unit tests for privilege boundaries, expiry, replay detection, invalid paths and transition failures

## Operation First Seal (R0.2 candidate, Gate 02 partial)

- A trusted, in-process `SealVault` owns topology and independently generated pocket keys.
- AES-256-GCM protects bounded objects with authenticated domain, epoch, key reference and object ID.
- Internal nonce counters, strict version/suite decoding, tamper rejection and no fallback.
- Quarantine blocks a subtree; siblings remain usable. Rotation discards the old key; recovery is deliberately absent.
- Gate 02 remains open: ML-KEM, reviewed protocol composition, persistent custody and independent verification are deferred.

See [First Seal specification and verification register](docs/FIRST-SEAL.md).

## Build

```sh
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md) and [docs/ROADMAP.md](docs/ROADMAP.md). These explicitly separate implemented invariants from planned cryptographic mechanisms.

## Non-goals for R0.1

No handwritten production ciphers, no homemade quantum-resistant hardness claims, no autonomous decryption of private data, no production secrets, and no claims of formal verification. The 3/6/9 structure is organizational and **not** a security assumption.

## License

MIT. See [LICENSE](LICENSE).
