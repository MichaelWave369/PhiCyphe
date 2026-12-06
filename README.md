# PhiCyphe

**Recursive Sovereign Cryptography research architecture.**

PhiCyphe explores compartmentalized cryptographic domains, post-quantum crypto-agility, Nested Bubble Gear, Altermath contracts, Infinite Pocket Square addressing, holographic fragment organization, and JoyVein369-style scoped authority.

> **SECURITY STATUS: EXPERIMENTAL / NOT SUITABLE FOR PROTECTING REAL SECRETS.**
> R0.3 candidate adds a standalone ML-KEM-768 provider alongside the ephemeral AES-256-GCM seal. It does **not** provide an authenticated post-quantum protocol, authenticate identities, provide durable key custody or secret sharing, or enforce authoritative policy. Never use real secrets.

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
- The symmetric profile remains unchanged. Gate 02 is open for reviewed protocol composition, persistent custody and independent verification.

See [First Seal specification and verification register](docs/FIRST-SEAL.md).

## Operation Quantum Bridge (R0.3 candidate, Gate 02 partial)

- Isolated `phicyphe-kem` Rust crate: AWS-LC ML-KEM-768 key generation, encapsulation and decapsulation.
- Strict versioned framing, one-use recipient handle, unconfirmed provider-owned shared secret.
- NIST ACVP sample vectors for valid decapsulation and implicit rejection.
- No authenticated key exchange, hybrid construction or direct KEM-to-AES key use. See [Quantum Bridge](docs/QUANTUM-BRIDGE.md).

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
