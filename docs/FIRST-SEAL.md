# Operation First Seal — symmetric candidate R0.2

## Specification freeze and authority

Baseline: merged First Boundary `66a01f800818cc7e6913fce2b0311e6bbb8caf6e`, ARCHITECTURE.md and docs/ROADMAP.md. Human instruction: continue after GMED. Scope: implement the symmetric portion of Gate 02 without changing the existing capability model. Gate 02 is not complete. No release authorization.

## Profile PC-SEAL-1

- RustCrypto aes-gcm 0.10.3, AES-256-GCM, 128-bit tag. Standard: https://csrc.nist.gov/pubs/sp/800/38/d/final . Provider documentation: https://docs.rs/aes-gcm/0.10.3/aes_gcm/ (historical NCC Group audit; not a certification of this composition).
- getrandom 0.2.16 obtains 32 bytes from OS randomness; zeroize 1.8.1 best-effort erasure of owned key bytes. No key derived from geometry or metadata.
- Vault owns one mesh and one generated key per provisioned pocket. No import/export, raw-key API, Clone or caller-selected nonce. All lifecycle mutations use the vault. Nonces are four zero bytes followed by a big-endian u64 counter, reserved before AEAD, starting at zero, capped at 65536 attempts per key; 1 MiB plaintext cap. Fresh independent keys on provisioning. No persistence, fork or snapshot safety.
- Wire: ASCII PHIC | version 0x01 | suite 0x01 | 12-byte nonce | ciphertext | 16-byte tag. Bounds checked before decrypt; unsupported versions/suites refused. No fallback.
- AAD: ASCII PHICYPHE-SEAL-AAD-V1 followed by NUL | six-byte wire header | u32 BE byte length of canonical pocket path | UTF-8 path | u64 BE epoch | u32 BE byte length of key reference | UTF-8 reference (1..256 bytes at provision) | 32-byte object ID. Expected context comes from the trusted caller/vault, not from wire. Object ID is application-selected, not entropy.
- Quarantined/retired pocket or any inactive ancestor denies both open and seal. Sibling keys remain independent. Rotation removes old key; old ciphertext becomes inaccessible even after provisioning. No recovery, no migration, no reactivation.
- A valid ciphertext can be replayed. Identity, reliable time, durable counters, full provider registry, signed manifests, key custody, platform boundary and JoyVein369 capability integration are explicitly outside this candidate. A trusted process with a vault can access all its pockets.

## Requirement and evidence register

| ID | Implementation | Verification hook |
| --- | --- | --- |
| FS-01 | OS-generated independent keys; fail closed on entropy error | independent_sibling_keys_and_context_binding; entropy_failure_and_size_limits |
| FS-02 | AES-256-GCM provider | published_aes256_gcm_empty_message_vector; round_trip_and_object_binding |
| FS-03 | Version/suite, bounded framing, authenticated context | altered_wire_and_unknown_suite_fail_closed; round_trip_and_object_binding |
| FS-04 | Nonce uniqueness by exclusive ownership and bounded counter | nonce_counter_and_exhaustion |
| FS-05 | Active ancestor checks and sibling availability | quarantine_blocks_subtree_but_not_sibling |
| FS-06 | Epoch rotation invalidates previous key | rotation_drops_previous_key_without_reactivation |
| FS-07 | PQC, key custody, full agility, authoritative permissions | Deferred; do not claim Gate 02 passed |

Known-answer vector provenance: NIST GCM specification example, reproduced in BoringSSL https://boringssl.googlesource.com/boringssl/+/e8c862cf1421/crypto/cipher/test/aes_256_gcm_tests.txt .

## Deviations and risks

First Seal is split into symmetric research and PQC/provider review. FIPS 203 ML-KEM is a standardized KEM, not an AEAD; no homemade KEM combiner. RustCrypto ml-kem 0.2.3 documents lack of independent audit; provider selection requires review. AES-GCM-SIV considered, but 0.11.1 documentation notes lack of independent audit; choose AES-GCM with strict ephemeral nonce ownership instead. GCM itself is not misuse-resistant. No FIPS validation claim. Memory compromise or process snapshot/rollback invalidates the nonce and key assumptions; zeroize does not guarantee absence of compiler/library copies. No external authorization. The historical capability model's public fields, caller time, cloned usage budgets and non-cascading delegation remain untrusted.

## Reproduction and Wayne handoff

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

GitHub Actions results and head commit are implementation evidence; do not infer test success from this document. Independent review must check AAD encoding, key and nonce lifetime, failure boundaries, dependency resolution and test vectors; extend tests with fuzzing and rollback/fork scenarios before any production consideration. The candidate is reversible through the draft PR; main remains human-controlled. No mocks except injected entropy failure in unit test. No independent verification or release claim.
