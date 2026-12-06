# Operation Quantum Bridge (R0.3 candidate)

## Frozen authority and scope

Baseline: merged First Seal `fe80b8b122355ba1ad73fa6ec8904494f231ae79`. The human requested continuation after GMED. Controlling architecture: ARCHITECTURE.md, docs/ROADMAP.md and docs/FIRST-SEAL.md. Gate 02 gains a standalone KEM provider; the symmetric crate is untouched. No protocol composition, release, or gate-completion authorization.

## Provider review

- FIPS 203 defines ML-KEM. ML-KEM-768 uses a 1184-byte encapsulation key, 1088-byte ciphertext, and 32-byte shared secret. See https://csrc.nist.gov/pubs/fips/203/final (including errata notice).
- Selected aws-lc-rs 1.18.1, exact Rust dependency, default non-FIPS backend. Source reviewed at https://github.com/aws/aws-lc-rs/blob/v1.18.1/aws-lc-rs/src/kem.rs . The provider delegates to native AWS-LC; upstream documents verification work for its ML-KEM implementation: https://aws.amazon.com/blogs/security/make-post-quantum-cryptography-updates-routine-with-aws-lc/ . This is not evidence of formal verification or certification of PhiCyphe or this exact compilation.
- Version 1.18.1 contains the fix referenced by https://github.com/aws/aws-lc-rs/security/advisories/GHSA-xv35-xp83-5wrf . This is not an exhaustive vulnerability audit; dependency resolution and transitive pinning remain separate work.
- RustCrypto ml-kem 0.2.3 was not selected because its documentation explicitly disclaims independent audit. No handwritten KEM, no hybrid combiner, no fallback.
- The extra native C build dependency is isolated in `phicyphe-kem`; `phicyphe-core` is unchanged and can still be built with `cargo test -p phicyphe-core`. Provider declares Rust 1.71 compatibility; whole workspace MSRV and native Windows/macOS builds are not established by Linux stable CI.

## Contract PC-KEM-1

Offer = ASCII PHIK | version 01 | suite 01 (ML-KEM-768) | kind 01 | 1184 raw public key bytes. Response = ASCII PHIK | version 01 | suite 01 | kind 02 | 1088 raw ciphertext bytes. Strict exact lengths and headers, no negotiation, fallback or interpretation of trailing bytes. This framing is not cryptographically authenticated or a transport protocol.

Recipient::generate creates an ephemeral provider-owned keypair. No public raw private-key input/export, Clone or Debug. Recipient::decapsulate consumes the handle for one attempt, regardless of outcome; this is not network replay defense. UnconfirmedSecret wraps the provider-owned 32-byte secret; upstream SharedSecret drop zeroizes owned bytes, not all memory copies. No Debug/Clone, no direct integration with the AES vault. Explicit byte access is reserved for a future reviewed protocol, not direct application encryption.

ML-KEM is unauthenticated. A substituted public key permits a man-in-the-middle; a well-sized modified ciphertext or ciphertext sent to a wrong key may return an unrelated secret via implicit rejection, not an error. No identity authentication, key confirmation, transcript/context binding, trust in wire headers, domain authorization, forward-secrecy claim, durable key storage, hybrid composition, secret sharing or transport. A successful result is **unconfirmed**, never authorization or evidence of peer identity.

## Requirements and test register

| ID | Requirement | Verification hook |
| --- | --- | --- |
| QB-01 | Real provider-generated keypair and exchange | independent_parties_exchange_real_mlkem_secrets |
| QB-02 | Independent keypairs and encapsulation | independent_recipients_do_not_share_keys; fresh_encapsulation_has_independent_secret |
| QB-03 | Exact frame and suite; no fallback | malformed_offers_fail_without_fallback; malformed_responses_fail_without_fallback |
| QB-04 | Noncanonical public key failure | noncanonical_public_key_is_rejected |
| QB-05 | FIPS 203 successful decapsulation sample | nist_acvp_valid_decapsulation_tc86 |
| QB-06 | FIPS 203 implicit rejection sample | nist_acvp_implicit_rejection_tc87; modified_ciphertext_is_implicitly_rejected |
| QB-07 | No runtime private import/export or raw KEM-to-AEAD composition | API review; protocol composition deferred |

## Vector provenance

NIST ACVP Server public sample, vsId 42, ML-KEM / encapDecap / FIPS203, test group 5, cases 86 (valid decapsulation) and 87 (modified ciphertext; compare deterministic implicit rejection value). Source: https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json ; source Git blob SHA `95d3aef93c4e183152e93992610190d00e05efdf`; source lines 821–840. Checked-in files contain the exact public sample dk, c and k hex fields (three lines each), not real private keys. Import occurs exclusively in tests. Cases are samples, not a complete ACVP validation.

## Reproduction and handoff

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

The draft PR head and GitHub Actions results constitute implementation evidence. Independent review should reproduce the NIST fixtures, review the provider and public key checks, exercise malformed frames and implicit rejection, verify transitive lock and platforms, assess authenticated protocol alternatives and preserve all failures. Gate 02 is still open for authenticated protocol composition, persistent custody, nonce rollback assurances and independent review. No production data or release.
