# Security policy

**PhiCyphe R0.3 candidate is a research prototype, not a cryptographic protection product.**

Do not use it to protect credentials, personal data, production infrastructure or persistent secrets. The seal module encrypts synthetic data with ephemeral AES-256-GCM keys. Do not persist its ciphertext expecting recovery. The policy checks are in-memory and rely on caller-supplied identity and time; they are not a complete security boundary.

## Threat model

In scope for R0.1 tests: malformed pocket paths, accidental cross-domain authority, unauthorized delegation, expired/revoked/epoch-mismatched capabilities, invalid lifecycle transitions, quorum boundary errors, and simple modification or reordering of hash-chain entries.

R0.2 additionally tests authenticated object and pocket binding, malformed or tampered envelopes, nonce exhaustion, entropy failure, subtree quarantine and stale-key denial. This assumes a single trusted process with no memory snapshot/fork/rollback, and unique independently generated keys. GCM is not nonce-misuse resistant if these assumptions fail. The vault is not a JoyVein369 authority: any caller holding it can provision, rotate or read. Key zeroization is best effort, not proof of memory erasure. Replayed valid ciphertext is currently accepted.

R0.3 adds an isolated ML-KEM-768 provider. Raw KEM output is unconfirmed: well-sized invalid ciphertext can return a different secret rather than an error, and public key substitution is not prevented. The public framing is not authenticated; never treat successful decapsulation as identity, permission or plaintext integrity. No direct KEM-to-AES composition, no FIPS validation or end-to-end quantum-security claim.

Not yet addressed: malicious runtimes, hostile hosts, side channels, endpoint compromise, stolen keys, forged identities, clock rollback, parallel capability-use races, crash recovery, persistent rollback, compromised dependencies, algorithm substitution, compromised logging authority, malicious build infrastructure, denial-of-service, cryptographic protocol security, quantum adversaries or durable tamper resistance.

## Disclosure

Open a private vulnerability report using GitHub's security advisory workflow if available. Do not post real secrets or exploit credentials in public issues. Until a private reporting channel is configured, avoid disclosing sensitive exploit detail publicly.

## Release gate

Before production use, require independently reviewed crypto libraries, threat and trust boundary audit, secure persistent key custody, authoritative identity and time, concurrency-safe authorization, reproducible build evidence, formal protocol analysis, fuzzing and external security review.
