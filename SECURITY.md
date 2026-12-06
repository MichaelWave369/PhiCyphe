# Security policy

**PhiCyphe R0.1 is a research prototype, not a cryptographic protection product.**

Do not use it to protect credentials, personal data, production infrastructure or persistent secrets. The initial crate does not encrypt data. The policy checks are in-memory and rely on caller-supplied identity and time; they are not a complete security boundary.

## Threat model

In scope for R0.1 tests: malformed pocket paths, accidental cross-domain authority, unauthorized delegation, expired/revoked/epoch-mismatched capabilities, invalid lifecycle transitions, quorum boundary errors, and simple modification or reordering of hash-chain entries.

Not yet addressed: malicious runtimes, hostile hosts, side channels, endpoint compromise, stolen keys, forged identities, clock rollback, parallel capability-use races, crash recovery, persistent rollback, compromised dependencies, algorithm substitution, compromised logging authority, malicious build infrastructure, denial-of-service, cryptographic protocol security, quantum adversaries or durable tamper resistance.

## Disclosure

Open a private vulnerability report using GitHub's security advisory workflow if available. Do not post real secrets or exploit credentials in public issues. Until a private reporting channel is configured, avoid disclosing sensitive exploit detail publicly.

## Release gate

Before production use, require independently reviewed crypto libraries, threat and trust boundary audit, secure persistent key custody, authoritative identity and time, concurrency-safe authorization, reproducible build evidence, formal protocol analysis, fuzzing and external security review.
