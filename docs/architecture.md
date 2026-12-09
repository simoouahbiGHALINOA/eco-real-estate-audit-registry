# Architecture

The crate is a small in-memory domain core; it has no database, network service,
or implicit clock. Callers provide event timestamps and choose a positive
maximum record count up to the hard limit of 100,000 records when constructing
an `AuditRegistry`.

## Model and lifecycle

- `AuditEvent` represents property registration, ownership transfer, inspection,
  valuation, and listing status changes with typed variants.
- A property must have exactly one registration event before other events for
  that property can be appended.
- `AuditRegistry::append` validates bounded text fields (256 UTF-8 bytes),
  control characters, uppercase three-letter currency codes, global
  non-decreasing timestamps, and registry capacity before changing state.
- `AuditRecord` carries a contiguous sequence, event data, previous digest, and
  SHA-256 digest. `records()` provides read-only access.
- `verify()` reconstructs registration state and checks record sequence,
  timestamp order, fields, event prerequisites, previous links, and digests.

## Canonical digest format

The hash input starts with the version tag
`eco-real-estate-audit-registry:v1`, then the big-endian sequence number, the
32-byte previous digest (all zeroes for the first record), length-prefixed
property and actor identifiers, the big-endian Unix-seconds timestamp, and a
tagged event payload. Integer values are big-endian. Strings are prefixed with
their byte length as an unsigned 64-bit big-endian integer. Event tags and enum
values have fixed numeric encodings in `src/lib.rs`; changing the encoding
requires a new version tag.

## Operational limits

The chain is tamper-evident, not tamper-proof: a party able to rewrite all
records can recompute hashes. There are no signatures, persistent storage,
concurrency guarantees, identity provider, or trusted timestamp service.
Persisted deployments should protect the chain head independently and use
authenticated backups or signatures appropriate to their threat model. Capacity
and field limits bound in-memory growth, but this library does not choose an
application-wide capacity or retention policy.
