# eco-real-estate-audit-registry

A bounded, append-only Rust registry for recording auditable real-estate events.
Records are chained with SHA-256 digests so edits, reordering, and broken links
can be detected during verification.

## What it records

The typed event model covers property registration, ownership transfers,
inspection outcomes, valuations in integer minor currency units, and listing
status changes. Properties must be registered before subsequent events are
accepted. The registry validates identifiers and event fields, caps both record
count and individual text-field size, and rejects timestamps that move backward.

## Quick start

```rust
use eco_real_estate_audit_registry::{AuditEvent, AuditRegistry, ListingStatus};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut registry = AuditRegistry::new(1_000)?;
    registry.append(
        "property-42",
        "agent-7",
        1_767_000_000,
        AuditEvent::PropertyRegistered {
            parcel_id: "parcel-42".into(),
            address: "42 Example Street".into(),
        },
    )?;
    registry.append(
        "property-42",
        "agent-7",
        1_767_000_001,
        AuditEvent::ListingStatusChanged {
            status: ListingStatus::Active,
        },
    )?;
    registry.verify()?;
    Ok(())
}
```

Run the working example with `cargo run`.

## Validation

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Integrity and scope

Each SHA-256 digest covers a versioned domain separator, sequence, prior digest,
timestamp, property and actor identifiers, and a canonical tagged encoding of
the event. This detects accidental or unauthorized mutation when a chain is
verified; it does not authenticate who created an event, protect a compromised
process, or replace durable storage, backups, access controls, or a digital
signature. Timestamps are caller-supplied Unix seconds, not independently
attested time.

See [the architecture notes](docs/architecture.md) for invariants and limits.
