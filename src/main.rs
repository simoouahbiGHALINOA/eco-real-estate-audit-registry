use eco_real_estate_audit_registry::{AuditEvent, AuditRegistry, ListingStatus};

fn main() {
    let result = (|| {
        let mut registry = AuditRegistry::new(100)?;
        registry.append(
            "property-1001",
            "registry-demo",
            1_767_000_000,
            AuditEvent::PropertyRegistered {
                parcel_id: "parcel-1001".into(),
                address: "100 Example Avenue".into(),
            },
        )?;
        registry.append(
            "property-1001",
            "registry-demo",
            1_767_000_001,
            AuditEvent::ListingStatusChanged {
                status: ListingStatus::Active,
            },
        )?;
        registry.verify()?;
        println!(
            "Verified {} real-estate audit records; latest digest: {}",
            registry.records().len(),
            registry
                .records()
                .last()
                .expect("demo adds two records")
                .hash_hex()
        );
        Ok::<(), eco_real_estate_audit_registry::AuditError>(())
    })();

    if let Err(error) = result {
        eprintln!("audit registry demo failed: {error}");
        std::process::exit(1);
    }
}
