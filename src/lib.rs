use std::collections::BTreeSet;
use std::fmt;

use sha2::{Digest, Sha256};

pub const MAX_FIELD_BYTES: usize = 256;
pub const MAX_RECORDS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    PropertyRegistered {
        parcel_id: String,
        address: String,
    },
    OwnershipTransferred {
        from_owner_id: String,
        to_owner_id: String,
    },
    InspectionCompleted {
        inspection_id: String,
        outcome: InspectionOutcome,
    },
    ValuationRecorded {
        amount_cents: u64,
        currency: String,
    },
    ListingStatusChanged {
        status: ListingStatus,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionOutcome {
    Passed,
    Failed,
    FollowUpRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingStatus {
    Draft,
    Active,
    UnderContract,
    Sold,
    Withdrawn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub property_id: String,
    pub actor_id: String,
    pub occurred_at: u64,
    pub event: AuditEvent,
    pub previous_hash: [u8; 32],
    pub hash: [u8; 32],
}

impl AuditRecord {
    pub fn hash_hex(&self) -> String {
        let mut output = String::with_capacity(self.hash.len() * 2);
        for byte in self.hash {
            use fmt::Write as _;
            write!(output, "{byte:02x}").expect("writing to a String cannot fail");
        }
        output
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidCapacity,
    CapacityExceedsLimit,
    RegistryFull,
    InvalidField(&'static str),
    InvalidCurrency,
    PropertyAlreadyRegistered,
    UnknownProperty,
    TimestampRegression,
    SequenceOverflow,
    IntegrityViolation { sequence: u64 },
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => formatter.write_str("registry capacity must be positive"),
            Self::CapacityExceedsLimit => {
                write!(
                    formatter,
                    "registry capacity cannot exceed {MAX_RECORDS} records"
                )
            }
            Self::RegistryFull => formatter.write_str("registry has reached its record capacity"),
            Self::InvalidField(field) => write!(
                formatter,
                "{field} must be non-empty, trimmed, and at most {MAX_FIELD_BYTES} bytes"
            ),
            Self::InvalidCurrency => {
                formatter.write_str("currency must be a three-letter uppercase code")
            }
            Self::PropertyAlreadyRegistered => {
                formatter.write_str("property is already registered")
            }
            Self::UnknownProperty => {
                formatter.write_str("property must be registered before recording events")
            }
            Self::TimestampRegression => {
                formatter.write_str("event timestamp cannot precede the previous record")
            }
            Self::SequenceOverflow => formatter.write_str("audit sequence number overflow"),
            Self::IntegrityViolation { sequence } => {
                write!(
                    formatter,
                    "audit chain integrity violation at sequence {sequence}"
                )
            }
        }
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone)]
pub struct AuditRegistry {
    capacity: usize,
    records: Vec<AuditRecord>,
    registered_properties: BTreeSet<String>,
}

impl AuditRegistry {
    pub fn new(capacity: usize) -> Result<Self, AuditError> {
        if capacity == 0 {
            return Err(AuditError::InvalidCapacity);
        }
        if capacity > MAX_RECORDS {
            return Err(AuditError::CapacityExceedsLimit);
        }
        Ok(Self {
            capacity,
            records: Vec::with_capacity(capacity.min(1024)),
            registered_properties: BTreeSet::new(),
        })
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn append(
        &mut self,
        property_id: impl AsRef<str>,
        actor_id: impl AsRef<str>,
        occurred_at: u64,
        event: AuditEvent,
    ) -> Result<&AuditRecord, AuditError> {
        if self.records.len() >= self.capacity {
            return Err(AuditError::RegistryFull);
        }

        let property_id = property_id.as_ref();
        let actor_id = actor_id.as_ref();
        validate_text("property_id", property_id)?;
        validate_text("actor_id", actor_id)?;
        validate_event(&event)?;

        let is_registration = matches!(event, AuditEvent::PropertyRegistered { .. });
        if is_registration {
            if self.registered_properties.contains(property_id) {
                return Err(AuditError::PropertyAlreadyRegistered);
            }
        } else if !self.registered_properties.contains(property_id) {
            return Err(AuditError::UnknownProperty);
        }

        if self
            .records
            .last()
            .is_some_and(|previous| occurred_at < previous.occurred_at)
        {
            return Err(AuditError::TimestampRegression);
        }

        let sequence = match self.records.last() {
            Some(previous) => previous
                .sequence
                .checked_add(1)
                .ok_or(AuditError::SequenceOverflow)?,
            None => 1,
        };
        let property_id = property_id.to_owned();
        let actor_id = actor_id.to_owned();
        let previous_hash = self.records.last().map_or([0; 32], |record| record.hash);
        let hash = calculate_hash(
            sequence,
            &property_id,
            &actor_id,
            occurred_at,
            &event,
            &previous_hash,
        );
        self.records.push(AuditRecord {
            sequence,
            property_id: property_id.clone(),
            actor_id,
            occurred_at,
            event,
            previous_hash,
            hash,
        });
        if is_registration {
            self.registered_properties.insert(property_id);
        }
        Ok(self.records.last().expect("record was just appended"))
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        if self.records.len() > self.capacity {
            return Err(AuditError::IntegrityViolation { sequence: 0 });
        }

        let mut registered_properties = BTreeSet::new();
        let mut expected_previous_hash = [0; 32];
        let mut previous_timestamp = None;

        for (index, record) in self.records.iter().enumerate() {
            let sequence = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .unwrap_or(u64::MAX);
            let is_valid = record.sequence == sequence
                && record.previous_hash == expected_previous_hash
                && previous_timestamp.is_none_or(|timestamp| record.occurred_at >= timestamp)
                && validate_text("property_id", &record.property_id).is_ok()
                && validate_text("actor_id", &record.actor_id).is_ok()
                && validate_event(&record.event).is_ok()
                && if matches!(record.event, AuditEvent::PropertyRegistered { .. }) {
                    !registered_properties.contains(&record.property_id)
                } else {
                    registered_properties.contains(&record.property_id)
                };
            if !is_valid
                || calculate_hash(
                    record.sequence,
                    &record.property_id,
                    &record.actor_id,
                    record.occurred_at,
                    &record.event,
                    &record.previous_hash,
                ) != record.hash
            {
                return Err(AuditError::IntegrityViolation {
                    sequence: record.sequence,
                });
            }

            if matches!(record.event, AuditEvent::PropertyRegistered { .. }) {
                registered_properties.insert(record.property_id.clone());
            }
            expected_previous_hash = record.hash;
            previous_timestamp = Some(record.occurred_at);
        }

        if registered_properties != self.registered_properties {
            return Err(AuditError::IntegrityViolation {
                sequence: self.records.last().map_or(0, |record| record.sequence),
            });
        }
        Ok(())
    }
}

fn validate_text(field: &'static str, value: &str) -> Result<(), AuditError> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_FIELD_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(AuditError::InvalidField(field));
    }
    Ok(())
}

fn validate_event(event: &AuditEvent) -> Result<(), AuditError> {
    match event {
        AuditEvent::PropertyRegistered { parcel_id, address } => {
            validate_text("parcel_id", parcel_id)?;
            validate_text("address", address)
        }
        AuditEvent::OwnershipTransferred {
            from_owner_id,
            to_owner_id,
        } => {
            validate_text("from_owner_id", from_owner_id)?;
            validate_text("to_owner_id", to_owner_id)
        }
        AuditEvent::InspectionCompleted { inspection_id, .. } => {
            validate_text("inspection_id", inspection_id)
        }
        AuditEvent::ValuationRecorded { currency, .. } => {
            if currency.len() != 3 || !currency.bytes().all(|byte| byte.is_ascii_uppercase()) {
                return Err(AuditError::InvalidCurrency);
            }
            Ok(())
        }
        AuditEvent::ListingStatusChanged { .. } => Ok(()),
    }
}

fn update_text(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn calculate_hash(
    sequence: u64,
    property_id: &str,
    actor_id: &str,
    occurred_at: u64,
    event: &AuditEvent,
    previous_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-real-estate-audit-registry:v1\0");
    hasher.update(sequence.to_be_bytes());
    hasher.update(previous_hash);
    update_text(&mut hasher, property_id);
    update_text(&mut hasher, actor_id);
    hasher.update(occurred_at.to_be_bytes());
    match event {
        AuditEvent::PropertyRegistered { parcel_id, address } => {
            hasher.update([0]);
            update_text(&mut hasher, parcel_id);
            update_text(&mut hasher, address);
        }
        AuditEvent::OwnershipTransferred {
            from_owner_id,
            to_owner_id,
        } => {
            hasher.update([1]);
            update_text(&mut hasher, from_owner_id);
            update_text(&mut hasher, to_owner_id);
        }
        AuditEvent::InspectionCompleted {
            inspection_id,
            outcome,
        } => {
            hasher.update([2]);
            update_text(&mut hasher, inspection_id);
            hasher.update([match outcome {
                InspectionOutcome::Passed => 0,
                InspectionOutcome::Failed => 1,
                InspectionOutcome::FollowUpRequired => 2,
            }]);
        }
        AuditEvent::ValuationRecorded {
            amount_cents,
            currency,
        } => {
            hasher.update([3]);
            hasher.update(amount_cents.to_be_bytes());
            update_text(&mut hasher, currency);
        }
        AuditEvent::ListingStatusChanged { status } => {
            hasher.update([4]);
            hasher.update([match status {
                ListingStatus::Draft => 0,
                ListingStatus::Active => 1,
                ListingStatus::UnderContract => 2,
                ListingStatus::Sold => 3,
                ListingStatus::Withdrawn => 4,
            }]);
        }
    }
    hasher.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub priority: u32,
    pub active: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Selection {
    pub selected: Vec<String>,
    pub deferred: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    EmptyId,
    InvalidLimit,
    DuplicateId,
}

pub fn select(items: &[Item], limit: usize) -> Result<Selection, SelectionError> {
    if limit == 0 {
        return Err(SelectionError::InvalidLimit);
    }

    let mut seen = BTreeSet::new();
    let mut eligible = Vec::new();
    for item in items {
        if item.id.trim().is_empty() {
            return Err(SelectionError::EmptyId);
        }
        if !seen.insert(item.id.as_str()) {
            return Err(SelectionError::DuplicateId);
        }
        if item.active {
            eligible.push(item);
        }
    }
    eligible.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.id.cmp(&right.id))
    });
    let deferred = eligible.len().saturating_sub(limit);
    let selected = eligible
        .into_iter()
        .take(limit)
        .map(|item| item.id.clone())
        .collect();
    Ok(Selection { selected, deferred })
}

#[cfg(test)]
mod tests {
    use super::{
        AuditError, AuditEvent, AuditRegistry, InspectionOutcome, Item, ListingStatus,
        MAX_FIELD_BYTES, MAX_RECORDS, Selection, SelectionError, select,
    };

    fn registration() -> AuditEvent {
        AuditEvent::PropertyRegistered {
            parcel_id: "parcel-0081".into(),
            address: "42 Example Street".into(),
        }
    }

    #[test]
    fn records_domain_events_as_a_verifiable_hash_chain() {
        let mut registry = AuditRegistry::new(4).expect("positive capacity");
        registry
            .append("property-81", "agent-4", 100, registration())
            .expect("register property");
        registry
            .append(
                "property-81",
                "inspector-9",
                100,
                AuditEvent::InspectionCompleted {
                    inspection_id: "inspection-31".into(),
                    outcome: InspectionOutcome::FollowUpRequired,
                },
            )
            .expect("record inspection");
        registry
            .append(
                "property-81",
                "owner-2",
                101,
                AuditEvent::ListingStatusChanged {
                    status: ListingStatus::Active,
                },
            )
            .expect("record listing status");

        registry.verify().expect("valid chain");
        assert_eq!(registry.records()[1].sequence, 2);
        assert_eq!(
            registry.records()[1].previous_hash,
            registry.records()[0].hash
        );
        assert_eq!(
            registry.records()[2].previous_hash,
            registry.records()[1].hash
        );
        assert_eq!(registry.records()[0].hash_hex().len(), 64);
    }

    #[test]
    fn enforces_registration_before_events_and_capacity() {
        let mut registry = AuditRegistry::new(1).expect("positive capacity");
        assert_eq!(
            registry.append(
                "property-81",
                "owner-2",
                100,
                AuditEvent::ValuationRecorded {
                    amount_cents: 25_000_000,
                    currency: "USD".into(),
                }
            ),
            Err(AuditError::UnknownProperty)
        );
        registry
            .append("property-81", "agent-4", 100, registration())
            .expect("register property");
        assert_eq!(
            registry.append(
                "property-81",
                "owner-2",
                101,
                AuditEvent::ListingStatusChanged {
                    status: ListingStatus::Active
                }
            ),
            Err(AuditError::RegistryFull)
        );
        assert_eq!(
            registry.append("property-81", "agent-4", 101, registration()),
            Err(AuditError::RegistryFull)
        );
    }

    #[test]
    fn rejects_invalid_fields_currency_and_out_of_order_time() {
        assert_eq!(
            AuditRegistry::new(0).err(),
            Some(AuditError::InvalidCapacity)
        );
        assert_eq!(
            AuditRegistry::new(MAX_RECORDS + 1).err(),
            Some(AuditError::CapacityExceedsLimit)
        );
        let mut registry = AuditRegistry::new(5).expect("positive capacity");
        assert_eq!(
            registry.append("  ", "agent-4", 100, registration()),
            Err(AuditError::InvalidField("property_id"))
        );
        assert_eq!(
            registry.append(
                "property-81",
                "agent-4",
                100,
                AuditEvent::PropertyRegistered {
                    parcel_id: "parcel".into(),
                    address: "x".repeat(MAX_FIELD_BYTES + 1),
                }
            ),
            Err(AuditError::InvalidField("address"))
        );
        registry
            .append("property-81", "agent-4", 100, registration())
            .expect("register property");
        assert_eq!(
            registry.append(
                "property-81",
                "owner-2",
                99,
                AuditEvent::ValuationRecorded {
                    amount_cents: 25_000_000,
                    currency: "usd".into(),
                }
            ),
            Err(AuditError::InvalidCurrency)
        );
        assert_eq!(
            registry.append(
                "property-81",
                "owner-2",
                99,
                AuditEvent::ValuationRecorded {
                    amount_cents: 25_000_000,
                    currency: "USD".into(),
                }
            ),
            Err(AuditError::TimestampRegression)
        );
    }

    #[test]
    fn detects_changed_record_content_and_hash_links() {
        let mut registry = AuditRegistry::new(3).expect("positive capacity");
        registry
            .append("property-81", "agent-4", 100, registration())
            .expect("register property");
        registry
            .append(
                "property-81",
                "owner-2",
                101,
                AuditEvent::ValuationRecorded {
                    amount_cents: 25_000_000,
                    currency: "USD".into(),
                },
            )
            .expect("record valuation");

        registry.records[0].event = AuditEvent::PropertyRegistered {
            parcel_id: "parcel-0081".into(),
            address: "tampered address".into(),
        };
        assert_eq!(
            registry.verify(),
            Err(AuditError::IntegrityViolation { sequence: 1 })
        );
    }

    #[test]
    fn keeps_priority_selection_compatibility() {
        let result = select(
            &[
                Item {
                    id: "beta".into(),
                    priority: 2,
                    active: true,
                },
                Item {
                    id: "alpha".into(),
                    priority: 5,
                    active: true,
                },
                Item {
                    id: "inactive".into(),
                    priority: 9,
                    active: false,
                },
            ],
            1,
        )
        .expect("valid selection");
        assert_eq!(
            result,
            Selection {
                selected: vec!["alpha".into()],
                deferred: 1
            }
        );
        assert_eq!(select(&[], 0), Err(SelectionError::InvalidLimit));
    }

    #[test]
    fn rejects_duplicate_property_registration_without_mutating_the_chain() {
        let mut registry = AuditRegistry::new(3).expect("positive capacity");
        registry
            .append("property-81", "agent-4", 100, registration())
            .expect("register property");
        assert_eq!(
            registry.append("property-81", "agent-4", 101, registration()),
            Err(AuditError::PropertyAlreadyRegistered)
        );
        assert_eq!(registry.records().len(), 1);
        registry
            .verify()
            .expect("failed append leaves state intact");
    }
}
