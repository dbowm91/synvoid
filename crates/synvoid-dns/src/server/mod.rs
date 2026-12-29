use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use super::cache::{CacheKey, DnsCache, InvalidationReason};
use super::dnssec::DnsSecKeyManager;
use super::dnssec::{compute_dnskey, Algorithm};
use super::doh::DohServer;
use super::doq::DoqServer;
use super::dot::DotServer;
use super::edns::EdnsOptions;
use super::query_validator::DnsQueryValidator;
use super::store::ZoneStore;
use super::wire;
use crate::geo::CountryLookup;
use crate::secure_transport::{AcmeTxtChallenges, SecureTransportConfig};
use crate::time::unix_timestamp_secs;

pub use hickory_proto::rr::RecordType;

pub use self::rate_limit::DnsRateLimiter;

mod admission;
mod dnssec_impl;
mod lookup;
mod query;
mod rate_limit;
mod response;
mod response_encoder;
mod sharded_store;
mod startup;
mod zone;

pub use admission::{admit, Admission, Admitted, TransportKind};
pub use lookup::LookupOutcome;
pub use sharded_store::ShardedZoneStore;

// The one RDATA encoder, shared by the wire path (`encode_rr`) and the DNSSEC
// signer. Crate-visible so `dnssec_validation::canonical_rdata` cannot grow a
// second, divergent implementation.
pub(crate) use self::response_encoder::rdata_wire;

// Key selection for a signed zone: `DNSKEY`/`CDS`/`CDNSKEY` with the KSK,
// everything else with the ZSK. Re-exported so no query-path module has to
// grow its own rule.
pub(crate) use self::dnssec_impl::ZoneSigningKeys;

pub trait RecordTypeExt {
    fn to_u16(&self) -> u16;
    fn is_signed(&self) -> bool;
    const UNKNOWN: Self;
}

impl RecordTypeExt for RecordType {
    fn to_u16(&self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::NS => 2,
            RecordType::CNAME => 5,
            RecordType::SOA => 6,
            RecordType::PTR => 12,
            RecordType::MX => 15,
            RecordType::TXT => 16,
            RecordType::AAAA => 28,
            RecordType::DNSKEY => 48,
            RecordType::RRSIG => 46,
            RecordType::NSEC => 47,
            RecordType::NSEC3 => 50,
            RecordType::NSEC3PARAM => 51,
            RecordType::DS => 43,
            RecordType::CDS => 59,
            RecordType::CDNSKEY => 60,
            RecordType::SRV => 33,
            RecordType::OPT => 41,
            RecordType::ANY => 255,
            _ => 0,
        }
    }

    fn is_signed(&self) -> bool {
        !matches!(
            self,
            RecordType::NULL
                | RecordType::DNSKEY
                | RecordType::DS
                | RecordType::RRSIG
                | RecordType::NSEC
                | RecordType::NSEC3
                | RecordType::NSEC3PARAM
                | RecordType::CDS
                | RecordType::CDNSKEY
        )
    }

    const UNKNOWN: Self = RecordType::NULL;
}

impl DnsServer {
    fn generate_random_salt() -> Result<Vec<u8>, super::crypto_rng::CryptoRngError> {
        super::crypto_rng::random_bytes(16)
    }
}

/// The SERIAL field of an SOA RDATA value (`mname rname serial ...`).
fn soa_serial_of(soa_value: &str) -> Option<u32> {
    soa_value.split_whitespace().nth(2)?.parse::<u32>().ok()
}

#[derive(Clone, Debug)]
pub struct DnsZoneRecord {
    pub name: String,
    pub record_type: RecordType,
    pub value: String,
    pub ttl: u32,
    pub priority: Option<u32>,
}

/// The zone record map: `(origin-relative owner, type) -> RRset`.
///
/// Owners are always stored in the origin-relative spelling the query path
/// looks up (`"@"`, `"www"`, `"a.b"`); [`Zone::commit_records`] is the only
/// function that installs one, and it normalizes every key first.
pub type RecordMap = HashMap<(String, RecordType), Vec<DnsZoneRecord>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneValidationError {
    EmptyOrigin {
        raw: String,
    },
    IllegalOriginCharacters {
        origin: String,
    },
    NoSoaRecord,
    MultipleSoaRecords {
        count: usize,
    },
    OwnerLabelTooLong {
        name: String,
        len: usize,
    },
    EmptyInteriorLabel {
        name: String,
    },
    NameOutsideZone {
        name: String,
        zone: String,
    },
    UnsupportedNullRecord {
        name: String,
    },
    InvalidTtl {
        name: String,
        ttl: u32,
    },
    MxPriorityOutOfRange {
        name: String,
        priority: u32,
    },
    SrvPriorityOutOfRange {
        name: String,
        priority: u32,
    },
    InvalidSoaField {
        name: String,
        field: String,
        value: String,
    },
    SoaTooFewFields {
        name: String,
        count: usize,
    },
    InvalidARecordAddress {
        name: String,
        value: String,
    },
    InvalidAaaaRecordAddress {
        name: String,
        value: String,
    },
    CnameCoexistsWithOtherData {
        name: String,
        conflicting: RecordType,
    },
    InvalidTargetName {
        name: String,
        record_type: RecordType,
        target: String,
    },
}

impl fmt::Display for ZoneValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyOrigin { raw } => write!(
                f,
                "Zone activation rejected: empty origin after normalization (raw: '{}')",
                raw
            ),
            Self::IllegalOriginCharacters { origin } => write!(
                f,
                "Zone activation rejected: origin '{}' contains illegal characters",
                origin
            ),
            Self::NoSoaRecord => write!(
                f,
                "Zone: no SOA record found (RFC 1035 §3.3.13 requires exactly one)"
            ),
            Self::MultipleSoaRecords { count } => write!(
                f,
                "Zone: found {} SOA records at apex (RFC 1035 §3.3.13 requires exactly one)",
                count
            ),
            Self::OwnerLabelTooLong { name, len } => write!(
                f,
                "Zone activation rejected: owner name '{}' has label exceeding 63 bytes (got {})",
                name, len
            ),
            Self::EmptyInteriorLabel { name } => write!(
                f,
                "Zone activation rejected: owner name '{}' contains empty interior label",
                name
            ),
            Self::NameOutsideZone { name, zone } => write!(
                f,
                "Zone activation rejected: record name '{}' is not within zone '{}'",
                name, zone
            ),
            Self::UnsupportedNullRecord { name } => write!(
                f,
                "Zone activation rejected: unsupported NULL record at '{}'",
                name
            ),
            Self::InvalidTtl { name, ttl } => write!(
                f,
                "Zone activation rejected: TTL {} for record '{}' is out of bounds (must be 1..=2147483647)",
                ttl, name
            ),
            Self::MxPriorityOutOfRange { name, priority } => write!(
                f,
                "Zone activation rejected: MX priority {} for record '{}' exceeds u16::MAX",
                priority, name
            ),
            Self::SrvPriorityOutOfRange { name, priority } => write!(
                f,
                "Zone activation rejected: SRV priority {} for record '{}' exceeds u16::MAX",
                priority, name
            ),
            Self::InvalidSoaField {
                name,
                field,
                value,
            } => write!(
                f,
                "Zone activation rejected: SOA {} '{}' is not a valid u32 for record '{}'",
                field, value, name
            ),
            Self::SoaTooFewFields { name, count } => write!(
                f,
                "Zone activation rejected: SOA record '{}' requires 7 fields, got {}",
                name, count
            ),
            Self::InvalidARecordAddress { name, value } => write!(
                f,
                "Zone activation rejected: A record '{}' has invalid IPv4 address '{}'",
                name, value
            ),
            Self::InvalidAaaaRecordAddress { name, value } => write!(
                f,
                "Zone activation rejected: AAAA record '{}' has invalid IPv6 address '{}'",
                name, value
            ),
            Self::CnameCoexistsWithOtherData { name, conflicting } => write!(
                f,
                "Zone activation rejected: CNAME at '{}' coexists with {:?}",
                name, conflicting
            ),
            Self::InvalidTargetName {
                name,
                record_type,
                target,
            } => write!(
                f,
                "Zone activation rejected: {:?} record '{}' has invalid target name '{}'",
                record_type, name, target
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AuthoritativeLookupOutcome {
    Positive {
        origin: String,
        qname: String,
        qtype: u16,
        records: Vec<DnsZoneRecord>,
    },
    Cname {
        origin: String,
        qname: String,
        cname_records: Vec<DnsZoneRecord>,
    },
    NoData {
        origin: String,
        qname: String,
        qtype: u16,
        soa: Option<DnsZoneRecord>,
    },
    NxDomain {
        origin: String,
        qname: String,
        qtype: u16,
        soa: Option<DnsZoneRecord>,
    },
    /// A name below a zone cut: NS in authority, glue in additional.
    Referral {
        origin: String,
        delegation: String,
        ns: Vec<DnsZoneRecord>,
        glue: Vec<DnsZoneRecord>,
    },
    /// A DNAME at an ancestor of the qname synthesized a CNAME.
    Dname {
        origin: String,
        qname: String,
        dname: Vec<DnsZoneRecord>,
        cname: DnsZoneRecord,
    },
    NoAuthoritativeZone {
        qname: String,
        qtype: u16,
    },
}

impl Zone {
    /// True when an RRset owner exists at `lookup_name` (relative or in-zone
    /// absolute). Empty non-terminals are *not* owners; they exist for
    /// closest-encloser purposes only.
    pub fn owner_exists(&self, lookup_name: &str) -> bool {
        self.denial.is_owner(lookup_name)
    }

    pub fn type_exists_at_owner(&self, lookup_name: &str, qtype: RecordType) -> bool {
        self.rrset(lookup_name, qtype).is_some()
    }

    pub fn get_soa(&self) -> Option<DnsZoneRecord> {
        self.records
            .get(&("@".to_string(), RecordType::SOA))
            .and_then(|records| records.first().cloned())
    }

    /// Compatibility projection of [`Zone::lookup`] onto the original
    /// four-outcome API.
    ///
    /// The query path uses [`Zone::lookup`] directly; this wrapper exists so
    /// callers that only need "answer / CNAME / NODATA / NXDOMAIN" do not have
    /// to match the full state machine. It must never grow a second lookup:
    /// every outcome is derived from [`Zone::lookup`].
    pub fn lookup_authoritative(
        &self,
        lookup_name: &str,
        qtype: u16,
    ) -> AuthoritativeLookupOutcome {
        let origin = self.origin.clone();
        let record_type = RecordType::from(qtype);

        match self.lookup(lookup_name, record_type) {
            LookupOutcome::Answer { records, .. }
            | LookupOutcome::WildcardAnswer { records, .. } => {
                AuthoritativeLookupOutcome::Positive {
                    origin,
                    qname: lookup_name.to_string(),
                    qtype,
                    records,
                }
            }
            LookupOutcome::Cname { records } => AuthoritativeLookupOutcome::Cname {
                origin,
                qname: lookup_name.to_string(),
                // The compatibility shape is "the CNAME RRset"; the chain's
                // in-zone target records are a query-path detail.
                cname_records: records
                    .into_iter()
                    .filter(|record| record.record_type == RecordType::CNAME)
                    .collect(),
            },
            LookupOutcome::Dname { answer } => {
                let mut dname = Vec::new();
                let mut cname = None;
                for record in answer {
                    if record.record_type == RecordType::DNAME {
                        dname.push(record);
                    } else if record.record_type == RecordType::CNAME {
                        cname = Some(record);
                    }
                }
                match cname {
                    Some(cname) => AuthoritativeLookupOutcome::Dname {
                        origin,
                        qname: lookup_name.to_string(),
                        dname,
                        cname,
                    },
                    None => AuthoritativeLookupOutcome::NoData {
                        origin,
                        qname: lookup_name.to_string(),
                        qtype,
                        soa: self.get_soa(),
                    },
                }
            }
            LookupOutcome::Referral {
                delegation,
                authority,
                additional,
            } => AuthoritativeLookupOutcome::Referral {
                origin,
                delegation,
                ns: authority,
                glue: additional,
            },
            LookupOutcome::NoData
            | LookupOutcome::EmptyNonTerminal
            | LookupOutcome::WildcardNoData { .. }
            | LookupOutcome::Loop
            | LookupOutcome::DnameOverflow => AuthoritativeLookupOutcome::NoData {
                origin,
                qname: lookup_name.to_string(),
                qtype,
                soa: self.get_soa(),
            },
            LookupOutcome::NxDomain => AuthoritativeLookupOutcome::NxDomain {
                origin,
                qname: lookup_name.to_string(),
                qtype,
                soa: self.get_soa(),
            },
        }
    }

    pub fn get_soa_minimum(&self) -> u32 {
        self.get_soa()
            .and_then(|soa| {
                let parts: Vec<&str> = soa.value.split_whitespace().collect();
                if parts.len() >= 7 {
                    parts[6].parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(300)
    }
}

#[derive(Debug, Clone)]
pub struct DsRecordExport {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: String,
}

/// Lifecycle state for a DNS zone, governing which operations are permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZoneState {
    /// Zone is being loaded from config or persistence.
    Loading,
    /// Zone is fully loaded and serving queries.
    Active,
    /// Zone is being reloaded (zone transfer, config reload).
    Reloading,
    /// Zone is administratively disabled (not serving queries).
    Disabled,
    /// Zone encountered a fatal error (corrupt SOA, DNSSEC failure).
    Failed,
    /// Zone is being deleted.
    Deleting,
}

impl fmt::Display for ZoneState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loading => write!(f, "loading"),
            Self::Active => write!(f, "active"),
            Self::Reloading => write!(f, "reloading"),
            Self::Disabled => write!(f, "disabled"),
            Self::Failed => write!(f, "failed"),
            Self::Deleting => write!(f, "deleting"),
        }
    }
}

/// Per-zone health metadata for operational visibility.
#[derive(Debug, Clone)]
pub struct ZoneHealth {
    /// Current lifecycle state.
    pub state: ZoneState,
    /// Unix timestamp of last successful load/reload.
    pub last_load_time: Option<u64>,
    /// Last error message if state is Failed.
    pub last_error: Option<String>,
    /// Number of resource records in the zone.
    pub record_count: usize,
    /// DNSSEC signing state.
    pub dnssec_state: DnssecState,
}

impl Default for ZoneHealth {
    fn default() -> Self {
        Self {
            state: ZoneState::Loading,
            last_load_time: None,
            last_error: None,
            record_count: 0,
            dnssec_state: DnssecState::Unsigned,
        }
    }
}

/// DNSSEC signing state for a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnssecState {
    /// DNSSEC not configured for this zone.
    Unsigned,
    /// DNSSEC keys are being generated.
    KeyGeneration,
    /// Zone is signed and serving authenticated responses.
    Signed,
    /// DNSSEC key rollover in progress.
    KeyRollover,
    /// DNSSEC signing failed.
    SigningFailed,
}

impl fmt::Display for DnssecState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned => write!(f, "unsigned"),
            Self::KeyGeneration => write!(f, "key_generation"),
            Self::Signed => write!(f, "signed"),
            Self::KeyRollover => write!(f, "key_rollover"),
            Self::SigningFailed => write!(f, "signing_failed"),
        }
    }
}

/// Phase 30: zone key handles are opaque [`SealedSigningKey`] references.
/// Cloning a `Zone` clones the `Arc` handles, never raw private bytes; the
/// query path signs via `handle.sign(canonical)` and builds DNSKEY/DS via
/// public metadata. Private bytes are not accessible from this module.
#[derive(Debug, Clone)]
pub struct Zone {
    pub origin: String,
    pub records: RecordMap,
    pub serial: u32,
    /// Key handles are **reload-only** (phase 05 R4): they are assigned by
    /// `initialize_dnssec` from the keystore's active keys and never mutated
    /// by a runtime rotation task. Rotating keys is a manual runbook
    /// operation followed by a restart, so the served DNSKEY and the
    /// validating key cannot drift apart.
    pub ksk_key: Option<Arc<super::dnssec::ZoneSigningKey>>,
    pub zsk_key: Option<Arc<super::dnssec::ZoneSigningKey>>,
    pub dnskey_ttl: Option<u32>,
    pub nsec3_enabled: bool,
    pub nsec_enabled: bool,
    pub nsec3param: Option<super::dnssec::Nsec3Config>,
    /// Canonical owner index plus NSEC/NSEC3 chains (phase 05).
    ///
    /// An `Arc` so a `Zone` clone — and therefore a served-zone snapshot —
    /// clones one pointer, not the chains. Rebuilt only by
    /// [`Zone::rebuild_denial`], which [`Zone::commit_records`] calls.
    pub(crate) denial: Arc<super::denial::ZoneDenial>,
    pub history: Vec<ZoneHistory>,
    pub health: ZoneHealth,
}

/// A previous zone version, kept for IXFR.
///
/// `records` is an `Arc` so cloning a `Zone` (the query path used to clone the
/// whole zone) clones one pointer per history entry instead of a full record
/// map — up to 200 of them (D18, phase 09 R3).
#[derive(Clone, Debug)]
pub struct ZoneHistory {
    pub serial: u32,
    pub records: Arc<RecordMap>,
    pub timestamp: u64,
}

/// What [`Zone::commit_records`] does to the zone serial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialPolicy {
    /// Leave the serial alone. Used for a post-mutation commit and for
    /// installer paths that already carry the authoritative serial.
    Keep,
    /// Adopt the serial from the installed SOA record. Used by zone load,
    /// store reload, mesh apply and the zone-file parser: the record set is
    /// the authoritative version and its SOA is the serial of record.
    AdoptSoa,
    /// A local change: bump the serial (RFC 1982), journal the pre-change
    /// record map for IXFR, and write the new serial into the SOA.
    Bump,
}

impl Zone {
    pub fn new(origin: String) -> Self {
        Self {
            origin,
            records: HashMap::new(),
            serial: 0,
            ksk_key: None,
            zsk_key: None,
            dnskey_ttl: None,
            nsec3_enabled: false,
            nsec_enabled: false,
            nsec3param: None,
            denial: Arc::new(super::denial::ZoneDenial::default()),
            history: Vec::new(),
            health: ZoneHealth::default(),
        }
    }

    /// The zone's canonical owner index and denial chains.
    pub fn denial(&self) -> &Arc<super::denial::ZoneDenial> {
        &self.denial
    }

    /// Rebuild the canonical owner index and the NSEC/NSEC3 chains.
    ///
    /// This is the **only** function that constructs a [`ZoneDenial`]; it is
    /// called by [`Zone::commit_records`], the single writer for zone state
    /// (phase 09 R2), so no mutation path can publish a stale chain.
    pub fn rebuild_denial(&mut self) {
        self.denial = Arc::new(super::denial::ZoneDenial::build(
            &self.origin,
            &self.records,
            self.nsec3param.as_ref(),
            self.dnskey_ttl.unwrap_or(3600),
        ));
    }

    /// The single writer for zone state (phase 09 R2).
    ///
    /// Installs `records` as the zone's data after:
    ///
    /// 1. normalizing every owner to the origin-relative spelling the query
    ///    path looks up (`"@"`, `"www"`, `"a.b"`): an in-zone FQDN is reduced
    ///    to its relative form, a relative key (which may contain dots) is
    ///    kept, and an absolute name outside the zone is rejected;
    /// 2. deduplicating `(owner, type, rdata)` and giving every RRset one TTL
    ///    (the smallest configured, RFC 2181 §5.2);
    /// 3. rebuilding the canonical owner index and denial chains
    ///    ([`Zone::rebuild_denial`]);
    /// 4. applying `policy`: keep the serial, adopt the SOA serial, or bump
    ///    it and journal the previous record map for IXFR.
    ///
    /// On a normalization error the zone is left **unchanged**: the new map is
    /// built completely before it is installed. Every production mutation path
    /// goes through here — config load (`load_zones_inner`), store reload
    /// (`load_zones_from_store`), atomic reload
    /// (`replace_zone_with_validation`), `add_record`, the dynamic-update
    /// commit, mesh apply and `ShardedZoneStore::insert`.
    ///
    /// The response cache is not reachable from a `Zone` (a zone is also used
    /// by cache-less callers such as the IXFR handler and tests), so every
    /// server-side writer pairs this call with
    /// [`DnsServer::invalidate_zone_cache`] immediately afterwards.
    pub fn commit_records(
        &mut self,
        records: RecordMap,
        policy: SerialPolicy,
    ) -> Result<u32, String> {
        let origin = self.origin.clone();
        let mut normalized: RecordMap = HashMap::with_capacity(records.len());

        for ((name, record_type), rrset) in records {
            let relative = Self::normalize_key(&origin, &name)
                .map_err(|reason| format!("zone {origin}: record name '{name}' {reason}"))?;
            let entry = normalized
                .entry((relative.clone(), record_type))
                .or_default();
            for mut record in rrset {
                record.name = relative.clone();
                record.record_type = record_type;
                entry.push(record);
            }
        }
        for rrset in normalized.values_mut() {
            Self::normalize_rrset(rrset);
        }

        let previous = std::mem::replace(&mut self.records, normalized);
        self.rebuild_denial();
        self.health.record_count = self.records.len();

        match policy {
            SerialPolicy::Keep => {}
            SerialPolicy::AdoptSoa => {
                let serial = self
                    .records
                    .get(&("@".to_string(), RecordType::SOA))
                    .and_then(|records| records.first())
                    .and_then(|record| soa_serial_of(&record.value));
                // Preserve the historical load rule: a zone never serves
                // serial 0 (it is indistinguishable from "never loaded").
                self.serial = match serial {
                    None | Some(0) => 1,
                    Some(serial) => serial,
                };
            }
            SerialPolicy::Bump => {
                let old_serial = self.serial;
                self.journal(previous, old_serial);
                self.serial = Self::increment_serial_rfc1982(old_serial);
                self.sync_soa_serial(self.serial);
            }
        }

        Ok(self.serial)
    }

    /// Deduplicate an RRset and give it one TTL.
    ///
    /// Duplicate `(value, priority)` pairs are the same RDATA (the plan's
    /// `(owner, type, rdata)` key); the first occurrence wins and every member
    /// is served with the RRset's smallest TTL so no answer outlives its
    /// shortest-configured member.
    fn normalize_rrset(rrset: &mut Vec<DnsZoneRecord>) {
        if rrset.is_empty() {
            return;
        }
        let ttl = rrset.iter().map(|record| record.ttl).min().unwrap_or(0);
        let mut seen: HashSet<(String, Option<u32>)> = HashSet::with_capacity(rrset.len());
        rrset.retain(|record| seen.insert((record.value.clone(), record.priority)));
        for record in rrset.iter_mut() {
            record.ttl = ttl;
        }
    }

    /// Journal a previous record map at `serial`, capped like
    /// [`Zone::increment_serial`].
    fn journal(&mut self, records: RecordMap, serial: u32) {
        if self.history.len() >= 200 {
            self.history.remove(0);
        }
        self.history.push(ZoneHistory {
            serial,
            records: Arc::new(records),
            timestamp: unix_timestamp_secs(),
        });
    }

    /// Write `serial` into the apex SOA RDATA, keeping the served SOA and
    /// `Zone::serial` in step.
    pub fn sync_soa_serial(&mut self, serial: u32) {
        if let Some(records) = self.records.get_mut(&("@".to_string(), RecordType::SOA)) {
            for record in records.iter_mut() {
                let mut parts: Vec<String> = record
                    .value
                    .split_whitespace()
                    .map(str::to_string)
                    .collect();
                if parts.len() >= 7 {
                    parts[2] = serial.to_string();
                    record.value = parts.join(" ");
                }
            }
        }
    }

    /// Set the zone serial and its SOA SERIAL field together.
    pub fn set_serial_and_sync_soa(&mut self, serial: u32) {
        self.serial = serial;
        self.sync_soa_serial(serial);
    }

    /// Normalize a zone-record name to the **origin-relative** form the
    /// authoritative query path looks records up by.
    ///
    /// The query path strips the zone origin off the qname and looks the
    /// remainder up, mapping the apex to `"@"`. A record must be stored the
    /// same way or it is unreachable — the zone would answer an authoritative
    /// NXDOMAIN for a name it contains.
    ///
    /// The operator-facing spelling is the natural FQDN, so it is accepted and
    /// normalized here. The rule follows the zone-file convention:
    ///
    /// - `"@"` is the apex;
    /// - a name containing a `.` is an FQDN: it must be inside the zone, and is
    ///   reduced to its relative form;
    /// - a name without a `.` is already origin-relative and is kept as-is.
    ///
    /// A name that is an FQDN outside the zone is rejected rather than stored
    /// under a key nothing will ever query.
    pub fn normalize_record_name(origin: &str, name: &str) -> Result<String, String> {
        let origin = origin.trim().trim_end_matches('.').to_lowercase();
        let name = name.trim().trim_end_matches('.').to_lowercase();

        if name.is_empty() {
            return Err("has an empty name".to_string());
        }

        if name == "@" {
            return Ok("@".to_string());
        }

        // No dot: already relative to the origin.
        if !name.contains('.') {
            return Ok(name);
        }

        if name == origin {
            return Ok("@".to_string());
        }

        match name.strip_suffix(&format!(".{origin}")) {
            Some(relative) if !relative.is_empty() => Ok(relative.to_string()),
            _ => Err(format!(
                "is outside zone '{origin}'; a record name must be '@', a label, \
                 or an FQDN inside the zone"
            )),
        }
    }

    /// Normalize a stored record-map key.
    ///
    /// This is the writer's key rule and differs from
    /// [`Zone::normalize_record_name`] in exactly one way: a dotted name
    /// **without** a trailing dot is a legitimate relative key (`_sip._tcp`,
    /// `a.b`), not an out-of-zone FQDN. An absolute spelling (trailing dot)
    /// outside the zone is still rejected, and an absolute in-zone spelling is
    /// reduced to its relative form. Operator input goes through the strict
    /// normalizer at the load and `add_record` boundaries.
    pub(crate) fn normalize_key(origin: &str, name: &str) -> Result<String, String> {
        let raw = name.trim();
        let absolute = raw.ends_with('.');
        let origin = origin.trim().trim_end_matches('.').to_lowercase();
        let name = raw.trim_end_matches('.').to_lowercase();

        if name.is_empty() {
            return Err("has an empty name".to_string());
        }
        if name == "@" || name == origin {
            return Ok("@".to_string());
        }

        if !origin.is_empty() {
            let suffix = format!(".{origin}");
            if let Some(relative) = name.strip_suffix(&suffix) {
                if !relative.is_empty() {
                    return Ok(relative.to_string());
                }
            }
        }

        if absolute {
            return Err(format!(
                "is outside zone '{origin}'; a record name must be '@', a label, \
                 or an FQDN inside the zone"
            ));
        }

        // Already origin-relative — dotted relative keys are legitimate.
        Ok(name)
    }

    /// The origin-relative key for an in-zone name (relative or absolute).
    ///
    /// Returns `None` when the name is outside the zone, so a lookup can never
    /// read a parent zone's data for a child name by accident.
    pub(crate) fn relative_name(&self, name: &str) -> Option<String> {
        Self::normalize_key(&self.origin, name).ok()
    }

    pub fn increment_serial(&mut self) {
        self.increment_serial_with_limit(200);
    }

    pub fn increment_serial_with_limit(&mut self, max_history: usize) {
        let old_serial = self.serial;
        self.serial = Self::increment_serial_rfc1982(old_serial);

        let history_entry = ZoneHistory {
            serial: old_serial,
            // One pointer per history entry: a `Zone` clone (the old per-query
            // clone path, D18) must not copy the record map per version.
            records: Arc::new(self.records.clone()),
            timestamp: unix_timestamp_secs(),
        };

        if self.history.len() >= max_history {
            self.history.remove(0);
        }
        self.history.push(history_entry);
    }

    fn increment_serial_rfc1982(current: u32) -> u32 {
        const HALF_RANGE: u32 = 0x80000000;

        let now = unix_timestamp_secs() as u32;

        if current < HALF_RANGE && now >= HALF_RANGE {
            return 1;
        }

        if current == 0 {
            return 1;
        }

        if now > current && now - current < HALF_RANGE {
            return now;
        }

        current.wrapping_add(1)
    }

    pub fn serial_is_more_recent(s1: u32, s2: u32) -> bool {
        const HALF_RANGE: u32 = 0x80000000;

        if s1 == s2 {
            return false;
        }

        let diff = s1.wrapping_sub(s2);
        diff < HALF_RANGE
    }

    pub fn get_previous_version(&self, serial: u32) -> Option<&ZoneHistory> {
        self.history.iter().find(|h| h.serial == serial)
    }

    /// Transition the zone to a new lifecycle state.
    /// Returns Ok(()) on success, Err with description on invalid transition.
    pub fn set_state(&mut self, new_state: ZoneState) -> Result<(), String> {
        let valid = matches!(
            (self.health.state, new_state),
            (ZoneState::Loading, ZoneState::Active)
                | (ZoneState::Loading, ZoneState::Failed)
                | (ZoneState::Active, ZoneState::Reloading)
                | (ZoneState::Active, ZoneState::Disabled)
                | (ZoneState::Active, ZoneState::Deleting)
                | (ZoneState::Active, ZoneState::Failed)
                | (ZoneState::Reloading, ZoneState::Active)
                | (ZoneState::Reloading, ZoneState::Failed)
                | (ZoneState::Disabled, ZoneState::Active)
                | (ZoneState::Disabled, ZoneState::Deleting)
                | (ZoneState::Failed, ZoneState::Loading)
                | (ZoneState::Failed, ZoneState::Deleting)
                | (ZoneState::Failed, ZoneState::Disabled)
                | (ZoneState::Deleting, ZoneState::Loading)
        );
        if valid {
            tracing::debug!(
                zone = %self.origin,
                from = %self.health.state,
                to = %new_state,
                "Zone state transition"
            );
            self.health.state = new_state;
            Ok(())
        } else {
            Err(format!(
                "Invalid state transition: {} -> {}",
                self.health.state, new_state
            ))
        }
    }

    /// Mark the zone as active with current timestamp and record count.
    pub fn mark_active(&mut self) {
        self.health.state = ZoneState::Active;
        self.health.last_load_time = Some(unix_timestamp_secs());
        self.health.record_count = self.records.len();
        self.health.last_error = None;
    }

    /// Mark the zone as failed with an error message.
    pub fn mark_failed(&mut self, error: String) {
        self.health.state = ZoneState::Failed;
        self.health.last_error = Some(error);
    }

    /// Returns true if the zone is in a state that serves queries.
    pub fn is_serving(&self) -> bool {
        self.health.state == ZoneState::Active
    }

    /// Returns the current zone state.
    pub fn state(&self) -> ZoneState {
        self.health.state
    }

    /// Returns the zone health metadata.
    pub fn health(&self) -> &ZoneHealth {
        &self.health
    }

    /// Normalize the zone origin: trim trailing dots, lowercase, ensure consistent format.
    /// DNS origins are case-insensitive per RFC 1035 §2.3.1.
    pub fn normalize_origin(origin: &str) -> String {
        origin.trim_end_matches('.').to_lowercase()
    }

    /// Count how many SOA records exist at the zone apex.
    /// Returns the count of SOA records. Must be exactly 1 per RFC 1035 §3.3.13.
    pub fn count_apex_soa(&self) -> usize {
        let origin = Self::normalize_origin(&self.origin);
        let mut count = 0;
        for ((name, rtype), records) in &self.records {
            if *rtype == RecordType::SOA {
                let normalized = Self::normalize_origin(name);
                if normalized == origin || normalized == "@" {
                    count += records.len();
                }
            }
        }
        count
    }

    pub fn validate_single_soa(&self) -> Result<(), String> {
        let count = self.count_apex_soa();
        if count == 0 {
            return Err(ZoneValidationError::NoSoaRecord.to_string());
        }
        if count > 1 {
            return Err(ZoneValidationError::MultipleSoaRecords { count }.to_string());
        }
        Ok(())
    }

    pub fn validate_soa_record_value(
        record_name: &str,
        value: &str,
    ) -> Result<(), ZoneValidationError> {
        let parts: Vec<&str> = value.split_whitespace().collect();
        if parts.len() < 7 {
            return Err(ZoneValidationError::SoaTooFewFields {
                name: record_name.to_string(),
                count: parts.len(),
            });
        }
        if parts[2].parse::<u32>().is_err() {
            return Err(ZoneValidationError::InvalidSoaField {
                name: record_name.to_string(),
                field: "serial".to_string(),
                value: parts[2].to_string(),
            });
        }
        for (idx, field_name) in ["refresh", "retry", "expire", "minimum"].iter().enumerate() {
            if parts[3 + idx].parse::<u32>().is_err() {
                return Err(ZoneValidationError::InvalidSoaField {
                    name: record_name.to_string(),
                    field: field_name.to_string(),
                    value: parts[3 + idx].to_string(),
                });
            }
        }
        Ok(())
    }

    fn validate_target_name(target: &str) -> Result<(), ZoneValidationError> {
        for label in target.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            if label.len() > 63 {
                return Err(ZoneValidationError::OwnerLabelTooLong {
                    name: target.to_string(),
                    len: label.len(),
                });
            }
        }
        Ok(())
    }

    /// Single, unified pre-publish gate that every production code path MUST pass
    /// before a zone becomes `Active` (or replaces an existing active zone).
    ///
    /// Enforces:
    /// - Exactly one apex SOA (RFC 1035 §3.3.13).
    /// - Origin normalization (RFC 1035 §3.1 — trailing dot, lowercase).
    /// - Owner name label length and interior label constraints.
    /// - Records within the zone apex tree.
    /// - No unsupported NULL records.
    /// - TTL bounds (1..=2147483647).
    /// - MX/SRV priority within u16::MAX.
    /// - SOA field parsing.
    /// - A/AAAA address parse validity.
    /// - CNAME exclusivity.
    /// - NS/MX/SRV/CNAME target name syntax.
    pub fn validate_zone_for_activation(&self) -> Result<(), ZoneValidationError> {
        let normalized = Self::normalize_origin(&self.origin);
        if normalized.is_empty() {
            return Err(ZoneValidationError::EmptyOrigin {
                raw: self.origin.clone(),
            });
        }
        if normalized
            .as_bytes()
            .iter()
            .any(|b| b <= &0x20 || b == &b'/' || b == &b'\\')
        {
            return Err(ZoneValidationError::IllegalOriginCharacters {
                origin: normalized.clone(),
            });
        }

        let count = self.count_apex_soa();
        if count == 0 {
            return Err(ZoneValidationError::NoSoaRecord);
        }
        if count > 1 {
            return Err(ZoneValidationError::MultipleSoaRecords { count });
        }

        for ((name, rtype), records) in &self.records {
            for record in records {
                Self::validate_target_name(name).map_err(|_| {
                    ZoneValidationError::OwnerLabelTooLong {
                        name: name.clone(),
                        len: name.len(),
                    }
                })?;

                if name != "@" && !name.is_empty() {
                    let normalized_name = Self::normalize_origin(name);
                    let normalized_origin = Self::normalize_origin(&self.origin);
                    let is_subdomain = normalized_name == normalized_origin
                        || normalized_name.ends_with(&format!(".{}", normalized_origin));
                    let is_relative_label = !name.contains('.');
                    if !is_subdomain && !is_relative_label {
                        return Err(ZoneValidationError::NameOutsideZone {
                            name: name.clone(),
                            zone: self.origin.clone(),
                        });
                    }
                }

                if *rtype == RecordType::NULL {
                    return Err(ZoneValidationError::UnsupportedNullRecord { name: name.clone() });
                }

                if record.ttl == 0 || record.ttl > 2147483647 {
                    return Err(ZoneValidationError::InvalidTtl {
                        name: name.clone(),
                        ttl: record.ttl,
                    });
                }

                if *rtype == RecordType::MX {
                    if let Some(pri) = record.priority {
                        if pri > u16::MAX as u32 {
                            return Err(ZoneValidationError::MxPriorityOutOfRange {
                                name: name.clone(),
                                priority: pri,
                            });
                        }
                    }
                }

                if *rtype == RecordType::SRV {
                    if let Some(pri) = record.priority {
                        if pri > u16::MAX as u32 {
                            return Err(ZoneValidationError::SrvPriorityOutOfRange {
                                name: name.clone(),
                                priority: pri,
                            });
                        }
                    }
                }

                if *rtype == RecordType::SOA {
                    Self::validate_soa_record_value(name, &record.value)?;
                }

                if *rtype == RecordType::A && record.value.parse::<Ipv4Addr>().is_err() {
                    return Err(ZoneValidationError::InvalidARecordAddress {
                        name: name.clone(),
                        value: record.value.clone(),
                    });
                }

                if *rtype == RecordType::AAAA && record.value.parse::<Ipv6Addr>().is_err() {
                    return Err(ZoneValidationError::InvalidAaaaRecordAddress {
                        name: name.clone(),
                        value: record.value.clone(),
                    });
                }

                if *rtype == RecordType::NS
                    || *rtype == RecordType::MX
                    || *rtype == RecordType::CNAME
                    || *rtype == RecordType::DNAME
                {
                    let target = if *rtype == RecordType::MX {
                        record.value.split_whitespace().last().unwrap_or("")
                    } else if *rtype == RecordType::SRV {
                        record.value.split_whitespace().nth(3).unwrap_or("")
                    } else {
                        record.value.trim()
                    };
                    Self::validate_target_name(target).map_err(|_| {
                        ZoneValidationError::InvalidTargetName {
                            name: name.clone(),
                            record_type: *rtype,
                            target: target.to_string(),
                        }
                    })?;
                }

                if *rtype == RecordType::SRV {
                    let target = record.value.split_whitespace().nth(3).unwrap_or("");
                    Self::validate_target_name(target).map_err(|_| {
                        ZoneValidationError::InvalidTargetName {
                            name: name.clone(),
                            record_type: *rtype,
                            target: target.to_string(),
                        }
                    })?;
                }
            }
        }

        let mut owner_types: HashMap<String, Vec<RecordType>> = HashMap::new();
        for (name, rtype) in self.records.keys() {
            owner_types.entry(name.clone()).or_default().push(*rtype);
        }
        let dnssec_types = [
            RecordType::DNSKEY,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::NSEC3,
            RecordType::NSEC3PARAM,
        ];
        let cname_exclusive_types = [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
            RecordType::SRV,
            RecordType::PTR,
            RecordType::NS,
            // RFC 6672 §2.4: a CNAME and a DNAME cannot share an owner.
            RecordType::DNAME,
            RecordType::SOA,
            RecordType::CAA,
            RecordType::TLSA,
            RecordType::SVCB,
            RecordType::HTTPS,
            RecordType::NAPTR,
            RecordType::SSHFP,
        ];
        for (owner, types) in &owner_types {
            let has_cname = types.contains(&RecordType::CNAME);
            if has_cname {
                for t in types {
                    if *t == RecordType::CNAME || dnssec_types.contains(t) {
                        continue;
                    }
                    if cname_exclusive_types.contains(t) {
                        return Err(ZoneValidationError::CnameCoexistsWithOtherData {
                            name: owner.clone(),
                            conflicting: *t,
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod zone_tests {
    use super::*;

    #[test]
    fn test_serial_increment_from_zero() {
        let mut zone = Zone::new("example.com".to_string());
        assert_eq!(zone.serial, 0);
        zone.increment_serial();
        assert!(zone.serial > 0);
    }

    #[test]
    fn test_serial_increment_wraps() {
        let mut zone = Zone::new("example.com".to_string());
        zone.serial = 0xFFFFFFFF;
        zone.increment_serial();
        assert!(zone.serial < 0xFFFFFFFF || zone.serial == 1);
    }

    #[test]
    fn test_serial_history() {
        let mut zone = Zone::new("example.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );

        zone.increment_serial();
        assert_eq!(zone.history.len(), 1);

        zone.increment_serial();
        assert_eq!(zone.history.len(), 2);
    }

    #[test]
    fn test_serial_history_limit() {
        let mut zone = Zone::new("example.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );

        for _ in 0..15 {
            zone.increment_serial_with_limit(10);
        }

        assert!(zone.history.len() <= 10);
    }

    #[test]
    fn test_serial_is_more_recent_basic() {
        assert!(Zone::serial_is_more_recent(2, 1));
        assert!(!Zone::serial_is_more_recent(1, 2));
    }

    #[test]
    fn test_serial_is_more_recent_equal() {
        assert!(!Zone::serial_is_more_recent(1, 1));
    }

    #[test]
    fn test_serial_is_more_recent_wrap_around() {
        assert!(Zone::serial_is_more_recent(1, 0xFFFFFFFF));
        assert!(!Zone::serial_is_more_recent(0xFFFFFFFF, 1));
    }

    // ── Zone lifecycle state tests ──

    #[test]
    fn test_zone_lifecycle_valid_transitions() {
        let mut zone = Zone::new("test.com".to_string());
        assert_eq!(zone.state(), ZoneState::Loading);

        // Loading -> Active
        assert!(zone.set_state(ZoneState::Active).is_ok());
        assert_eq!(zone.state(), ZoneState::Active);
        assert!(zone.is_serving());

        // Active -> Reloading
        assert!(zone.set_state(ZoneState::Reloading).is_ok());
        assert_eq!(zone.state(), ZoneState::Reloading);
        assert!(!zone.is_serving());

        // Reloading -> Active
        assert!(zone.set_state(ZoneState::Active).is_ok());
        assert!(zone.is_serving());

        // Active -> Disabled
        assert!(zone.set_state(ZoneState::Disabled).is_ok());
        assert!(!zone.is_serving());

        // Disabled -> Active
        assert!(zone.set_state(ZoneState::Active).is_ok());
        assert!(zone.is_serving());

        // Active -> Failed
        assert!(zone.set_state(ZoneState::Failed).is_ok());
        assert!(!zone.is_serving());

        // Failed -> Loading (retry)
        assert!(zone.set_state(ZoneState::Loading).is_ok());
        assert!(zone.set_state(ZoneState::Active).is_ok());
    }

    #[test]
    fn test_zone_lifecycle_invalid_transitions() {
        let mut zone = Zone::new("test.com".to_string());
        assert_eq!(zone.state(), ZoneState::Loading);

        // Loading -> Reloading (invalid)
        assert!(zone.set_state(ZoneState::Reloading).is_err());

        // Loading -> Disabled (invalid)
        assert!(zone.set_state(ZoneState::Disabled).is_err());

        // Loading -> Deleting (invalid)
        assert!(zone.set_state(ZoneState::Deleting).is_err());

        // Loading -> Loading (invalid - same state)
        assert!(zone.set_state(ZoneState::Loading).is_err());
    }

    #[test]
    fn test_zone_lifecycle_deleting_to_active() {
        let mut zone = Zone::new("test.com".to_string());
        zone.set_state(ZoneState::Active).unwrap();
        zone.set_state(ZoneState::Deleting).unwrap();

        // Deleting -> Loading (re-add)
        assert!(zone.set_state(ZoneState::Loading).is_ok());
        assert!(zone.set_state(ZoneState::Active).is_ok());
    }

    #[test]
    fn test_zone_lifecycle_disabled_to_deleting() {
        let mut zone = Zone::new("test.com".to_string());
        zone.set_state(ZoneState::Active).unwrap();
        zone.set_state(ZoneState::Disabled).unwrap();

        // Disabled -> Deleting
        assert!(zone.set_state(ZoneState::Deleting).is_ok());
    }

    // ── Zone health metadata tests ──

    #[test]
    fn test_zone_health_mark_active() {
        let mut zone = Zone::new("test.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );

        zone.mark_active();
        assert_eq!(zone.state(), ZoneState::Active);
        assert!(zone.health().last_load_time.is_some());
        assert_eq!(zone.health().record_count, 1);
        assert!(zone.health().last_error.is_none());
    }

    #[test]
    fn test_zone_health_mark_failed() {
        let mut zone = Zone::new("test.com".to_string());
        zone.mark_failed("SOA validation failed".to_string());

        assert_eq!(zone.state(), ZoneState::Failed);
        assert_eq!(
            zone.health().last_error.as_deref(),
            Some("SOA validation failed")
        );
    }

    #[test]
    fn test_zone_health_default_is_loading() {
        let zone = Zone::new("test.com".to_string());
        assert_eq!(zone.health().state, ZoneState::Loading);
        assert!(zone.health().last_load_time.is_none());
        assert_eq!(zone.health().record_count, 0);
        assert!(zone.health().last_error.is_none());
        assert_eq!(zone.health().dnssec_state, DnssecState::Unsigned);
    }

    // ── SOA validation tests ──

    #[test]
    fn test_validate_single_soa_passes() {
        let mut zone = Zone::new("test.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::SOA),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::SOA,
                value: "ns1.test.com. admin.test.com. 1 3600 600 86400 300".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(zone.validate_single_soa().is_ok());
    }

    #[test]
    fn test_validate_single_soa_fails_no_soa() {
        let zone = Zone::new("test.com".to_string());
        assert!(zone.validate_single_soa().is_err());
        assert!(zone.validate_single_soa().unwrap_err().contains("no SOA"));
    }

    #[test]
    fn test_validate_single_soa_fails_multi_soa() {
        let mut zone = Zone::new("test.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::SOA),
            vec![
                DnsZoneRecord {
                    name: "@".to_string(),
                    record_type: RecordType::SOA,
                    value: "ns1.test.com. admin.test.com. 1 3600 600 86400 300".to_string(),
                    ttl: 3600,
                    priority: None,
                },
                DnsZoneRecord {
                    name: "@".to_string(),
                    record_type: RecordType::SOA,
                    value: "ns2.test.com. admin.test.com. 2 3600 600 86400 300".to_string(),
                    ttl: 3600,
                    priority: None,
                },
            ],
        );
        assert!(zone.validate_single_soa().is_err());
        assert!(zone
            .validate_single_soa()
            .unwrap_err()
            .contains("found 2 SOA"));
    }

    #[test]
    fn test_count_apex_soa() {
        let mut zone = Zone::new("test.com".to_string());
        assert_eq!(zone.count_apex_soa(), 0);

        zone.records.insert(
            ("@".to_string(), RecordType::SOA),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::SOA,
                value: "ns1.test.com. admin.test.com. 1 3600 600 86400 300".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert_eq!(zone.count_apex_soa(), 1);
    }

    // ── Origin normalization tests ──

    #[test]
    fn test_normalize_origin_trailing_dot() {
        assert_eq!(Zone::normalize_origin("example.com."), "example.com");
        assert_eq!(Zone::normalize_origin("example.com"), "example.com");
    }

    #[test]
    fn test_normalize_origin_case() {
        assert_eq!(Zone::normalize_origin("EXAMPLE.COM"), "example.com");
        assert_eq!(Zone::normalize_origin("Example.Com"), "example.com");
    }

    #[test]
    fn test_normalize_origin_combined() {
        assert_eq!(Zone::normalize_origin("EXAMPLE.COM."), "example.com");
    }

    // ── Zone activation validation tests (WS2) ──

    fn activation_zone_with_soa() -> Zone {
        let mut zone = Zone::new("example.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::SOA),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::SOA,
                value: "ns1.example.com. admin.example.com. 1 3600 600 86400 300".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        zone
    }

    #[test]
    fn test_activation_rejects_invalid_a_address() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("@".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::A,
                value: "not-an-ip".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::InvalidARecordAddress { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_invalid_aaaa_address() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("@".to_string(), RecordType::AAAA),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::AAAA,
                value: "zzzz::1".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::InvalidAaaaRecordAddress { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_invalid_owner_label_length() {
        let mut zone = activation_zone_with_soa();
        let long_label = "a".repeat(64);
        zone.records.insert(
            (long_label.clone(), RecordType::A),
            vec![DnsZoneRecord {
                name: long_label,
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::OwnerLabelTooLong { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_cname_with_a_same_owner() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("www".to_string(), RecordType::CNAME),
            vec![DnsZoneRecord {
                name: "www".to_string(),
                record_type: RecordType::CNAME,
                value: "other.example.com.".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        zone.records.insert(
            ("www".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "www".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::CnameCoexistsWithOtherData { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_unsupported_null_record() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("@".to_string(), RecordType::NULL),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::NULL,
                value: "something".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::UnsupportedNullRecord { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_mx_priority_over_u16_max() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("@".to_string(), RecordType::MX),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::MX,
                value: "mail.example.com.".to_string(),
                ttl: 3600,
                priority: Some(70000),
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::MxPriorityOutOfRange { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_invalid_soa_field() {
        let mut zone = Zone::new("example.com".to_string());
        zone.records.insert(
            ("@".to_string(), RecordType::SOA),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::SOA,
                value: "ns1.example.com. admin.example.com. not-a-serial 3600 600 86400 300"
                    .to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::InvalidSoaField { .. })
        ));
    }

    #[test]
    fn test_activation_accepts_valid_subdomain_records() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("www".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "www".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        zone.records.insert(
            ("mail".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "mail".to_string(),
                record_type: RecordType::A,
                value: "5.6.7.8".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        zone.records.insert(
            ("@".to_string(), RecordType::MX),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::MX,
                value: "10 mail.example.com.".to_string(),
                ttl: 3600,
                priority: Some(10),
            }],
        );
        assert!(zone.validate_zone_for_activation().is_ok());
    }

    #[test]
    fn test_activation_rejects_name_outside_zone_origin() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("other.org".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "other.org".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 3600,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::NameOutsideZone { .. })
        ));
    }

    #[test]
    fn test_activation_rejects_zero_ttl() {
        let mut zone = activation_zone_with_soa();
        zone.records.insert(
            ("@".to_string(), RecordType::A),
            vec![DnsZoneRecord {
                name: "@".to_string(),
                record_type: RecordType::A,
                value: "1.2.3.4".to_string(),
                ttl: 0,
                priority: None,
            }],
        );
        assert!(matches!(
            zone.validate_zone_for_activation(),
            Err(ZoneValidationError::InvalidTtl { .. })
        ));
    }

    #[test]
    fn test_activation_shared_soa_helper() {
        assert!(Zone::validate_soa_record_value(
            "@",
            "ns1.example.com. admin.example.com. 1 3600 600 86400 300"
        )
        .is_ok());

        assert!(matches!(
            Zone::validate_soa_record_value("@", "ns1.example.com. admin.example.com. 1"),
            Err(ZoneValidationError::SoaTooFewFields { .. })
        ));

        assert!(matches!(
            Zone::validate_soa_record_value(
                "@",
                "ns1.example.com. admin.example.com. not-a-serial 3600 600 86400 300"
            ),
            Err(ZoneValidationError::InvalidSoaField { .. })
        ));
    }
}

#[cfg(test)]
mod nxdomain_tests {
    use super::*;
    use crate::parsed_query::ParsedDnsQuery;

    #[test]
    fn test_nxdomain_response_basic() {
        let query = build_query(0x1234, "example.com");
        let parsed = ParsedDnsQuery::parse(&query).unwrap();
        let response = DnsServer::build_simple_nxdomain_response(&parsed).unwrap();

        assert!(
            response.len() > 12,
            "Response should include question section"
        );

        let id = u16::from_be_bytes([response[0], response[1]]);
        assert_eq!(id, 0x1234);

        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert!(flags & 0x8000 != 0, "QR should be 1 (response)");
        assert!(flags & 0x0400 != 0, "AA should be 1 (authoritative)");
        let rcode = flags & 0x000F;
        assert_eq!(rcode, 3, "RCODE should be 3 (NXDOMAIN)");

        let qdcount = u16::from_be_bytes([response[4], response[5]]);
        assert_eq!(qdcount, 1, "QDCOUNT should be 1 (include question)");

        let ancount = u16::from_be_bytes([response[6], response[7]]);
        assert_eq!(ancount, 0, "ANCOUNT should be 0");

        let nscount = u16::from_be_bytes([response[8], response[9]]);
        assert_eq!(
            nscount, 1,
            "NSCOUNT should be 1 (SOA in authority per RFC 2308)"
        );

        let arcount = u16::from_be_bytes([response[10], response[11]]);
        assert_eq!(arcount, 0, "ARCOUNT should be 0");

        let qtype = u16::from_be_bytes([response[25], response[26]]);
        assert_eq!(qtype, 1, "QTYPE should be A (1)");
        let qclass = u16::from_be_bytes([response[27], response[28]]);
        assert_eq!(qclass, 1, "QCLASS should be IN (1)");
    }

    #[test]
    fn test_nxdomain_response_preserves_id() {
        let test_ids = [0x0001, 0x1234, 0xABCD, 0xFFFF];
        for id in test_ids {
            let query = build_query(id, "nonexistent.example.com");
            let parsed = ParsedDnsQuery::parse(&query).unwrap();
            let response = DnsServer::build_simple_nxdomain_response(&parsed).unwrap();
            let response_id = u16::from_be_bytes([response[0], response[1]]);
            assert_eq!(response_id, id, "Response ID should match query ID");
        }
    }

    #[test]
    fn test_nxdomain_response_too_short_query() {
        let query = b"too short";
        let parsed = ParsedDnsQuery::parse(query);
        assert!(parsed.is_err(), "Parsing too-short query should fail");
    }

    #[test]
    fn test_nxdomain_response_empty_query() {
        let query = Vec::new();
        let parsed = ParsedDnsQuery::parse(&query);
        assert!(parsed.is_err(), "Parsing empty query should fail");
    }

    fn build_query(id: u16, qname: &str) -> Vec<u8> {
        let mut query = Vec::new();
        query.extend_from_slice(&id.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());

        for part in qname.split('.') {
            query.push(part.len() as u8);
            query.extend_from_slice(part.as_bytes());
        }
        query.push(0);

        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());

        query
    }
}

#[derive(Clone)]
struct DnsHandlerState {
    zones: Arc<ShardedZoneStore>,
    zone_trie: Arc<RwLock<super::zone_trie::ZoneTrie>>,
    zone_index: Arc<RwLock<Vec<(String, String)>>>,
    rate_limiter: Option<Arc<DnsRateLimiter>>,
    query_validator: Option<DnsQueryValidator>,
    firewall: Option<Arc<RwLock<super::firewall::DnsFirewall>>>,
    connection_limits: Arc<super::limits::ConnectionLimits>,
    min_geo_ttl: u32,
    negative_cache_ttl: u32,
    cache: Option<Arc<DnsCache>>,
    dnssec: Option<Arc<RwLock<DnsSecKeyManager>>>,
    signer_name: Option<String>,
    rrl_enabled: bool,
    zone_transfer: Option<Arc<super::transfer::ZoneTransfer>>,
    ecs_filter_config: super::edns::EcsFilterConfig,
    update_handler: Option<super::update::DynamicUpdateHandler>,
    notify_handler: Option<super::notify::NotifyHandler>,
    query_coalescer: Option<Arc<super::query_coalesce::QueryCoalescer>>,
    acme_dns_challenges: LateBinding<Arc<dyn AcmeTxtChallenges>>,
    cookie_server: Option<Arc<crate::cookie::DnsCookieServer>>,
    /// Mesh registry, propagated into the query path (Phase 139). This was
    /// hardcoded `None` in both the UDP and TCP `QueryContext` builds, so a
    /// bound registry could never be observed on the plain transports even
    /// once composition could attach one.
    #[cfg(feature = "mesh")]
    mesh_registry: LateBinding<Arc<crate::mesh_sync::MeshDnsRegistry>>,
}

/// Shared DNS query context to reduce function parameter count.
/// Contains the Arc-wrapped service references needed to handle queries.
pub struct QueryContext<'a> {
    pub zones: &'a Arc<ShardedZoneStore>,
    pub zone_trie: &'a Arc<RwLock<super::zone_trie::ZoneTrie>>,
    pub geoip_lookup: Option<&'a Arc<dyn CountryLookup>>,
    pub min_geo_ttl: u32,
    pub negative_cache_ttl: u32,
    pub cache: Option<&'a Arc<DnsCache>>,
    pub dnssec: Option<&'a Arc<RwLock<DnsSecKeyManager>>>,
    pub signer_name: Option<&'a String>,
    pub query_validator: Option<&'a DnsQueryValidator>,
    pub firewall: Option<&'a Arc<RwLock<super::firewall::DnsFirewall>>>,
    pub connection_limits: Option<&'a Arc<super::limits::ConnectionLimits>>,
    pub max_idle_time: Option<std::time::Duration>,
    pub zone_transfer: Option<&'a Arc<super::transfer::ZoneTransfer>>,
    pub ecs_filter_config: &'a super::edns::EcsFilterConfig,
    pub rate_limiter: Option<&'a Arc<DnsRateLimiter>>,
    pub rrl_enabled: bool,
    pub update_handler: Option<&'a super::update::DynamicUpdateHandler>,
    pub notify_handler: Option<&'a super::notify::NotifyHandler>,
    pub query_coalescer: Option<&'a Arc<super::query_coalesce::QueryCoalescer>>,
    pub dns64_translator: Option<&'a super::dns64::Dns64Translator>,
    pub acme_dns_challenges: Option<&'a Arc<dyn AcmeTxtChallenges>>,
    pub cookie_server: Option<&'a Arc<crate::cookie::DnsCookieServer>>,
    #[cfg(feature = "mesh")]
    pub mesh_registry: Option<&'a Arc<crate::mesh_sync::MeshDnsRegistry>>,
}

/// A set-once, read-many capability slot (Phase 139).
///
/// Composition constructs `DnsServer` before the mesh registry and the ACME
/// manager exist, so neither capability can be supplied through
/// `DnsServer::new`. Both are bound afterwards, through
/// [`DnsServer::set_acme_dns_challenges`] and [`DnsServer::set_mesh_registry`].
///
/// `OnceLock` rather than a lock-guarded cell: `QueryContext<'_>` borrows from
/// `self` and cannot hand out a guard bounded by a lock, whereas a
/// `OnceLock::get` reference is tied only to the `&self` borrow the context
/// already holds. The cell is `Arc`-shared, so a binding made through any
/// `DnsServer` clone is visible to the `Arc<DnsServer>` composition holds — a
/// `DnsServer` is shared as an `Arc` and cloned into startup tasks, and a
/// binding that only reached the clone would be invisible to the request path.
pub struct LateBinding<T> {
    cell: Arc<OnceLock<T>>,
}

impl<T> LateBinding<T> {
    /// An as-yet unbound slot. Reads yield `None`; the first `set` wins.
    pub fn empty() -> Self {
        Self {
            cell: Arc::new(OnceLock::new()),
        }
    }

    /// Bind `value`, or return `false` without disturbing an existing binding
    /// if this slot is already occupied. `what` names the capability in the
    /// warning, so a duplicate attach is visible in operator logs instead of
    /// silently replacing a live capability.
    pub fn set(&self, value: T, what: &str) -> bool {
        if self.cell.set(value).is_ok() {
            true
        } else {
            tracing::warn!(
                "{what} was already bound on this DNS server; keeping the existing binding"
            );
            false
        }
    }

    /// The bound value, or `None` while unbound.
    pub fn get(&self) -> Option<&T> {
        self.cell.get()
    }
}

impl<T> Clone for LateBinding<T> {
    fn clone(&self) -> Self {
        Self {
            cell: self.cell.clone(),
        }
    }
}

pub struct DnsServer {
    /// Canonical authoritative + encrypted-transport runtime values.
    /// Phase 126 cutover: this replaces the persisted `DnsConfig`.
    authoritative: Arc<super::runtime_config::AuthoritativeRuntimeConfig>,
    /// Recursive resolver runtime (Phase 127 cutover).
    recursive: Arc<super::runtime_config::RecursiveRuntimeConfig>,
    /// Global DNSSEC policy and HSM wiring (Phase 128 cutover). Distinct from
    /// the `dnssec` key manager field above.
    dnssec_runtime: Arc<super::runtime_config::DnssecRuntimeConfig>,
    zones: Arc<ShardedZoneStore>,
    zone_trie: Arc<RwLock<super::zone_trie::ZoneTrie>>,
    zone_index: Arc<RwLock<Vec<(String, String)>>>,
    zone_index_btree: Arc<RwLock<BTreeMap<String, String>>>,
    zone_index_dirty: Arc<AtomicBool>,
    rate_limiter: Option<Arc<DnsRateLimiter>>,
    query_validator: Option<DnsQueryValidator>,
    firewall: Option<Arc<RwLock<super::firewall::DnsFirewall>>>,
    connection_limits: Arc<super::limits::ConnectionLimits>,
    geoip_lookup: Option<Arc<dyn CountryLookup>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    shutdown_watcher_tx: Option<tokio::sync::watch::Sender<bool>>,
    cache: Option<Arc<DnsCache>>,
    dnssec: Option<Arc<RwLock<DnsSecKeyManager>>>,
    signer_name: Option<String>,
    rrl_enabled: bool,
    cert_resolver: Option<Arc<dyn SecureTransportConfig>>,
    dot_server: Option<DotServer>,
    doh_server: Option<DohServer>,
    doq_server: Option<DoqServer>,
    zone_transfer: Option<Arc<super::transfer::ZoneTransfer>>,
    ecs_filter_config: super::edns::EcsFilterConfig,
    update_handler: Option<super::update::DynamicUpdateHandler>,
    notify_handler: Option<super::notify::NotifyHandler>,
    // SAFETY_REASON: Reserved for HSM-backed DNSSEC key management
    #[allow(dead_code)]
    hsm_manager: Option<super::hsm::HsmManager>,
    query_coalescer: Option<Arc<super::query_coalesce::QueryCoalescer>>,
    anycast_manager: Option<Arc<super::anycast::AnycastSocketManager>>,
    recursive_server: Option<Arc<super::recursive::RecursiveDnsServer>>,
    dns64_translator: Option<super::dns64::Dns64Translator>,
    /// ACME DNS-01 challenge capability, bound late (Phase 139).
    /// See [`LateBinding`].
    pub(crate) acme_dns_challenges: LateBinding<Arc<dyn AcmeTxtChallenges>>,
    cookie_server: Option<Arc<crate::cookie::DnsCookieServer>>,
    /// Health checker — reflects real runtime state via setter calls at
    /// listener startup, zone load/reload, recursive init, encrypted-transport
    /// startup, and shutdown. Exposed via `health_checker()` for operators
    /// and admin endpoints.
    pub health: Arc<crate::health::DnsHealthChecker>,
    /// Mesh DNS registry, bound late (Phase 139). See [`LateBinding`].
    #[cfg(feature = "mesh")]
    mesh_registry: LateBinding<Arc<crate::mesh_sync::MeshDnsRegistry>>,
}

impl Clone for DnsServer {
    fn clone(&self) -> Self {
        Self {
            authoritative: self.authoritative.clone(),
            recursive: self.recursive.clone(),
            zones: self.zones.clone(),
            zone_trie: self.zone_trie.clone(),
            zone_index: self.zone_index.clone(),
            zone_index_btree: self.zone_index_btree.clone(),
            zone_index_dirty: self.zone_index_dirty.clone(),
            rate_limiter: self.rate_limiter.clone(),
            query_validator: self.query_validator.clone(),
            firewall: self.firewall.clone(),
            connection_limits: self.connection_limits.clone(),
            geoip_lookup: self.geoip_lookup.clone(),
            shutdown_tx: None,         // Cannot clone sender
            shutdown_watcher_tx: None, // Cannot clone sender
            cache: self.cache.clone(),
            dnssec: self.dnssec.clone(),
            dnssec_runtime: self.dnssec_runtime.clone(),
            signer_name: self.signer_name.clone(),
            rrl_enabled: self.rrl_enabled,
            cert_resolver: self.cert_resolver.clone(),
            dot_server: None,
            doh_server: None,
            doq_server: None,
            zone_transfer: self.zone_transfer.clone(),
            ecs_filter_config: self.ecs_filter_config.clone(),
            update_handler: self.update_handler.clone(),
            notify_handler: self.notify_handler.clone(),
            hsm_manager: None, // Cannot clone HSM - requires re-initialization
            query_coalescer: self.query_coalescer.clone(),
            anycast_manager: None,  // Cannot clone - requires re-initialization
            recursive_server: None, // Cannot clone - requires re-initialization
            dns64_translator: self.dns64_translator.clone(),
            acme_dns_challenges: self.acme_dns_challenges.clone(),
            cookie_server: self.cookie_server.clone(),
            health: self.health.clone(),
            #[cfg(feature = "mesh")]
            mesh_registry: self.mesh_registry.clone(),
        }
    }
}

#[cfg(test)]
mod btree_tests {
    use super::*;

    #[test]
    fn test_reverse_domain_simple() {
        assert_eq!(DnsServer::reverse_domain("example.com"), "com.example");
        assert_eq!(
            DnsServer::reverse_domain("www.example.com"),
            "com.example.www"
        );
    }

    #[test]
    fn test_reverse_domain_with_trailing_dot() {
        assert_eq!(DnsServer::reverse_domain("example.com."), "com.example");
        assert_eq!(
            DnsServer::reverse_domain("www.example.com."),
            "com.example.www"
        );
    }

    #[test]
    fn test_reverse_domain_case_insensitive() {
        assert_eq!(DnsServer::reverse_domain("EXAMPLE.COM"), "com.example");
        assert_eq!(
            DnsServer::reverse_domain("WwW.Example.Com"),
            "com.example.www"
        );
    }

    #[test]
    fn test_reverse_domain_single_label() {
        assert_eq!(DnsServer::reverse_domain("localhost"), "localhost");
    }
}

impl DnsServer {
    /// Canonical constructor (Phases 125-128 cutover).
    ///
    /// Takes DNS-owned runtime values only — never a persistence DTO. The
    /// single persisted-config conversion path is
    /// `src/server/dns_runtime_config.rs`.
    pub fn new(
        runtime: super::runtime_config::DnsRuntimeConfig,
        cert_resolver: Option<Arc<dyn SecureTransportConfig>>,
        country_lookup: Option<Arc<dyn CountryLookup>>,
    ) -> Self {
        let super::runtime_config::DnsRuntimeConfig {
            authoritative,
            recursive,
            dnssec,
            // Zones are zone *input*: the caller activates them explicitly via
            // `load_zones`, so they are not consumed by the constructor.
            zones: _,
            tsig_keys: _,
            enabled: _,
        } = runtime;
        let rate_limiter = match authoritative.rate_limit.mode {
            super::runtime_config::DnsRateLimitModeRuntime::Shared => None,
            super::runtime_config::DnsRateLimitModeRuntime::Dedicated => {
                Some(Arc::new(DnsRateLimiter::new(
                    authoritative.rate_limit.per_second,
                    authoritative.rate_limit.per_second * 2,
                )))
            }
        };

        let cache = if authoritative.cache.enabled {
            match authoritative.cache.serve_stale {
                Some(serve_stale) => Some(Arc::new(DnsCache::with_serve_stale(
                    authoritative.cache.capacity,
                    authoritative.cache.max_ttl.as_secs(),
                    authoritative.cache.min_ttl.as_secs(),
                    true,
                    serve_stale.max_stale.as_secs(),
                    serve_stale.max_stale_count as u64,
                ))),
                None => Some(Arc::new(DnsCache::new(
                    authoritative.cache.capacity,
                    authoritative.cache.max_ttl.as_secs(),
                    authoritative.cache.min_ttl.as_secs(),
                ))),
            }
        } else {
            None
        };

        // DNSSEC key custody and HSM establishment.
        let (dnssec_key_manager, signer_name) = if dnssec.enabled {
            let key_path = dnssec.key_path.clone();
            let mut manager = DnsSecKeyManager::new(key_path.clone());

            let algorithm = super::dnssec::Algorithm::Ed25519;

            let key_type = super::dnssec::KeyType::KSK;
            let key_name = format!("ksk.{}", dnssec.domain);

            if !key_path.exists() {
                if let Err(e) = std::fs::create_dir_all(&key_path) {
                    tracing::error!(
                        "Failed to create DNSSEC key directory {}: {}",
                        key_path.display(),
                        e
                    );
                } else {
                    let rsa_key_size = 2048;
                    let validity_days = 30;
                    if let Err(e) =
                        manager.generate_key(algorithm, key_type, rsa_key_size, validity_days)
                    {
                        tracing::error!("Failed to generate DNSSEC key: {}", e);
                    }
                }
            }

            (Some(Arc::new(RwLock::new(manager))), Some(key_name))
        } else {
            (None, None)
        };

        // Phase 30: HSM establishment is fail-closed. A PKCS#11 failure
        // never falls back to software keys; zones requiring HSM must
        // refuse signed answers (callers check `is_available()`).
        let hsm_manager = if dnssec.enabled || dnssec.hsm.enabled {
            let hsm = super::hsm::HsmManager::new();
            let ks_config = super::hsm::keystore_config_from_runtime(&dnssec.hsm);
            if let Err(e) = hsm.initialize(&ks_config) {
                tracing::warn!("Failed to initialize HSM (fail-closed, no fallback): {}", e);
            }
            Some(hsm)
        } else {
            None
        };

        let query_coalescer = if authoritative.query_coalescing.enabled {
            Some(Arc::new(
                super::query_coalesce::QueryCoalescer::with_config(
                    authoritative.query_coalescing.max_wait.as_millis() as u64,
                    authoritative.query_coalescing.max_entries,
                    authoritative.query_coalescing.entry_ttl.as_secs(),
                ),
            ))
        } else {
            None
        };

        let rrl_enabled = authoritative.rrl.enabled;

        // Phase 138: injected by composition rather than hardcoded. This is
        // the handle the mesh geo-derivation path reads
        // (`server/query.rs::resolve_from_mesh`); the firewall gets the same
        // handle below, so "the server can answer" and "the firewall can answer"
        // cannot drift apart.
        let geoip_lookup = country_lookup;

        let query_validator = DnsQueryValidator::from_config(
            authoritative.limits.max_query_size,
            16,
            63,
            255,
            authoritative.limits.max_records_per_response,
            authoritative.limits.max_response_size,
            authoritative.cache.max_ttl_secs_u32(),
        );

        // The built-in rule set has one definition (`DnsFirewall::from_runtime`)
        // so the authoritative and recursive listeners enforce the same policy.
        let firewall = if authoritative.firewall.enabled {
            let built = super::firewall::DnsFirewall::from_runtime(&authoritative.firewall)
                .unwrap_or_else(|error| {
                    // Unreachable for the built-in set (no rule carries an
                    // expiry). If it ever happens, keep the listener running but
                    // make the missing policy an error an operator sees.
                    tracing::error!("DNS firewall could not be built: {error}");
                    super::firewall::DnsFirewall::new()
                });
            let built = match geoip_lookup.as_ref() {
                Some(lookup) => built.with_country_lookup(Arc::clone(lookup)),
                None => built,
            };
            Some(Arc::new(RwLock::new(built)))
        } else {
            None
        };

        let mut connection_limits = super::limits::ConnectionLimits::new(
            authoritative.limits.max_tcp_connections,
            authoritative.limits.max_concurrent_queries,
            authoritative.limits.max_query_size,
            authoritative.limits.max_response_size,
            authoritative.limits.max_records_per_response,
            authoritative.limits.max_tcp_idle_time.as_secs(),
            authoritative.limits.max_tcp_query_time.as_secs(),
            authoritative.limits.enable_graceful_degradation,
        );
        connection_limits
            .set_max_encrypted_connections(authoritative.limits.max_encrypted_connections);
        let connection_limits = Arc::new(connection_limits);

        let ecs_filter_config = super::edns::EcsFilterConfig::from_runtime(&authoritative.ecs);

        // The DNS64 prefix is already parsed and validated at conversion time,
        // so no warn-and-default path remains here.
        let dns64_translator = authoritative.dns64.map(|dns64| {
            let core_config = super::dns64::Dns64Config {
                prefix: dns64.prefix,
                fallback_resolver: None,
                enabled: true,
                exclude_aaaa_synthesis: dns64.exclude_aaaa_synthesis,
            };
            super::dns64::Dns64Translator::new(core_config)
        });

        let require_cookie = authoritative.require_cookie;

        let server = Self {
            authoritative: Arc::new(authoritative),
            recursive: Arc::new(recursive),
            dnssec_runtime: Arc::new(dnssec),
            zones: Arc::new(ShardedZoneStore::new()),
            zone_trie: Arc::new(RwLock::new(super::zone_trie::ZoneTrie::new())),
            zone_index: Arc::new(RwLock::new(Vec::new())),
            zone_index_btree: Arc::new(RwLock::new(BTreeMap::new())),
            zone_index_dirty: Arc::new(AtomicBool::new(false)),
            rate_limiter,
            query_validator: Some(query_validator),
            firewall,
            connection_limits,
            geoip_lookup,
            shutdown_tx: None,
            shutdown_watcher_tx: None,
            cache,
            dnssec: dnssec_key_manager,
            signer_name,
            rrl_enabled,
            cert_resolver,
            dot_server: None,
            doh_server: None,
            doq_server: None,
            zone_transfer: None,
            ecs_filter_config,
            update_handler: None,
            notify_handler: None,
            hsm_manager,
            query_coalescer,
            anycast_manager: None,
            recursive_server: None,
            dns64_translator,
            acme_dns_challenges: LateBinding::empty(),
            cookie_server: Some(Arc::new(
                crate::cookie::DnsCookieServer::new().with_required(require_cookie),
            )),
            health: Arc::new(crate::health::DnsHealthChecker::new()),
            #[cfg(feature = "mesh")]
            mesh_registry: LateBinding::empty(),
        };

        server.init_health_state();
        server
    }

    /// Attach the ACME DNS-01 challenge capability.
    ///
    /// Prefer [`Self::set_acme_dns_challenges`]: composition holds the server
    /// as an `Arc<DnsServer>`, and this consuming builder only rebinds the
    /// temporary clone it is called on.
    pub fn with_acme_dns_challenges(self, challenges: Arc<dyn AcmeTxtChallenges>) -> Self {
        self.set_acme_dns_challenges(challenges);
        self
    }

    /// Bind the ACME DNS-01 challenge capability on the live server.
    ///
    /// Returns `true` if this call performed the binding, `false` if the
    /// capability was already bound (in which case the existing binding is
    /// kept).
    pub fn set_acme_dns_challenges(&self, challenges: Arc<dyn AcmeTxtChallenges>) -> bool {
        self.acme_dns_challenges
            .set(challenges, "ACME DNS-01 challenges")
    }

    /// The bound ACME DNS-01 challenge capability, if any.
    pub fn acme_dns_challenges(&self) -> Option<&Arc<dyn AcmeTxtChallenges>> {
        self.acme_dns_challenges.get()
    }

    pub fn with_cookie_server(
        mut self,
        cookie_server: Arc<crate::cookie::DnsCookieServer>,
    ) -> Self {
        self.cookie_server = Some(cookie_server);
        self
    }

    /// Access the health checker for read-only snapshots.
    pub fn health_checker(&self) -> Arc<crate::health::DnsHealthChecker> {
        self.health.clone()
    }

    /// Initialize health state. Called once at the end of `DnsServer::new()`.
    ///
    /// This function records **configuration intent** only. Realized
    /// capability flags are set by the code that actually builds the handler,
    /// binds the listener, or loads the key: setting them here from config is
    /// exactly the D34 failure this contract exists to prevent.
    fn init_health_state(&self) {
        // Cache state: if cache_enabled is false, the cache is not created
        // and the server cannot serve cached responses.
        self.health
            .set_cache_operational(self.authoritative.cache.enabled);

        use crate::health::DnsCapability;
        let zone_transfer = &self.authoritative.zone_transfer;
        self.health.set_capability_config_requested(
            DnsCapability::Axfr,
            !zone_transfer.allow_transfer.is_empty() || zone_transfer.allow_wildcard_transfer,
        );
        self.health
            .set_capability_config_requested(DnsCapability::Ixfr, zone_transfer.ixfr_enabled);
        self.health.set_capability_config_requested(
            DnsCapability::Update,
            self.authoritative.dynamic_update.enabled,
        );
        // NOTIFY activation is rejected by the persisted config gate and has
        // no runtime projection, so `DnsServer` never receives a request for
        // it. Reporting `false` states that, rather than inventing intent.
        self.health
            .set_capability_config_requested(DnsCapability::Notify, false);
        self.health.set_capability_config_requested(
            DnsCapability::DnssecSigning,
            self.dnssec_runtime.enabled,
        );
        self.health
            .set_capability_config_requested(DnsCapability::Recursive, self.recursive.enabled);
        self.health
            .set_capability_config_requested(DnsCapability::Dot, self.authoritative.dot.enabled);
        self.health
            .set_capability_config_requested(DnsCapability::Doh, self.authoritative.doh.enabled);
        self.health
            .set_capability_config_requested(DnsCapability::Doq, self.authoritative.doq.enabled);

        // DNSSEC signing is realized only by a loaded zone that holds a ZSK.
        // A configured-but-unloaded deployment reports `false`, and
        // `start()` re-evaluates after key initialization.
        self.health
            .set_dnssec_signing_enabled(self.has_signing_zone());

        // Recursive validation state. A forwarder that is trusted to validate
        // is `delegated`; only a locally validating recursor is `enabled`.
        let validation = if !self.recursive.enabled || !self.recursive.dnssec_validation {
            crate::health::DnssecValidationHealth::Disabled
        } else if self.recursive.performs_local_dnssec_validation {
            crate::health::DnssecValidationHealth::Enabled
        } else {
            crate::health::DnssecValidationHealth::Delegated
        };
        self.health.set_dnssec_validation(validation);

        // Transfer / update policy state. AXFR/IXFR/UPDATE handlers are
        // attached by composition, not by `new`, so their realized flags stay
        // false until `start()` observes the attached handlers.
        self.health
            .set_tsig_required(self.authoritative.zone_transfer.require_tsig);

        // Recursive: configured is not started. `Degraded` is the honest
        // pre-start state; only `start_recursive_server()` may report healthy.
        if self.recursive.enabled {
            self.health.set_recursive_degraded();
            self.health.set_circuit_breaker_open(false);
        } else {
            self.health.set_recursive_disabled();
        }
    }

    /// Whether at least one loaded zone holds a ZSK signing handle.
    fn has_signing_zone(&self) -> bool {
        let mut signing = false;
        self.zones.for_each(|_, zone| {
            if zone.zsk_key.is_some() {
                signing = true;
            }
        });
        signing
    }

    /// Append a firewall rule while the server is still mutable.
    ///
    /// Call before [`DnsServer::start`]; once listener tasks are spawned the
    /// firewall `Arc` is shared and further rules cannot be added.
    pub fn add_firewall_rule(
        &mut self,
        rule: super::firewall::DnsFirewallRule,
    ) -> Result<(), String> {
        let Some(firewall) = self.firewall.as_mut() else {
            return Err("DNS firewall is disabled".to_string());
        };
        let unique = Arc::get_mut(firewall).ok_or_else(|| {
            "DNS firewall is already shared; add rules before start()".to_string()
        })?;
        unique.get_mut().add_rule(rule)
    }
}
