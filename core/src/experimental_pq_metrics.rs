//! PQ-native counterparts of the conventional slot metrics.
//!
//! Stock PoH/fetch/FEC/fast-finalization fields are intentionally absent when
//! their meaning does not apply. All times suffixed `_us` (including stock
//! replay fields) are microseconds. Event timestamps are observations at the
//! callback, not proof of peer delivery. Commitments are fields, never tags.
use {
    solana_metrics::datapoint::DataPoint,
    std::{
        fmt::Write,
        sync::OnceLock,
        time::{Instant, SystemTime, UNIX_EPOCH},
    },
};

pub(crate) type Commitment = [u8; 48];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Context {
    pub slot: u64,
    pub block: Option<Commitment>,
    pub candidate: Option<Commitment>,
    pub parent: Option<Commitment>,
    /// A fixed call-site value: producer, receiver, or consensus.
    pub role: &'static str,
}

/// Genuine per-slot offsets from the caller's SAME monotonic tracking origin.
/// Missing milestones stay absent, rather than being reported as zero.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LifecycleOffsets {
    pub first_shred: Option<u64>,
    pub parent_ready: Option<u64>,
    pub vote_notarize: Option<u64>,
    pub vote_skip: Option<u64>,
    pub finalized: Option<u64>,
    pub is_fast_finalization: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReceiveStats {
    pub shreds: u64,
    pub payload_bytes: u64,
    /// First accepted DATA frame to authenticated complete reconstruction.
    /// This is NOT inferred from reconstruction job duration.
    pub first_frame_to_complete_us: Option<u64>,
    pub authentication_us: Option<u64>,
    pub reconstruction_us: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NativeStats {
    pub transactions: u64,
    pub payload_bytes: u64,
    pub total_us: u64,
    pub private_child_us: u64,
    pub native_execute_us: u64,
    pub bridge_us: u64,
    pub freeze_us: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BatchStats {
    pub index: u64,
    pub transactions: u64,
    pub payload_bytes: u64,
    pub total_us: Option<u64>,
    pub native_execute_us: Option<u64>,
    pub bridge_us: Option<u64>,
    /// Oldest completed native chunk to this codec batch starting work. Includes
    /// coalescing and codec backpressure; does not measure network delivery.
    pub completed_to_codec_start_us: Option<u64>,
    /// Whole batch seal wrapper, not isolated vendor Falcon CPU.
    pub seal_us: Option<u64>,
    pub frame_encode_us: Option<u64>,
    pub stream_queue_wait_us: Option<u64>,
}

#[derive(Clone, Copy)]
struct Stamp {
    wall: SystemTime,
    unix_us: u128,
    process_monotonic_us: u128,
}

impl Stamp {
    fn now() -> Self {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let origin = ORIGIN.get_or_init(Instant::now);
        let process_monotonic_us = origin.elapsed().as_micros();
        let wall = SystemTime::now();
        Self {
            wall,
            unix_us: wall
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros(),
            process_monotonic_us,
        }
    }
}

fn hex(value: &Commitment) -> String {
    let mut encoded = String::with_capacity(96);
    for byte in value {
        write!(encoded, "{byte:02x}").expect("String formatting cannot fail");
    }
    encoded
}

fn integer(point: &mut DataPoint, key: &'static str, value: u128, saturated: &mut bool) {
    *saturated |= value > i64::MAX as u128;
    point.add_field_i64(key, value.min(i64::MAX as u128) as i64);
}

fn optional(point: &mut DataPoint, key: &'static str, value: Option<u64>, saturated: &mut bool) {
    if let Some(value) = value {
        integer(point, key, u128::from(value), saturated);
    }
}

fn point(name: &'static str, context: Context, stamp: Stamp) -> (DataPoint, bool) {
    let mut point = DataPoint::new(name);
    point.timestamp = stamp.wall;
    point.add_tag("pipeline", "pq");
    point.add_tag("execution_backend", "parallel_native_batches");
    point.add_tag("role", context.role);
    point.add_field_i64("schema_version", 1);
    let mut saturated = false;
    integer(&mut point, "slot", u128::from(context.slot), &mut saturated);
    integer(&mut point, "event_unix_us", stamp.unix_us, &mut saturated);
    integer(
        &mut point,
        "process_monotonic_us",
        stamp.process_monotonic_us,
        &mut saturated,
    );
    for (key, value) in [
        ("block_commitment", context.block),
        ("payload_candidate", context.candidate),
        ("parent_commitment", context.parent),
    ] {
        if let Some(value) = value {
            point.add_field_str(key, &hex(&value));
        }
    }
    point.add_field_bool("block_identity_known", context.block.is_some());
    (point, saturated)
}

fn receive_point(context: Context, stats: ReceiveStats, stamp: Stamp) -> DataPoint {
    let (mut point, mut saturated) = point("shred_insert_is_full", context, stamp);
    point.add_tag("completion_scope", "authenticated_pq_witness_reconstructed");
    point.add_field_bool("is_full", true);
    point.add_field_bool(
        "first_frame_time_known",
        stats.first_frame_to_complete_us.is_some(),
    );
    integer(
        &mut point,
        "total_shreds",
        u128::from(stats.shreds),
        &mut saturated,
    );
    integer(
        &mut point,
        "payload_bytes",
        u128::from(stats.payload_bytes),
        &mut saturated,
    );
    optional(
        &mut point,
        "first_frame_to_complete_us",
        stats.first_frame_to_complete_us,
        &mut saturated,
    );
    optional(
        &mut point,
        "total_time_ms",
        stats.first_frame_to_complete_us.map(|us| us / 1_000),
        &mut saturated,
    );
    optional(
        &mut point,
        "authentication_us",
        stats.authentication_us,
        &mut saturated,
    );
    optional(
        &mut point,
        "reconstruction_us",
        stats.reconstruction_us,
        &mut saturated,
    );
    point.add_field_bool("numeric_saturated", saturated);
    point
}

fn native_point(context: Context, stats: NativeStats, stamp: Stamp) -> DataPoint {
    native_point_scoped(context, stats, stamp, "pq_private_candidate")
}

fn native_point_scoped(
    context: Context,
    stats: NativeStats,
    stamp: Stamp,
    scope: &'static str,
) -> DataPoint {
    let (mut point, mut saturated) = point("replay-slot-stats", context, stamp);
    point.add_tag("replay_scope", scope);
    for (key, value) in [
        ("total_transactions", stats.transactions),
        ("payload_bytes", stats.payload_bytes),
        ("replay_total_elapsed", stats.total_us),
        ("execute_batches_us", stats.native_execute_us),
        ("private_child_us", stats.private_child_us),
        ("native_execute_us", stats.native_execute_us),
        ("bridge_us", stats.bridge_us),
        ("freeze_us", stats.freeze_us),
    ] {
        integer(&mut point, key, u128::from(value), &mut saturated);
    }
    point.add_field_bool("numeric_saturated", saturated);
    point
}

fn lifecycle_point(
    context: Context,
    event: &'static str,
    offsets: LifecycleOffsets,
    stamp: Stamp,
) -> DataPoint {
    let (mut point, mut saturated) = point("event_handler_slot_tracking", context, stamp);
    point.add_tag("event", event);
    for (key, value) in [
        ("first_shred", offsets.first_shred),
        ("parent_ready", offsets.parent_ready),
        ("vote_notarize", offsets.vote_notarize),
        ("vote_skip", offsets.vote_skip),
        ("finalized", offsets.finalized),
    ] {
        optional(&mut point, key, value, &mut saturated);
    }
    if let Some(value) = offsets.is_fast_finalization {
        point.add_field_bool("is_fast_finalization", value);
    }
    point.add_field_bool(
        "slot_relative_offsets_provided",
        offsets.first_shred.is_some()
            || offsets.parent_ready.is_some()
            || offsets.vote_notarize.is_some()
            || offsets.vote_skip.is_some()
            || offsets.finalized.is_some(),
    );
    point.add_field_bool("numeric_saturated", saturated);
    point
}

fn batch_point(context: Context, stats: BatchStats, stamp: Stamp) -> DataPoint {
    let (mut point, mut saturated) = point("pq_stream_batch", context, stamp);
    for (key, value) in [
        ("batch_index", stats.index),
        ("transactions", stats.transactions),
        ("payload_bytes", stats.payload_bytes),
    ] {
        integer(&mut point, key, u128::from(value), &mut saturated);
    }
    for (key, value) in [
        ("total_us", stats.total_us),
        ("native_execute_us", stats.native_execute_us),
        ("bridge_us", stats.bridge_us),
        (
            "completed_to_codec_start_us",
            stats.completed_to_codec_start_us,
        ),
        ("seal_wrapper_us", stats.seal_us),
        ("frame_encode_us", stats.frame_encode_us),
        ("stream_queue_wait_us", stats.stream_queue_wait_us),
    ] {
        optional(&mut point, key, value, &mut saturated);
    }
    point.add_field_bool("numeric_saturated", saturated);
    point
}

fn emit(point: DataPoint) {
    // Explicit submit is independent of the datapoint_info! logging gate.
    // Do not inspect, interpolate or log the metrics credential value.
    log::info!(target: "solana_core::experimental_pq", "PQ telemetry {point}");
    if std::env::var_os("SOLANA_METRICS_CONFIG").is_some() {
        solana_metrics::submit(point, log::Level::Info);
    }
}

pub(crate) fn receive_complete(context: Context, stats: ReceiveStats) {
    emit(receive_point(context, stats, Stamp::now()));
}

pub(crate) fn native_complete(context: Context, stats: NativeStats) {
    emit(native_point(context, stats, Stamp::now()));
}

/// Whole-payload cache-miss execution, including cold journal replay. No DATA
/// arrival, PoH verification or finalized-only scope is implied by this row.
pub(crate) fn native_complete_whole(context: Context, stats: NativeStats) {
    emit(native_point_scoped(
        context,
        stats,
        Stamp::now(),
        "pq_whole_candidate",
    ));
}

/// Event is a fixed low-cardinality literal supplied by the runtime call site.
/// Useful values include parent_ready, producer_dispatch, sealing_complete,
/// producer_complete, proposal_published, native_candidate_complete,
/// notarize_vote_queued, final_vote_queued, consensus_finalized, archive_complete.
/// No peer-delivery acknowledgement is implied by proposal_published.
pub(crate) fn lifecycle(context: Context, event: &'static str, offsets: LifecycleOffsets) {
    let point = lifecycle_point(context, event, offsets, Stamp::now());
    let mut fidelity = point.clone();
    fidelity.name = "pq_slot_lifecycle";
    emit(point);
    emit(fidelity);
}

pub(crate) fn stream_batch(context: Context, stats: BatchStats) {
    emit(batch_point(context, stats, Stamp::now()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Context {
        Context {
            slot: 42,
            block: Some([0xab; 48]),
            candidate: Some([0xcd; 48]),
            parent: Some([0xef; 48]),
            role: "receiver",
        }
    }

    fn stamp() -> Stamp {
        Stamp {
            wall: UNIX_EPOCH,
            unix_us: 123_456,
            process_monotonic_us: 654,
        }
    }

    fn field<'a>(point: &'a DataPoint, key: &str) -> Option<&'a str> {
        point
            .fields
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn missing_receive_origin_is_omitted_not_zero_or_reconstruction_duration() {
        let stats = ReceiveStats {
            shreds: 19,
            payload_bytes: 1024,
            first_frame_to_complete_us: None,
            authentication_us: None,
            reconstruction_us: Some(700),
        };
        let point = receive_point(context(), stats, stamp());
        assert_eq!(point.name, "shred_insert_is_full");
        assert_eq!(field(&point, "total_time_ms"), None);
        assert_eq!(field(&point, "first_frame_to_complete_us"), None);
        assert_eq!(field(&point, "authentication_us"), None);
        assert_eq!(field(&point, "first_frame_time_known"), Some("false"));
        assert_eq!(field(&point, "reconstruction_us"), Some("700i"));
        let known = receive_point(
            context(),
            ReceiveStats {
                first_frame_to_complete_us: Some(12_345),
                ..stats
            },
            stamp(),
        );
        assert_eq!(field(&known, "total_time_ms"), Some("12i"));
        assert_eq!(field(&known, "first_frame_to_complete_us"), Some("12345i"));
        let missing = receive_point(
            context(),
            ReceiveStats {
                reconstruction_us: None,
                ..stats
            },
            stamp(),
        );
        assert_eq!(field(&missing, "reconstruction_us"), None);
        let zero = receive_point(
            context(),
            ReceiveStats {
                reconstruction_us: Some(0),
                ..stats
            },
            stamp(),
        );
        assert_eq!(field(&zero, "reconstruction_us"), Some("0i"));
    }

    #[test]
    fn replay_metric_preserves_units_and_omits_unavailable_stock_stages() {
        let point = native_point(
            context(),
            NativeStats {
                transactions: 17,
                payload_bytes: 2000,
                total_us: 5000,
                private_child_us: 200,
                native_execute_us: 2100,
                bridge_us: 1900,
                freeze_us: 800,
            },
            stamp(),
        );
        assert_eq!(point.name, "replay-slot-stats");
        assert_eq!(field(&point, "replay_total_elapsed"), Some("5000i"));
        assert_eq!(field(&point, "execute_batches_us"), Some("2100i"));
        for absent in [
            "entry_poh_verification_time",
            "fetch_entries_time",
            "total_entries",
            "confirmation_time_us",
        ] {
            assert_eq!(field(&point, absent), None);
        }
        assert!(point.tags.contains(&("pipeline", "pq".to_string())));
        assert!(
            point
                .tags
                .contains(&("execution_backend", "parallel_native_batches".to_string()))
        );
    }

    #[test]
    fn whole_candidate_metric_preserves_real_units_and_missing_candidate_identity() {
        let mut context = context();
        context.candidate = None;
        let point = native_point_scoped(
            context,
            NativeStats {
                transactions: 2,
                payload_bytes: 800,
                total_us: 1234,
                private_child_us: 11,
                native_execute_us: 900,
                bridge_us: 222,
                freeze_us: 17,
            },
            stamp(),
            "pq_whole_candidate",
        );
        assert!(
            point
                .tags
                .contains(&("replay_scope", "pq_whole_candidate".to_string()))
        );
        assert_eq!(field(&point, "replay_total_elapsed"), Some("1234i"));
        assert_eq!(field(&point, "execute_batches_us"), Some("900i"));
        assert_eq!(field(&point, "payload_candidate"), None);
        assert_eq!(field(&point, "entry_poh_verification_time"), None);
        assert!(field(&point, "block_commitment").is_some());
        assert!(field(&point, "parent_commitment").is_some());
    }

    #[test]
    fn lifecycle_retains_full_width_identity_without_high_cardinality_tags() {
        let point = lifecycle_point(
            context(),
            "consensus_finalized",
            LifecycleOffsets {
                first_shred: Some(0),
                finalized: Some(500),
                ..LifecycleOffsets::default()
            },
            stamp(),
        );
        assert_eq!(
            field(&point, "block_commitment"),
            Some(format!("\"{}\"", "ab".repeat(48)).as_str())
        );
        assert_eq!(field(&point, "finalized"), Some("500i"));
        assert_eq!(field(&point, "first_shred"), Some("0i"));
        assert_eq!(field(&point, "vote_skip"), None);
        assert_eq!(field(&point, "is_fast_finalization"), None);
        assert!(
            !point
                .tags
                .iter()
                .any(|(key, _)| key.contains("commitment") || *key == "slot")
        );
        let early = lifecycle_point(
            Context {
                block: None,
                ..context()
            },
            "producer_dispatch",
            LifecycleOffsets::default(),
            stamp(),
        );
        assert_eq!(field(&early, "block_commitment"), None);
        assert_eq!(
            field(&early, "payload_candidate"),
            Some(format!("\"{}\"", "cd".repeat(48)).as_str())
        );
        assert_eq!(
            field(&early, "slot_relative_offsets_provided"),
            Some("false")
        );
    }

    #[test]
    fn integer_saturation_is_explicit_and_preserves_unsigned_order() {
        let point = lifecycle_point(
            Context {
                slot: u64::MAX,
                ..context()
            },
            "archive_complete",
            LifecycleOffsets {
                finalized: Some(u64::MAX),
                ..LifecycleOffsets::default()
            },
            Stamp {
                unix_us: u128::MAX,
                process_monotonic_us: u128::MAX,
                ..stamp()
            },
        );
        assert_eq!(field(&point, "numeric_saturated"), Some("true"));
        assert_eq!(field(&point, "slot"), Some("9223372036854775807i"));
        assert_eq!(field(&point, "finalized"), Some("9223372036854775807i"));
    }

    #[test]
    fn batch_measurements_keep_unknowns_absent_and_zero_observations_real() {
        let point = batch_point(
            context(),
            BatchStats {
                index: 3,
                transactions: 0,
                payload_bytes: 0,
                native_execute_us: Some(0),
                seal_us: Some(99),
                ..BatchStats::default()
            },
            stamp(),
        );
        assert_eq!(field(&point, "batch_index"), Some("3i"));
        assert_eq!(field(&point, "native_execute_us"), Some("0i"));
        assert_eq!(field(&point, "total_us"), None);
        assert_eq!(field(&point, "completed_to_codec_start_us"), None);
        assert_eq!(field(&point, "seal_wrapper_us"), Some("99i"));
        assert_eq!(field(&point, "numeric_saturated"), Some("false"));
    }
}
