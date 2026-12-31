use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Go 1.26 trace v2, also the writer format in Go 1.27. A generation
// contains a clock sync and two memory metrics on a synthetic processor.
// The timestamps and memory readings are real; there are no Go scheduler,
// goroutine or GC events from a Rust process.
pub(super) fn encode(start: SystemTime, duration: Duration, first: i64, last: i64) -> Vec<u8> {
    const SYNC: u8 = 50;
    const FREQUENCY: u8 = 8;
    const CLOCK_SNAPSHOT: u8 = 51;
    const PROC_STATUS: u8 = 13;
    const HEAP_ALLOC: u8 = 37;
    const END_GENERATION: u8 = 52;

    let wall = start.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut trace = b"go 1.26 trace\0\0\0".to_vec();
    let mut sync = vec![SYNC];
    event(&mut sync, FREQUENCY, &[1_000_000_000]);
    event(
        &mut sync,
        CLOCK_SNAPSHOT,
        &[0, 1, wall.as_secs(), wall.subsec_nanos().into()],
    );
    batch(&mut trace, u64::MAX, &sync);

    let mut metrics = Vec::new();
    event(&mut metrics, PROC_STATUS, &[0, 0, 1]); // Processor 0, running.
    event(&mut metrics, HEAP_ALLOC, &[1, first as u64]);
    event(
        &mut metrics,
        HEAP_ALLOC,
        &[duration.as_nanos() as u64, last as u64],
    );
    batch(&mut trace, 1, &metrics);
    trace.push(END_GENERATION);
    trace
}

fn batch(trace: &mut Vec<u8>, thread: u64, payload: &[u8]) {
    const EVENT_BATCH: u8 = 1;
    event(trace, EVENT_BATCH, &[1, thread, 1, payload.len() as u64]);
    trace.extend_from_slice(payload);
}

fn event(out: &mut Vec<u8>, kind: u8, fields: &[u64]) {
    out.push(kind);
    for &field in fields {
        prost::encoding::encode_varint(field, out);
    }
}
