//! Pure XTLS Vision padding-writer planning and TLS record helpers.

use super::{
    BUFFER_SIZE, PADDING_OVERHEAD, PaddingCommand, RandomSource, TestSeed, TrafficState, UUID_LEN,
    VisionError,
    filter::{TLS_APPLICATION_DATA_START, xtls_filter_tls},
    padding::xtls_padding,
};

/// Walks concatenated buffers as TLS records.
///
/// Mirrors Go `tlsRecordEnd(mb, skip, typ)`:
///
/// * `skip` bytes at the start of the buffers finish a record of type `typ`
///   from an earlier write.
/// * Returns the end offset of the last complete application-data record in
///   these buffers (`0` when there is none or when a handshake record is
///   present), how many bytes of the last record are still to come (`-1` when
///   the data is not valid TLS records or ends inside a record header), and
///   the type of the last record.
/// * Non-TLS input returns `(0, -1, 0)`.
pub fn tls_record_end<T: AsRef<[u8]>>(buffers: &[T], skip: i32, typ: u8) -> (i32, i32, u8) {
    let mut joined;
    let bytes = if let [buffer] = buffers {
        buffer.as_ref()
    } else {
        let total = buffers.iter().map(|buffer| buffer.as_ref().len()).sum();
        joined = Vec::with_capacity(total);
        for buffer in buffers {
            joined.extend_from_slice(buffer.as_ref());
        }
        &joined
    };
    let len = bytes.len();
    let mut end: i32 = 0;
    let mut i = usize::try_from(skip.max(0)).unwrap_or(usize::MAX);
    let mut handshake = skip > 0 && typ == 0x16;
    let mut last_type = typ;
    if skip > 0 && typ == 0x17 && i <= len {
        end = skip;
    }
    while i.saturating_add(5) <= len {
        let record_type = bytes[i];
        if !(0x14..=0x17).contains(&record_type) || bytes[i + 1] != 0x03 {
            return (0, -1, 0);
        }
        last_type = record_type;
        handshake = handshake || record_type == 0x16;
        let record_len = usize::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
        let Some(next) = i
            .checked_add(5)
            .and_then(|value| value.checked_add(record_len))
        else {
            return (0, -1, 0);
        };
        if record_type == 0x17 && next <= len {
            end = i32::try_from(next).unwrap_or(i32::MAX);
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < len {
        return (end, -1, 0);
    }
    let remaining = i
        .checked_sub(len)
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or(i32::MAX);
    (end, remaining, last_type)
}

/// Splits buffers before Vision padding so that none is at least
/// `BUFFER_SIZE - 21` bytes, mirroring Go `ReshapeMultiBuffer`.
///
/// A buffer at or above the threshold is cut at the last
/// `17 03 03` occurrence when it lies in `[21, 8171]`, otherwise in the middle
/// (`4096`). Buffers below the threshold are left untouched.
pub fn reshape_multi_buffer(buffers: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let threshold = BUFFER_SIZE - PADDING_OVERHEAD;
    let need_reshape = buffers.iter().any(|buffer| buffer.len() >= threshold);
    if !need_reshape {
        return buffers;
    }
    let mut reshaped = Vec::with_capacity(buffers.len() + 1);
    for mut buffer in buffers {
        if buffer.len() >= threshold {
            let marker = buffer
                .windows(TLS_APPLICATION_DATA_START.len())
                .rposition(|window| window == TLS_APPLICATION_DATA_START)
                .map(|index| i32::try_from(index).unwrap_or(i32::MAX))
                .unwrap_or(-1);
            let split = if !(PADDING_OVERHEAD as i32..=threshold as i32).contains(&marker) {
                BUFFER_SIZE / 2
            } else {
                marker as usize
            };
            let split = split.min(buffer.len());
            let tail = buffer.split_off(split);
            reshaped.push(buffer);
            reshaped.push(tail);
        } else {
            reshaped.push(buffer);
        }
    }
    reshaped
}

/// Result of planning one Vision writer batch without performing I/O.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WriterPlan {
    /// Buffers to write through the writer that was active when the call
    /// started (or through the raw connection if `switch_before_blocks` is
    /// true).
    pub blocks: Vec<Vec<u8>>,
    /// Raw buffers produced after a direct-copy switch inside this call (Go's
    /// recursive `WriteMultiBuffer(rest)` after `CommandPaddingDirect`). They
    /// must be written through the underlying raw connection after switching.
    pub raw_tail: Vec<Vec<u8>>,
    /// The pending direct-copy switch was consumed at entry: switch to the raw
    /// connection before writing `blocks`.
    pub switch_before_blocks: bool,
    /// Vision is in direct-copy mode after this call.
    pub direct_copy: bool,
}

impl WriterPlan {
    /// Reports whether the plan produces no bytes.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.raw_tail.is_empty()
    }
}

fn is_padding(state: &TrafficState, is_uplink: bool) -> bool {
    if is_uplink {
        state.outbound.is_padding
    } else {
        state.inbound.is_padding
    }
}

fn set_is_padding(state: &mut TrafficState, is_uplink: bool, value: bool) {
    if is_uplink {
        state.outbound.is_padding = value;
    } else {
        state.inbound.is_padding = value;
    }
}

pub(super) fn take_writer_switch(state: &mut TrafficState, is_uplink: bool) -> bool {
    if is_uplink {
        std::mem::take(&mut state.outbound.uplink_writer_direct_copy)
    } else {
        std::mem::take(&mut state.inbound.downlink_writer_direct_copy)
    }
}

fn set_writer_switch(state: &mut TrafficState, is_uplink: bool, value: bool) {
    if is_uplink {
        state.outbound.uplink_writer_direct_copy = value;
    } else {
        state.inbound.downlink_writer_direct_copy = value;
    }
}

fn split_buffers_at(buffers: &[Vec<u8>], end: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut head = Vec::new();
    let mut rest = Vec::new();
    let mut remaining = end;
    for buffer in buffers {
        if remaining == 0 {
            rest.push(buffer.clone());
        } else if buffer.len() <= remaining {
            head.push(buffer.clone());
            remaining -= buffer.len();
        } else {
            head.push(buffer[..remaining].to_vec());
            rest.push(buffer[remaining..].to_vec());
            remaining = 0;
        }
    }
    (head, rest)
}

/// Pure planner for Go `VisionWriter.WriteMultiBuffer`.
///
/// Holds only per-writer fields that Go keeps outside `TrafficState`:
/// `writeOnceUserUUID`, `recordRemaining`, `recordType`, `testseed` and the
/// persistent direct-copy writer mode. Caller-owned bytes are passed in and a
/// [`WriterPlan`] describes which bytes go through the current writer, which
/// raw bytes follow a direct switch, and whether the writer must switch to the
/// underlying raw connection.
///
/// Like Go:
///
/// * incoming buffers are first filtered by [`xtls_filter_tls`] while
///   `number_of_packet_to_filter > 0`;
/// * while `IsPadding` is set, buffers are split at complete TLS application
///   data record boundaries (`tls_record_end`), reshaped, and wrapped with
///   [`xtls_padding`];
/// * a complete TLS record ends padding (`CommandPaddingEnd`, or `Direct` when
///   `EnableXtls` is set) and switches following bytes to direct copy;
/// * when no TLS 1.2+ was detected and `NumberOfPacketToFilter <= 1`, padding
///   ends one packet early with `End` for compatibility with older receivers;
/// * the first padded block includes the 16-byte user UUID (write-once).
///
/// State and writer fields are updated only when the whole call succeeds, so a
/// random-source error leaves both untouched.
#[derive(Clone)]
pub struct VisionWriter {
    testseed: TestSeed,
    write_once_user_uuid: Option<[u8; UUID_LEN]>,
    record_remaining: i32,
    record_type: u8,
    direct_active: bool,
}

impl std::fmt::Debug for VisionWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisionWriter")
            .field("testseed", &self.testseed)
            .field("write_once_user_uuid", &"<redacted>")
            .field("record_remaining", &self.record_remaining)
            .field("record_type", &self.record_type)
            .field("direct_active", &self.direct_active)
            .finish()
    }
}

impl VisionWriter {
    /// Creates a writer planner copying the connection UUID from `state`.
    pub fn new(state: &TrafficState, testseed: TestSeed) -> Self {
        Self::with_options(Some(state.user_uuid), testseed)
    }

    /// Creates a writer planner with an explicit first-block UUID (or none).
    pub fn with_options(user_uuid: Option<[u8; UUID_LEN]>, testseed: TestSeed) -> Self {
        Self {
            testseed,
            write_once_user_uuid: user_uuid,
            record_remaining: 0,
            record_type: 0,
            direct_active: false,
        }
    }

    /// Returns the configured padding seed.
    pub const fn testseed(&self) -> TestSeed {
        self.testseed
    }

    /// Returns how many bytes of the last TLS record remain to come.
    pub const fn record_remaining(&self) -> i32 {
        self.record_remaining
    }

    /// Returns the type of the last tracked TLS record.
    pub const fn record_type(&self) -> u8 {
        self.record_type
    }

    /// Returns the UUID still waiting to be prepended to the first padding
    /// block, if any.
    pub const fn write_once_user_uuid(&self) -> Option<[u8; UUID_LEN]> {
        self.write_once_user_uuid
    }

    /// Reports whether the writer has switched (or been scheduled to switch)
    /// to direct raw copy.
    pub const fn direct_active(&self) -> bool {
        self.direct_active
    }

    /// Plans padding for Go's special empty `[nil]` marker buffer (long
    /// padding with empty content, used to camouflage the VLESS header before
    /// the first payload). If padding has already ended the plan is empty.
    pub fn plan_empty_padding<R: RandomSource + ?Sized>(
        &mut self,
        state: &mut TrafficState,
        is_uplink: bool,
        rng: &mut R,
    ) -> Result<WriterPlan, VisionError> {
        let mut work_state = state.clone();
        let mut work_writer = self.clone();
        let plan = work_writer.plan_empty_padding_inner(&mut work_state, is_uplink, rng)?;
        *state = work_state;
        *self = work_writer;
        Ok(plan)
    }

    fn plan_empty_padding_inner<R: RandomSource + ?Sized>(
        &mut self,
        state: &mut TrafficState,
        is_uplink: bool,
        rng: &mut R,
    ) -> Result<WriterPlan, VisionError> {
        let switch_before_blocks = take_writer_switch(state, is_uplink);
        if switch_before_blocks {
            self.direct_active = true;
        }
        let mut blocks = Vec::new();
        if is_padding(state, is_uplink) {
            let block = xtls_padding(
                &[],
                PaddingCommand::Continue,
                Some(&mut self.write_once_user_uuid),
                true,
                &self.testseed,
                rng,
            )?;
            blocks.push(block);
        }
        Ok(WriterPlan {
            blocks,
            raw_tail: Vec::new(),
            switch_before_blocks,
            direct_copy: self.direct_active,
        })
    }

    /// Plans one Go `VisionWriter.WriteMultiBuffer` call over `buffers`.
    ///
    /// `is_uplink` matches Go's flag: `true` uses `Outbound` writer state
    /// (client uplink), `false` uses `Inbound` writer state (server downlink).
    pub fn plan_write<R: RandomSource + ?Sized>(
        &mut self,
        state: &mut TrafficState,
        is_uplink: bool,
        buffers: &[Vec<u8>],
        rng: &mut R,
    ) -> Result<WriterPlan, VisionError> {
        self.plan_write_owned(state, is_uplink, buffers.to_vec(), rng)
    }

    // The async wrapper already owns its single buffer. Move it into the
    // transactional planner instead of cloning the payload a second time.
    pub(super) fn plan_write_owned<R: RandomSource + ?Sized>(
        &mut self,
        state: &mut TrafficState,
        is_uplink: bool,
        buffers: Vec<Vec<u8>>,
        rng: &mut R,
    ) -> Result<WriterPlan, VisionError> {
        let mut work_state = state.clone();
        let mut work_writer = self.clone();
        let plan = work_writer.plan_write_inner(&mut work_state, is_uplink, buffers, rng)?;
        *state = work_state;
        *self = work_writer;
        Ok(plan)
    }

    fn plan_write_inner<R: RandomSource + ?Sized>(
        &mut self,
        state: &mut TrafficState,
        is_uplink: bool,
        mut mb: Vec<Vec<u8>>,
        rng: &mut R,
    ) -> Result<WriterPlan, VisionError> {
        let switch_before_blocks = take_writer_switch(state, is_uplink);
        if switch_before_blocks {
            self.direct_active = true;
        }

        if state.number_of_packet_to_filter > 0 {
            if let [buffer] = mb.as_slice() {
                xtls_filter_tls(state, &[buffer]);
            } else {
                let refs: Vec<&[u8]> = mb.iter().map(Vec::as_slice).collect();
                xtls_filter_tls(state, &refs);
            }
        }

        let mut raw_tail: Vec<Vec<u8>> = Vec::new();

        if is_padding(state, is_uplink) {
            let (end, remaining, last_type) =
                tls_record_end(&mb, self.record_remaining.max(0), self.record_type);
            self.record_remaining = remaining;
            self.record_type = last_type;
            let total: usize = mb.iter().map(Vec::len).sum();
            let is_complete = state.is_tls && end > 0;
            let mut rest: Vec<Vec<u8>> = Vec::new();
            if is_complete && (end as usize) < total {
                let (head, tail) = split_buffers_at(&mb, end as usize);
                mb = head;
                rest = tail;
            }
            mb = reshape_multi_buffer(mb);
            let mut long_padding = state.is_tls;
            let mut index = 0usize;
            while index < mb.len() {
                if is_complete {
                    if state.enable_xtls {
                        set_writer_switch(state, is_uplink, true);
                        self.direct_active = true;
                    }
                    let mut command = PaddingCommand::Continue;
                    if index == mb.len() - 1 {
                        command = PaddingCommand::End;
                        if state.enable_xtls {
                            command = PaddingCommand::Direct;
                        }
                    }
                    mb[index] = xtls_padding(
                        &mb[index],
                        command,
                        Some(&mut self.write_once_user_uuid),
                        true,
                        &self.testseed,
                        rng,
                    )?;
                    set_is_padding(state, is_uplink, false);
                    long_padding = false;
                    index += 1;
                    continue;
                } else if !state.is_tls12_or_above && state.number_of_packet_to_filter <= 1 {
                    set_is_padding(state, is_uplink, false);
                    mb[index] = xtls_padding(
                        &mb[index],
                        PaddingCommand::End,
                        Some(&mut self.write_once_user_uuid),
                        long_padding,
                        &self.testseed,
                        rng,
                    )?;
                    break;
                }
                let mut command = PaddingCommand::Continue;
                if index == mb.len() - 1 && !is_padding(state, is_uplink) {
                    command = PaddingCommand::End;
                    if state.enable_xtls {
                        command = PaddingCommand::Direct;
                    }
                }
                mb[index] = xtls_padding(
                    &mb[index],
                    command,
                    Some(&mut self.write_once_user_uuid),
                    long_padding,
                    &self.testseed,
                    rng,
                )?;
                index += 1;
            }

            if !rest.is_empty() {
                // Go recursively calls WriteMultiBuffer(rest). Padding is
                // already false; the recursive entry consumes a pending
                // direct switch, runs the filter if still active, and writes
                // the rest raw on the (possibly newly switched) writer.
                let recursive_switch = take_writer_switch(state, is_uplink);
                if recursive_switch {
                    self.direct_active = true;
                }
                if state.number_of_packet_to_filter > 0 {
                    let refs: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
                    xtls_filter_tls(state, &refs);
                }
                if recursive_switch {
                    raw_tail = rest;
                } else {
                    mb.extend(rest);
                }
            }
        }

        Ok(WriterPlan {
            blocks: mb,
            raw_tail,
            switch_before_blocks,
            direct_copy: self.direct_active,
        })
    }
}
