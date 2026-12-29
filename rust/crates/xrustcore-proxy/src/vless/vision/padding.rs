//! XTLS Vision padding blocks: encoder and streaming decoder.

use super::{
    BUFFER_SIZE, PaddingCommand, RandomSource, TestSeed, TrafficState, UUID_LEN, VisionError,
};

/// Length of the fixed padding block header (`command + content_len + padding_len`).
pub const PADDING_HEADER_LEN: usize = 5;
/// Maximum per-block overhead reserved by Go `XtlsPadding`: 16-byte UUID plus
/// the 5-byte header. Go reserves this amount even after the UUID was sent.
pub const PADDING_OVERHEAD: usize = UUID_LEN + PADDING_HEADER_LEN;
/// Minimum bytes needed to recognize the first padding block in Go
/// (`16`-byte UUID plus `5`-byte header).
pub const UNPAD_INITIAL_MIN_LEN: usize = PADDING_OVERHEAD;

/// Event produced when a padding block finishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnpadEvent {
    /// A `Continue` block ended; another padded block follows.
    Continue,
    /// An `End` block ended; the rest of the stream is raw (through the
    /// current writer).
    End,
    /// A `Direct` block ended; the peer switched to direct raw copy.
    SwitchToDirect,
    /// A block with a command other than Continue, End or Direct ended.
    ///
    /// Matching Go's buffer decoder, the block body is consumed, trailing
    /// bytes are passed through raw and the parser resets to its initial
    /// state. Go only logs this condition in `VisionReader`.
    UnknownCommand(u8),
}

/// Result of feeding bytes to [`xtls_unpadding`] or [`finish_unpadding`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnpadOutput {
    /// Decoded content bytes (including any raw tail after End/Direct/unknown
    /// commands).
    pub content: Vec<u8>,
    /// Block completion signals in wire order.
    pub events: Vec<UnpadEvent>,
}

impl UnpadOutput {
    /// Reports whether a Direct block switched this direction to direct copy.
    pub fn switched_to_direct(&self) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, UnpadEvent::SwitchToDirect))
    }
}

/// Draws a uniform value in `[0, max)` using the same rejection-sampling
/// algorithm as Go's `crypto/rand.Int`.
///
/// This makes deterministic padding byte-for-byte reproducible against Go
/// when the same random byte stream is supplied. A zero `max` is rejected like
/// Go (`max <= 0` is an error).
pub fn random_below<R: RandomSource + ?Sized>(rng: &mut R, max: u32) -> Result<u32, VisionError> {
    if max == 0 {
        return Err(VisionError::InvalidTestSeed(0));
    }
    let max_minus_one = max - 1;
    let bit_len = 32 - max_minus_one.leading_zeros();
    if bit_len == 0 {
        return Ok(0);
    }
    let byte_len = bit_len.div_ceil(8) as usize;
    let top_bits = bit_len % 8;
    let mask = if top_bits == 0 {
        u8::MAX
    } else {
        ((1u16 << top_bits) - 1) as u8
    };
    let mut bytes = [0u8; 4];
    loop {
        rng.fill_bytes(&mut bytes[..byte_len])?;
        bytes[0] &= mask;
        let mut value = 0u32;
        for &byte in &bytes[..byte_len] {
            value = (value << 8) | u32::from(byte);
        }
        if value < max {
            return Ok(value);
        }
    }
}

/// Encodes one XTLS Vision padding block.
///
/// Wire layout:
///
/// ```text
/// [optional 16-byte UUID, only on the first block]
/// command u8 | content_len u16 BE | padding_len u16 BE | content | zero padding
/// ```
///
/// Matching Go `XtlsPadding`:
///
/// * The first block prepends the UUID when `user_uuid` is `Some(Some(uuid))`
///   and clears the slot (write-once). Passing `Some(&mut None)` writes no
///   UUID; passing `None` is Go's nil pointer.
/// * Long padding is used when `long_padding && content.len() < seed[0]`:
///   `padding_len = rand_below(seed[1]) + seed[2] - content.len()`. Otherwise
///   `padding_len = rand_below(seed[3])`.
/// * `padding_len` is clamped to `0..=BUFFER_SIZE - 21 - content.len()`.
///   Negative values produced by unusual custom seeds are clamped to zero
///   instead of triggering Go's slice-extension panic.
/// * Content larger than `BUFFER_SIZE - 21 = 8171` returns
///   [`VisionError::ContentTooLarge`] before touching the UUID slot.
///
/// The random draws use [`random_below`], which matches Go `crypto/rand.Int`
/// byte consumption for a supplied [`RandomSource`].
pub fn xtls_padding<R: RandomSource + ?Sized>(
    content: &[u8],
    command: PaddingCommand,
    user_uuid: Option<&mut Option<[u8; UUID_LEN]>>,
    long_padding: bool,
    testseed: &TestSeed,
    rng: &mut R,
) -> Result<Vec<u8>, VisionError> {
    let content_len = content.len();
    if content_len > BUFFER_SIZE - PADDING_OVERHEAD {
        return Err(VisionError::ContentTooLarge {
            len: content_len,
            max: BUFFER_SIZE - PADDING_OVERHEAD,
        });
    }
    let seed = testseed.values();
    let raw_padding = if (content_len as i64) < i64::from(seed[0]) && long_padding {
        if seed[1] == 0 {
            return Err(VisionError::InvalidTestSeed(1));
        }
        let value = i64::from(random_below(rng, seed[1])?);
        value + i64::from(seed[2]) - content_len as i64
    } else {
        if seed[3] == 0 {
            return Err(VisionError::InvalidTestSeed(3));
        }
        i64::from(random_below(rng, seed[3])?)
    };
    let max_padding = (BUFFER_SIZE - PADDING_OVERHEAD - content_len) as i64;
    let padding_len = raw_padding.clamp(0, max_padding) as usize;

    let mut out = Vec::with_capacity(PADDING_OVERHEAD + content_len + padding_len);
    if let Some(slot) = user_uuid
        && let Some(uuid) = slot.take()
    {
        out.extend_from_slice(&uuid);
    }
    out.push(command.as_u8());
    out.extend_from_slice(&(content_len as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    Ok(out)
}

struct PaddingReadView<'a> {
    within_padding_buffers: &'a mut bool,
    direct_copy: &'a mut bool,
    remaining_command: &'a mut i32,
    remaining_content: &'a mut i32,
    remaining_padding: &'a mut i32,
    current_command: &'a mut i32,
    pending_initial: &'a mut Vec<u8>,
}

fn padding_read_view(state: &mut TrafficState, is_uplink: bool) -> PaddingReadView<'_> {
    if is_uplink {
        let state = &mut state.inbound;
        PaddingReadView {
            within_padding_buffers: &mut state.within_padding_buffers,
            direct_copy: &mut state.uplink_reader_direct_copy,
            remaining_command: &mut state.remaining_command,
            remaining_content: &mut state.remaining_content,
            remaining_padding: &mut state.remaining_padding,
            current_command: &mut state.current_command,
            pending_initial: &mut state.pending_initial,
        }
    } else {
        let state = &mut state.outbound;
        PaddingReadView {
            within_padding_buffers: &mut state.within_padding_buffers,
            direct_copy: &mut state.downlink_reader_direct_copy,
            remaining_command: &mut state.remaining_command,
            remaining_content: &mut state.remaining_content,
            remaining_padding: &mut state.remaining_padding,
            current_command: &mut state.current_command,
            pending_initial: &mut state.pending_initial,
        }
    }
}

fn is_initial_state(view: &PaddingReadView<'_>) -> bool {
    *view.remaining_command == -1 && *view.remaining_content == -1 && *view.remaining_padding == -1
}

fn reset_to_initial(view: &mut PaddingReadView<'_>) {
    *view.remaining_command = -1;
    *view.remaining_content = -1;
    *view.remaining_padding = -1;
}

enum BlockDone {
    Continue,
    RawTail,
}

fn finish_block(view: &mut PaddingReadView<'_>, out: &mut UnpadOutput, tail: &[u8]) -> BlockDone {
    let command = *view.current_command;
    match PaddingCommand::try_from(command as u8) {
        Ok(PaddingCommand::Continue) => {
            out.events.push(UnpadEvent::Continue);
            *view.remaining_command = PADDING_HEADER_LEN as i32;
            BlockDone::Continue
        }
        Ok(PaddingCommand::End) => {
            out.events.push(UnpadEvent::End);
            reset_to_initial(view);
            *view.within_padding_buffers = false;
            out.content.extend_from_slice(tail);
            BlockDone::RawTail
        }
        Ok(PaddingCommand::Direct) => {
            out.events.push(UnpadEvent::SwitchToDirect);
            reset_to_initial(view);
            *view.within_padding_buffers = false;
            *view.direct_copy = true;
            out.content.extend_from_slice(tail);
            BlockDone::RawTail
        }
        Err(_) => {
            let unknown = command as u8;
            out.events.push(UnpadEvent::UnknownCommand(unknown));
            reset_to_initial(view);
            // Go leaves WithinPaddingBuffers unchanged for an unknown command.
            out.content.extend_from_slice(tail);
            BlockDone::RawTail
        }
    }
}

/// Streaming XTLS Vision unpadding decoder.
///
/// State lives in [`TrafficState`] (selected by `is_uplink`, matching Go
/// `XtlsUnpadding(b, state, isUplink)`). The function accepts arbitrary
/// chunk sizes: a split UUID, split 5-byte header, split content and split
/// padding are all reassembled correctly. Unlike Go's buffer function, which
/// requires at least 21 bytes in one buffer to recognize the first block,
/// partial initial UUID/header bytes are retained in the direction state up to
/// 21 bytes.
///
/// On `Direct` the direction's reader direct-copy flag is set and
/// `WithinPaddingBuffers` becomes `false`; on `End` only
/// `WithinPaddingBuffers` becomes `false`. Subsequent bytes are passed
/// through raw. `RemainingCommand`, `RemainingContent` and
/// `RemainingPadding` are updated as bytes are consumed.
///
/// Content is emitted incrementally: if a block's content is split across
/// calls, each call returns the portion available so far. No allocation is
/// made from untrusted header lengths; partial content is bounded by the
/// `u16` wire fields.
pub fn xtls_unpadding(state: &mut TrafficState, input: &[u8], is_uplink: bool) -> UnpadOutput {
    let user_uuid = state.user_uuid;
    let mut out = UnpadOutput::default();
    let mut view = padding_read_view(state, is_uplink);

    if !*view.within_padding_buffers {
        view.pending_initial.clear();
        out.content.extend_from_slice(input);
        return out;
    }

    let mut pos = 0usize;

    if is_initial_state(&view) {
        while view.pending_initial.len() < UUID_LEN {
            let Some(&byte) = input.get(pos) else {
                return out;
            };
            let index = view.pending_initial.len();
            if byte != user_uuid[index] {
                out.content
                    .extend_from_slice(view.pending_initial.as_slice());
                view.pending_initial.clear();
                out.content.extend_from_slice(&input[pos..]);
                return out;
            }
            view.pending_initial.push(byte);
            pos += 1;
        }
        while view.pending_initial.len() < UNPAD_INITIAL_MIN_LEN {
            let Some(&byte) = input.get(pos) else {
                return out;
            };
            view.pending_initial.push(byte);
            pos += 1;
        }

        let (content_len, padding_len) = {
            let pending = &view.pending_initial;
            let content = u16::from_be_bytes([pending[17], pending[18]]);
            let padding = u16::from_be_bytes([pending[19], pending[20]]);
            (i32::from(content), i32::from(padding))
        };
        *view.current_command = i32::from(view.pending_initial[UUID_LEN]);
        *view.remaining_command = 0;
        *view.remaining_content = content_len;
        *view.remaining_padding = padding_len;
        view.pending_initial.clear();

        if *view.remaining_command <= 0
            && *view.remaining_content <= 0
            && *view.remaining_padding <= 0
        {
            let tail = &input[pos..];
            match finish_block(&mut view, &mut out, tail) {
                BlockDone::Continue => {}
                BlockDone::RawTail => return out,
            }
        }
    }

    while pos < input.len() {
        if *view.remaining_command > 0 {
            let byte = input[pos];
            pos += 1;
            match *view.remaining_command {
                5 => *view.current_command = i32::from(byte),
                4 => *view.remaining_content = i32::from(byte) << 8,
                3 => *view.remaining_content |= i32::from(byte),
                2 => *view.remaining_padding = i32::from(byte) << 8,
                1 => *view.remaining_padding |= i32::from(byte),
                _ => {}
            }
            *view.remaining_command -= 1;
        } else if *view.remaining_content > 0 {
            let remaining = *view.remaining_content as usize;
            let take = remaining.min(input.len() - pos);
            out.content.extend_from_slice(&input[pos..pos + take]);
            pos += take;
            *view.remaining_content -= take as i32;
        } else if *view.remaining_padding > 0 {
            let remaining = *view.remaining_padding as usize;
            let take = remaining.min(input.len() - pos);
            pos += take;
            *view.remaining_padding -= take as i32;
        } else {
            // Defensive: an all-zero state should normally have completed a
            // block above. Pass through the rest rather than looping forever.
            out.content.extend_from_slice(&input[pos..]);
            break;
        }

        if *view.remaining_command <= 0
            && *view.remaining_content <= 0
            && *view.remaining_padding <= 0
        {
            let tail = &input[pos..];
            match finish_block(&mut view, &mut out, tail) {
                BlockDone::Continue => {}
                BlockDone::RawTail => break,
            }
        }
    }

    out
}

/// Finishes a Vision unpadding stream.
///
/// * Buffered initial bytes (which never reached the 21-byte threshold) are
///   returned as raw content, matching Go's behavior of passing a short first
///   buffer through unchanged.
/// * Ending in the middle of a committed padding header, content or padding
///   returns [`VisionError::Truncated`]. This includes ending after a clean
///   `Continue` block without a final `End` or `Direct` block.
/// * After `End`/`Direct` or when no padding ever started the call succeeds
///   with empty content.
pub fn finish_unpadding(
    state: &mut TrafficState,
    is_uplink: bool,
) -> Result<UnpadOutput, VisionError> {
    let mut out = UnpadOutput::default();
    let view = padding_read_view(state, is_uplink);

    if !*view.within_padding_buffers {
        view.pending_initial.clear();
        return Ok(out);
    }
    if !view.pending_initial.is_empty() {
        out.content.append(view.pending_initial);
        return Ok(out);
    }
    if is_initial_state(&view) {
        return Ok(out);
    }
    if *view.remaining_command > 0 || *view.remaining_content > 0 || *view.remaining_padding > 0 {
        return Err(VisionError::Truncated);
    }
    Ok(out)
}
