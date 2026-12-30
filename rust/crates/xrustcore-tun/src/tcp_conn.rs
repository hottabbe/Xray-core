//! TCP connection state machine (active and passive open, loss recovery,
//! reassembly, timers and half-close).

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use crate::{
    config::{Config, Mode, WINDOW_SHIFT},
    egress::Egress,
    error::Error,
    stream::StreamIo,
    tcp::{
        TCP_ACK, TCP_FIN, TCP_HEADER, TCP_PSH, TCP_RST, TCP_SYN, TcpFlags, TcpSegment,
        build_tcp_segment, encode_mss_option, encode_sack_option, encode_sack_permitted_option,
        encode_timestamp_option, encode_window_scale_option,
    },
};

const TCP_START: u32 = 10;
const TCP_MAX_HELD: usize = 1024;
const TCP_SMALLEST_MSS: usize = 48;
const TCP_STAMPS: usize = 12;

#[inline]
pub(crate) fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

pub(crate) fn ip_header_len(ip: IpAddr) -> usize {
    if ip.is_ipv4() { 20 } else { 40 }
}

pub(crate) fn syn_mss_field(config: &Config, ip: IpAddr) -> u16 {
    u16::try_from(config.mtu - ip_header_len(ip) - TCP_HEADER).unwrap_or(u16::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputOutcome {
    Handled,
    ReopenSyn,
}

pub(crate) struct TcpConn {
    pub(crate) io: Arc<StreamIo>,
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
    pub(crate) incoming: bool,
    pub(crate) dead: bool,
    pub(crate) newly_established: bool,
    /// Active open waiting for SYN-ACK.
    connecting: bool,
    /// Passive open waiting for the final ACK of the handshake.
    opening_incoming: bool,
    established: bool,
    mss: usize,
    window: usize,
    snd_shift: u8,
    rcv_shift: u8,
    sack: bool,
    stamps: bool,
    stamp_base: u32,
    stamp: u32,

    rcv_nxt: u32,
    rcv_acked: u32,
    rcv_advertised: usize,
    rcv_len: usize,
    rcv_fin: bool,
    rcv_end: Option<u32>,
    rcv_ends: bool,
    rcv_held: Vec<(u32, Vec<u8>)>,
    rcv_last: u32,

    snd_una: u32,
    snd_nxt: u32,
    snd_base: u32,
    snd_wnd: u32,
    fin_requested: bool,
    snd_fin: bool,
    closed_by_user: bool,

    dup_acks: u32,
    cwnd: u32,
    ssthresh: u32,
    recovering: bool,
    recover: u32,
    sacked: Vec<(u32, u32)>,
    lost: u32,
    resent: u32,
    head_at: Option<Duration>,
    timed: Option<(u32, Duration)>,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,

    rto_deadline: Option<Duration>,
    retransmits: u32,
    syn_retries: u32,
    delayed_ack_deadline: Option<Duration>,
    persist_deadline: Option<Duration>,
    linger_deadline: Option<Duration>,
    last_activity: Duration,
    keepalive_last: Duration,
}

impl TcpConn {
    pub(crate) fn new_outgoing(
        io: Arc<StreamIo>,
        local: SocketAddr,
        remote: SocketAddr,
        config: &Config,
        rng: &mut crate::rng::Rng,
        now: Duration,
    ) -> Self {
        let window = config.receive_window;
        let mss = config.mtu - ip_header_len(local.ip()) - TCP_HEADER;
        let iss = rng.next_u32();
        let stamp_base = rng.next_u32();
        let mut conn = Self::base(
            io, local, remote, false, window, mss, iss, stamp_base, config, now,
        );
        conn.connecting = true;
        // Offers made in SYN until the SYN-ACK negotiates them.
        conn.sack = true;
        conn.stamps = config.timestamps;
        conn.rcv_shift = WINDOW_SHIFT;
        conn.timed = Some((conn.snd_nxt, now));
        conn
    }

    pub(crate) fn new_incoming(
        io: Arc<StreamIo>,
        local: SocketAddr,
        remote: SocketAddr,
        config: &Config,
        rng: &mut crate::rng::Rng,
        now: Duration,
    ) -> Self {
        let window = config.receive_window;
        let mss = config.mtu - ip_header_len(local.ip()) - TCP_HEADER;
        let iss = rng.next_u32();
        let stamp_base = rng.next_u32();
        let mut conn = Self::base(
            io, local, remote, true, window, mss, iss, stamp_base, config, now,
        );
        conn.opening_incoming = true;
        conn.timed = Some((conn.snd_nxt, now));
        conn
    }

    #[allow(clippy::too_many_arguments)]
    fn base(
        io: Arc<StreamIo>,
        local: SocketAddr,
        remote: SocketAddr,
        incoming: bool,
        window: usize,
        mss: usize,
        iss: u32,
        stamp_base: u32,
        config: &Config,
        now: Duration,
    ) -> Self {
        Self {
            io,
            local,
            remote,
            incoming,
            dead: false,
            newly_established: false,
            connecting: false,
            opening_incoming: false,
            established: false,
            mss,
            window,
            snd_shift: 0,
            rcv_shift: 0,
            sack: false,
            stamps: false,
            stamp_base,
            stamp: 0,
            rcv_nxt: 0,
            rcv_acked: 0,
            rcv_advertised: 0,
            rcv_len: 0,
            rcv_fin: false,
            rcv_end: None,
            rcv_ends: false,
            rcv_held: Vec::new(),
            rcv_last: 0,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_base: iss.wrapping_add(1),
            snd_wnd: 0,
            fin_requested: false,
            snd_fin: false,
            closed_by_user: false,
            dup_acks: 0,
            cwnd: TCP_START.saturating_mul(mss as u32),
            ssthresh: window as u32,
            recovering: false,
            recover: 0,
            sacked: Vec::new(),
            lost: 0,
            resent: 0,
            head_at: None,
            timed: None,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: config.rto_initial,
            rto_deadline: None,
            retransmits: 0,
            syn_retries: 0,
            delayed_ack_deadline: None,
            persist_deadline: None,
            linger_deadline: None,
            last_activity: now,
            keepalive_last: now,
        }
    }

    fn is_connecting(&self) -> bool {
        self.connecting
    }

    pub(crate) fn is_half_open(&self) -> bool {
        !self.established
    }

    pub(crate) fn open(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        self.send_syn(config, egress, now);
        self.rto_deadline = Some(now + self.rto);
    }

    pub(crate) fn accept_syn(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        syn: &TcpSegment<'_>,
        now: Duration,
    ) {
        self.synchronize(syn, config);
        self.send_syn(config, egress, now);
        self.rto_deadline = Some(now + self.rto);
    }

    pub(crate) fn reject_incoming(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        self.rst_and_abort(config, egress, now);
    }

    pub(crate) fn shutdown(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        if self.dead {
            return;
        }
        if self.established {
            let seq = self.snd_nxt;
            let _ = self.emit_segment(
                config,
                egress,
                seq,
                TcpFlags(TCP_RST | TCP_ACK),
                &[],
                &[],
                now,
            );
            self.io.fail(io::ErrorKind::ConnectionAborted);
        } else if self.connecting {
            self.io.fail_connect(Error::Cancelled);
        } else {
            self.io.fail(io::ErrorKind::ConnectionAborted);
        }
        self.io.mark_local_eof();
        self.io.mark_write_closed();
        self.dead = true;
    }

    pub(crate) fn next_deadline(&self, config: &Config) -> Option<Duration> {
        if self.dead {
            return None;
        }
        let mut best: Option<Duration> = None;
        let mut consider = |candidate: Option<Duration>| {
            if let Some(candidate) = candidate {
                best = Some(best.map_or(candidate, |current| current.min(candidate)));
            }
        };
        consider(self.rto_deadline);
        consider(self.delayed_ack_deadline);
        consider(self.persist_deadline);
        consider(self.linger_deadline);
        if self.established
            && let Some(idle) = config.idle_timeout
        {
            consider(Some(self.last_activity.saturating_add(idle)));
        }
        if self.established
            && let Some(keepalive) = config.keepalive
        {
            let base = self.last_activity.max(self.keepalive_last);
            consider(Some(base.saturating_add(keepalive)));
        }
        best
    }

    fn syn_retries_limit(config: &Config) -> u32 {
        config.syn_retries
    }

    fn advertised_window_bytes(&self) -> usize {
        self.window.saturating_sub(self.rcv_len)
    }

    pub(crate) fn synchronize(&mut self, syn: &TcpSegment<'_>, config: &Config) {
        self.rcv_nxt = syn.seq.wrapping_add(1);
        self.snd_wnd = u32::from(syn.window);
        self.sack = false;
        self.stamps = false;
        self.snd_shift = 0;
        self.rcv_shift = 0;
        if let Some(mss) = syn.options.mss {
            self.mss = self.mss.min(usize::from(mss));
        }
        if let Some(scale) = syn.options.window_scale {
            self.snd_shift = scale.min(14);
            self.rcv_shift = WINDOW_SHIFT;
        }
        if syn.options.sack_permitted {
            self.sack = true;
        }
        if config.timestamps
            && let Some((tsval, _)) = syn.options.timestamps
        {
            self.stamps = true;
            self.stamp = tsval;
        }
        if self.stamps {
            self.mss = self.mss.saturating_sub(TCP_STAMPS);
        }
        self.mss = self.mss.max(TCP_SMALLEST_MSS);
        self.cwnd = TCP_START.saturating_mul(self.mss as u32);
    }

    fn stamp_value(&self, now: Duration) -> u32 {
        self.stamp_base.wrapping_add(now.as_millis() as u32)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_segment(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seq: u32,
        flags: TcpFlags,
        extra_options: &[u8],
        payload: &[u8],
        now: Duration,
    ) -> Result<(), Error> {
        let mut options = Vec::with_capacity(12 + extra_options.len());
        if self.stamps {
            let ts = encode_timestamp_option(self.stamp_value(now), self.stamp);
            options.extend_from_slice(&ts);
        }
        options.extend_from_slice(extra_options);
        let advertised = self.advertised_window_bytes();
        let window_field = if flags.contains(TcpFlags::SYN) {
            advertised.min(usize::from(u16::MAX)) as u16
        } else {
            (advertised >> self.rcv_shift).min(usize::from(u16::MAX)) as u16
        };
        let segment = build_tcp_segment(
            self.local.ip(),
            self.remote.ip(),
            self.local.port(),
            self.remote.port(),
            seq,
            self.rcv_nxt,
            flags,
            window_field,
            &options,
            payload,
        )?;
        egress.write_tcp(config, self.local, self.remote, &segment)?;
        self.rcv_acked = self.rcv_nxt;
        self.rcv_advertised = advertised;
        Ok(())
    }

    fn send_syn(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        let mut opts = [0u8; 12];
        let mut length = 0usize;
        opts[..4].copy_from_slice(&encode_mss_option(syn_mss_field(config, self.local.ip())));
        length += 4;
        if self.sack {
            opts[length..length + 4].copy_from_slice(&encode_sack_permitted_option());
            length += 4;
        }
        if self.rcv_shift != 0 {
            opts[length..length + 4].copy_from_slice(&encode_window_scale_option(self.rcv_shift));
            length += 4;
        }
        let flags = if self.connecting {
            TcpFlags(TCP_SYN)
        } else {
            TcpFlags(TCP_SYN | TCP_ACK)
        };
        let seq = self.snd_una;
        let _ = self.emit_segment(config, egress, seq, flags, &opts[..length], &[], now);
    }

    fn sack_blocks(&self) -> Vec<(u32, u32)> {
        if !self.sack || self.rcv_held.is_empty() {
            return Vec::new();
        }
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (seq, data) in &self.rcv_held {
            let end = seq.wrapping_add(data.len() as u32);
            if let Some(last) = merged.last_mut()
                && last.1 == *seq
            {
                last.1 = end;
                continue;
            }
            merged.push((*seq, end));
        }
        let max = if self.stamps { 3 } else { 4 };
        let recent = merged.iter().position(|&(start, end)| {
            seq_diff(self.rcv_last, start) >= 0 && seq_diff(end, self.rcv_last) > 0
        });
        let mut ordered = Vec::with_capacity(merged.len());
        if let Some(index) = recent {
            ordered.push(merged[index]);
            for (i, block) in merged.iter().enumerate() {
                if i != index && ordered.len() < max {
                    ordered.push(*block);
                }
            }
        } else {
            ordered.extend(merged.into_iter().take(max));
        }
        ordered.truncate(max);
        ordered
    }

    fn send_ack(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        self.delayed_ack_deadline = None;
        let blocks = self.sack_blocks();
        let option_bytes = if blocks.is_empty() {
            Vec::new()
        } else {
            encode_sack_option(&blocks).unwrap_or_default()
        };
        let seq = self.snd_nxt;
        let _ = self.emit_segment(
            config,
            egress,
            seq,
            TcpFlags(TCP_ACK),
            &option_bytes,
            &[],
            now,
        );
    }

    fn clocked_at(&mut self, sent_at: Duration, now: Duration, config: &Config) {
        let d = now.saturating_sub(sent_at);
        match self.srtt {
            None => {
                self.srtt = Some(d);
                self.rttvar = d / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(d);
                self.rttvar = self.rttvar.mul_f64(0.75) + diff.mul_f64(0.25);
                self.srtt = Some(srtt.mul_f64(0.875) + d.mul_f64(0.125));
            }
        }
        self.rto = self.base_rto(config);
    }

    fn base_rto(&self, config: &Config) -> Duration {
        match self.srtt {
            None => config.rto_initial,
            Some(srtt) => {
                let variation = self.rttvar.saturating_mul(4).max(Duration::from_millis(10));
                (srtt + variation).max(config.rto_min).min(config.rto_max)
            }
        }
    }

    fn stamped(&mut self, seg: &TcpSegment<'_>) {
        if seq_diff(seg.seq, self.rcv_acked) > 0 {
            return;
        }
        if let Some((tsval, _)) = seg.options.timestamps
            && seq_diff(tsval, self.stamp) > 0
        {
            self.stamp = tsval;
        }
    }

    pub(crate) fn input(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seg: &TcpSegment<'_>,
        now: Duration,
    ) -> InputOutcome {
        if self.dead {
            return InputOutcome::Handled;
        }
        self.last_activity = now;
        if self.is_connecting() {
            if !seg.flags.contains(TcpFlags::ACK) {
                return InputOutcome::Handled;
            }
            if seg.ack != self.snd_nxt {
                if !seg.flags.contains(TcpFlags::RST) {
                    refuse(config, egress, self.local, self.remote, seg);
                }
                return InputOutcome::Handled;
            }
            if seg.flags.contains(TcpFlags::RST) {
                self.io.fail_connect(Error::Refused);
                self.dead = true;
                return InputOutcome::Handled;
            }
            if seg.flags.contains(TcpFlags::SYN) {
                self.synchronize(seg, config);
                self.established = true;
                self.connecting = false;
                self.snd_una = seg.ack;
                self.snd_base = seg.ack;
                self.rto_deadline = None;
                self.retransmits = 0;
                self.syn_retries = 0;
                self.snd_wnd = u32::from(seg.window);
                if let Some((_, sent_at)) = self.timed.take() {
                    self.clocked_at(sent_at, now, config);
                }
                self.send_ack(config, egress, now);
                self.io.set_connected();
            }
            return InputOutcome::Handled;
        }

        // Established or incoming-opening handling.
        if seg.flags.contains(TcpFlags::RST) {
            let in_window = seg.seq.wrapping_sub(self.rcv_nxt) <= self.window as u32
                || (self.rcv_fin && seg.seq.wrapping_add(1) == self.rcv_nxt);
            if in_window {
                self.abort(Error::Reset);
            }
            return InputOutcome::Handled;
        }
        if seg.flags.contains(TcpFlags::SYN) {
            if !self.established && seg.seq.wrapping_add(1) == self.rcv_nxt {
                self.send_syn(config, egress, now);
                self.timed = None;
            } else if self.closed_by_user
                && !seg.flags.contains(TcpFlags::ACK)
                && config.mode != Mode::Remote
            {
                self.abort(Error::Reset);
                return InputOutcome::ReopenSyn;
            } else {
                self.send_ack(config, egress, now);
            }
            return InputOutcome::Handled;
        }
        if !seg.flags.contains(TcpFlags::ACK) {
            return InputOutcome::Handled;
        }
        if self.stamps {
            self.stamped(seg);
        }
        if !self.established {
            if seg.ack != self.snd_nxt {
                return InputOutcome::Handled;
            }
            self.established = true;
            self.opening_incoming = false;
            self.snd_una = seg.ack;
            self.snd_base = seg.ack;
            self.snd_wnd = u32::from(seg.window) << self.snd_shift;
            self.retransmits = 0;
            self.syn_retries = 0;
            self.rto_deadline = None;
            if let Some((_, sent_at)) = self.timed.take() {
                self.clocked_at(sent_at, now, config);
            }
            self.newly_established = true;
            self.receive(config, egress, seg, now);
            return InputOutcome::Handled;
        }
        self.acknowledge(config, egress, seg, now);
        if self.dead {
            return InputOutcome::Handled;
        }
        self.receive(config, egress, seg, now);
        if self.snd_fin && self.rcv_fin && self.snd_una == self.snd_nxt {
            self.finish();
        }
        InputOutcome::Handled
    }

    fn acknowledge(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seg: &TcpSegment<'_>,
        now: Duration,
    ) {
        let acked_signed = seq_diff(seg.ack, self.snd_una);
        if acked_signed < 0 || seq_diff(seg.ack, self.snd_nxt) > 0 {
            return;
        }
        let acked = acked_signed as u32;
        let sent = self.snd_nxt.wrapping_sub(self.snd_una);
        let window = u32::from(seg.window) << self.snd_shift;
        if acked != 0 {
            self.snd_una = seg.ack;
            self.dup_acks = 0;
            self.retransmits = 0;
            // Release acknowledged payload from the user transmit queue.
            let tx_len = self.io.tx_len();
            let advance = seq_diff(self.snd_una, self.snd_base).max(0) as usize;
            let advance = advance.min(tx_len);
            if advance > 0 {
                self.io.drain_tx(advance);
                self.snd_base = self.snd_base.wrapping_add(advance as u32);
            }
            let una = self.snd_una;
            self.sacked.retain(|&(start, _)| seq_diff(start, una) > 0);
            if seq_diff(self.resent, self.snd_una) < 0 {
                self.resent = self.snd_una;
            }
            if let Some((timed_seq, sent_at)) = self.timed
                && seq_diff(self.snd_una, timed_seq) >= 0
            {
                self.timed = None;
                self.clocked_at(sent_at, now, config);
            }
            self.rto_deadline = if self.snd_una == self.snd_nxt {
                None
            } else {
                Some(now + self.rto)
            };
            let recovering = self.recovering;
            if self.recovering && seq_diff(self.snd_una, self.recover) >= 0 {
                self.recovering = false;
            } else if self.recovering {
                let remaining = seq_diff(self.recover, self.snd_una).max(0) as u32;
                let end = self.snd_una.wrapping_add((self.mss as u32).min(remaining));
                if seq_diff(end, self.lost) > 0 {
                    self.lost = end;
                }
                self.head_at = Some(now);
            }
            if sent >= self.cwnd / 2 {
                if self.cwnd < self.ssthresh {
                    let mut grow = acked;
                    if recovering {
                        grow = grow.min(2 * self.mss as u32);
                    }
                    self.cwnd = (self.cwnd + grow).min(self.ssthresh);
                } else if !self.recovering {
                    let grow =
                        ((self.mss as u64 * u64::from(acked)) / u64::from(self.cwnd)).max(1) as u32;
                    self.cwnd = (self.cwnd + grow).min(self.window as u32);
                }
            }
        } else if sent != 0
            && window == self.snd_wnd
            && seg.payload.is_empty()
            && !seg.flags.contains(TcpFlags::FIN)
        {
            self.dup_acks = self.dup_acks.saturating_add(1);
        }
        if self.sack {
            let una = self.snd_una;
            let nxt = self.snd_nxt;
            for &(left, right) in &seg.options.sack_blocks {
                let start = left.wrapping_sub(una);
                let end = right.wrapping_sub(una);
                if start != 0 && start < end && end <= nxt.wrapping_sub(una) {
                    self.sack_add(una.wrapping_add(start), una.wrapping_add(end));
                }
            }
        }
        if !self.recovering
            && self.snd_una != self.snd_nxt
            && (!self.sacked.is_empty() || (!self.sack && self.dup_acks >= 3))
        {
            self.congested(config);
            self.lost = self
                .snd_una
                .wrapping_add((self.mss as u32).min(self.snd_nxt.wrapping_sub(self.snd_una)));
        }
        if self.recovering {
            let retransmit_delay = match self.srtt {
                Some(srtt) => {
                    let rv = (srtt / 4).max(self.rttvar.saturating_mul(4));
                    (srtt + rv)
                        .max(config.delayed_ack / 2)
                        .max(Duration::from_millis(25))
                }
                None => Duration::from_millis(25),
            };
            if acked == 0
                && self.srtt.is_some()
                && self
                    .head_at
                    .is_some_and(|at| now.saturating_sub(at) > retransmit_delay)
            {
                let (start, end) = self.hole(self.snd_una);
                if start == self.snd_una && start != end {
                    let end = start.wrapping_add((end - start).min(self.mss as u32));
                    self.retransmit(config, egress, start, end, now);
                    self.head_at = None;
                }
            }
            self.resend(config, egress, now);
            if self.dead {
                return;
            }
        }
        self.snd_wnd = window;
        if self.snd_wnd > 0 {
            self.persist_deadline = None;
        }
        // Keep the transmit-side liveness timer alive after partial ACKs.
        if self.snd_una != self.snd_nxt && self.rto_deadline.is_none() {
            self.rto_deadline = Some(now + self.rto);
        }
    }

    fn congested(&mut self, config: &Config) {
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
        self.ssthresh = (self.cwnd.min(in_flight) / 2).max(2 * self.mss as u32);
        self.cwnd = self.ssthresh;
        self.recovering = true;
        self.recover = self.snd_nxt;
        self.resent = self.snd_una;
        self.timed = None;
        self.head_at = None;
        self.rto = self.base_rto(config);
    }

    fn sack_add(&mut self, mut start: u32, mut end: u32) {
        let mut i = 0usize;
        while i < self.sacked.len() && seq_diff(self.sacked[i].1, start) < 0 {
            i += 1;
        }
        let mut j = i;
        while j < self.sacked.len() && seq_diff(self.sacked[j].0, end) <= 0 {
            if seq_diff(self.sacked[j].0, start) < 0 {
                start = self.sacked[j].0;
            }
            if seq_diff(self.sacked[j].1, end) > 0 {
                end = self.sacked[j].1;
            }
            j += 1;
        }
        if i == j && self.sacked.len() >= TCP_MAX_HELD {
            return;
        }
        self.sacked.splice(i..j, [(start, end)]);
    }

    fn hole(&self, mut seq: u32) -> (u32, u32) {
        let mut end = self.lost;
        for &(start, finish) in &self.sacked {
            if seq_diff(start, seq) > 0 {
                end = start;
                break;
            }
            if seq_diff(finish, seq) > 0 {
                seq = finish;
            }
        }
        if seq_diff(end, seq) < 0 {
            end = seq;
        }
        (seq, end)
    }

    fn flight(&self) -> u32 {
        let mut n = self.snd_nxt.wrapping_sub(self.snd_una);
        if !self.recovering {
            return n;
        }
        let mut seq = self.resent;
        for &(start, end) in &self.sacked {
            n = n.wrapping_sub(end.wrapping_sub(start));
            if seq_diff(start, seq) > 0 {
                n = n.wrapping_sub(start.wrapping_sub(seq));
            }
            if seq_diff(end, seq) > 0 {
                seq = end;
            }
        }
        if seq_diff(self.lost, seq) > 0 {
            n = n.wrapping_sub(self.lost.wrapping_sub(seq));
        }
        n
    }

    fn space(&self) -> u32 {
        let window = self.snd_wnd.min(self.window as u32);
        let sent = self.snd_nxt.wrapping_sub(self.snd_una);
        let flight = self.flight();
        if sent >= window || flight >= self.cwnd {
            return 0;
        }
        (window - sent).min(self.cwnd - flight)
    }

    fn resend(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        loop {
            let (start, end) = self.hole(self.resent);
            if start == end {
                return;
            }
            let mut room = self.mss as u32;
            if start != self.snd_una {
                let flight = self.flight();
                if flight.saturating_add(room) > self.cwnd {
                    return;
                }
                room = self.cwnd.saturating_sub(flight);
            }
            let end = start.wrapping_add((end - start).min(room));
            if start == self.snd_una {
                self.head_at = Some(now);
            }
            self.retransmit(config, egress, start, end, now);
            self.resent = end;
        }
    }

    fn retransmit(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seq: u32,
        end: u32,
        now: Duration,
    ) {
        let mut seq = seq;
        let mut end = end;
        let mut fin = false;
        if seq_diff(end, self.snd_nxt) >= 0 {
            end = self.snd_nxt;
            fin = self.snd_fin;
            if fin {
                end = end.wrapping_sub(1);
            }
        }
        while seq_diff(end, seq) > 0 {
            let want = (self.mss as u32).min(seq_diff(end, seq) as u32) as usize;
            let offset = seq.wrapping_sub(self.snd_base) as usize;
            let bytes = self.io.read_tx_at(offset, want);
            if bytes.is_empty() {
                break;
            }
            let n = bytes.len();
            let _ = self.emit_segment(config, egress, seq, TcpFlags(TCP_ACK), &[], &bytes, now);
            seq = seq.wrapping_add(n as u32);
        }
        if fin && seq == end {
            let _ = self.emit_segment(
                config,
                egress,
                end,
                TcpFlags(TCP_FIN | TCP_ACK),
                &[],
                &[],
                now,
            );
        }
    }

    fn hold(&mut self, mut seq: u32, mut payload: &[u8]) {
        let mut i = self.rcv_held.len();
        while i > 0 && seq_diff(self.rcv_held[i - 1].0, seq) >= 0 {
            i -= 1;
        }
        if i > 0 {
            let (prev_seq, ref prev_data) = self.rcv_held[i - 1];
            let over = seq_diff(prev_seq.wrapping_add(prev_data.len() as u32), seq);
            if over > 0 {
                let over = over as usize;
                if over >= payload.len() {
                    return;
                }
                seq = seq.wrapping_add(over as u32);
                payload = &payload[over..];
            }
        }
        if i < self.rcv_held.len() {
            let next_seq = self.rcv_held[i].0;
            let over = seq_diff(seq.wrapping_add(payload.len() as u32), next_seq);
            if over > 0 {
                let over = over as usize;
                if over >= payload.len() {
                    return;
                }
                payload = &payload[..payload.len() - over];
            }
        }
        if payload.is_empty() || self.rcv_held.len() >= TCP_MAX_HELD {
            return;
        }
        self.rcv_held.insert(i, (seq, payload.to_vec()));
        self.rcv_last = seq;
    }

    fn receive(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seg: &TcpSegment<'_>,
        now: Duration,
    ) {
        let mut seq = seg.seq;
        let mut payload = seg.payload;
        let mut fin = seg.flags.contains(TcpFlags::FIN);
        if payload.is_empty() && !fin {
            if seq_diff(self.rcv_nxt, seq) > 0 {
                self.send_ack(config, egress, now);
            }
            return;
        }
        let before = seq_diff(self.rcv_nxt, seq);
        if before > 0 {
            let before_usize = before as usize;
            if before_usize > payload.len() || (before_usize == payload.len() && !fin) {
                self.send_ack(config, egress, now);
                return;
            }
            seq = self.rcv_nxt;
            payload = &payload[before_usize..];
        }
        if self.rcv_fin {
            self.send_ack(config, egress, now);
            return;
        }
        if self.closed_by_user && !payload.is_empty() {
            self.rst_and_abort(config, egress, now);
            return;
        }
        let mut immediate = !self.rcv_held.is_empty();
        let seq_offset = seq_diff(seq, self.rcv_nxt).max(0) as usize;
        let room = self
            .window
            .saturating_sub(self.rcv_len)
            .saturating_sub(seq_offset);
        if payload.len() > room {
            payload = &payload[..room];
            fin = false;
            immediate = true;
        }
        if seq != self.rcv_nxt {
            self.hold(seq, payload);
            if fin {
                self.rcv_end = Some(seq.wrapping_add(payload.len() as u32));
                self.rcv_ends = true;
            }
            self.send_ack(config, egress, now);
            return;
        }
        if !payload.is_empty() {
            self.io.push_rx(payload);
            self.rcv_len += payload.len();
            self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
        }
        while !fin && !self.rcv_held.is_empty() && seq_diff(self.rcv_nxt, self.rcv_held[0].0) >= 0 {
            let (held_seq, held_data) = self.rcv_held.remove(0);
            let before = seq_diff(self.rcv_nxt, held_seq);
            if before < 0 {
                self.rcv_held.insert(0, (held_seq, held_data));
                break;
            }
            let before = before as usize;
            if before < held_data.len() {
                let rest = &held_data[before..];
                self.io.push_rx(rest);
                self.rcv_len += rest.len();
                self.rcv_nxt = self.rcv_nxt.wrapping_add(rest.len() as u32);
            }
        }
        let finished = fin || (self.rcv_ends && Some(self.rcv_nxt) == self.rcv_end);
        if finished {
            self.rcv_fin = true;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.io.finish_rx();
        }
        let threshold = (self.window / 4).max(1);
        if finished || immediate || self.rcv_nxt.wrapping_sub(self.rcv_acked) as usize >= threshold
        {
            self.send_ack(config, egress, now);
        } else if self.delayed_ack_deadline.is_none() {
            self.delayed_ack_deadline = Some(now + config.delayed_ack);
        }
    }

    fn flush(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        if self.dead || !self.established {
            return;
        }
        loop {
            let tx_len = self.io.tx_len();
            let unsent_end = self.snd_base.wrapping_add(tx_len as u32);
            let remaining = seq_diff(unsent_end, self.snd_nxt);
            if remaining <= 0 {
                break;
            }
            let remaining = remaining as u32;
            let space = self.space();
            if space == 0 {
                if self.snd_wnd == 0 && self.persist_deadline.is_none() {
                    self.persist_deadline = Some(now + config.probe_interval);
                }
                break;
            }
            let threshold = remaining.min(self.mss as u32);
            if space < threshold && !(space > 0 && self.snd_una == self.snd_nxt) {
                break;
            }
            let n = (self.mss as u32).min(space).min(remaining) as usize;
            let offset = self.snd_nxt.wrapping_sub(self.snd_base) as usize;
            let bytes = self.io.read_tx_at(offset, n);
            if bytes.len() != n {
                break;
            }
            let end_of_write = n == remaining as usize;
            let flags = TcpFlags(TCP_ACK | if end_of_write { TCP_PSH } else { 0 });
            let seq = self.snd_nxt;
            let _ = self.emit_segment(config, egress, seq, flags, &[], &bytes, now);
            let was_idle = self.snd_una == self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(n as u32);
            if was_idle || self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rto);
            }
            if self.timed.is_none() {
                self.timed = Some((self.snd_nxt, now));
            }
            self.last_activity = now;
            self.persist_deadline = None;
        }
        // Send FIN once all queued data has been transmitted.
        let tx_end = self.snd_base.wrapping_add(self.io.tx_len() as u32);
        if self.fin_requested && !self.snd_fin && self.snd_nxt == tx_end && !self.connecting {
            let seq = self.snd_nxt;
            let _ = self.emit_segment(
                config,
                egress,
                seq,
                TcpFlags(TCP_FIN | TCP_ACK),
                &[],
                &[],
                now,
            );
            self.snd_fin = true;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            if self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rto);
            }
            self.io.mark_fin_sent();
        }
        if self.closed_by_user
            && self.snd_fin
            && self.snd_una == self.snd_nxt
            && !self.rcv_fin
            && self.linger_deadline.is_none()
        {
            self.linger_deadline = Some(now + config.linger_timeout);
        }
        if self.snd_fin && self.rcv_fin && self.snd_una == self.snd_nxt {
            self.finish();
        }
    }

    fn timers(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        if self.dead {
            return;
        }
        if self
            .delayed_ack_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.delayed_ack_deadline = None;
            if self.rcv_acked != self.rcv_nxt {
                self.send_ack(config, egress, now);
            }
        }
        if self
            .persist_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.persist_deadline = Some(now + config.probe_interval);
            let seq = self.snd_una.wrapping_sub(1);
            let _ = self.emit_segment(config, egress, seq, TcpFlags(TCP_ACK), &[], &[], now);
        }
        if self.rto_deadline.is_some_and(|deadline| now >= deadline) {
            self.rto_expired(config, egress, now);
        }
        if self.dead {
            return;
        }
        if let Some(keepalive) = config.keepalive
            && self.established
        {
            let since_activity = now.saturating_sub(self.last_activity);
            let since_probe = now.saturating_sub(self.keepalive_last);
            if since_activity >= keepalive && since_probe >= keepalive {
                self.keepalive_last = now;
                let seq = self.snd_una.wrapping_sub(1);
                let _ = self.emit_segment(config, egress, seq, TcpFlags(TCP_ACK), &[], &[], now);
            }
        }
        if self.linger_deadline.is_some_and(|deadline| now >= deadline) {
            let seq = self.snd_nxt;
            let _ = self.emit_segment(
                config,
                egress,
                seq,
                TcpFlags(TCP_RST | TCP_ACK),
                &[],
                &[],
                now,
            );
            self.io.mark_write_closed();
            self.dead = true;
        }
    }

    fn rto_expired(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        if !self.established {
            if self.syn_retries >= Self::syn_retries_limit(config) {
                if self.connecting {
                    self.io.fail_connect(Error::Timeout);
                } else {
                    self.io.fail(io::ErrorKind::TimedOut);
                }
                self.dead = true;
                return;
            }
            self.syn_retries += 1;
            self.rto = self.rto.saturating_mul(2).min(config.rto_max);
            self.timed = None;
            self.send_syn(config, egress, now);
            self.rto_deadline = Some(now + self.rto);
            return;
        }
        if self.snd_una == self.snd_nxt {
            self.rto_deadline = None;
            return;
        }
        if self.retransmits >= config.max_retransmits {
            self.io.fail(io::ErrorKind::TimedOut);
            self.dead = true;
            return;
        }
        self.retransmits += 1;
        let was_recovering = self.recovering;
        let previous_ssthresh = self.ssthresh;
        self.congested(config);
        if was_recovering {
            self.ssthresh = previous_ssthresh;
        }
        self.cwnd = self.mss as u32;
        self.lost = self.snd_nxt;
        self.rto = self.rto.saturating_mul(2).min(config.rto_max);
        self.rto_deadline = Some(now + self.rto);
        self.timed = None;
        self.resend(config, egress, now);
    }

    /// Reduces the MSS after an ICMP packet-too-big message and retransmits the
    /// unacknowledged head segment with the smaller size.
    pub(crate) fn shrink(
        &mut self,
        config: &Config,
        egress: &mut Egress,
        seq: u32,
        mtu: usize,
        now: Duration,
    ) {
        if self.dead || !self.established {
            return;
        }
        if seq_diff(seq, self.snd_una) < 0 || seq_diff(seq, self.snd_nxt) >= 0 {
            return;
        }
        let mut mss = mtu.saturating_sub(ip_header_len(self.local.ip()) + TCP_HEADER);
        if self.stamps {
            mss = mss.saturating_sub(TCP_STAMPS);
        }
        mss = mss.max(TCP_SMALLEST_MSS);
        if mss >= self.mss {
            return;
        }
        self.mss = mss;
        self.recovering = true;
        self.recover = self.snd_nxt;
        self.lost = self.snd_nxt;
        self.timed = None;
        self.head_at = Some(now);
        let step = (mss as u32).min(self.snd_nxt.wrapping_sub(self.snd_una));
        self.resent = self.snd_una.wrapping_add(step);
        let end = self.resent;
        let start = self.snd_una;
        self.retransmit(config, egress, start, end, now);
        if self.rto_deadline.is_none() {
            self.rto_deadline = Some(now + self.rto);
        }
    }

    /// A router reported that the SYN at `seq` could not be delivered.
    pub(crate) fn unreachable(&mut self, seq: u32) {
        if self.dead {
            return;
        }
        if self.connecting && seq == self.snd_una {
            self.io.fail_connect(Error::Unreachable);
            self.dead = true;
        }
    }

    pub(crate) fn poll(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        if self.dead {
            return;
        }
        let consumed = self.io.take_consumed();
        if consumed > 0 {
            self.rcv_len = self.rcv_len.saturating_sub(consumed);
            if self.rcv_acked != self.rcv_nxt || self.rcv_advertised < self.window / 2 {
                self.send_ack(config, egress, now);
            }
        }
        if self.dead {
            return;
        }
        if self.io.is_aborted() {
            if self.established {
                let seq = self.snd_nxt;
                let _ = self.emit_segment(
                    config,
                    egress,
                    seq,
                    TcpFlags(TCP_RST | TCP_ACK),
                    &[],
                    &[],
                    now,
                );
                self.io.fail(io::ErrorKind::ConnectionReset);
            } else if self.connecting {
                self.io.fail_connect(Error::Cancelled);
            } else {
                self.io.fail(io::ErrorKind::ConnectionAborted);
            }
            self.dead = true;
            return;
        }
        if !self.closed_by_user && self.io.is_closed_by_user() {
            self.closed_by_user = true;
            if !self.established {
                if self.connecting {
                    self.io.fail_connect(Error::Cancelled);
                } else {
                    self.io.fail(io::ErrorKind::ConnectionAborted);
                }
                self.dead = true;
                return;
            }
            if self.io.rx_len() > 0 {
                self.io.discard_rx();
                self.rcv_len = 0;
                self.rst_and_abort(config, egress, now);
                return;
            }
            self.io.mark_local_eof();
            self.fin_requested = true;
        }
        if self.io.tx_fin() {
            self.fin_requested = true;
        }
        self.flush(config, egress, now);
        if self.dead {
            return;
        }
        if self.established
            && let Some(idle) = config.idle_timeout
            && now.saturating_sub(self.last_activity) >= idle
        {
            let seq = self.snd_nxt;
            let _ = self.emit_segment(
                config,
                egress,
                seq,
                TcpFlags(TCP_RST | TCP_ACK),
                &[],
                &[],
                now,
            );
            self.io.fail(io::ErrorKind::TimedOut);
            self.dead = true;
            return;
        }
        self.timers(config, egress, now);
    }

    fn finish(&mut self) {
        self.io.mark_local_eof();
        self.io.mark_write_closed();
        self.dead = true;
    }

    fn rst_and_abort(&mut self, config: &Config, egress: &mut Egress, now: Duration) {
        let seq = self.snd_nxt;
        let _ = self.emit_segment(
            config,
            egress,
            seq,
            TcpFlags(TCP_RST | TCP_ACK),
            &[],
            &[],
            now,
        );
        self.abort(Error::Reset);
    }

    fn abort(&mut self, error: Error) {
        if self.dead {
            return;
        }
        if self.connecting {
            self.io.fail_connect(error);
        } else {
            self.io.fail(error.io_kind());
        }
        self.dead = true;
    }
}

/// Answers a segment for an unknown connection with RST (or RST|ACK when the
/// incoming segment did not carry ACK), matching the Go stack's `refuse`.
pub(crate) fn refuse(
    config: &Config,
    egress: &mut Egress,
    local: SocketAddr,
    remote: SocketAddr,
    seg: &TcpSegment<'_>,
) {
    let (seq, ack, flags) = if seg.flags.contains(TcpFlags::ACK) {
        (seg.ack, 0, TcpFlags(TCP_RST))
    } else {
        let mut ack = seg.seq.wrapping_add(seg.payload.len() as u32);
        if seg.flags.intersects(TcpFlags(TCP_SYN | TCP_FIN)) {
            ack = ack.wrapping_add(1);
        }
        (0, ack, TcpFlags(TCP_RST | TCP_ACK))
    };
    let Ok(segment) = build_tcp_segment(
        local.ip(),
        remote.ip(),
        local.port(),
        remote.port(),
        seq,
        ack,
        flags,
        0,
        &[],
        &[],
    ) else {
        return;
    };
    let _ = egress.write_tcp(config, local, remote, &segment);
}
