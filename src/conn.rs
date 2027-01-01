use std::fmt;
use std::net::Ipv4Addr;

use crate::ip::{IpError, Ipv4Header, PROTO_TCP};
use crate::tcp::{TcpError, TcpFlags, TcpSegment, seq_ge, seq_gt, seq_le, seq_lt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    Ip(IpError),
    Tcp(TcpError),
    UnexpectedProtocol(u8),
    AddressMismatch,
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(e) => write!(f, "IP error: {e}"),
            Self::Tcp(e) => write!(f, "TCP error: {e}"),
            Self::UnexpectedProtocol(p) => write!(f, "unexpected IP protocol {p}, expected TCP (6)"),
            Self::AddressMismatch => write!(f, "packet 4-tuple does not match connection"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<IpError> for ConnError {
    fn from(e: IpError) -> Self {
        Self::Ip(e)
    }
}

impl From<TcpError> for ConnError {
    fn from(e: TcpError) -> Self {
        Self::Tcp(e)
    }
}

struct RetxEntry {
    end_seq: u32,
    packet: Vec<u8>,
    sent_at_ms: u64,
    rto_ms: u64,
    retries: u32,
}

/// Minimal RFC 793 connection state machine with wrapping 32-bit sequence math,
/// out-of-order reassembly, duplicate ACK suppression, and exponential backoff retries.
pub struct TcpConn {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub state: TcpState,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub rcv_wnd: u16,
    pub mss: usize,
    pub initial_rto_ms: u64,
    pub max_rto_ms: u64,
    /// Per-segment retransmit cap; aborting closes the connection and clears queues.
    // shortcut: queue entry count is not bounded by a send window; add snd_wnd gating before untrusted callers.
    pub max_retx: u32,
    pub time_wait_ms: u64,
    pub retransmits: u64,
    pub suppressed_dup_acks: u64,
    pub last_rto_ms: u64,
    fin_seq: Option<u32>,
    peer_fin_seq: Option<u32>,
    peer_fin_done: bool,
    time_wait_until: Option<u64>,
    retx_queue: Vec<RetxEntry>,
    ooo: Vec<(u32, Vec<u8>)>,
    recv_buf: Vec<u8>,
}

impl TcpConn {
    pub fn new(
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        iss: u32,
    ) -> Self {
        Self {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: TcpState::Closed,
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: 0,
            rcv_wnd: u16::MAX,
            mss: 256,
            initial_rto_ms: 80,
            max_rto_ms: 1600,
            max_retx: 16,
            time_wait_ms: 400,
            retransmits: 0,
            suppressed_dup_acks: 0,
            last_rto_ms: 80,
            fin_seq: None,
            peer_fin_seq: None,
            peer_fin_done: false,
            time_wait_until: None,
            retx_queue: Vec::new(),
            ooo: Vec::new(),
            recv_buf: Vec::new(),
        }
    }

    pub fn listen(&mut self) {
        if self.state == TcpState::Closed {
            self.state = TcpState::Listen;
        }
    }

    pub fn connect(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        if self.state != TcpState::Closed {
            return Vec::new();
        }
        self.state = TcpState::SynSent;
        let flags = TcpFlags { syn: true, ..Default::default() };
        vec![self.emit_tracked(flags, Vec::new(), now_ms)]
    }

    pub fn send_data(&mut self, data: &[u8], now_ms: u64) -> Vec<Vec<u8>> {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) || data.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for chunk in data.chunks(self.mss) {
            let flags = TcpFlags { ack: true, psh: true, ..Default::default() };
            out.push(self.emit_tracked(flags, chunk.to_vec(), now_ms));
        }
        out
    }

    pub fn close(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        match self.state {
            TcpState::Established => {
                self.state = TcpState::FinWait1;
                let seq = self.snd_nxt;
                self.fin_seq = Some(seq);
                let flags = TcpFlags { fin: true, ack: true, ..Default::default() };
                vec![self.emit_tracked(flags, Vec::new(), now_ms)]
            }
            TcpState::CloseWait => {
                self.state = TcpState::LastAck;
                let seq = self.snd_nxt;
                self.fin_seq = Some(seq);
                let flags = TcpFlags { fin: true, ack: true, ..Default::default() };
                vec![self.emit_tracked(flags, Vec::new(), now_ms)]
            }
            TcpState::Listen | TcpState::SynSent => {
                self.state = TcpState::Closed;
                self.retx_queue.clear();
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    pub fn recv_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.recv_buf)
    }

    pub fn pending_retx(&self) -> usize {
        self.retx_queue.len()
    }

    pub fn pending_ooo(&self) -> usize {
        self.ooo.len()
    }

    pub fn tick(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut exhausted = false;
        for entry in &mut self.retx_queue {
            if now_ms >= entry.sent_at_ms.saturating_add(entry.rto_ms) {
                if entry.retries >= self.max_retx {
                    exhausted = true;
                    break;
                }
                out.push(entry.packet.clone());
                entry.sent_at_ms = now_ms;
                entry.rto_ms = entry.rto_ms.saturating_mul(2).min(self.max_rto_ms);
                entry.retries += 1;
                self.last_rto_ms = entry.rto_ms;
                self.retransmits += 1;
            }
        }
        if exhausted {
            self.state = TcpState::Closed;
            self.retx_queue.clear();
            self.ooo.clear();
            return Vec::new();
        }
        if self.state == TcpState::TimeWait
            && let Some(deadline) = self.time_wait_until
            && now_ms >= deadline
        {
            self.state = TcpState::Closed;
            self.time_wait_until = None;
        }
        out
    }

    pub fn on_ip_packet(&mut self, raw: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>, ConnError> {
        let (ip_hdr, ip_payload) = Ipv4Header::parse(raw)?;
        if ip_hdr.protocol != PROTO_TCP {
            return Err(ConnError::UnexpectedProtocol(ip_hdr.protocol));
        }
        if ip_hdr.src != self.remote_ip || ip_hdr.dst != self.local_ip {
            return Err(ConnError::AddressMismatch);
        }
        let seg = TcpSegment::parse(ip_hdr.src, ip_hdr.dst, ip_payload)?;
        if seg.header.src_port != self.remote_port || seg.header.dst_port != self.local_port {
            return Err(ConnError::AddressMismatch);
        }
        Ok(self.on_segment(seg, now_ms))
    }

    fn on_segment(&mut self, seg: TcpSegment, now_ms: u64) -> Vec<Vec<u8>> {
        if seg.header.flags.rst {
            self.state = TcpState::Closed;
            self.retx_queue.clear();
            self.ooo.clear();
            return Vec::new();
        }

        match self.state {
            TcpState::Closed => Vec::new(),
            TcpState::Listen => {
                if seg.header.flags.syn && !seg.header.flags.ack {
                    self.rcv_nxt = seg.header.seq.wrapping_add(1);
                    self.state = TcpState::SynReceived;
                    let flags = TcpFlags { syn: true, ack: true, ..Default::default() };
                    vec![self.emit_tracked(flags, Vec::new(), now_ms)]
                } else {
                    Vec::new()
                }
            }
            TcpState::SynSent => {
                if seg.header.flags.syn && seg.header.flags.ack && seg.header.ack == self.snd_nxt {
                    self.rcv_nxt = seg.header.seq.wrapping_add(1);
                    self.snd_una = seg.header.ack;
                    self.retx_queue.retain(|e| seq_gt(e.end_seq, self.snd_una));
                    self.state = TcpState::Established;
                    vec![self.emit_pure_ack()]
                } else {
                    Vec::new()
                }
            }
            TcpState::SynReceived
            | TcpState::Established
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::CloseWait
            | TcpState::LastAck
            | TcpState::TimeWait => self.on_active_segment(seg, now_ms),
        }
    }

    fn on_active_segment(&mut self, seg: TcpSegment, now_ms: u64) -> Vec<Vec<u8>> {
        let is_pure_ack = !seg.header.flags.syn && !seg.header.flags.fin && seg.payload.is_empty();

        if seg.header.flags.ack {
            if seq_lt(self.snd_una, seg.header.ack) && seq_le(seg.header.ack, self.snd_nxt) {
                self.snd_una = seg.header.ack;
                self.retx_queue.retain(|e| seq_gt(e.end_seq, self.snd_una));
                self.advance_on_ack(now_ms);
            } else if is_pure_ack && seg.header.ack == self.snd_una {
                // Suppress duplicate pure ACKs so we never amplify or loop ACKs.
                self.suppressed_dup_acks += 1;
                return Vec::new();
            }
        }

        // Retransmitted SYN or SYN+ACK after peer lost our handshake ACK.
        if seg.header.flags.syn && seg.header.seq.wrapping_add(1) == self.rcv_nxt {
            return vec![self.emit_pure_ack()];
        }

        let mut need_ack = false;

        if self.state == TcpState::TimeWait {
            if seg.header.flags.fin && seq_lt(seg.header.seq, self.rcv_nxt) {
                self.time_wait_until = Some(now_ms + self.time_wait_ms);
                return vec![self.emit_pure_ack()];
            }
            return Vec::new();
        }

        if !seg.payload.is_empty() {
            self.ingest_payload(seg.header.seq, &seg.payload);
            need_ack = true;
        }

        if seg.header.flags.fin {
            let fseq = seg.header.seq.wrapping_add(seg.payload.len() as u32);
            if !self.peer_fin_done && self.peer_fin_seq.is_none() && seq_ge(fseq, self.rcv_nxt) {
                self.peer_fin_seq = Some(fseq);
            }
            need_ack = true;
        }

        if self.maybe_consume_peer_fin(now_ms) {
            need_ack = true;
        }

        // Never emit an ACK in response to a pure ACK.
        if need_ack && !is_pure_ack {
            vec![self.emit_pure_ack()]
        } else {
            Vec::new()
        }
    }

    fn advance_on_ack(&mut self, now_ms: u64) {
        let fin_acked = self
            .fin_seq
            .is_some_and(|fs| seq_le(fs.wrapping_add(1), self.snd_una));

        match self.state {
            TcpState::SynReceived => {
                self.state = TcpState::Established;
            }
            TcpState::FinWait1 if fin_acked => {
                if self.peer_fin_done {
                    self.state = TcpState::TimeWait;
                    self.time_wait_until = Some(now_ms + self.time_wait_ms);
                } else {
                    self.state = TcpState::FinWait2;
                }
            }
            TcpState::LastAck if fin_acked => {
                self.state = TcpState::Closed;
            }
            _ => {}
        }
    }

    fn maybe_consume_peer_fin(&mut self, now_ms: u64) -> bool {
        if self.peer_fin_done {
            return false;
        }
        let Some(fseq) = self.peer_fin_seq else {
            return false;
        };
        if fseq != self.rcv_nxt {
            return false;
        }
        self.peer_fin_done = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        match self.state {
            TcpState::Established => self.state = TcpState::CloseWait,
            TcpState::FinWait2 => {
                self.state = TcpState::TimeWait;
                self.time_wait_until = Some(now_ms + self.time_wait_ms);
            }
            _ => {}
        }
        true
    }

    fn ingest_payload(&mut self, seq: u32, data: &[u8]) {
        let seg_end = seq.wrapping_add(data.len() as u32);
        if seq_le(seg_end, self.rcv_nxt) {
            return;
        }
        let wnd_end = self.rcv_nxt.wrapping_add(self.rcv_wnd as u32);
        if seq_ge(seq, wnd_end) {
            return;
        }
        let trim_front = if seq_lt(seq, self.rcv_nxt) {
            self.rcv_nxt.wrapping_sub(seq) as usize
        } else {
            0
        };
        let start = seq.wrapping_add(trim_front as u32);
        let mut slice = &data[trim_front..];
        let allowed = wnd_end.wrapping_sub(start) as usize;
        if slice.len() > allowed {
            slice = &slice[..allowed];
        }
        if start == self.rcv_nxt {
            self.recv_buf.extend_from_slice(slice);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(slice.len() as u32);
            self.drain_ooo();
        } else {
            let end = start.wrapping_add(slice.len() as u32);
            let covered = self
                .ooo
                .iter()
                .any(|(s, b)| seq_ge(start, *s) && seq_le(end, s.wrapping_add(b.len() as u32)));
            if !covered {
                self.ooo.retain(|(s, b)| {
                    !(seq_ge(*s, start) && seq_le(s.wrapping_add(b.len() as u32), end))
                });
                self.ooo.push((start, slice.to_vec()));
            }
        }
    }

    fn drain_ooo(&mut self) {
        loop {
            let mut progressed = false;
            let mut i = 0;
            while i < self.ooo.len() {
                let (start, ref bytes) = self.ooo[i];
                let end = start.wrapping_add(bytes.len() as u32);
                if seq_le(end, self.rcv_nxt) {
                    self.ooo.swap_remove(i);
                    continue;
                }
                if seq_le(start, self.rcv_nxt) {
                    let offset = self.rcv_nxt.wrapping_sub(start) as usize;
                    let tail = &bytes[offset..];
                    self.recv_buf.extend_from_slice(tail);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(tail.len() as u32);
                    self.ooo.swap_remove(i);
                    progressed = true;
                    continue;
                }
                i += 1;
            }
            if !progressed {
                break;
            }
        }
    }

    fn build_packet(&self, seq: u32, flags: TcpFlags, payload: Vec<u8>) -> Vec<u8> {
        let seg = TcpSegment::new(
            self.local_port,
            self.remote_port,
            seq,
            self.rcv_nxt,
            flags,
            self.rcv_wnd,
            payload,
        );
        let tcp_bytes = seg
            .serialize(self.local_ip, self.remote_ip)
            .expect("segment size fits IPv4/TCP bounds");
        Ipv4Header::wrap_packet(self.local_ip, self.remote_ip, PROTO_TCP, &tcp_bytes)
            .expect("IPv4 packet fits 65535 bytes")
    }

    fn emit_pure_ack(&self) -> Vec<u8> {
        let flags = TcpFlags { ack: true, ..Default::default() };
        self.build_packet(self.snd_nxt, flags, Vec::new())
    }

    fn emit_tracked(&mut self, flags: TcpFlags, payload: Vec<u8>, now_ms: u64) -> Vec<u8> {
        let seq = self.snd_nxt;
        let len = (payload.len() as u32)
            .wrapping_add(u32::from(flags.syn))
            .wrapping_add(u32::from(flags.fin));
        self.snd_nxt = self.snd_nxt.wrapping_add(len);
        let packet = self.build_packet(seq, flags, payload);
        self.retx_queue.push(RetxEntry {
            end_seq: self.snd_nxt,
            packet: packet.clone(),
            sent_at_ms: now_ms,
            rto_ms: self.initial_rto_ms,
            retries: 0,
        });
        packet
    }
}
