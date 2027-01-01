use std::fmt;
use std::net::Ipv4Addr;

use crate::ip::{PROTO_TCP, internet_checksum_parts};

pub const TCP_HEADER_MIN_LEN: usize = 20;

/// RFC 1982 / RFC 793 serial number comparisons for wrapping 32-bit sequence space.
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpError {
    TooShort { actual: usize, needed: usize },
    InvalidDataOffset(u8),
    BadChecksum { expected: u16, actual: u16 },
    SegmentTooLarge(usize),
}

impl fmt::Display for TcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { actual, needed } => write!(f, "TCP segment too short: {actual} < {needed}"),
            Self::InvalidDataOffset(o) => write!(f, "invalid TCP data offset: {o} (must be >= 5)"),
            Self::BadChecksum { expected, actual } => {
                write!(f, "bad TCP checksum: expected 0x{expected:04x}, got 0x{actual:04x}")
            }
            Self::SegmentTooLarge(n) => write!(f, "TCP segment too large for IPv4 pseudo-header: {n} bytes"),
        }
    }
}

impl std::error::Error for TcpError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
}

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;

    pub fn from_byte(b: u8) -> Self {
        Self {
            fin: b & Self::FIN != 0,
            syn: b & Self::SYN != 0,
            rst: b & Self::RST != 0,
            psh: b & Self::PSH != 0,
            ack: b & Self::ACK != 0,
        }
    }

    pub fn to_byte(self) -> u8 {
        let mut b = 0u8;
        if self.fin {
            b |= Self::FIN;
        }
        if self.syn {
            b |= Self::SYN;
        }
        if self.rst {
            b |= Self::RST;
        }
        if self.psh {
            b |= Self::PSH;
        }
        if self.ack {
            b |= Self::ACK;
        }
        b
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: TcpFlags,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub header: TcpHeader,
    pub payload: Vec<u8>,
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, tcp_len: u16) -> [u8; 12] {
    let mut ph = [0u8; 12];
    ph[0..4].copy_from_slice(&src.octets());
    ph[4..8].copy_from_slice(&dst.octets());
    ph[8] = 0;
    ph[9] = PROTO_TCP;
    ph[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    ph
}

/// Computes RFC 793 TCP checksum over IPv4 pseudo-header + raw TCP segment bytes.
/// Assumes checksum bytes at offsets 16..18 are zeroed if computing a fresh checksum.
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, raw_segment: &[u8]) -> Result<u16, TcpError> {
    let tcp_len = u16::try_from(raw_segment.len()).map_err(|_| TcpError::SegmentTooLarge(raw_segment.len()))?;
    let ph = pseudo_header(src, dst, tcp_len);
    Ok(internet_checksum_parts(&[&ph, raw_segment]))
}

pub fn verify_checksum(src: Ipv4Addr, dst: Ipv4Addr, raw_segment: &[u8]) -> Result<(), TcpError> {
    if raw_segment.len() < TCP_HEADER_MIN_LEN {
        return Err(TcpError::TooShort { actual: raw_segment.len(), needed: TCP_HEADER_MIN_LEN });
    }
    let actual = u16::from_be_bytes([raw_segment[16], raw_segment[17]]);
    if tcp_checksum(src, dst, raw_segment)? != 0 {
        let mut zeroed = raw_segment.to_vec();
        zeroed[16] = 0;
        zeroed[17] = 0;
        let expected = tcp_checksum(src, dst, &zeroed)?;
        return Err(TcpError::BadChecksum { expected, actual });
    }
    Ok(())
}

impl TcpSegment {
    pub fn new(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            header: TcpHeader {
                src_port,
                dst_port,
                seq,
                ack,
                data_offset: 5,
                flags,
                window,
                checksum: 0,
                urgent_ptr: 0,
            },
            payload,
        }
    }

    pub fn seq_len(&self) -> u32 {
        (self.payload.len() as u32)
            .wrapping_add(u32::from(self.header.flags.syn))
            .wrapping_add(u32::from(self.header.flags.fin))
    }

    pub fn serialize(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Result<Vec<u8>, TcpError> {
        let mut buf = Vec::with_capacity(TCP_HEADER_MIN_LEN + self.payload.len());
        buf.extend_from_slice(&self.header.src_port.to_be_bytes());
        buf.extend_from_slice(&self.header.dst_port.to_be_bytes());
        buf.extend_from_slice(&self.header.seq.to_be_bytes());
        buf.extend_from_slice(&self.header.ack.to_be_bytes());
        buf.push(5u8 << 4);
        buf.push(self.header.flags.to_byte());
        buf.extend_from_slice(&self.header.window.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&self.header.urgent_ptr.to_be_bytes());
        buf.extend_from_slice(&self.payload);

        let csum = tcp_checksum(src_ip, dst_ip, &buf)?;
        buf[16..18].copy_from_slice(&csum.to_be_bytes());
        Ok(buf)
    }

    /// Parses a TCP segment and strictly verifies its IPv4 pseudo-header checksum.
    pub fn parse(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, raw: &[u8]) -> Result<Self, TcpError> {
        if raw.len() < TCP_HEADER_MIN_LEN {
            return Err(TcpError::TooShort { actual: raw.len(), needed: TCP_HEADER_MIN_LEN });
        }
        let data_offset = raw[12] >> 4;
        if data_offset < 5 {
            return Err(TcpError::InvalidDataOffset(data_offset));
        }
        let header_len = (data_offset as usize) * 4;
        if raw.len() < header_len {
            return Err(TcpError::TooShort { actual: raw.len(), needed: header_len });
        }
        verify_checksum(src_ip, dst_ip, raw)?;
        let header = TcpHeader {
            src_port: u16::from_be_bytes([raw[0], raw[1]]),
            dst_port: u16::from_be_bytes([raw[2], raw[3]]),
            seq: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ack: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            data_offset,
            flags: TcpFlags::from_byte(raw[13]),
            window: u16::from_be_bytes([raw[14], raw[15]]),
            checksum: u16::from_be_bytes([raw[16], raw[17]]),
            urgent_ptr: u16::from_be_bytes([raw[18], raw[19]]),
        };
        Ok(Self { header, payload: raw[header_len..].to_vec() })
    }
}
