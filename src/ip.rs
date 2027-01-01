use std::fmt;
use std::net::Ipv4Addr;

pub const IPV4_HEADER_MIN_LEN: usize = 20;
pub const PROTO_TCP: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpError {
    TooShort { actual: usize, needed: usize },
    InvalidVersion(u8),
    InvalidIhl(u8),
    InvalidTotalLength { total_len: usize, buf_len: usize, header_len: usize },
    BadChecksum { expected: u16, actual: u16 },
    PayloadTooLarge(usize),
}

impl fmt::Display for IpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { actual, needed } => write!(f, "IPv4 packet too short: {actual} < {needed}"),
            Self::InvalidVersion(v) => write!(f, "invalid IP version: {v}"),
            Self::InvalidIhl(ihl) => write!(f, "invalid IPv4 IHL: {ihl} (must be >= 5)"),
            Self::InvalidTotalLength { total_len, buf_len, header_len } => write!(
                f,
                "invalid IPv4 total_len {total_len} (header={header_len}, buf={buf_len})"
            ),
            Self::BadChecksum { expected, actual } => {
                write!(f, "bad IPv4 checksum: expected 0x{expected:04x}, got 0x{actual:04x}")
            }
            Self::PayloadTooLarge(n) => write!(f, "IPv4 payload too large: {n} bytes"),
        }
    }
}

impl std::error::Error for IpError {}

/// RFC 1071 one's-complement Internet checksum across concatenated slices.
pub fn internet_checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut carry_byte: Option<u8> = None;

    for &part in parts {
        let mut iter = part.iter().copied();
        if let Some(prev) = carry_byte.take() {
            if let Some(next) = iter.next() {
                sum += u16::from_be_bytes([prev, next]) as u32;
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        while let Some(hi) = iter.next() {
            if let Some(lo) = iter.next() {
                sum += u16::from_be_bytes([hi, lo]) as u32;
            } else {
                carry_byte = Some(hi);
                break;
            }
        }
    }

    if let Some(last) = carry_byte {
        sum += u16::from_be_bytes([last, 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    internet_checksum_parts(&[data])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub flags_fragment: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload_len: usize) -> Result<Self, IpError> {
        let total = IPV4_HEADER_MIN_LEN
            .checked_add(payload_len)
            .filter(|&n| n <= u16::MAX as usize)
            .ok_or(IpError::PayloadTooLarge(payload_len))?;
        let mut hdr = Self {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_len: total as u16,
            identification: 0,
            flags_fragment: 0x4000, // DF
            ttl: 64,
            protocol,
            checksum: 0,
            src,
            dst,
        };
        let bytes = hdr.to_bytes_raw();
        hdr.checksum = internet_checksum(&bytes);
        Ok(hdr)
    }

    pub fn header_len(&self) -> usize {
        (self.ihl as usize) * 4
    }

    fn to_bytes_raw(&self) -> [u8; IPV4_HEADER_MIN_LEN] {
        let mut b = [0u8; IPV4_HEADER_MIN_LEN];
        b[0] = (self.version << 4) | (self.ihl & 0x0f);
        b[1] = self.dscp_ecn;
        b[2..4].copy_from_slice(&self.total_len.to_be_bytes());
        b[4..6].copy_from_slice(&self.identification.to_be_bytes());
        b[6..8].copy_from_slice(&self.flags_fragment.to_be_bytes());
        b[8] = self.ttl;
        b[9] = self.protocol;
        b[10..12].copy_from_slice(&self.checksum.to_be_bytes());
        b[12..16].copy_from_slice(&self.src.octets());
        b[16..20].copy_from_slice(&self.dst.octets());
        b
    }

    pub fn serialize(&self) -> [u8; IPV4_HEADER_MIN_LEN] {
        let mut hdr = self.clone();
        hdr.checksum = 0;
        let mut b = hdr.to_bytes_raw();
        let csum = internet_checksum(&b);
        b[10..12].copy_from_slice(&csum.to_be_bytes());
        b
    }

    /// Parses and validates an IPv4 header, returning `(header, payload)`.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), IpError> {
        if buf.len() < IPV4_HEADER_MIN_LEN {
            return Err(IpError::TooShort { actual: buf.len(), needed: IPV4_HEADER_MIN_LEN });
        }
        let version = buf[0] >> 4;
        if version != 4 {
            return Err(IpError::InvalidVersion(version));
        }
        let ihl = buf[0] & 0x0f;
        if ihl < 5 {
            return Err(IpError::InvalidIhl(ihl));
        }
        let header_len = (ihl as usize) * 4;
        if buf.len() < header_len {
            return Err(IpError::TooShort { actual: buf.len(), needed: header_len });
        }
        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len < header_len || total_len > buf.len() {
            return Err(IpError::InvalidTotalLength { total_len, buf_len: buf.len(), header_len });
        }
        let actual = u16::from_be_bytes([buf[10], buf[11]]);
        if internet_checksum(&buf[..header_len]) != 0 {
            let mut tmp = buf[..header_len].to_vec();
            tmp[10] = 0;
            tmp[11] = 0;
            let expected = internet_checksum(&tmp);
            return Err(IpError::BadChecksum { expected, actual });
        }
        let hdr = Self {
            version,
            ihl,
            dscp_ecn: buf[1],
            total_len: total_len as u16,
            identification: u16::from_be_bytes([buf[4], buf[5]]),
            flags_fragment: u16::from_be_bytes([buf[6], buf[7]]),
            ttl: buf[8],
            protocol: buf[9],
            checksum: actual,
            src: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
            dst: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        };
        Ok((hdr, &buf[header_len..total_len]))
    }

    pub fn wrap_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Result<Vec<u8>, IpError> {
        let hdr = Self::new(src, dst, protocol, payload.len())?;
        let mut pkt = Vec::with_capacity(IPV4_HEADER_MIN_LEN + payload.len());
        pkt.extend_from_slice(&hdr.serialize());
        pkt.extend_from_slice(payload);
        Ok(pkt)
    }
}
