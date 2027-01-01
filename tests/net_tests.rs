use std::net::Ipv4Addr;

use tcp_from_scratch::link::Direction;
use tcp_from_scratch::tcp::verify_checksum;
use tcp_from_scratch::{
    HttpError, IpError, Ipv4Header, LinkConfig, LossyLink, PROTO_TCP, TcpConn, TcpError, TcpFlags,
    TcpSegment, TcpState, format_ok_response, internet_checksum, internet_checksum_parts,
    parse_request, parse_response, seq_ge, seq_gt, seq_le, seq_lt,
};

const CIP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SIP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn run_transfer(
    client_iss: u32,
    server_iss: u32,
    payload: &[u8],
    cfg: LinkConfig,
) -> (TcpConn, TcpConn, LossyLink, Vec<u8>) {
    let mut client = TcpConn::new(CIP, 40_000, SIP, 8080, client_iss);
    let mut server = TcpConn::new(SIP, 8080, CIP, 40_000, server_iss);
    client.mss = 128;
    server.mss = 128;
    server.listen();

    let mut link = LossyLink::new(cfg);
    let mut now = 0u64;
    let mut sent = false;
    let mut closing = false;
    let mut received = Vec::new();

    for p in client.connect(now) {
        link.send(Direction::ClientToServer, p, now);
    }

    while now <= 120_000 {
        for (dir, pkt) in link.pop_ready(now) {
            match dir {
                Direction::ClientToServer => {
                    for r in server.on_ip_packet(&pkt, now).expect("valid C->S packet") {
                        link.send(Direction::ServerToClient, r, now);
                    }
                    received.extend_from_slice(&server.recv_data());
                    if server.state == TcpState::CloseWait {
                        for r in server.close(now) {
                            link.send(Direction::ServerToClient, r, now);
                        }
                    }
                }
                Direction::ServerToClient => {
                    for r in client.on_ip_packet(&pkt, now).expect("valid S->C packet") {
                        link.send(Direction::ClientToServer, r, now);
                    }
                }
            }
        }
        if !sent && client.state == TcpState::Established {
            for p in client.send_data(payload, now) {
                link.send(Direction::ClientToServer, p, now);
            }
            sent = true;
        }
        if sent && !closing && client.state == TcpState::Established && client.pending_retx() == 0 {
            for p in client.close(now) {
                link.send(Direction::ClientToServer, p, now);
            }
            closing = true;
        }
        for p in client.tick(now) {
            link.send(Direction::ClientToServer, p, now);
        }
        for p in server.tick(now) {
            link.send(Direction::ServerToClient, p, now);
        }
        if client.state == TcpState::Closed && server.state == TcpState::Closed && link.is_empty() {
            break;
        }
        now += 10;
    }

    (client, server, link, received)
}

#[test]
fn rfc1071_checksum_known_vectors() {
    // Classic RFC 1071 Section 3 example.
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    let csum = internet_checksum(&data);
    assert_eq!(csum, 0x220d);

    // Checksum over data + big-endian checksum folds to 0x0000.
    let mut with_csum = data.to_vec();
    with_csum.extend_from_slice(&csum.to_be_bytes());
    assert_eq!(internet_checksum(&with_csum), 0x0000);

    // Odd-length and split odd-boundary slice equivalence.
    let odd = [0xde, 0xad, 0xbe, 0xef, 0x42];
    let full = internet_checksum(&odd);
    assert_eq!(internet_checksum_parts(&[&odd[..3], &odd[3..]]), full);
}

#[test]
fn ipv4_and_tcp_roundtrip_and_corruption_rejection() {
    let payload = b"hello wire bytes!".to_vec();
    let seg = TcpSegment::new(
        12345,
        80,
        0x0102_0304,
        0x0506_0708,
        TcpFlags { ack: true, psh: true, ..Default::default() },
        4096,
        payload.clone(),
    );
    let tcp_bytes = seg.serialize(CIP, SIP).unwrap();
    let pkt = Ipv4Header::wrap_packet(CIP, SIP, PROTO_TCP, &tcp_bytes).unwrap();

    let (ip_hdr, ip_body) = Ipv4Header::parse(&pkt).unwrap();
    assert_eq!(ip_hdr.version, 4);
    assert_eq!(ip_hdr.ihl, 5);
    assert_eq!(ip_hdr.protocol, PROTO_TCP);
    assert_eq!(ip_hdr.src, CIP);
    assert_eq!(ip_hdr.dst, SIP);
    assert_eq!(ip_body, tcp_bytes.as_slice());

    let parsed_seg = TcpSegment::parse(CIP, SIP, ip_body).unwrap();
    assert_eq!(parsed_seg.header.src_port, 12345);
    assert_eq!(parsed_seg.header.dst_port, 80);
    assert_eq!(parsed_seg.header.seq, 0x0102_0304);
    assert_eq!(parsed_seg.header.ack, 0x0506_0708);
    assert_eq!(parsed_seg.header.flags, TcpFlags { ack: true, psh: true, ..Default::default() });
    assert_eq!(parsed_seg.header.window, 4096);
    assert_eq!(parsed_seg.payload, payload);

    // Corrupted IPv4 header bit.
    let mut bad_ip = pkt.clone();
    bad_ip[8] ^= 0x01;
    assert!(matches!(Ipv4Header::parse(&bad_ip), Err(IpError::BadChecksum { .. })));

    // Invalid version, IHL, total_len.
    let mut bad_ver = pkt.clone();
    bad_ver[0] = 0x65;
    assert!(matches!(Ipv4Header::parse(&bad_ver), Err(IpError::InvalidVersion(6))));

    let mut bad_ihl = pkt.clone();
    bad_ihl[0] = 0x44;
    assert!(matches!(Ipv4Header::parse(&bad_ihl), Err(IpError::InvalidIhl(4))));

    let mut bad_len = pkt.clone();
    bad_len[2..4].copy_from_slice(&1000u16.to_be_bytes());
    assert!(matches!(Ipv4Header::parse(&bad_len), Err(IpError::InvalidTotalLength { .. })));

    // Corrupted TCP payload bit and wrong pseudo-header IP.
    let mut bad_tcp = tcp_bytes.clone();
    let last = bad_tcp.len() - 1;
    bad_tcp[last] ^= 0x80;
    assert!(matches!(verify_checksum(CIP, SIP, &bad_tcp), Err(TcpError::BadChecksum { .. })));
    assert!(matches!(
        TcpSegment::parse(Ipv4Addr::new(10, 0, 0, 99), SIP, &tcp_bytes),
        Err(TcpError::BadChecksum { .. })
    ));

    // Invalid TCP data offset.
    let mut bad_off = tcp_bytes.clone();
    bad_off[12] = 0x40;
    assert!(matches!(TcpSegment::parse(CIP, SIP, &bad_off), Err(TcpError::InvalidDataOffset(4))));
}

#[test]
fn handshake_and_graceful_teardown_transitions() {
    let mut client = TcpConn::new(CIP, 50_000, SIP, 80, 100);
    let mut server = TcpConn::new(SIP, 80, CIP, 50_000, 200);
    server.listen();
    assert_eq!(client.state, TcpState::Closed);
    assert_eq!(server.state, TcpState::Listen);

    // 1. SYN
    let syn = client.connect(0);
    assert_eq!(client.state, TcpState::SynSent);
    // 2. SYN+ACK
    let syn_ack = server.on_ip_packet(&syn[0], 10).unwrap();
    assert_eq!(server.state, TcpState::SynReceived);
    // 3. ACK
    let ack = client.on_ip_packet(&syn_ack[0], 20).unwrap();
    assert_eq!(client.state, TcpState::Established);
    let server_reply = server.on_ip_packet(&ack[0], 30).unwrap();
    assert_eq!(server.state, TcpState::Established);
    assert!(server_reply.is_empty(), "pure handshake ACK must not generate an ACK");

    // Duplicate pure ACK suppression.
    let dup_reply = server.on_ip_packet(&ack[0], 35).unwrap();
    assert!(dup_reply.is_empty());
    assert_eq!(server.suppressed_dup_acks, 1);

    // Teardown: client active close.
    let c_fin = client.close(40);
    assert_eq!(client.state, TcpState::FinWait1);
    let s_ack = server.on_ip_packet(&c_fin[0], 50).unwrap();
    assert_eq!(server.state, TcpState::CloseWait);
    let _ = client.on_ip_packet(&s_ack[0], 60).unwrap();
    assert_eq!(client.state, TcpState::FinWait2);

    // Server passive close.
    let s_fin = server.close(70);
    assert_eq!(server.state, TcpState::LastAck);
    let c_final_ack = client.on_ip_packet(&s_fin[0], 80).unwrap();
    assert_eq!(client.state, TcpState::TimeWait);
    let _ = server.on_ip_packet(&c_final_ack[0], 90).unwrap();
    assert_eq!(server.state, TcpState::Closed);

    // TimeWait expires to Closed.
    assert!(client.tick(80 + client.time_wait_ms - 1).is_empty());
    assert_eq!(client.state, TcpState::TimeWait);
    assert!(client.tick(80 + client.time_wait_ms).is_empty());
    assert_eq!(client.state, TcpState::Closed);
}

#[test]
fn wrapping_sequence_numbers_near_u32_max() {
    assert!(seq_lt(u32::MAX - 5, 5));
    assert!(seq_le(u32::MAX, 0));
    assert!(seq_gt(2, u32::MAX - 1));
    assert!(seq_ge(0, u32::MAX));

    // Cross u32::MAX -> 0 during handshake, multi-segment payload, and teardown.
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    let cfg = LinkConfig {
        seed: 7,
        drop_prob: 0.25,
        dup_prob: 0.10,
        reorder_prob: 0.20,
        base_delay_ms: 5,
        max_jitter_ms: 30,
    };
    let (client, server, _link, received) = run_transfer(u32::MAX - 50, u32::MAX - 10, &payload, cfg);
    assert_eq!(received, payload);
    assert_eq!(client.state, TcpState::Closed);
    assert_eq!(server.state, TcpState::Closed);
}

#[test]
fn reliable_delivery_under_30pct_loss_reorder_and_duplication() {
    let payload: Vec<u8> = (0..4096).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();

    for seed in [0x1111_u64, 0x2222_u64, 0xabcd_ef01_u64] {
        let cfg = LinkConfig {
            seed,
            drop_prob: 0.30,
            dup_prob: 0.12,
            reorder_prob: 0.25,
            base_delay_ms: 5,
            max_jitter_ms: 45,
        };
        let (client, server, link, received) = run_transfer(500, 900, &payload, cfg);
        assert_eq!(received, payload, "byte mismatch for seed {seed}");
        assert_eq!(client.state, TcpState::Closed, "client not closed for seed {seed}");
        assert_eq!(server.state, TcpState::Closed, "server not closed for seed {seed}");
        assert!(link.stats.dropped > 0, "expected packet drops for seed {seed}");
        assert!(client.retransmits > 0, "expected client retransmits for seed {seed}");
    }
}

#[test]
fn retransmit_exponential_backoff() {
    let mut client = TcpConn::new(CIP, 50_000, SIP, 80, 1);
    client.initial_rto_ms = 100;
    client.max_rto_ms = 800;

    assert_eq!(client.connect(0).len(), 1);
    assert!(client.tick(99).is_empty());

    assert_eq!(client.tick(100).len(), 1);
    assert_eq!(client.last_rto_ms, 200);

    assert!(client.tick(299).is_empty());
    assert_eq!(client.tick(300).len(), 1);
    assert_eq!(client.last_rto_ms, 400);

    assert!(client.tick(699).is_empty());
    assert_eq!(client.tick(700).len(), 1);
    assert_eq!(client.last_rto_ms, 800);

    // Verify cap at max_rto_ms.
    assert!(client.tick(1499).is_empty());
    assert_eq!(client.tick(1500).len(), 1);
    assert_eq!(client.last_rto_ms, 800);
}

#[test]
fn http_parse_and_format_and_errors() {
    let req = parse_request(b"GET /hello/world HTTP/1.1\r\nHost: example.local\r\nUser-Agent: test\r\n\r\n").unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, "/hello/world");
    assert_eq!(req.version, "HTTP/1.1");
    assert_eq!(req.host, "example.local");
    assert_eq!(req.headers.len(), 2);

    let body = b"hello tcp";
    let raw_resp = format_ok_response("text/plain", body);
    let parsed = parse_response(&raw_resp).unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.reason, "OK");
    assert_eq!(parsed.body, body);

    assert_eq!(parse_request(b"GET / HTTP/1.1\r\nHost: x"), Err(HttpError::Incomplete));
    assert_eq!(
        parse_request(b"POST / HTTP/1.1\r\nHost: x\r\n\r\n"),
        Err(HttpError::UnsupportedMethod("POST".into()))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n"),
        Err(HttpError::UnsupportedVersion("HTTP/1.0".into()))
    );
    assert_eq!(
        parse_request(b"GET no-slash HTTP/1.1\r\nHost: x\r\n\r\n"),
        Err(HttpError::InvalidPath("no-slash".into()))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n"),
        Err(HttpError::MissingHostHeader)
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n"),
        Err(HttpError::InvalidHeader("BadHeader".into()))
    );
    assert_eq!(
        parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"),
        Err(HttpError::BodyLengthMismatch { expected: 10, actual: 5 })
    );
}

fn establish() -> (TcpConn, TcpConn) {
    let mut client = TcpConn::new(CIP, 50_000, SIP, 80, 100);
    let mut server = TcpConn::new(SIP, 80, CIP, 50_000, 200);
    server.listen();
    let syn = client.connect(0);
    let syn_ack = server.on_ip_packet(&syn[0], 10).unwrap();
    let ack = client.on_ip_packet(&syn_ack[0], 20).unwrap();
    server.on_ip_packet(&ack[0], 30).unwrap();
    (client, server)
}

fn raw_c2s_pkt(seq: u32, ack: u32, flags: TcpFlags, payload: &[u8]) -> Vec<u8> {
    let seg = TcpSegment::new(50_000, 80, seq, ack, flags, 4096, payload.to_vec());
    let tcp = seg.serialize(CIP, SIP).unwrap();
    Ipv4Header::wrap_packet(CIP, SIP, PROTO_TCP, &tcp).unwrap()
}

#[test]
fn peer_fin_seq_ignores_stale_and_subsequent_fins() {
    let (_client, mut server) = establish();
    assert_eq!(server.rcv_nxt, 101);

    // Stale FIN behind rcv_nxt must be ignored and not poison peer_fin_seq.
    let stale_fin = raw_c2s_pkt(100, 201, TcpFlags { fin: true, ack: true, ..Default::default() }, &[]);
    server.on_ip_packet(&stale_fin, 40).unwrap();
    assert_eq!(server.state, TcpState::Established);

    // Out-of-order FIN at 105 is recorded once; a bogus FIN at 101 afterwards must not overwrite it.
    let real_fin = raw_c2s_pkt(105, 201, TcpFlags { fin: true, ack: true, ..Default::default() }, &[]);
    server.on_ip_packet(&real_fin, 50).unwrap();
    let bogus_fin = raw_c2s_pkt(101, 201, TcpFlags { fin: true, ack: true, ..Default::default() }, &[]);
    server.on_ip_packet(&bogus_fin, 60).unwrap();
    assert_eq!(server.state, TcpState::Established);

    // Filling the gap 101..105 consumes the originally recorded FIN at 105.
    let gap = raw_c2s_pkt(101, 201, TcpFlags { ack: true, ..Default::default() }, b"abcd");
    server.on_ip_packet(&gap, 70).unwrap();
    assert_eq!(server.state, TcpState::CloseWait);
    assert_eq!(server.recv_data(), b"abcd");
    assert_eq!(server.rcv_nxt, 106);
}

#[test]
fn ooo_deduplicates_duplicate_and_contained_segments() {
    let (_client, mut server) = establish();
    let ooo = raw_c2s_pkt(105, 201, TcpFlags { ack: true, ..Default::default() }, b"WXYZ");
    for t in 0..10 {
        server.on_ip_packet(&ooo, 40 + t).unwrap();
    }
    assert_eq!(server.pending_ooo(), 1);

    // Contained sub-slice is ignored.
    let sub = raw_c2s_pkt(106, 201, TcpFlags { ack: true, ..Default::default() }, b"XY");
    server.on_ip_packet(&sub, 60).unwrap();
    assert_eq!(server.pending_ooo(), 1);

    // Superset replaces the existing smaller entry.
    let sup = raw_c2s_pkt(105, 201, TcpFlags { ack: true, ..Default::default() }, b"WXYZ!");
    server.on_ip_packet(&sup, 70).unwrap();
    assert_eq!(server.pending_ooo(), 1);

    let gap = raw_c2s_pkt(101, 201, TcpFlags { ack: true, ..Default::default() }, b"abcd");
    server.on_ip_packet(&gap, 80).unwrap();
    assert_eq!(server.pending_ooo(), 0);
    assert_eq!(server.recv_data(), b"abcdWXYZ!");
}

#[test]
fn retransmit_aborts_after_max_retx() {
    let mut client = TcpConn::new(CIP, 50_000, SIP, 80, 1);
    client.initial_rto_ms = 100;
    client.max_rto_ms = 800;
    client.max_retx = 2;

    assert_eq!(client.connect(0).len(), 1);
    assert_eq!(client.tick(100).len(), 1);
    assert_eq!(client.tick(300).len(), 1);
    assert_eq!(client.state, TcpState::SynSent);
    assert_eq!(client.pending_retx(), 1);

    // Third timeout exceeds max_retx = 2 -> abort and clear queue.
    assert!(client.tick(700).is_empty());
    assert_eq!(client.state, TcpState::Closed);
    assert_eq!(client.pending_retx(), 0);
}
