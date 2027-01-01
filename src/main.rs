use std::net::Ipv4Addr;

use tcp_from_scratch::link::Direction;
use tcp_from_scratch::{
    LinkConfig, LossyLink, TcpConn, TcpState, format_ok_response, parse_request, parse_response,
};

fn main() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);

    let mut client = TcpConn::new(client_ip, 50_000, server_ip, 80, 1_000);
    let mut server = TcpConn::new(server_ip, 80, client_ip, 50_000, 9_000);
    server.listen();

    let cfg = LinkConfig {
        seed: 0x00c0_ffee_2026_0001,
        drop_prob: 0.30,
        dup_prob: 0.10,
        reorder_prob: 0.15,
        base_delay_ms: 5,
        max_jitter_ms: 40,
    };
    let mut link = LossyLink::new(cfg);

    let request = b"GET /rfc793 HTTP/1.1\r\nHost: example.local\r\nConnection: close\r\n\r\n";
    let body = "Hello from userspace IPv4/TCP! Every byte survived 30% packet loss, duplicates, and reordering.\n"
        .repeat(12);
    let expected_response = format_ok_response("text/plain; charset=utf-8", body.as_bytes());

    let mut now_ms: u64 = 0;
    let mut req_sent = false;
    let mut resp_sent = false;
    let mut client_closing = false;
    let mut server_req_buf = Vec::new();
    let mut client_resp_buf = Vec::new();

    for pkt in client.connect(now_ms) {
        link.send(Direction::ClientToServer, pkt, now_ms);
    }

    while now_ms <= 60_000 {
        for (dir, pkt) in link.pop_ready(now_ms) {
            match dir {
                Direction::ClientToServer => {
                    let replies = server.on_ip_packet(&pkt, now_ms).expect("valid C->S packet");
                    for r in replies {
                        link.send(Direction::ServerToClient, r, now_ms);
                    }
                    server_req_buf.extend_from_slice(&server.recv_data());
                    if !resp_sent && server_req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let parsed = parse_request(&server_req_buf).expect("valid HTTP GET request");
                        println!(
                            "Server parsed request: {} {} ({}), Host={}",
                            parsed.method, parsed.path, parsed.version, parsed.host
                        );
                        let resp = format_ok_response("text/plain; charset=utf-8", body.as_bytes());
                        for p in server.send_data(&resp, now_ms) {
                            link.send(Direction::ServerToClient, p, now_ms);
                        }
                        resp_sent = true;
                    }
                    if resp_sent && server.state == TcpState::CloseWait {
                        for p in server.close(now_ms) {
                            link.send(Direction::ServerToClient, p, now_ms);
                        }
                    }
                }
                Direction::ServerToClient => {
                    let replies = client.on_ip_packet(&pkt, now_ms).expect("valid S->C packet");
                    for r in replies {
                        link.send(Direction::ClientToServer, r, now_ms);
                    }
                    client_resp_buf.extend_from_slice(&client.recv_data());
                }
            }
        }

        if !req_sent && client.state == TcpState::Established {
            for p in client.send_data(request, now_ms) {
                link.send(Direction::ClientToServer, p, now_ms);
            }
            req_sent = true;
        }

        if !client_closing
            && client.state == TcpState::Established
            && client_resp_buf.len() >= expected_response.len()
        {
            for p in client.close(now_ms) {
                link.send(Direction::ClientToServer, p, now_ms);
            }
            client_closing = true;
        }

        for p in client.tick(now_ms) {
            link.send(Direction::ClientToServer, p, now_ms);
        }
        for p in server.tick(now_ms) {
            link.send(Direction::ServerToClient, p, now_ms);
        }

        if client.state == TcpState::Closed && server.state == TcpState::Closed && link.is_empty() {
            break;
        }
        now_ms += 10;
    }

    assert_eq!(client.state, TcpState::Closed, "client did not reach Closed");
    assert_eq!(server.state, TcpState::Closed, "server did not reach Closed");
    assert_eq!(client_resp_buf, expected_response, "HTTP response bytes corrupted");

    let parsed_resp = parse_response(&client_resp_buf).expect("valid HTTP/1.1 response");
    println!(
        "Client verified response: {} {} {} ({} body bytes, exact match)",
        parsed_resp.version,
        parsed_resp.status,
        parsed_resp.reason,
        parsed_resp.body.len()
    );
    println!("Simulated elapsed: {now_ms} ms | Final states: client={:?}, server={:?}", client.state, server.state);
    println!(
        "Link stats (30% drop / 10% dup / 15% reorder): sent={} dropped={} dup={} reordered={} delivered={}",
        link.stats.sent, link.stats.dropped, link.stats.duplicated, link.stats.reordered, link.stats.delivered
    );
    println!(
        "Retransmits: client={} server={} | Suppressed dup ACKs: client={} server={}",
        client.retransmits, server.retransmits, client.suppressed_dup_acks, server.suppressed_dup_acks
    );
}
