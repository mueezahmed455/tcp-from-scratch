# tcp-from-scratch

[![CI](https://github.com/mueezahmed455/tcp-from-scratch/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/tcp-from-scratch/actions/workflows/ci.yml)

Pure Rust (`std`-only, edition 2024, zero external crates) userspace IPv4/TCP implementation demonstrating RFC 791/793 wire bytes, checksums, connection state management, reliable retransmission, and minimal HTTP/1.1 framing over a deterministic lossy link.

## Scope

This project ships:
- RFC 1071 one's-complement Internet checksum (`internet_checksum`, `internet_checksum_parts`)
- IPv4 header parse/serialize with validation (`version = 4`, `IHL >= 5`, `total_len` bounds, header checksum)
- TCP 20-byte header codec with flags (`SYN/ACK/FIN/RST/PSH`), IPv4 pseudo-header checksum, and strict verification
- RFC 793 `TcpConn` state machine (`Closed`, `Listen`, `SynSent`, `SynReceived`, `Established`, `FinWait1`, `FinWait2`, `CloseWait`, `LastAck`, `TimeWait`) with RFC 1982 wrapping 32-bit sequence math, out-of-order reassembly, duplicate ACK suppression, and graceful `FIN/ACK` teardown
- Retransmission timer queue with RTO exponential backoff + deterministic seeded loss/duplication/reorder link simulator
- Minimal HTTP/1.1 `GET` request parser and `200 OK` response formatter/parser with exact `Content-Length`

Not yet included (future adapters): real OS TUN/TAP fd binding and DNS resolution. Runs completely rootlessly on macOS and Linux.

## Run & Test

```bash
cargo test
cargo run
```

## Modules

- `src/ip.rs` — RFC 1071 checksum and IPv4 wire codec
- `src/tcp.rs` — TCP segment codec, IPv4 pseudo-header checksum, wrapping sequence comparisons
- `src/conn.rs` — RFC 793 state machine, retransmit queue, out-of-order buffer
- `src/link.rs` — deterministic seeded packet loss, duplication, and reorder simulator
- `src/http.rs` — minimal HTTP/1.1 request/response framing
- `src/main.rs` — end-to-end demo: 3-way handshake → HTTP/1.1 GET/200 across 30% packet loss → FIN/ACK teardown
