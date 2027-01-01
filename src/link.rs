use std::cmp::Reverse;
use std::collections::BinaryHeap;

#[derive(Debug, Clone, Copy)]
pub struct LinkConfig {
    pub seed: u64,
    pub drop_prob: f64,
    pub dup_prob: f64,
    pub reorder_prob: f64,
    pub base_delay_ms: u64,
    pub max_jitter_ms: u64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            seed: 0x5eed_cafe_1234_5678,
            drop_prob: 0.30,
            dup_prob: 0.10,
            reorder_prob: 0.15,
            base_delay_ms: 5,
            max_jitter_ms: 45,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkStats {
    pub sent: u64,
    pub dropped: u64,
    pub duplicated: u64,
    pub reordered: u64,
    pub delivered: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Eq, PartialEq)]
struct InFlight {
    deliver_at: u64,
    order: u64,
    dir: Direction,
    bytes: Vec<u8>,
}

impl Ord for InFlight {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.order).cmp(&(other.deliver_at, other.order))
    }
}

impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic loss, duplication, and reorder simulator over raw IPv4 packet bytes.
pub struct LossyLink {
    cfg: LinkConfig,
    rng: u64,
    seq_order: u64,
    queue: BinaryHeap<Reverse<InFlight>>,
    pub stats: LinkStats,
}

impl LossyLink {
    pub fn new(cfg: LinkConfig) -> Self {
        Self {
            rng: cfg.seed,
            cfg,
            seq_order: 0,
            queue: BinaryHeap::new(),
            stats: LinkStats::default(),
        }
    }

    // SplitMix64: fast deterministic PRNG with zero dependencies.
    fn next_u64(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    pub fn send(&mut self, dir: Direction, bytes: Vec<u8>, now_ms: u64) {
        self.stats.sent += 1;
        if self.next_f64() < self.cfg.drop_prob {
            self.stats.dropped += 1;
            return;
        }
        let jitter = if self.cfg.max_jitter_ms > 0 && self.next_f64() < self.cfg.reorder_prob {
            self.stats.reordered += 1;
            1 + (self.next_u64() % self.cfg.max_jitter_ms)
        } else {
            0
        };
        let deliver_at = now_ms + self.cfg.base_delay_ms + jitter;
        self.enqueue(dir, bytes.clone(), deliver_at);

        if self.next_f64() < self.cfg.dup_prob {
            self.stats.duplicated += 1;
            let dup_extra = if self.cfg.max_jitter_ms > 0 {
                self.next_u64() % self.cfg.max_jitter_ms
            } else {
                0
            };
            self.enqueue(dir, bytes, deliver_at + dup_extra);
        }
    }

    fn enqueue(&mut self, dir: Direction, bytes: Vec<u8>, deliver_at: u64) {
        let order = self.seq_order;
        self.seq_order += 1;
        self.queue.push(Reverse(InFlight { deliver_at, order, dir, bytes }));
    }

    pub fn pop_ready(&mut self, now_ms: u64) -> Vec<(Direction, Vec<u8>)> {
        let mut ready = Vec::new();
        while let Some(Reverse(top)) = self.queue.peek() {
            if top.deliver_at > now_ms {
                break;
            }
            let Reverse(pkt) = self.queue.pop().unwrap();
            self.stats.delivered += 1;
            ready.push((pkt.dir, pkt.bytes));
        }
        ready
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}
