#![forbid(unsafe_code)]
//! Pure-safe Rust acceleration algorithms for TQR Core.
//!
//! Provides domain-agnostic algorithms matching `tqr.kernel.fallback_py` bit-for-bit:
//! - Linear-time byte pattern scanner (`O(N + hits * log L)`) with 1-based line tracking
//! - FIPS 180-4 SHA-256 and deterministic binary Merkle root helper
//! - Deterministic lexicographical Kahn DAG topological sorter
//! - Reciprocal Rank Fusion (RRF) scorer

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Domain-agnostic byte scanner returning sorted `(pattern_index, byte_offset, line_number)` hits.
///
/// Precomputes newline byte offsets once in `O(N)` and resolves 1-based line numbers via
/// `partition_point` binary search in `O(log L)` per hit, eliminating quadratic line recounting.
pub fn scan_bytes(data: &[u8], patterns: &[&[u8]]) -> Vec<(usize, usize, usize)> {
    let mut hits: Vec<(usize, usize, usize)> = Vec::new();
    if data.is_empty() || patterns.is_empty() {
        return hits;
    }

    let mut newline_offsets: Vec<usize> = Vec::new();
    for (idx, &byte) in data.iter().enumerate() {
        if byte == b'\n' {
            newline_offsets.push(idx);
        }
    }

    for (pattern_idx, needle) in patterns.iter().enumerate() {
        if needle.is_empty() || needle.len() > data.len() {
            continue;
        }
        let first = needle[0];
        let needle_len = needle.len();
        let max_start = data.len() - needle_len;
        let mut pos = 0usize;

        while pos <= max_start {
            let Some(rel) = data[pos..=max_start].iter().position(|&b| b == first) else {
                break;
            };
            pos += rel;
            if needle_len == 1 || &data[pos..pos + needle_len] == *needle {
                let line_no = newline_offsets.partition_point(|&nl| nl < pos) + 1;
                hits.push((pattern_idx, pos, line_no));
            }
            pos += 1;
        }
    }

    hits.sort_by_key(|&(pat_idx, offset, _)| (offset, pat_idx));
    hits
}

fn compress_sha256_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        *slot = u32::from_be_bytes([
            chunk[base],
            chunk[base + 1],
            chunk[base + 2],
            chunk[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_sha256_block(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            compress_sha256_block(&mut self.h, chunk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress_sha256_block(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_sha256_block(&mut self.h, &block);

        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for word in self.h {
            for shift in (0..8).rev() {
                let nibble = ((word >> (shift * 4)) & 0x0f) as usize;
                out.push(HEX[nibble] as char);
            }
        }
        out
    }
}

/// Pure-safe FIPS 180-4 SHA-256 digest returned as 64 lowercase hexadecimal characters.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state = Sha256State::new();
    state.update(data);
    state.finalize_hex()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compute a deterministic binary SHA-256 Merkle root matching `tqr.kernel.fallback_py`.
pub fn merkle_root(leaves: &[&str]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"");
    }

    let mut level: Vec<String> = leaves
        .iter()
        .map(|leaf| {
            if is_sha256_hex(leaf) {
                leaf.to_ascii_lowercase()
            } else {
                sha256_hex(leaf.as_bytes())
            }
        })
        .collect();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            if let Some(last) = level.last().cloned() {
                level.push(last);
            }
        }
        let mut next_level = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            let mut combined = String::with_capacity(128);
            combined.push_str(&pair[0]);
            combined.push_str(&pair[1]);
            next_level.push(sha256_hex(combined.as_bytes()));
        }
        level = next_level;
    }

    level.into_iter().next().unwrap_or_else(|| sha256_hex(b""))
}

/// Deterministic lexicographical Kahn DAG topological sorter.
pub fn kahn_toposort(nodes: &[&str], edges: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let mut unique_nodes: Vec<String> = Vec::new();
    let mut node_set: HashSet<String> = HashSet::new();
    for &n in nodes {
        if node_set.insert(n.to_string()) {
            unique_nodes.push(n.to_string());
        }
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for n in &unique_nodes {
        adjacency.insert(n.clone(), BTreeSet::new());
        indegree.insert(n.clone(), 0);
    }

    for &(src, dst) in edges {
        if !node_set.contains(src) {
            return Err(format!("Unknown edge source node: {src}"));
        }
        if !node_set.contains(dst) {
            return Err(format!("Unknown edge target node: {dst}"));
        }
        if let Some(neighbors) = adjacency.get_mut(src) {
            if neighbors.insert(dst.to_string()) {
                if let Some(deg) = indegree.get_mut(dst) {
                    *deg += 1;
                }
            }
        }
    }

    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter_map(|(node, &deg)| if deg == 0 { Some(node.clone()) } else { None })
        .collect();

    let mut order: Vec<String> = Vec::with_capacity(unique_nodes.len());
    while let Some(current) = ready.pop_first() {
        order.push(current.clone());
        if let Some(neighbors) = adjacency.get(&current) {
            for neighbor in neighbors {
                if let Some(deg) = indegree.get_mut(neighbor) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(neighbor.clone());
                    }
                }
            }
        }
    }

    if order.len() != unique_nodes.len() {
        let remaining: Vec<String> = indegree
            .into_iter()
            .filter_map(|(node, deg)| if deg > 0 { Some(node) } else { None })
            .collect();
        return Err(format!("Cycle detected in DAG involving nodes: {remaining:?}"));
    }

    Ok(order)
}

/// Reciprocal Rank Fusion scorer sorted deterministically by `(-score, doc_id)`.
pub fn rrf_score(rankings: &[&[&str]], k: usize) -> Result<Vec<(String, f64)>, String> {
    if k == 0 {
        return Err("RRF constant k must be positive".to_string());
    }

    let mut scores: HashMap<String, f64> = HashMap::new();
    for ranking in rankings {
        let mut seen: HashSet<&str> = HashSet::new();
        for (idx, &doc_id) in ranking.iter().enumerate() {
            if !seen.insert(doc_id) {
                continue;
            }
            let rank_denom = k.saturating_add(idx).saturating_add(1);
            let contribution = 1.0_f64 / (rank_denom as f64);
            *scores.entry(doc_id.to_string()).or_insert(0.0) += contribution;
        }
    }

    let mut items: Vec<(String, f64)> = scores.into_iter().collect();
    items.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    Ok(items)
}

/// Fast bounded byte/text search returning `(byte_offset, 1_based_line)` pairs.
pub fn fast_search_bytes(
    data: &[u8],
    needle: &[u8],
    case_insensitive: bool,
    max_hits: usize,
) -> Vec<(usize, usize)> {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    if data.is_empty() || needle.is_empty() || needle.len() > data.len() || max_hits == 0 {
        return hits;
    }

    let mut newline_offsets: Vec<usize> = Vec::new();
    for (idx, &byte) in data.iter().enumerate() {
        if byte == b'\n' {
            newline_offsets.push(idx);
        }
    }

    let nlen = needle.len();
    let max_start = data.len() - nlen;

    if !case_insensitive {
        let first = needle[0];
        let mut pos = 0usize;
        while pos <= max_start && hits.len() < max_hits {
            let Some(rel) = data[pos..=max_start].iter().position(|&b| b == first) else {
                break;
            };
            pos += rel;
            if nlen == 1 || &data[pos..pos + nlen] == needle {
                let line_no = newline_offsets.partition_point(|&nl| nl < pos) + 1;
                hits.push((pos, line_no));
            }
            pos += 1;
        }
        return hits;
    }

    let lower_needle: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    let first_low = lower_needle[0];
    let mut pos = 0usize;
    while pos <= max_start && hits.len() < max_hits {
        if data[pos].to_ascii_lowercase() == first_low {
            let mut matched = true;
            for i in 1..nlen {
                if data[pos + i].to_ascii_lowercase() != lower_needle[i] {
                    matched = false;
                    break;
                }
            }
            if matched {
                let line_no = newline_offsets.partition_point(|&nl| nl < pos) + 1;
                hits.push((pos, line_no));
            }
        }
        pos += 1;
    }
    hits
}

/// Deterministic weighted Personalized PageRank over a Knowledge Palace graph.
pub fn palace_ppr(
    nodes: &[&str],
    edges: &[(&str, &str, f64, bool)],
    seeds: &[&str],
    damping: f64,
    max_iter: usize,
    tol: f64,
) -> Result<Vec<(String, f64)>, String> {
    if !damping.is_finite() || !(0.0 < damping && damping < 1.0) {
        return Err(format!("damping must lie in (0.0, 1.0), got {damping}"));
    }
    if max_iter == 0 {
        return Err("max_iter must be >= 1".to_string());
    }
    let effective_tol = if tol.is_finite() && tol > 0.0 {
        tol.max(1e-12)
    } else {
        1e-6
    };

    let mut node_set: BTreeSet<String> = BTreeSet::new();
    for &n in nodes {
        let trimmed = n.trim();
        if !trimmed.is_empty() {
            node_set.insert(trimmed.to_string());
        }
    }
    for &(src, dst, _, _) in edges {
        let s = src.trim();
        let d = dst.trim();
        if !s.is_empty() && !d.is_empty() {
            node_set.insert(s.to_string());
            node_set.insert(d.to_string());
        }
    }
    for &s in seeds {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            node_set.insert(trimmed.to_string());
        }
    }

    let ordered_nodes: Vec<String> = node_set.into_iter().collect();
    let n = ordered_nodes.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    let idx_of: HashMap<&str, usize> = ordered_nodes
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();

    let mut adj: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
    for &(src, dst, weight, bidirectional) in edges {
        if !weight.is_finite() || weight <= 0.0 {
            continue;
        }
        if let (Some(&u), Some(&v)) = (idx_of.get(src.trim()), idx_of.get(dst.trim())) {
            *adj[u].entry(v).or_insert(0.0) += weight;
            if bidirectional && u != v {
                *adj[v].entry(u).or_insert(0.0) += weight;
            }
        }
    }
    let out_sums: Vec<f64> = adj.iter().map(|m| m.values().sum::<f64>()).collect();

    let mut p = vec![0.0_f64; n];
    for &s in seeds {
        if let Some(&i) = idx_of.get(s.trim()) {
            p[i] += 1.0;
        }
    }
    let p_sum: f64 = p.iter().sum();
    if p_sum > 0.0 {
        for v in &mut p {
            *v /= p_sum;
        }
    } else {
        let inv = 1.0 / (n as f64);
        p.fill(inv);
    }

    let mut r = p.clone();
    let bounded_iter = max_iter.min(1000);
    for _ in 0..bounded_iter {
        let mut r_next = vec![0.0_f64; n];
        let mut dangling_mass = 0.0_f64;
        for u in 0..n {
            let out_w = out_sums[u];
            if out_w <= 0.0 {
                dangling_mass += r[u];
            } else {
                let scale = damping * r[u] / out_w;
                for (&v, &w) in &adj[u] {
                    r_next[v] += scale * w;
                }
            }
        }
        let teleport = (1.0 - damping) + damping * dangling_mass;
        for i in 0..n {
            r_next[i] += teleport * p[i];
        }
        let delta: f64 = r.iter().zip(r_next.iter()).map(|(a, b)| (a - b).abs()).sum();
        r = r_next;
        if delta < effective_tol {
            break;
        }
    }

    let r_sum: f64 = r.iter().sum();
    if r_sum > 0.0 {
        for v in &mut r {
            *v /= r_sum;
        }
    }

    let mut out: Vec<(String, f64)> = ordered_nodes.into_iter().zip(r).collect();
    out.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    Ok(out)
}

fn percentile_sorted(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// High-speed Pulse telemetry ring rollup: `(total, rps, p50_ms, p95_ms, p99_ms, errors)`.
pub fn pulse_rollup(
    latencies_ms: &[f64],
    error_flags: &[u8],
    window_secs: f64,
) -> Result<(usize, f64, f64, f64, f64, usize), String> {
    if !window_secs.is_finite() || window_secs <= 0.0 {
        return Err(format!("window_secs must be positive, got {window_secs}"));
    }
    let total = latencies_ms.len();
    let mut sorted: Vec<f64> = latencies_ms
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let p50 = percentile_sorted(&sorted, 0.50);
    let p95 = percentile_sorted(&sorted, 0.95);
    let p99 = percentile_sorted(&sorted, 0.99);
    let rps = (total as f64) / window_secs;
    let errors = error_flags.iter().filter(|&&f| f != 0).count();
    Ok((total, rps, p50, p95, p99, errors))
}

/// Select a bounded subset of palace items `(id, score, cost)` within `max_items` and `max_cost`.
pub fn palace_subset(
    items: &[(&str, f64, usize)],
    max_items: usize,
    max_cost: usize,
) -> Vec<String> {
    if max_items == 0 || max_cost == 0 || items.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<(&str, f64, usize)> = items
        .iter()
        .map(|&(id, score, cost)| (id, if score.is_finite() { score } else { 0.0 }, cost))
        .collect();
    ordered.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.0.cmp(b.0))
    });

    let mut selected: Vec<String> = Vec::new();
    let mut used_cost: usize = 0;
    for (id, _score, cost) in ordered {
        if selected.len() >= max_items {
            break;
        }
        if let Some(next_cost) = used_cost.checked_add(cost) {
            if next_cost > max_cost {
                continue;
            }
            used_cost = next_cost;
        } else {
            continue;
        }
        selected.push(id.to_string());
    }
    selected
}

/// Deterministic FSRS v5 review scheduler returning `(next_stability, next_difficulty, retrievability, scheduled_days)`.
pub fn palace_fsrs(
    stability: f64,
    difficulty: f64,
    rating: u8,
    elapsed_days: f64,
    desired_retention: f64,
) -> Result<(f64, f64, f64, u64), String> {
    const W: [f64; 19] = [
        0.40255, 1.18385, 3.173, 15.69105, 7.1949, 0.5345, 1.4604, 0.0046, 1.54575, 0.1192,
        1.01925, 1.9395, 0.11, 0.29605, 2.2698, 0.2315, 2.9898, 0.51655, 0.6621,
    ];
    const DECAY: f64 = -0.5;
    const FACTOR: f64 = 19.0 / 81.0;

    if !(1..=4).contains(&rating) {
        return Err(format!(
            "FSRS rating must be 1 (Again), 2 (Hard), 3 (Good), or 4 (Easy); got {rating}"
        ));
    }
    if !stability.is_finite() || stability < 0.0 {
        return Err(format!(
            "stability must be finite and non-negative, got {stability}"
        ));
    }
    if !difficulty.is_finite() || !(1.0..=10.0).contains(&difficulty) {
        return Err(format!(
            "difficulty must lie in [1.0, 10.0], got {difficulty}"
        ));
    }
    if !elapsed_days.is_finite() || elapsed_days < 0.0 {
        return Err(format!(
            "elapsed_days must be finite and non-negative, got {elapsed_days}"
        ));
    }
    if !desired_retention.is_finite() || !(0.5..1.0).contains(&desired_retention) {
        return Err(format!(
            "desired_retention must lie in [0.5, 1.0), got {desired_retention}"
        ));
    }

    let d0_easy = W[4] - (W[5] * 3.0).exp() + 1.0;
    let retrievability: f64;
    let mut next_stability: f64;
    let next_difficulty: f64;

    if stability <= 0.0 {
        retrievability = 1.0;
        next_stability = W[(rating - 1) as usize];
        next_difficulty = W[4] - (W[5] * f64::from(rating - 1)).exp() + 1.0;
    } else {
        retrievability = (1.0 + FACTOR * (elapsed_days / stability.max(0.1))).powf(DECAY);
        let delta_d = -W[6] * (f64::from(rating) - 3.0);
        let linear_damped = difficulty + delta_d * ((10.0 - difficulty) / 9.0);
        next_difficulty = W[7] * d0_easy + (1.0 - W[7]) * linear_damped;

        if rating == 1 {
            next_stability = W[11]
                * next_difficulty.powf(-W[12])
                * ((stability + 1.0).powf(W[13]) - 1.0)
                * (W[14] * (1.0 - retrievability)).exp();
            next_stability = next_stability.min(stability);
        } else {
            let hard_penalty = if rating == 2 { W[15] } else { 1.0 };
            let easy_bonus = if rating == 4 { W[16] } else { 1.0 };
            let growth = W[8].exp()
                * (11.0 - next_difficulty)
                * stability.powf(-W[9])
                * ((W[10] * (1.0 - retrievability)).exp() - 1.0)
                * hard_penalty
                * easy_bonus;
            next_stability = stability * (1.0 + growth);
        }
    }

    let clamped_difficulty = next_difficulty.clamp(1.0, 10.0);
    let clamped_stability = next_stability.max(0.1);
    let interval_factor = (desired_retention.powf(1.0 / DECAY) - 1.0) / FACTOR;
    let raw_interval = clamped_stability * interval_factor;
    let scheduled_days = if rating == 1 {
        1
    } else {
        (raw_interval.round() as i64).max(1) as u64
    };

    Ok((
        clamped_stability,
        clamped_difficulty,
        retrievability,
        scheduled_days,
    ))
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn match_ipv4_at(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'.') {
        return None;
    }
    let mut pos = start;
    for octet_idx in 0..4 {
        if octet_idx > 0 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
        let d_start = pos;
        let mut val: u16 = 0;
        let mut digits = 0usize;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && digits < 3 {
            val = val * 10 + u16::from(bytes[pos] - b'0');
            pos += 1;
            digits += 1;
        }
        if digits == 0 || val > 255 {
            return None;
        }
        if pos < bytes.len() && bytes[pos].is_ascii_digit() {
            return None;
        }
        if digits > 1 && bytes[d_start] == b'0' {
            return None;
        }
    }
    if pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'.') {
        return None;
    }
    Some(pos)
}

fn match_secret_at(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_token_byte(bytes[start - 1]) {
        return None;
    }
    let rest = &bytes[start..];
    if rest.starts_with(b"sk-") {
        let mut pos = start + 3;
        while pos < bytes.len() && is_token_byte(bytes[pos]) {
            pos += 1;
        }
        if pos - (start + 3) >= 12 {
            return Some(pos);
        }
    } else if rest.starts_with(b"ghp_") {
        let mut pos = start + 4;
        while pos < bytes.len() && bytes[pos].is_ascii_alphanumeric() {
            pos += 1;
        }
        if pos - (start + 4) >= 16 {
            return Some(pos);
        }
    } else if rest.starts_with(b"AKIA") && rest.len() >= 20 {
        let mut ok = true;
        for &b in &rest[4..20] {
            if !(b.is_ascii_uppercase() || b.is_ascii_digit()) {
                ok = false;
                break;
            }
        }
        if ok && (rest.len() == 20 || !rest[20].is_ascii_alphanumeric()) {
            return Some(start + 20);
        }
    }
    None
}

fn match_email_at(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_email_local_byte(bytes[start - 1]) {
        return None;
    }
    let mut pos = start;
    while pos < bytes.len() && is_email_local_byte(bytes[pos]) {
        pos += 1;
    }
    if pos == start || pos >= bytes.len() || bytes[pos] != b'@' {
        return None;
    }
    pos += 1;
    let domain_start = pos;
    while pos < bytes.len() && is_email_domain_byte(bytes[pos]) {
        pos += 1;
    }
    if pos <= domain_start {
        return None;
    }
    let domain = &bytes[domain_start..pos];
    let dot_pos = domain.iter().rposition(|&b| b == b'.')?;
    let tld = &domain[dot_pos + 1..];
    if dot_pos == 0 || tld.len() < 2 || !tld.iter().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(pos)
}

/// Pure-safe PII redactor replacing emails, secret tokens, and IPv4 addresses.
pub fn redact_pii(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = match_secret_at(bytes, i) {
            out.extend_from_slice(b"[REDACTED_SECRET]");
            i = end;
            continue;
        }
        if let Some(end) = match_email_at(bytes, i) {
            out.extend_from_slice(b"[REDACTED_EMAIL]");
            i = end;
            continue;
        }
        if let Some(end) = match_ipv4_at(bytes, i) {
            out.extend_from_slice(b"[REDACTED_IP]");
            i = end;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract code symbols `(kind, name, 1_based_line)` from UTF-8/ASCII source bytes.
pub fn symbol_extract(data: &[u8]) -> Vec<(String, String, usize)> {
    const KEYWORDS: &[&str] = &[
        "def", "class", "fn", "struct", "enum", "trait", "function",
    ];
    let mut results: Vec<(String, String, usize)> = Vec::new();
    for (idx, line_bytes) in data.split(|&b| b == b'\n').enumerate() {
        let line_no = idx + 1;
        let line_str = match std::str::from_utf8(line_bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut trimmed = line_str.trim_start();
        for prefix in ["async ", "pub ", "pub(crate) ", "export ", "export default "] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                trimmed = rest.trim_start();
            }
        }
        for &kw in KEYWORDS {
            if let Some(after_kw) = trimmed.strip_prefix(kw) {
                if !after_kw.starts_with(char::is_whitespace) {
                    continue;
                }
                let ident_part = after_kw.trim_start().as_bytes();
                if ident_part.is_empty() || !is_ident_start(ident_part[0]) {
                    continue;
                }
                let mut end = 1usize;
                while end < ident_part.len() && is_ident_cont(ident_part[end]) {
                    end += 1;
                }
                if let Ok(name) = std::str::from_utf8(&ident_part[..end]) {
                    results.push((kw.to_string(), name.to_string(), line_no));
                }
                break;
            }
        }
    }
    results
}

/// Pure-stdlib transactional batch filesystem and hash-chained WAL executor (Opcode 13).
pub mod tx_batch {
    use std::collections::HashSet;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::process;
    use std::str;

    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};

    const STATUS_OK: u8 = 0;
    const STATUS_DOMAIN_ERR: u8 = 1;

    const KIND_MKDIR: u8 = 1;
    const KIND_WRITE_FILE: u8 = 2;
    const KIND_MERGE_JSON: u8 = 3;
    const KIND_MERGE_BLOCK: u8 = 4;
    const KIND_COPY_FILE: u8 = 5;
    const KIND_SYMLINK: u8 = 6;
    const KIND_REMOVE_FILE: u8 = 7;

    /// Escape a string as a JSON string literal matching Python `json.dumps(..., ensure_ascii=True)`.
    pub fn escape_json_ascii(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c if (c as u32) <= 0x7e => out.push(c),
                c if (c as u32) <= 0xffff => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => {
                    let mut utf16 = [0u16; 2];
                    for unit in c.encode_utf16(&mut utf16) {
                        out.push_str(&format!("\\u{:04x}", unit));
                    }
                }
            }
        }
        out.push('"');
        out
    }

    fn format_mode(mode: u32) -> String {
        format!("0{:03o}", mode & 0o7777)
    }

    fn set_file_mode(path: &Path, mode: u32) -> Result<(), String> {
        #[cfg(unix)]
        {
            let perms = fs::Permissions::from_mode(mode & 0o7777);
            fs::set_permissions(path, perms)
                .map_err(|e| format!("chmod failed for {}: {}", path.display(), e))?;
        }
        #[cfg(not(unix))]
        {
            let _ = (path, mode);
        }
        Ok(())
    }

    fn get_file_mode(meta: &fs::Metadata) -> Option<u32> {
        #[cfg(unix)]
        {
            Some(meta.permissions().mode() & 0o7777)
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }

    fn create_symlink_path(target_str: &str, link_path: &Path) -> Result<(), String> {
        #[cfg(unix)]
        {
            symlink(target_str, link_path)
                .map_err(|e| format!("symlink failed for {}: {}", link_path.display(), e))
        }
        #[cfg(not(unix))]
        {
            let _ = (target_str, link_path);
            Err("symlink unsupported on non-unix target".to_string())
        }
    }

    fn extract_json_u64_field(line: &str, key: &str) -> Option<u64> {
        let needle = format!("\"{}\":", key);
        let idx = line.find(&needle)?;
        let rest = line[idx + needle.len()..].trim_start();
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        rest[..end].parse::<u64>().ok()
    }

    fn extract_json_hex64_field(line: &str, key: &str) -> Option<String> {
        let needle = format!("\"{}\":\"", key);
        let idx = line.find(&needle)?;
        let rest = &line[idx + needle.len()..];
        let end = rest.find('"')?;
        let candidate = &rest[..end];
        if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(candidate.to_string())
        } else {
            None
        }
    }

    /// Read `(last_seq, last_entry_hash, pre_wal_size, wal_existed)` in O(1) from the tail of `wal.jsonl`.
    pub fn read_wal_tail_fast(wal_path: &Path) -> Result<(u64, String, u64, bool), String> {
        let genesis = "0".repeat(64);
        if !wal_path.exists() {
            return Ok((0, genesis, 0, false));
        }
        let mut file = File::open(wal_path)
            .map_err(|e| format!("failed to open WAL {}: {}", wal_path.display(), e))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("failed to stat WAL {}: {}", wal_path.display(), e))?
            .len();
        if file_len == 0 {
            return Ok((0, genesis, 0, true));
        }

        const CHUNK_SIZE: u64 = 8192;
        let mut read_end = file_len;
        let mut tail_bytes: Vec<u8> = Vec::new();
        while read_end > 0 {
            let chunk_start = read_end.saturating_sub(CHUNK_SIZE);
            let to_read = (read_end - chunk_start) as usize;
            file.seek(SeekFrom::Start(chunk_start))
                .map_err(|e| format!("WAL seek failed: {}", e))?;
            let mut chunk = vec![0u8; to_read];
            file.read_exact(&mut chunk)
                .map_err(|e| format!("WAL read failed: {}", e))?;
            if !tail_bytes.is_empty() {
                chunk.extend_from_slice(&tail_bytes);
            }
            tail_bytes = chunk;
            read_end = chunk_start;

            // Trim trailing newlines/whitespace and check if we have a full preceding newline or BOF.
            let mut trimmed_end = tail_bytes.len();
            while trimmed_end > 0 && tail_bytes[trimmed_end - 1].is_ascii_whitespace() {
                trimmed_end -= 1;
            }
            if trimmed_end == 0 {
                tail_bytes.clear();
                continue;
            }
            if let Some(nl_pos) = tail_bytes[..trimmed_end].iter().rposition(|&b| b == b'\n') {
                let line_slice = &tail_bytes[nl_pos + 1..trimmed_end];
                let line_str = str::from_utf8(line_slice)
                    .map_err(|_| "invalid UTF-8 in WAL tail line".to_string())?;
                let seq = extract_json_u64_field(line_str, "seq")
                    .ok_or_else(|| "missing seq in WAL tail line".to_string())?;
                let hash = extract_json_hex64_field(line_str, "entry_hash")
                    .ok_or_else(|| "missing entry_hash in WAL tail line".to_string())?;
                return Ok((seq, hash, file_len, true));
            }
            if read_end == 0 {
                let line_str = str::from_utf8(&tail_bytes[..trimmed_end])
                    .map_err(|_| "invalid UTF-8 in WAL single line".to_string())?;
                let seq = extract_json_u64_field(line_str, "seq")
                    .ok_or_else(|| "missing seq in WAL single line".to_string())?;
                let hash = extract_json_hex64_field(line_str, "entry_hash")
                    .ok_or_else(|| "missing entry_hash in WAL single line".to_string())?;
                return Ok((seq, hash, file_len, true));
            }
        }
        Ok((0, genesis, file_len, true))
    }

    fn append_wal_record(
        wal_buf: &mut Vec<u8>,
        seq: &mut u64,
        prev_hash: &mut String,
        tx_id: &str,
        action: &str,
        target: &str,
        timestamp: &str,
        details_json: &str,
    ) {
        let next_seq = *seq + 1;
        let act_j = escape_json_ascii(action);
        let prev_j = escape_json_ascii(prev_hash);
        let tgt_j = escape_json_ascii(target);
        let ts_j = escape_json_ascii(timestamp);
        let tx_j = escape_json_ascii(tx_id);

        let payload_json = format!(
            "{{\"action\":{},\"details\":{},\"prev_hash\":{},\"seq\":{},\"target\":{},\"timestamp\":{},\"tx_id\":{}}}",
            act_j, details_json, prev_j, next_seq, tgt_j, ts_j, tx_j
        );
        let entry_hash = super::sha256_hex(payload_json.as_bytes());
        let entry_line = format!(
            "{{\"action\":{},\"details\":{},\"entry_hash\":\"{}\",\"prev_hash\":{},\"seq\":{},\"target\":{},\"timestamp\":{},\"tx_id\":{}}}\n",
            act_j, details_json, entry_hash, prev_j, next_seq, tgt_j, ts_j, tx_j
        );
        wal_buf.extend_from_slice(entry_line.as_bytes());
        *seq = next_seq;
        *prev_hash = entry_hash;
    }

    enum UndoKind {
        DeleteCreated,
        RestoreFile(Vec<u8>, Option<u32>),
        RestoreSymlink(String),
        RestoreDirMode(u32),
    }

    struct UndoEntry {
        path: PathBuf,
        kind: UndoKind,
    }

    fn record_undo(
        path: &Path,
        recorded: &mut HashSet<PathBuf>,
        undo_log: &mut Vec<UndoEntry>,
    ) -> Result<(), String> {
        let owned = path.to_path_buf();
        if recorded.contains(&owned) {
            return Ok(());
        }
        recorded.insert(owned.clone());
        match fs::symlink_metadata(path) {
            Err(_) => {
                undo_log.push(UndoEntry {
                    path: owned,
                    kind: UndoKind::DeleteCreated,
                });
                Ok(())
            }
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    let link_tgt = fs::read_link(path)
                        .map_err(|e| format!("read_link failed for {}: {}", path.display(), e))?;
                    undo_log.push(UndoEntry {
                        path: owned,
                        kind: UndoKind::RestoreSymlink(link_tgt.to_string_lossy().into_owned()),
                    });
                    Ok(())
                } else if ft.is_dir() {
                    if let Some(m) = get_file_mode(&meta) {
                        undo_log.push(UndoEntry {
                            path: owned,
                            kind: UndoKind::RestoreDirMode(m),
                        });
                    }
                    Ok(())
                } else {
                    let raw = fs::read(path)
                        .map_err(|e| format!("snapshot read failed for {}: {}", path.display(), e))?;
                    undo_log.push(UndoEntry {
                        path: owned,
                        kind: UndoKind::RestoreFile(raw, get_file_mode(&meta)),
                    });
                    Ok(())
                }
            }
        }
    }

    fn rollback_undo(undo_log: &[UndoEntry], created_dirs: &[String]) {
        for entry in undo_log.iter().rev() {
            match &entry.kind {
                UndoKind::DeleteCreated => {
                    let _ = fs::remove_file(&entry.path);
                }
                UndoKind::RestoreSymlink(target) => {
                    let _ = fs::remove_file(&entry.path);
                    let _ = create_symlink_path(target, &entry.path);
                }
                UndoKind::RestoreFile(bytes, mode_opt) => {
                    if let Some(parent) = entry.path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&entry.path, bytes);
                    if let Some(m) = mode_opt {
                        let _ = set_file_mode(&entry.path, *m);
                    }
                }
                UndoKind::RestoreDirMode(m) => {
                    let _ = set_file_mode(&entry.path, *m);
                }
            }
        }
        let mut dirs: Vec<PathBuf> = created_dirs.iter().map(PathBuf::from).collect();
        dirs.sort_by(|a, b| b.components().count().cmp(&a.components().count()));
        dirs.dedup();
        for dir in dirs {
            let _ = fs::remove_dir(dir);
        }
    }

    fn track_missing_dirs(dir: &Path, created_dirs: &mut Vec<String>) {
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut cursor = dir.to_path_buf();
        while !cursor.exists() {
            missing.push(cursor.clone());
            match cursor.parent() {
                Some(parent) if parent != cursor => cursor = parent.to_path_buf(),
                _ => break,
            }
        }
        for p in missing.into_iter().rev() {
            created_dirs.push(p.to_string_lossy().into_owned());
        }
    }

    fn atomic_write_file(target: &Path, data: &[u8], mode: u32, step_id: usize) -> Result<(), String> {
        let parent = target
            .parent()
            .ok_or_else(|| format!("target has no parent directory: {}", target.display()))?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all failed for {}: {}", parent.display(), e))?;
        let fname = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("txfile");
        let tmp_name = format!(".{}.tmp.rs.{}.{}", fname, process::id(), step_id);
        let tmp_path = parent.join(tmp_name);
        let write_res = (|| -> Result<(), String> {
            let mut fh = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| format!("temp create failed for {}: {}", tmp_path.display(), e))?;
            fh.write_all(data)
                .map_err(|e| format!("temp write failed for {}: {}", tmp_path.display(), e))?;
            fh.sync_data()
                .map_err(|e| format!("temp sync_data failed for {}: {}", tmp_path.display(), e))?;
            drop(fh);
            set_file_mode(&tmp_path, mode)?;
            fs::rename(&tmp_path, target)
                .map_err(|e| format!("atomic rename failed for {}: {}", target.display(), e))?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }

    fn atomic_replace_symlink(link_path: &Path, target_str: &str, step_id: usize) -> Result<(), String> {
        let parent = link_path
            .parent()
            .ok_or_else(|| format!("symlink has no parent directory: {}", link_path.display()))?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all failed for {}: {}", parent.display(), e))?;
        let fname = link_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("txlink");
        let tmp_link = parent.join(format!(".{}.tmp.rs.{}.{}", fname, process::id(), step_id));
        let _ = fs::remove_file(&tmp_link);
        create_symlink_path(target_str, &tmp_link)?;
        if let Err(e) = fs::rename(&tmp_link, link_path) {
            let _ = fs::remove_file(&tmp_link);
            return Err(format!("atomic symlink rename failed for {}: {}", link_path.display(), e));
        }
        Ok(())
    }

    fn read_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, &'static str> {
        if *cursor >= buf.len() {
            return Err("truncated u8 in tx_batch frame");
        }
        let v = buf[*cursor];
        *cursor += 1;
        Ok(v)
    }

    fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, &'static str> {
        let end = cursor.checked_add(4).ok_or("u32 overflow in tx_batch")?;
        if end > buf.len() {
            return Err("truncated u32 in tx_batch frame");
        }
        let v = u32::from_le_bytes([
            buf[*cursor],
            buf[*cursor + 1],
            buf[*cursor + 2],
            buf[*cursor + 3],
        ]);
        *cursor = end;
        Ok(v)
    }

    fn read_bytes<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], &'static str> {
        let len = read_u32(buf, cursor)? as usize;
        let end = cursor.checked_add(len).ok_or("slice overflow in tx_batch")?;
        if end > buf.len() {
            return Err("truncated byte slice in tx_batch frame");
        }
        let slice = &buf[*cursor..end];
        *cursor = end;
        Ok(slice)
    }

    fn read_str<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a str, &'static str> {
        let raw = read_bytes(buf, cursor)?;
        str::from_utf8(raw).map_err(|_| "invalid UTF-8 string in tx_batch frame")
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }

    struct CreatedFileMeta {
        path: String,
        mode: String,
        sha256: String,
        size_bytes: u64,
        is_secret: bool,
    }

    enum ParsedAction<'a> {
        Mkdir {
            target: &'a str,
            has_mode: bool,
            mode: u32,
        },
        Write {
            kind_name: &'static str,
            is_merge_block: bool,
            target: &'a str,
            mode: u32,
            is_secret: bool,
            slug: &'a str,
            content: &'a [u8],
        },
        CopyFile {
            target: &'a str,
            source: &'a str,
            mode: u32,
            is_secret: bool,
        },
        Symlink {
            target: &'a str,
            link_target: &'a str,
        },
        RemoveFile {
            target: &'a str,
        },
    }

    /// Execute a validated batch of filesystem actions and append hash-chained WAL entries in one flush.
    pub fn apply_tx_batch_rpc(payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        let wal_path_str = read_str(payload, &mut cursor)?;
        let tx_id = read_str(payload, &mut cursor)?;
        let timestamp = read_str(payload, &mut cursor)?;
        let tx_begin_target = read_str(payload, &mut cursor)?;
        let tx_begin_details = read_str(payload, &mut cursor)?;
        let action_count = read_u32(payload, &mut cursor)? as usize;

        let mut actions: Vec<ParsedAction<'_>> = Vec::with_capacity(action_count.min(4096));
        for _ in 0..action_count {
            let kind = read_u8(payload, &mut cursor)?;
            match kind {
                KIND_MKDIR => {
                    let target = read_str(payload, &mut cursor)?;
                    let has_mode = read_u8(payload, &mut cursor)? != 0;
                    let mode = read_u32(payload, &mut cursor)?;
                    actions.push(ParsedAction::Mkdir {
                        target,
                        has_mode,
                        mode,
                    });
                }
                KIND_WRITE_FILE | KIND_MERGE_JSON | KIND_MERGE_BLOCK => {
                    let target = read_str(payload, &mut cursor)?;
                    let mode = read_u32(payload, &mut cursor)?;
                    let is_secret = read_u8(payload, &mut cursor)? != 0;
                    let slug = read_str(payload, &mut cursor)?;
                    let content = read_bytes(payload, &mut cursor)?;
                    let kind_name = match kind {
                        KIND_WRITE_FILE => "WRITE_FILE",
                        KIND_MERGE_JSON => "MERGE_JSON",
                        _ => "MERGE_BLOCK",
                    };
                    actions.push(ParsedAction::Write {
                        kind_name,
                        is_merge_block: kind == KIND_MERGE_BLOCK,
                        target,
                        mode,
                        is_secret,
                        slug,
                        content,
                    });
                }
                KIND_COPY_FILE => {
                    let target = read_str(payload, &mut cursor)?;
                    let source = read_str(payload, &mut cursor)?;
                    let mode = read_u32(payload, &mut cursor)?;
                    let is_secret = read_u8(payload, &mut cursor)? != 0;
                    actions.push(ParsedAction::CopyFile {
                        target,
                        source,
                        mode,
                        is_secret,
                    });
                }
                KIND_SYMLINK => {
                    let target = read_str(payload, &mut cursor)?;
                    let link_target = read_str(payload, &mut cursor)?;
                    actions.push(ParsedAction::Symlink {
                        target,
                        link_target,
                    });
                }
                KIND_REMOVE_FILE => {
                    let target = read_str(payload, &mut cursor)?;
                    actions.push(ParsedAction::RemoveFile { target });
                }
                _ => return Err("unknown action kind in tx_batch frame"),
            }
        }
        if cursor != payload.len() {
            return Err("trailing bytes in tx_batch frame");
        }

        let wal_path = Path::new(wal_path_str);
        let (mut seq, mut prev_hash, pre_wal_size, wal_existed) = match read_wal_tail_fast(wal_path)
        {
            Ok(v) => v,
            Err(err) => return Ok((STATUS_DOMAIN_ERR, err.into_bytes())),
        };

        let mut wal_buf: Vec<u8> = Vec::with_capacity((action_count + 1).saturating_mul(256));
        append_wal_record(
            &mut wal_buf,
            &mut seq,
            &mut prev_hash,
            tx_id,
            "TX_BEGIN",
            tx_begin_target,
            timestamp,
            tx_begin_details,
        );

        let mut created_dirs: Vec<String> = Vec::new();
        let mut created_files_meta: Vec<CreatedFileMeta> = Vec::new();
        let mut created_symlinks_meta: Vec<(String, String)> = Vec::new();
        let mut shell_blocks_meta: Vec<(String, String)> = Vec::new();
        let mut recorded_undo: HashSet<PathBuf> = HashSet::new();
        let mut undo_log: Vec<UndoEntry> = Vec::new();
        let mut written_count: u32 = 0;
        let mut skipped_count: u32 = 0;

        let exec_res = (|| -> Result<(), String> {
            for (step_idx, act) in actions.iter().enumerate() {
                match act {
                    ParsedAction::Mkdir {
                        target,
                        has_mode,
                        mode,
                    } => {
                        let tpath = Path::new(target);
                        let existed = tpath.exists();
                        if !existed {
                            track_missing_dirs(tpath, &mut created_dirs);
                            fs::create_dir_all(tpath).map_err(|e| {
                                format!("mkdir failed for {}: {}", tpath.display(), e)
                            })?;
                            written_count += 1;
                        } else {
                            skipped_count += 1;
                        }
                        if *has_mode {
                            if existed {
                                let cur_mode =
                                    fs::symlink_metadata(tpath).ok().and_then(|m| get_file_mode(&m));
                                if cur_mode != Some(*mode & 0o7777) {
                                    record_undo(tpath, &mut recorded_undo, &mut undo_log)?;
                                    set_file_mode(tpath, *mode)?;
                                }
                            } else {
                                set_file_mode(tpath, *mode)?;
                            }
                        }
                        let mode_str = if *has_mode {
                            format_mode(*mode)
                        } else {
                            "0755".to_string()
                        };
                        let details = format!(
                            "{{\"created_by_tx\":{},\"mode\":{}}}",
                            if !existed { "true" } else { "false" },
                            escape_json_ascii(&mode_str)
                        );
                        append_wal_record(
                            &mut wal_buf,
                            &mut seq,
                            &mut prev_hash,
                            tx_id,
                            "MKDIR",
                            target,
                            timestamp,
                            &details,
                        );
                    }
                    ParsedAction::Write {
                        kind_name,
                        is_merge_block,
                        target,
                        mode,
                        is_secret,
                        slug,
                        content,
                    } => {
                        let tpath = Path::new(target);
                        let digest = super::sha256_hex(content);
                        let size_bytes = content.len() as u64;
                        let eff_mode = *mode & 0o7777;

                        let unchanged = match fs::symlink_metadata(tpath) {
                            Ok(meta)
                                if meta.file_type().is_file()
                                    && meta.len() == size_bytes
                                    && get_file_mode(&meta)
                                        .map(|m| m == eff_mode)
                                        .unwrap_or(true) =>
                            {
                                fs::read(tpath).map(|b| b.as_slice() == *content).unwrap_or(false)
                            }
                            _ => false,
                        };

                        if unchanged {
                            skipped_count += 1;
                        } else {
                            record_undo(tpath, &mut recorded_undo, &mut undo_log)?;
                            if let Some(parent) = tpath.parent() {
                                track_missing_dirs(parent, &mut created_dirs);
                            }
                            atomic_write_file(tpath, content, eff_mode, step_idx)?;
                            written_count += 1;
                        }

                        let mode_str = format_mode(eff_mode);
                        created_files_meta.push(CreatedFileMeta {
                            path: (*target).to_string(),
                            mode: mode_str.clone(),
                            sha256: digest.clone(),
                            size_bytes,
                            is_secret: *is_secret,
                        });
                        if *is_merge_block {
                            shell_blocks_meta.push(((*target).to_string(), (*slug).to_string()));
                        }
                        let details = format!(
                            "{{\"is_secret\":{},\"mode\":{},\"sha256\":{},\"size_bytes\":{}}}",
                            if *is_secret { "true" } else { "false" },
                            escape_json_ascii(&mode_str),
                            escape_json_ascii(&digest),
                            size_bytes
                        );
                        append_wal_record(
                            &mut wal_buf,
                            &mut seq,
                            &mut prev_hash,
                            tx_id,
                            kind_name,
                            target,
                            timestamp,
                            &details,
                        );
                    }
                    ParsedAction::CopyFile {
                        target,
                        source,
                        mode,
                        is_secret,
                    } => {
                        let spath = Path::new(source);
                        let raw_bytes = fs::read(spath).map_err(|e| {
                            format!("Copy source missing or unreadable {}: {}", spath.display(), e)
                        })?;
                        let tpath = Path::new(target);
                        let digest = super::sha256_hex(&raw_bytes);
                        let size_bytes = raw_bytes.len() as u64;
                        let eff_mode = *mode & 0o7777;

                        let unchanged = match fs::symlink_metadata(tpath) {
                            Ok(meta)
                                if meta.file_type().is_file()
                                    && meta.len() == size_bytes
                                    && get_file_mode(&meta)
                                        .map(|m| m == eff_mode)
                                        .unwrap_or(true) =>
                            {
                                fs::read(tpath).map(|b| b == raw_bytes).unwrap_or(false)
                            }
                            _ => false,
                        };

                        if unchanged {
                            skipped_count += 1;
                        } else {
                            record_undo(tpath, &mut recorded_undo, &mut undo_log)?;
                            if let Some(parent) = tpath.parent() {
                                track_missing_dirs(parent, &mut created_dirs);
                            }
                            atomic_write_file(tpath, &raw_bytes, eff_mode, step_idx)?;
                            written_count += 1;
                        }

                        let mode_str = format_mode(eff_mode);
                        created_files_meta.push(CreatedFileMeta {
                            path: (*target).to_string(),
                            mode: mode_str.clone(),
                            sha256: digest.clone(),
                            size_bytes,
                            is_secret: *is_secret,
                        });
                        let details = format!(
                            "{{\"is_secret\":{},\"mode\":{},\"sha256\":{},\"size_bytes\":{}}}",
                            if *is_secret { "true" } else { "false" },
                            escape_json_ascii(&mode_str),
                            escape_json_ascii(&digest),
                            size_bytes
                        );
                        append_wal_record(
                            &mut wal_buf,
                            &mut seq,
                            &mut prev_hash,
                            tx_id,
                            "COPY_FILE",
                            target,
                            timestamp,
                            &details,
                        );
                    }
                    ParsedAction::Symlink {
                        target,
                        link_target,
                    } => {
                        let tpath = Path::new(target);
                        let unchanged = match fs::symlink_metadata(tpath) {
                            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(tpath)
                                .map(|p| p == Path::new(link_target))
                                .unwrap_or(false),
                            _ => false,
                        };
                        if unchanged {
                            skipped_count += 1;
                        } else {
                            record_undo(tpath, &mut recorded_undo, &mut undo_log)?;
                            if let Some(parent) = tpath.parent() {
                                track_missing_dirs(parent, &mut created_dirs);
                            }
                            atomic_replace_symlink(tpath, link_target, step_idx)?;
                            written_count += 1;
                        }
                        created_symlinks_meta
                            .push(((*target).to_string(), (*link_target).to_string()));
                        let details = format!("{{\"target\":{}}}", escape_json_ascii(link_target));
                        append_wal_record(
                            &mut wal_buf,
                            &mut seq,
                            &mut prev_hash,
                            tx_id,
                            "SYMLINK",
                            target,
                            timestamp,
                            &details,
                        );
                    }
                    ParsedAction::RemoveFile { target } => {
                        let tpath = Path::new(target);
                        if let Ok(meta) = fs::symlink_metadata(tpath) {
                            if meta.file_type().is_symlink() || meta.file_type().is_file() {
                                record_undo(tpath, &mut recorded_undo, &mut undo_log)?;
                                fs::remove_file(tpath).map_err(|e| {
                                    format!("remove_file failed for {}: {}", tpath.display(), e)
                                })?;
                                written_count += 1;
                            }
                        } else {
                            skipped_count += 1;
                        }
                        append_wal_record(
                            &mut wal_buf,
                            &mut seq,
                            &mut prev_hash,
                            tx_id,
                            "REMOVE_FILE",
                            target,
                            timestamp,
                            "{\"removed\":true}",
                        );
                    }
                }
            }
            Ok(())
        })();

        if let Err(err_msg) = exec_res {
            rollback_undo(&undo_log, &created_dirs);
            return Ok((STATUS_DOMAIN_ERR, err_msg.into_bytes()));
        }

        // Single buffered append + single sync_data() to wal.jsonl
        let wal_write_res = (|| -> Result<(), String> {
            if let Some(parent) = wal_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("WAL parent mkdir failed: {}", e))?;
            }
            let mut wal_file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(wal_path)
                .map_err(|e| format!("WAL open failed: {}", e))?;
            let _ = set_file_mode(wal_path, 0o600);
            wal_file
                .write_all(&wal_buf)
                .map_err(|e| format!("WAL write_all failed: {}", e))?;
            wal_file
                .sync_data()
                .map_err(|e| format!("WAL sync_data failed: {}", e))?;
            Ok(())
        })();

        if let Err(err_msg) = wal_write_res {
            if wal_existed {
                if let Ok(f) = OpenOptions::new().write(true).open(wal_path) {
                    let _ = f.set_len(pre_wal_size);
                }
            } else {
                let _ = fs::remove_file(wal_path);
            }
            rollback_undo(&undo_log, &created_dirs);
            return Ok((STATUS_DOMAIN_ERR, err_msg.into_bytes()));
        }

        // Encode response frame
        let mut out = Vec::with_capacity(256 + created_files_meta.len() * 128);
        out.extend_from_slice(&seq.to_le_bytes());
        push_str(&mut out, &prev_hash);
        out.extend_from_slice(&pre_wal_size.to_le_bytes());
        out.push(if wal_existed { 1 } else { 0 });
        out.extend_from_slice(&written_count.to_le_bytes());
        out.extend_from_slice(&skipped_count.to_le_bytes());

        out.extend_from_slice(&(created_dirs.len() as u32).to_le_bytes());
        for d in &created_dirs {
            push_str(&mut out, d);
        }

        out.extend_from_slice(&(created_files_meta.len() as u32).to_le_bytes());
        for fm in &created_files_meta {
            push_str(&mut out, &fm.path);
            push_str(&mut out, &fm.mode);
            push_str(&mut out, &fm.sha256);
            out.extend_from_slice(&fm.size_bytes.to_le_bytes());
            out.push(if fm.is_secret { 1 } else { 0 });
        }

        out.extend_from_slice(&(created_symlinks_meta.len() as u32).to_le_bytes());
        for (p, t) in &created_symlinks_meta {
            push_str(&mut out, p);
            push_str(&mut out, t);
        }

        out.extend_from_slice(&(shell_blocks_meta.len() as u32).to_le_bytes());
        for (p, s) in &shell_blocks_meta {
            push_str(&mut out, p);
            push_str(&mut out, s);
        }

        Ok((STATUS_OK, out))
    }
}

fn split_lines_py(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut start = 0usize;
    while i < len {
        match bytes[i] {
            b'\n' => {
                lines.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                lines.push(&text[start..i]);
                if i + 1 < len && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            _ => {
                i += 1;
            }
        }
    }
    if start < len {
        lines.push(&text[start..len]);
    }
    lines
}

fn is_regex_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_regex_word_boundary(s: &str, idx: usize) -> bool {
    let prev_word = if idx == 0 {
        false
    } else {
        s[..idx].chars().next_back().is_some_and(is_regex_word_char)
    };
    let next_word = if idx >= s.len() {
        false
    } else {
        s[idx..].chars().next().is_some_and(is_regex_word_char)
    };
    prev_word != next_word
}

fn is_word_boundary_before(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    !s[..idx].chars().next_back().is_some_and(is_regex_word_char)
}

fn is_word_boundary_after(s: &str, idx: usize) -> bool {
    if idx >= s.len() {
        return true;
    }
    !s[idx..].chars().next().is_some_and(is_regex_word_char)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn matches_private_key_header(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while pos + 27 <= bytes.len() {
        let Some(rel) = bytes[pos..].windows(5).position(|w| w == b"-----") else {
            break;
        };
        let idx = pos + rel;
        let rest = &bytes[idx + 5..];
        if let Some(after_begin) = rest.strip_prefix(b"BEGIN ") {
            let after_algo = if let Some(r) = after_begin.strip_prefix(b"RSA ") {
                r
            } else if let Some(r) = after_begin.strip_prefix(b"EC ") {
                r
            } else if let Some(r) = after_begin.strip_prefix(b"OPENSSH ") {
                r
            } else if let Some(r) = after_begin.strip_prefix(b"DSA ") {
                r
            } else {
                after_begin
            };
            if after_algo.starts_with(b"PRIVATE ")
                && after_algo.len() >= 16
                && &after_algo[8..16] == b"KEY-----"
            {
                return true;
            }
        }
        pos = idx + 1;
    }
    false
}

fn wire_read_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, &'static str> {
    if *cursor >= buf.len() {
        return Err("truncated u8 in stdio frame");
    }
    let v = buf[*cursor];
    *cursor += 1;
    Ok(v)
}

fn wire_read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, &'static str> {
    let end = cursor.checked_add(4).ok_or("u32 overflow in stdio frame")?;
    if end > buf.len() {
        return Err("truncated u32 in stdio frame");
    }
    let v = u32::from_le_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]);
    *cursor = end;
    Ok(v)
}

fn wire_read_str<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a str, &'static str> {
    let len = wire_read_u32(buf, cursor)? as usize;
    let end = cursor
        .checked_add(len)
        .ok_or("slice overflow in stdio frame")?;
    if end > buf.len() {
        return Err("truncated string slice in stdio frame");
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 string in stdio frame")
}

fn wire_push_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

/// Pure-stdlib 5-layer publish-audit batch file scanner (Opcode 14).
pub mod audit_scan {
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::fs;
    use std::path::Path;

    use super::{
        is_regex_word_boundary, is_word_boundary_after, is_word_boundary_before,
        matches_private_key_header, sha256_hex, split_lines_py, wire_push_str, wire_read_str,
        wire_read_u32, wire_read_u8,
    };

    const STATUS_OK: u8 = 0;

    const CREDENTIAL_KEY_NAMES: &[&str] = &[
        "api_key",
        "api_secret",
        "access_token",
        "auth_token",
        "bearer_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "secret_key",
        "secret",
        "token",
        "password",
        "passwd",
    ];

    const XDG_LEGACY_SUBDIRS: &[&str] = &[
        "bin",
        "src",
        "domains",
        "okf",
        "skills",
        "docs",
        "var",
        "rules",
        "harness",
        "scripts",
        "workflows",
        "private",
    ];

    const SUSPECT_PY_SUBSTRINGS: &[&str] = &[
        "_pack_",
        "_battery_",
        "_domain_",
        "_private_",
        "harness_pack_",
        "tqr_pack_",
        "tqr_battery_",
        "tqr_domain_",
        "tqr_private_",
        "tqr_genesis",
        "tqr_pack_sdk",
    ];

    struct SecretFinding {
        rule_id: &'static str,
        path: String,
        has_line: u8,
        line: u32,
        message: String,
    }

    struct PrivacyFinding {
        layer: &'static str,
        rule_id: &'static str,
        path: String,
        has_line: u8,
        line: u32,
        message: String,
    }

    struct DocsFinding {
        rule_id: &'static str,
        path: String,
        line: u32,
        message: &'static str,
    }

    fn shannon_entropy(value: &str) -> f64 {
        let mut freq: HashMap<char, usize> = HashMap::new();
        let mut length = 0usize;
        for ch in value.chars() {
            *freq.entry(ch).or_insert(0) += 1;
            length += 1;
        }
        if length == 0 {
            return 0.0;
        }
        let len_f = length as f64;
        let mut ent = 0.0_f64;
        for count in freq.values() {
            let p = (*count as f64) / len_f;
            ent -= p * p.log2();
        }
        ent
    }

    fn is_hex64_lower(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn is_high_entropy_secret(value: &str, credential_key: bool) -> bool {
        let char_len = value.chars().count();
        if char_len < 16 {
            return false;
        }
        let upper = value.to_uppercase();
        if upper.starts_with("[REDACTED")
            || upper.starts_with("EXAMPLE")
            || upper.starts_with("DUMMY")
            || upper.starts_with('<')
            || upper.starts_with("${")
        {
            return false;
        }
        let lowered = value.to_lowercase();
        if is_hex64_lower(&lowered) {
            if !credential_key {
                return false;
            }
            let distinct: HashSet<u8> = lowered.bytes().collect();
            return distinct.len() >= 6 && shannon_entropy(&lowered) >= 2.5;
        }
        let has_alpha = value.chars().any(char::is_alphabetic);
        let has_digit = value.chars().any(char::is_numeric);
        if !(has_alpha && has_digit) {
            return false;
        }
        shannon_entropy(value) >= 3.8
    }

    fn matches_sec_001(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 24 <= bytes.len() {
            if bytes[i] == b'g'
                && bytes[i + 1] == b'h'
                && matches!(bytes[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
                && bytes[i + 3] == b'_'
                && is_word_boundary_before(line, i)
            {
                let mut end = i + 4;
                while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                if end - (i + 4) >= 20 && is_word_boundary_after(line, end) {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    fn matches_sec_002(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 31 <= bytes.len() {
            if bytes[i..].starts_with(b"github_")
                && bytes[i + 7..].starts_with(b"pat_")
                && is_word_boundary_before(line, i)
            {
                let mut end = i + 11;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end - (i + 11) >= 20 && is_word_boundary_after(line, end) {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    fn matches_sec_003(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 23 <= bytes.len() {
            if bytes[i] == b's'
                && bytes[i + 1] == b'k'
                && bytes[i + 2] == b'-'
                && is_word_boundary_before(line, i)
            {
                let after = &bytes[i + 3..];
                let tag_len = if after.starts_with(b"proj-") {
                    5
                } else if after.starts_with(b"live-") {
                    5
                } else if after.starts_with(b"test-") {
                    5
                } else if after.starts_with(b"ant-") {
                    4
                } else {
                    0
                };
                if tag_len > 0 {
                    let val_start = i + 3 + tag_len;
                    let mut max_end = val_start;
                    while max_end < bytes.len()
                        && (bytes[max_end].is_ascii_alphanumeric()
                            || bytes[max_end] == b'_'
                            || bytes[max_end] == b'-')
                    {
                        max_end += 1;
                    }
                    if max_end - val_start >= 16 {
                        for end in (val_start + 16..=max_end).rev() {
                            if is_regex_word_boundary(line, end) {
                                return true;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn matches_sec_004(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 20 <= bytes.len() {
            if bytes[i] == b'A'
                && bytes[i + 1] == b'K'
                && bytes[i + 2] == b'I'
                && bytes[i + 3] == b'A'
                && is_word_boundary_before(line, i)
                && bytes[i + 4..i + 20]
                    .iter()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                && is_word_boundary_after(line, i + 20)
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn matches_sec_006(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 15 <= bytes.len() {
            if bytes[i] == b'x'
                && bytes[i + 1] == b'o'
                && bytes[i + 2] == b'x'
                && matches!(bytes[i + 3], b'b' | b'a' | b'p' | b'r' | b's')
                && bytes[i + 4] == b'-'
                && is_word_boundary_before(line, i)
            {
                let val_start = i + 5;
                let mut max_end = val_start;
                while max_end < bytes.len()
                    && (bytes[max_end].is_ascii_alphanumeric() || bytes[max_end] == b'-')
                {
                    max_end += 1;
                }
                if max_end - val_start >= 10 {
                    for end in (val_start + 10..=max_end).rev() {
                        if is_regex_word_boundary(line, end) {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn is_sec_007_local_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
    }

    fn is_sec_007_domain_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
    }

    fn matches_sec_007(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut at = 0usize;
        while at < bytes.len() {
            if bytes[at] == b'@' {
                let mut d = at + 1;
                while d < bytes.len() && is_sec_007_domain_byte(bytes[d]) {
                    d += 1;
                }
                if d + 4 <= bytes.len()
                    && &bytes[d..d + 4] == b"_bot"
                    && is_word_boundary_after(line, d + 4)
                {
                    let mut local_start = at;
                    while local_start > 0 && is_sec_007_local_byte(bytes[local_start - 1]) {
                        local_start -= 1;
                    }
                    if local_start < at {
                        for cand in local_start..at {
                            if is_regex_word_boundary(line, cand) {
                                return true;
                            }
                        }
                    }
                }
            }
            at += 1;
        }
        false
    }

    fn skip_unicode_ws(s: &str, mut pos: usize) -> usize {
        while pos < s.len() {
            let Some(ch) = s[pos..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        pos
    }

    fn match_credential_key(s: &str, pos: usize) -> Option<usize> {
        let rest = &s.as_bytes()[pos..];
        for key in CREDENTIAL_KEY_NAMES {
            let kb = key.as_bytes();
            if rest.len() >= kb.len() && rest[..kb.len()].eq_ignore_ascii_case(kb) {
                return Some(pos + kb.len());
            }
        }
        None
    }

    fn is_quoted_assign_prefix(ch: char) -> bool {
        ch.is_whitespace() || matches!(ch, ',' | '{' | '(' | '[')
    }

    fn match_quoted_assign_body(line: &str, mut pos: usize) -> Option<(&str, usize)> {
        let bytes = line.as_bytes();
        if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
            pos += 1;
        }
        pos = match_credential_key(line, pos)?;
        if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
            pos += 1;
        }
        pos = skip_unicode_ws(line, pos);
        if pos >= bytes.len() || (bytes[pos] != b':' && bytes[pos] != b'=') {
            return None;
        }
        pos += 1;
        pos = skip_unicode_ws(line, pos);
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            return None;
        }
        pos += 1;
        let val_start = pos;
        let mut char_count = 0usize;
        while pos < line.len() {
            let ch = line[pos..].chars().next()?;
            if ch == '"' || ch == '\'' || ch.is_whitespace() {
                break;
            }
            pos += ch.len_utf8();
            char_count += 1;
        }
        if char_count < 16 || pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            return None;
        }
        let val = &line[val_start..pos];
        Some((val, pos + 1))
    }

    fn is_unquoted_val_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'+' | b'=' | b'-')
    }

    fn match_unquoted_assign_body(line: &str, mut pos: usize) -> Option<(&str, usize)> {
        let bytes = line.as_bytes();
        if bytes.len().saturating_sub(pos) >= 7 && bytes[pos..pos + 6].eq_ignore_ascii_case(b"export")
        {
            let after_exp = skip_unicode_ws(line, pos + 6);
            if after_exp > pos + 6 {
                pos = after_exp;
            }
        }
        pos = match_credential_key(line, pos)?;
        pos = skip_unicode_ws(line, pos);
        if pos >= bytes.len() || (bytes[pos] != b':' && bytes[pos] != b'=') {
            return None;
        }
        pos += 1;
        pos = skip_unicode_ws(line, pos);
        let val_start = pos;
        while pos < bytes.len() && is_unquoted_val_byte(bytes[pos]) {
            pos += 1;
        }
        if pos - val_start < 16 {
            return None;
        }
        let val = &line[val_start..pos];
        if pos == line.len() {
            return Some((val, pos));
        }
        let next_ch = line[pos..].chars().next()?;
        if next_ch == '#' || next_ch.is_whitespace() {
            return Some((val, pos + next_ch.len_utf8()));
        }
        None
    }

    fn scan_line_secrets(
        line: &str,
        rel: &str,
        lineno: u32,
        secret_findings: &mut Vec<SecretFinding>,
    ) {
        let checks: [(&'static str, fn(&str) -> bool); 7] = [
            ("SEC-001", matches_sec_001),
            ("SEC-002", matches_sec_002),
            ("SEC-003", matches_sec_003),
            ("SEC-004", matches_sec_004),
            ("SEC-005", matches_private_key_header),
            ("SEC-006", matches_sec_006),
            ("SEC-007", matches_sec_007),
        ];
        for (rule_id, checker) in checks {
            if checker(line) {
                secret_findings.push(SecretFinding {
                    rule_id,
                    path: rel.to_string(),
                    has_line: 1,
                    line: lineno,
                    message: format!("Credential or bot pattern matched ({rule_id})."),
                });
            }
        }

        let mut flagged_entropy_line = false;
        let mut pos = 0usize;
        while pos < line.len() {
            if pos == 0 {
                if let Some((val, end)) = match_quoted_assign_body(line, 0) {
                    if is_high_entropy_secret(val, true) {
                        secret_findings.push(SecretFinding {
                            rule_id: "SEC-ENTROPY",
                            path: rel.to_string(),
                            has_line: 1,
                            line: lineno,
                            message: "High-entropy hardcoded credential assignment detected."
                                .to_string(),
                        });
                        flagged_entropy_line = true;
                    }
                    pos = end;
                    continue;
                }
            }
            let Some(ch) = line[pos..].chars().next() else {
                break;
            };
            let next_pos = pos + ch.len_utf8();
            if is_quoted_assign_prefix(ch) {
                if let Some((val, end)) = match_quoted_assign_body(line, next_pos) {
                    if is_high_entropy_secret(val, true) {
                        secret_findings.push(SecretFinding {
                            rule_id: "SEC-ENTROPY",
                            path: rel.to_string(),
                            has_line: 1,
                            line: lineno,
                            message: "High-entropy hardcoded credential assignment detected."
                                .to_string(),
                        });
                        flagged_entropy_line = true;
                    }
                    pos = end;
                    continue;
                }
            }
            pos = next_pos;
        }

        if !flagged_entropy_line {
            let mut upos = 0usize;
            while upos < line.len() {
                if upos == 0 {
                    if let Some((val, end)) = match_unquoted_assign_body(line, 0) {
                        if is_high_entropy_secret(val, true) {
                            secret_findings.push(SecretFinding {
                                rule_id: "SEC-ENTROPY",
                                path: rel.to_string(),
                                has_line: 1,
                                line: lineno,
                                message:
                                    "Unquoted high-entropy credential assignment detected."
                                        .to_string(),
                            });
                            break;
                        }
                        upos = end;
                        continue;
                    }
                }
                let Some(ch) = line[upos..].chars().next() else {
                    break;
                };
                let next_pos = upos + ch.len_utf8();
                if ch.is_whitespace() {
                    if let Some((val, end)) = match_unquoted_assign_body(line, next_pos) {
                        if is_high_entropy_secret(val, true) {
                            secret_findings.push(SecretFinding {
                                rule_id: "SEC-ENTROPY",
                                path: rel.to_string(),
                                has_line: 1,
                                line: lineno,
                                message:
                                    "Unquoted high-entropy credential assignment detected."
                                        .to_string(),
                            });
                            break;
                        }
                        upos = end;
                        continue;
                    }
                }
                upos = next_pos;
            }
        }
    }

    fn is_path_seg_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    }

    fn extract_candidate_paths(line: &str) -> BTreeSet<String> {
        let mut paths: BTreeSet<String> = BTreeSet::new();
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'/' && i + 1 < len && is_path_seg_byte(bytes[i + 1]) {
                let mut parts: Vec<String> = Vec::new();
                while i < len && bytes[i] == b'/' && i + 1 < len && is_path_seg_byte(bytes[i + 1]) {
                    i += 1;
                    let seg_start = i;
                    while i < len && is_path_seg_byte(bytes[i]) {
                        i += 1;
                    }
                    parts.push(line[seg_start..i].to_ascii_lowercase());
                }
                let total = parts.len();
                for start in 0..total {
                    let max_depth = 3.min(total - start);
                    let mut acc = String::new();
                    for depth in 0..max_depth {
                        acc.push('/');
                        acc.push_str(&parts[start + depth]);
                        paths.insert(acc.clone());
                    }
                }
            } else {
                i += 1;
            }
        }
        paths
    }

    fn is_token_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
    }

    fn extract_candidate_tokens(line: &str) -> BTreeSet<String> {
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if !is_token_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let tok_start = i;
            while i < len && is_token_byte(bytes[i]) {
                i += 1;
            }
            let raw = &line[tok_start..i];
            candidates.insert(raw.to_ascii_lowercase());

            let raw_b = raw.as_bytes();
            let mut j = 0usize;
            while j < raw_b.len() {
                if !raw_b[j].is_ascii_alphanumeric() {
                    j += 1;
                    continue;
                }
                let sub_start = j;
                while j < raw_b.len() && raw_b[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                let sub = &raw[sub_start..j];
                candidates.insert(sub.to_ascii_lowercase());

                let sb = sub.as_bytes();
                let mut part_start = 0usize;
                for k in 1..sb.len() {
                    let split = ((sb[k - 1].is_ascii_lowercase() || sb[k - 1].is_ascii_digit())
                        && sb[k].is_ascii_uppercase())
                        || (sb[k - 1].is_ascii_uppercase()
                            && sb[k].is_ascii_uppercase()
                            && k + 1 < sb.len()
                            && sb[k + 1].is_ascii_lowercase());
                    if split {
                        if k > part_start {
                            candidates.insert(sub[part_start..k].to_ascii_lowercase());
                        }
                        part_start = k;
                    }
                }
                if part_start < sb.len() {
                    candidates.insert(sub[part_start..].to_ascii_lowercase());
                }
            }
        }
        candidates
    }

    fn has_home_prefix_before(bytes: &[u8], idx: usize) -> bool {
        if idx >= 1 && bytes[idx - 1] == b'~' {
            return true;
        }
        if idx >= 5 && &bytes[idx - 5..idx] == b"$HOME" {
            return true;
        }
        if idx >= 7 && &bytes[idx - 7..idx] == b"${HOME}" {
            return true;
        }
        false
    }

    fn matches_broken_xdg_config_subpath(line: &str) -> bool {
        let bytes = line.as_bytes();
        let needle = b"/.config/";
        let mut search = 0usize;
        while search + needle.len() < bytes.len() {
            let Some(rel) = bytes[search..]
                .windows(needle.len())
                .position(|w| w == needle)
            else {
                break;
            };
            let idx = search + rel;
            if has_home_prefix_before(bytes, idx) {
                let mut p = idx + needle.len();
                if p < bytes.len() && bytes[p].is_ascii_lowercase() {
                    p += 1;
                    while p < bytes.len()
                        && (bytes[p].is_ascii_lowercase()
                            || bytes[p].is_ascii_digit()
                            || bytes[p] == b'-')
                    {
                        p += 1;
                    }
                    if p < bytes.len() && bytes[p] == b'/' {
                        let sub_start = p + 1;
                        let rem = &bytes[sub_start..];
                        for sub in XDG_LEGACY_SUBDIRS {
                            let sb = sub.as_bytes();
                            if rem.starts_with(sb)
                                && is_word_boundary_after(line, sub_start + sb.len())
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            search = idx + 1;
        }
        false
    }

    fn matches_conda_env_path_leak(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut search = 0usize;
        while search + 11 <= bytes.len() {
            let Some(rel) = bytes[search..].windows(5).position(|w| w == b"/mini") else {
                break;
            };
            let idx = search + rel;
            if idx + 11 <= bytes.len()
                && &bytes[idx + 5..idx + 11] == b"conda3"
                && is_word_boundary_after(line, idx + 11)
            {
                if has_home_prefix_before(bytes, idx) {
                    return true;
                }
                let mut u = idx;
                while u > 0 && is_path_seg_byte(bytes[u - 1]) {
                    u -= 1;
                }
                if u < idx {
                    if u >= 6
                        && bytes[u - 6] == b'/'
                        && &bytes[u - 5..u - 1] == b"home"
                        && bytes[u - 1] == b'/'
                    {
                        return true;
                    }
                    if u >= 7
                        && bytes[u - 7] == b'/'
                        && &bytes[u - 6..u - 1] == b"Users"
                        && bytes[u - 1] == b'/'
                    {
                        return true;
                    }
                }
            }
            search = idx + 1;
        }
        false
    }

    fn strip_concat_line(line: &str) -> String {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut out = Vec::with_capacity(len);
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let mut j = i + 1;
                while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < len && bytes[j] == b'+' {
                    let mut k = j + 1;
                    while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                        k += 1;
                    }
                    if k < len && (bytes[k] == b'"' || bytes[k] == b'\'') {
                        i = k + 1;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8(out).unwrap_or_else(|_| line.to_string())
    }

    fn strip_concat_text(text: &str) -> String {
        let bytes = text.as_bytes();
        let len = text.len();
        let mut out = String::with_capacity(len);
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let j = skip_unicode_ws(text, i + 1);
                if j < len && bytes[j] == b'+' {
                    let k = skip_unicode_ws(text, j + 1);
                    if k < len && (bytes[k] == b'"' || bytes[k] == b'\'') {
                        i = k + 1;
                        continue;
                    }
                }
            }
            let Some(ch) = text[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_line_for_privacy(
        line: &str,
        rel: &str,
        lineno: Option<u32>,
        token_digests: &HashMap<String, String>,
        path_digests: &HashMap<String, String>,
        token_cache: &mut HashMap<String, Option<String>>,
        path_cache: &mut HashMap<String, Option<String>>,
        matched_labels: &mut HashSet<String>,
        privacy_findings: &mut Vec<PrivacyFinding>,
    ) {
        let (has_line, line_val) = match lineno {
            Some(n) => (1u8, n),
            None => (0u8, 0u32),
        };

        for cand_path in extract_candidate_paths(line) {
            let label_opt = if let Some(cached) = path_cache.get(&cand_path) {
                cached.clone()
            } else {
                let digest = sha256_hex(cand_path.as_bytes());
                let found = path_digests.get(&digest).cloned();
                path_cache.insert(cand_path, found.clone());
                found
            };
            if let Some(label) = label_opt {
                if matched_labels.insert(label.clone()) {
                    privacy_findings.push(PrivacyFinding {
                        layer: "private_identifier",
                        rule_id: "PRIV-PATH",
                        path: rel.to_string(),
                        has_line,
                        line: line_val,
                        message: format!("Prohibited private path digest matched ({label})."),
                    });
                }
            }
        }

        for cand_tok in extract_candidate_tokens(line) {
            let label_opt = if let Some(cached) = token_cache.get(&cand_tok) {
                cached.clone()
            } else {
                let digest = sha256_hex(cand_tok.as_bytes());
                let found = token_digests.get(&digest).cloned();
                token_cache.insert(cand_tok, found.clone());
                found
            };
            if let Some(label) = label_opt {
                if matched_labels.insert(label.clone()) {
                    privacy_findings.push(PrivacyFinding {
                        layer: "private_identifier",
                        rule_id: "PRIV-TOKEN",
                        path: rel.to_string(),
                        has_line,
                        line: line_val,
                        message: format!(
                            "Prohibited private identifier digest matched ({label})."
                        ),
                    });
                }
            }
        }

        if matches_broken_xdg_config_subpath(line)
            && matched_labels.insert("broken_xdg_subpath".to_string())
        {
            privacy_findings.push(PrivacyFinding {
                layer: "private_identifier",
                rule_id: "PATH-XDG-001",
                path: rel.to_string(),
                has_line,
                line: line_val,
                message: "Broken non-XDG legacy subpath under ~/.config/<slug>/ detected; \
                    use ~/.local/share/<slug>/, ~/.local/bin/, or ~/src/<slug>/."
                    .to_string(),
            });
        }

        if matches_conda_env_path_leak(line)
            && matched_labels.insert("conda_path_leak".to_string())
        {
            privacy_findings.push(PrivacyFinding {
                layer: "private_identifier",
                rule_id: "PATH-CONDA-001",
                path: rel.to_string(),
                has_line,
                line: line_val,
                message: "Hardcoded personal conda installation path detected in public surface."
                    .to_string(),
            });
        }
    }

    fn matches_raw_script_tag(line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                let p = skip_unicode_ws(line, i + 1);
                if p + 6 <= bytes.len()
                    && bytes[p..p + 6].eq_ignore_ascii_case(b"script")
                    && is_word_boundary_after(line, p + 6)
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    fn matches_synthetic_diataxis_banner(line: &str) -> bool {
        let mut p = skip_unicode_ws(line, 0);
        let bytes = line.as_bytes();
        for _ in 0..2 {
            if p < bytes.len() && (bytes[p] == b'*' || bytes[p] == b'_') {
                p += 1;
            } else {
                break;
            }
        }
        if p + 8 > bytes.len() || !bytes[p..p + 8].eq_ignore_ascii_case(b"diataxis") {
            return false;
        }
        let after_d = skip_unicode_ws(line, p + 8);
        if after_d == p + 8 {
            return false;
        }
        if after_d + 8 > bytes.len() || !bytes[after_d..after_d + 8].eq_ignore_ascii_case(b"register")
        {
            return false;
        }
        let after_r = skip_unicode_ws(line, after_d + 8);
        after_r < bytes.len() && bytes[after_r] == b':'
    }

    /// Execute batch publish-audit text scanning across candidate repository files (Opcode 14).
    pub fn publish_audit_scan_rpc(payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        let root_dir = wire_read_str(payload, &mut cursor)?;

        let rel_count = wire_read_u32(payload, &mut cursor)? as usize;
        let mut rel_paths = Vec::with_capacity(rel_count.min(4096));
        for _ in 0..rel_count {
            rel_paths.push(wire_read_str(payload, &mut cursor)?);
        }

        let tok_count = wire_read_u32(payload, &mut cursor)? as usize;
        let mut token_digests: HashMap<String, String> = HashMap::with_capacity(tok_count.min(4096));
        for _ in 0..tok_count {
            let digest = wire_read_str(payload, &mut cursor)?;
            let label = wire_read_str(payload, &mut cursor)?;
            token_digests.insert(digest.to_ascii_lowercase(), label.to_string());
        }

        let path_count = wire_read_u32(payload, &mut cursor)? as usize;
        let mut path_digests: HashMap<String, String> = HashMap::with_capacity(path_count.min(1024));
        for _ in 0..path_count {
            let digest = wire_read_str(payload, &mut cursor)?;
            let label = wire_read_str(payload, &mut cursor)?;
            path_digests.insert(digest.to_ascii_lowercase(), label.to_string());
        }

        let check_markdown = wire_read_u8(payload, &mut cursor)? != 0;
        if cursor != payload.len() {
            return Err("trailing bytes in audit_scan frame");
        }

        let root_path = Path::new(root_dir);
        let mut scanned_count: u32 = 0;
        let mut secret_findings: Vec<SecretFinding> = Vec::new();
        let mut privacy_findings: Vec<PrivacyFinding> = Vec::new();
        let mut docs_findings: Vec<DocsFinding> = Vec::new();
        let mut suspect_py_files: Vec<String> = Vec::new();

        let mut token_cache: HashMap<String, Option<String>> = HashMap::with_capacity(2048);
        let mut path_cache: HashMap<String, Option<String>> = HashMap::with_capacity(512);

        for rel in rel_paths {
            let full_path = root_path.join(rel);
            let text = match fs::read_to_string(&full_path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            scanned_count = scanned_count.saturating_add(1);

            let is_md = check_markdown
                && rel.len() >= 3
                && rel.as_bytes()[rel.len() - 3..].eq_ignore_ascii_case(b".md");
            let mut in_fence = false;
            let mut file_matched_labels: HashSet<String> = HashSet::new();

            for (idx, line) in split_lines_py(&text).into_iter().enumerate() {
                let lineno = (idx + 1) as u32;

                scan_line_secrets(line, rel, lineno, &mut secret_findings);

                if line.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)) {
                    privacy_findings.push(PrivacyFinding {
                        layer: "cyrillic",
                        rule_id: "LANG-001",
                        path: rel.to_string(),
                        has_line: 1,
                        line: lineno,
                        message: "Cyrillic character detected; public surface must be 100% English."
                            .to_string(),
                    });
                }

                let mut line_matched_labels: HashSet<String> = HashSet::new();
                scan_line_for_privacy(
                    line,
                    rel,
                    Some(lineno),
                    &token_digests,
                    &path_digests,
                    &mut token_cache,
                    &mut path_cache,
                    &mut line_matched_labels,
                    &mut privacy_findings,
                );
                let concat_line = strip_concat_line(line);
                if concat_line != line {
                    scan_line_for_privacy(
                        &concat_line,
                        rel,
                        Some(lineno),
                        &token_digests,
                        &path_digests,
                        &mut token_cache,
                        &mut path_cache,
                        &mut line_matched_labels,
                        &mut privacy_findings,
                    );
                }
                file_matched_labels.extend(line_matched_labels);

                if is_md {
                    if line.trim_start().starts_with("```") {
                        in_fence = !in_fence;
                    } else {
                        if matches_raw_script_tag(line) {
                            docs_findings.push(DocsFinding {
                                rule_id: "DOC-001",
                                path: rel.to_string(),
                                line: lineno,
                                message:
                                    "Raw <script> tag forbidden in public Markdown documentation.",
                            });
                        }
                        if !in_fence && matches_synthetic_diataxis_banner(line) {
                            docs_findings.push(DocsFinding {
                                rule_id: "DOC-006",
                                path: rel.to_string(),
                                line: lineno,
                                message: concat!(
                                    "Synthetic 'Diataxis",
                                    " register:' meta-banner forbidden in public Markdown."
                                ),
                            });
                        }
                    }
                }
            }

            let normalized_full = strip_concat_text(&text);
            if normalized_full != text {
                scan_line_for_privacy(
                    &normalized_full,
                    rel,
                    None,
                    &token_digests,
                    &path_digests,
                    &mut token_cache,
                    &mut path_cache,
                    &mut file_matched_labels,
                    &mut privacy_findings,
                );
            }

            if rel.ends_with(".py")
                && text.contains("import")
                && SUSPECT_PY_SUBSTRINGS.iter().any(|sub| text.contains(sub))
            {
                suspect_py_files.push(rel.to_string());
            }
        }

        let mut out = Vec::with_capacity(
            20 + secret_findings.len() * 64
                + privacy_findings.len() * 80
                + docs_findings.len() * 64
                + suspect_py_files.len() * 32,
        );
        out.extend_from_slice(&scanned_count.to_le_bytes());

        out.extend_from_slice(&(secret_findings.len() as u32).to_le_bytes());
        for f in &secret_findings {
            wire_push_str(&mut out, f.rule_id);
            wire_push_str(&mut out, &f.path);
            out.push(f.has_line);
            out.extend_from_slice(&f.line.to_le_bytes());
            wire_push_str(&mut out, &f.message);
        }

        out.extend_from_slice(&(privacy_findings.len() as u32).to_le_bytes());
        for f in &privacy_findings {
            wire_push_str(&mut out, f.layer);
            wire_push_str(&mut out, f.rule_id);
            wire_push_str(&mut out, &f.path);
            out.push(f.has_line);
            out.extend_from_slice(&f.line.to_le_bytes());
            wire_push_str(&mut out, &f.message);
        }

        out.extend_from_slice(&(docs_findings.len() as u32).to_le_bytes());
        for f in &docs_findings {
            wire_push_str(&mut out, f.rule_id);
            wire_push_str(&mut out, &f.path);
            out.extend_from_slice(&f.line.to_le_bytes());
            wire_push_str(&mut out, f.message);
        }

        out.extend_from_slice(&(suspect_py_files.len() as u32).to_le_bytes());
        for p in &suspect_py_files {
            wire_push_str(&mut out, p);
        }

        Ok((STATUS_OK, out))
    }
}

/// Pure-stdlib batch Gate-0 invariant scanner (Opcode 15).
pub mod gate0_batch {
    use std::fs;
    use std::path::Path;

    use super::{
        is_word_boundary_after, is_word_boundary_before, matches_private_key_header,
        split_lines_py, wire_push_str, wire_read_str, wire_read_u32, wire_read_u8,
    };

    const STATUS_OK: u8 = 0;

    struct Violation {
        rule_id: &'static str,
        message: &'static str,
        line: u32,
        severity: &'static str,
    }

    fn skip_unicode_ws(s: &str, mut pos: usize) -> usize {
        while pos < s.len() {
            let Some(ch) = s[pos..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        pos
    }

    fn scan_bidi_lines(text: &str, out: &mut Vec<Violation>) {
        let bytes = text.as_bytes();
        if !bytes.contains(&0xE2) {
            return;
        }
        let mut line_no = 1u32;
        let mut last_emitted = 0u32;
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            let b = bytes[i];
            if b == b'\n' {
                line_no = line_no.saturating_add(1);
                i += 1;
                continue;
            }
            if b == 0xE2 && i + 2 < len {
                let b1 = bytes[i + 1];
                let b2 = bytes[i + 2];
                let is_bidi = (b1 == 0x80
                    && (b2 == 0x8E || b2 == 0x8F || (0xAA..=0xAE).contains(&b2)))
                    || (b1 == 0x81 && (0xA6..=0xA9).contains(&b2));
                if is_bidi {
                    if line_no != last_emitted {
                        last_emitted = line_no;
                        out.push(Violation {
                            rule_id: "CWE_1333_TROJAN_BIDI",
                            message: "Prohibited Unicode BiDi control character detected",
                            line: line_no,
                            severity: "CRITICAL",
                        });
                    }
                    i += 3;
                    continue;
                }
            }
            i += 1;
        }
    }

    fn matches_token_prefix(line: &str) -> bool {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'g' && i + 24 <= len {
                if bytes[i + 1] == b'h'
                    && bytes[i + 2] == b'p'
                    && bytes[i + 3] == b'_'
                    && is_word_boundary_before(line, i)
                {
                    let mut end = i + 4;
                    while end < len && bytes[end].is_ascii_alphanumeric() {
                        end += 1;
                    }
                    if end - (i + 4) >= 20 && is_word_boundary_after(line, end) {
                        return true;
                    }
                }
                if i + 31 <= len
                    && bytes[i..].starts_with(b"github_")
                    && bytes[i + 7..].starts_with(b"pat_")
                    && is_word_boundary_before(line, i)
                {
                    let mut end = i + 11;
                    while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                        end += 1;
                    }
                    if end - (i + 11) >= 20 && is_word_boundary_after(line, end) {
                        return true;
                    }
                }
            } else if bytes[i] == b'A' && i + 20 <= len {
                if bytes[i + 1] == b'K'
                    && bytes[i + 2] == b'I'
                    && bytes[i + 3] == b'A'
                    && is_word_boundary_before(line, i)
                    && bytes[i + 4..i + 20]
                        .iter()
                        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                    && is_word_boundary_after(line, i + 20)
                {
                    return true;
                }
            } else if bytes[i] == b's' && i + 23 <= len {
                if bytes[i + 1] == b'k'
                    && bytes[i + 2] == b'-'
                    && is_word_boundary_before(line, i)
                {
                    let mut end = i + 3;
                    while end < len && bytes[end].is_ascii_alphanumeric() {
                        end += 1;
                    }
                    if end - (i + 3) >= 20 && is_word_boundary_after(line, end) {
                        return true;
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn consume_1_to_3_digits(bytes: &[u8], pos: usize) -> Option<usize> {
        let mut count = 0usize;
        while pos + count < bytes.len() && bytes[pos + count].is_ascii_digit() && count < 3 {
            count += 1;
        }
        if count == 0 {
            None
        } else {
            Some(pos + count)
        }
    }

    fn matches_loopback_or_rfc1918(line: &str) -> bool {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            let b = bytes[i];
            if (b == b'l' || b == b'L') && i + 9 <= len {
                if bytes[i..i + 5].eq_ignore_ascii_case(b"local")
                    && bytes[i + 5..i + 9].eq_ignore_ascii_case(b"host")
                    && is_word_boundary_before(line, i)
                    && is_word_boundary_after(line, i + 9)
                {
                    return true;
                }
            } else if b == b'1' && is_word_boundary_before(line, i) {
                if i + 9 <= len
                    && &bytes[i..i + 4] == b"127."
                    && &bytes[i + 4..i + 9] == b"0.0.1"
                    && is_word_boundary_after(line, i + 9)
                {
                    return true;
                }
                if i + 7 <= len && &bytes[i..i + 3] == b"10." {
                    if let Some(p1) = consume_1_to_3_digits(bytes, i + 3) {
                        if p1 < len && bytes[p1] == b'.' {
                            if let Some(p2) = consume_1_to_3_digits(bytes, p1 + 1) {
                                if p2 < len && bytes[p2] == b'.' {
                                    if let Some(p3) = consume_1_to_3_digits(bytes, p2 + 1) {
                                        if is_word_boundary_after(line, p3) {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if i + 11 <= len
                    && &bytes[i..i + 4] == b"192."
                    && &bytes[i + 4..i + 8] == b"168."
                {
                    if let Some(p1) = consume_1_to_3_digits(bytes, i + 8) {
                        if p1 < len && bytes[p1] == b'.' {
                            if let Some(p2) = consume_1_to_3_digits(bytes, p1 + 1) {
                                if is_word_boundary_after(line, p2) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                if i + 10 <= len && &bytes[i..i + 4] == b"172." {
                    let b4 = bytes[i + 4];
                    let b5 = bytes[i + 5];
                    let valid_second = (b4 == b'1' && (b'6'..=b'9').contains(&b5))
                        || (b4 == b'2' && b5.is_ascii_digit())
                        || (b4 == b'3' && (b5 == b'0' || b5 == b'1'));
                    if valid_second && bytes[i + 6] == b'.' {
                        if let Some(p1) = consume_1_to_3_digits(bytes, i + 7) {
                            if p1 < len && bytes[p1] == b'.' {
                                if let Some(p2) = consume_1_to_3_digits(bytes, p1 + 1) {
                                    if is_word_boundary_after(line, p2) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn matches_shell_injection(line: &str) -> bool {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b's'
                && i + 10 <= len
                && &bytes[i..i + 5] == b"shell"
                && is_word_boundary_before(line, i)
            {
                let p = skip_unicode_ws(line, i + 5);
                if p < len && bytes[p] == b'=' {
                    let q = skip_unicode_ws(line, p + 1);
                    if q + 4 <= len
                        && &bytes[q..q + 4] == b"True"
                        && is_word_boundary_after(line, q + 4)
                    {
                        return true;
                    }
                }
            } else if bytes[i] == b'o'
                && i + 10 <= len
                && &bytes[i..i + 3] == b"os."
                && &bytes[i + 3..i + 9] == b"system"
                && is_word_boundary_before(line, i)
            {
                let p = skip_unicode_ws(line, i + 9);
                if p < len && bytes[p] == b'(' {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    fn matches_raw_dom_sink(line: &str) -> bool {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'.'
                && i + 11 <= len
                && &bytes[i + 1..i + 6] == b"inner"
                && &bytes[i + 6..i + 10] == b"HTML"
            {
                let p = skip_unicode_ws(line, i + 10);
                if p < len && bytes[p] == b'=' {
                    return true;
                }
            } else if bytes[i] == b'd'
                && i + 15 <= len
                && &bytes[i..i + 9] == b"document."
                && &bytes[i + 9..i + 14] == b"write"
                && is_word_boundary_before(line, i)
            {
                let p = skip_unicode_ws(line, i + 14);
                if p < len && bytes[p] == b'(' {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    fn scan_single_text(text: &str, allow_loopback: bool) -> Vec<Violation> {
        let mut violations = Vec::new();
        if text.is_empty() {
            return violations;
        }
        scan_bidi_lines(text, &mut violations);

        for (idx, line) in split_lines_py(text).into_iter().enumerate() {
            let line_no = (idx + 1) as u32;

            if matches_private_key_header(line) || matches_token_prefix(line) {
                violations.push(Violation {
                    rule_id: "RULE_07_SECRET_LEAK",
                    message: "Potential unredacted secret or private key material detected",
                    line: line_no,
                    severity: "CRITICAL",
                });
            }

            if !allow_loopback && matches_loopback_or_rfc1918(line) {
                violations.push(Violation {
                    rule_id: "RULE_13_NO_LOCALHOST",
                    message: "Loopback or RFC1918 private network address detected",
                    line: line_no,
                    severity: "HIGH",
                });
            }

            if matches_shell_injection(line) {
                violations.push(Violation {
                    rule_id: "CWE_78_SHELL_INJECTION",
                    message: concat!("Un", "safe shell execution pattern detected"),
                    line: line_no,
                    severity: "HIGH",
                });
            }

            if matches_raw_dom_sink(line) {
                violations.push(Violation {
                    rule_id: "CWE_79_DOM_XSS",
                    message: "Unsanitized DOM sink assignment detected",
                    line: line_no,
                    severity: "HIGH",
                });
            }
        }
        violations
    }

    /// Execute batch Gate-0 scans across inline texts or file paths (Opcode 15).
    pub fn gate0_scan_batch_rpc(payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        let items_count = wire_read_u32(payload, &mut cursor)? as usize;
        let mut items: Vec<(bool, bool, &str)> = Vec::with_capacity(items_count.min(4096));
        for _ in 0..items_count {
            let is_file_path = wire_read_u8(payload, &mut cursor)? != 0;
            let allow_loopback = wire_read_u8(payload, &mut cursor)? != 0;
            let source = wire_read_str(payload, &mut cursor)?;
            items.push((is_file_path, allow_loopback, source));
        }
        if cursor != payload.len() {
            return Err("trailing bytes in gate0_batch frame");
        }

        let mut out = Vec::with_capacity(4 + items.len() * 16);
        out.extend_from_slice(&(items.len() as u32).to_le_bytes());

        for (is_file_path, allow_loopback, source) in items {
            let owned_text;
            let text_ref: &str = if is_file_path {
                match fs::read_to_string(Path::new(source)) {
                    Ok(t) => {
                        owned_text = t;
                        &owned_text
                    }
                    Err(_) => {
                        out.push(0u8);
                        out.extend_from_slice(&0u32.to_le_bytes());
                        continue;
                    }
                }
            } else {
                source
            };

            let violations = scan_single_text(text_ref, allow_loopback);
            out.push(1u8);
            out.extend_from_slice(&(violations.len() as u32).to_le_bytes());
            for v in &violations {
                wire_push_str(&mut out, v.rule_id);
                wire_push_str(&mut out, v.message);
                out.extend_from_slice(&v.line.to_le_bytes());
                wire_push_str(&mut out, v.severity);
            }
        }

        Ok((STATUS_OK, out))
    }
}

/// Pure-stdlib streaming O(1)-RAM hash-chained WAL verifier (Opcode 16).
pub mod wal_verify {
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::path::Path;

    use super::{constant_time_eq, sha256_hex, wire_push_str, wire_read_str};

    const STATUS_OK: u8 = 0;
    const MODE_COMPLETE: u8 = 0;
    const MODE_RESUME_PY: u8 = 1;
    const MAX_JSON_DEPTH: usize = 64;

    struct TopFieldInfo {
        prev_hash: Option<(usize, usize)>,
        entry_hash_val: Option<(usize, usize)>,
        entry_hash_span: Option<(usize, usize)>,
        field_count: usize,
    }

    fn is_lower_hex(b: u8) -> bool {
        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
    }

    fn parse_hex4(bytes: &[u8]) -> Option<u16> {
        if bytes.len() < 4 {
            return None;
        }
        let mut val = 0u16;
        for &b in &bytes[..4] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | d;
        }
        Some(val)
    }

    fn parse_canonical_string(bytes: &[u8], pos: &mut usize) -> Option<(usize, usize, bool)> {
        if *pos >= bytes.len() || bytes[*pos] != b'"' {
            return None;
        }
        let inner_start = *pos + 1;
        *pos = inner_start;
        let mut has_escape = false;
        while *pos < bytes.len() {
            let b = bytes[*pos];
            if b == b'"' {
                let inner_end = *pos;
                *pos += 1;
                return Some((inner_start, inner_end, has_escape));
            }
            if b == b'\\' {
                has_escape = true;
                *pos += 1;
                if *pos >= bytes.len() {
                    return None;
                }
                match bytes[*pos] {
                    b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        *pos += 1;
                    }
                    b'u' => {
                        *pos += 1;
                        if *pos + 4 > bytes.len() {
                            return None;
                        }
                        if !bytes[*pos..*pos + 4].iter().all(|&c| is_lower_hex(c)) {
                            return None;
                        }
                        let cp = parse_hex4(&bytes[*pos..*pos + 4])?;
                        // Python ensure_ascii=True only emits \uXXXX for control chars not in
                        // {0x08, 0x09, 0x0a, 0x0c, 0x0d} or code points >= 0x007f.
                        if (0x0020..0x007f).contains(&cp)
                            || matches!(cp, 0x0008 | 0x0009 | 0x000a | 0x000c | 0x000d)
                        {
                            return None;
                        }
                        *pos += 4;
                    }
                    _ => return None,
                }
            } else if (0x20..=0x7e).contains(&b) {
                *pos += 1;
            } else {
                return None;
            }
        }
        None
    }

    fn parse_canonical_int(bytes: &[u8], pos: &mut usize) -> Option<()> {
        if *pos >= bytes.len() {
            return None;
        }
        let neg = bytes[*pos] == b'-';
        if neg {
            *pos += 1;
            if *pos >= bytes.len() {
                return None;
            }
        }
        if bytes[*pos] == b'0' {
            if neg {
                return None;
            }
            *pos += 1;
        } else if (b'1'..=b'9').contains(&bytes[*pos]) {
            *pos += 1;
            while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
                *pos += 1;
            }
        } else {
            return None;
        }
        if *pos < bytes.len() && matches!(bytes[*pos], b'.' | b'e' | b'E') {
            return None;
        }
        Some(())
    }

    fn parse_canonical_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH || *pos >= bytes.len() {
            return None;
        }
        match bytes[*pos] {
            b'"' => {
                parse_canonical_string(bytes, pos)?;
                Some(())
            }
            b'{' => {
                let _ = parse_canonical_object(bytes, pos, depth + 1, false)?;
                Some(())
            }
            b'[' => {
                *pos += 1;
                if *pos < bytes.len() && bytes[*pos] == b']' {
                    *pos += 1;
                    return Some(());
                }
                loop {
                    parse_canonical_value(bytes, pos, depth + 1)?;
                    if *pos >= bytes.len() {
                        return None;
                    }
                    if bytes[*pos] == b',' {
                        *pos += 1;
                    } else if bytes[*pos] == b']' {
                        *pos += 1;
                        return Some(());
                    } else {
                        return None;
                    }
                }
            }
            b't' => {
                if bytes[*pos..].starts_with(b"true") {
                    *pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'f' => {
                if bytes[*pos..].starts_with(b"false") {
                    *pos += 5;
                    Some(())
                } else {
                    None
                }
            }
            b'n' => {
                if bytes[*pos..].starts_with(b"null") {
                    *pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => parse_canonical_int(bytes, pos),
            _ => None,
        }
    }

    fn parse_canonical_object(
        bytes: &[u8],
        pos: &mut usize,
        depth: usize,
        capture_top: bool,
    ) -> Option<TopFieldInfo> {
        if depth > MAX_JSON_DEPTH || *pos >= bytes.len() || bytes[*pos] != b'{' {
            return None;
        }
        *pos += 1;
        let mut info = TopFieldInfo {
            prev_hash: None,
            entry_hash_val: None,
            entry_hash_span: None,
            field_count: 0,
        };
        if *pos < bytes.len() && bytes[*pos] == b'}' {
            *pos += 1;
            return Some(info);
        }

        let mut last_key: Option<&[u8]> = None;
        loop {
            let field_start = *pos;
            let (ks, ke, key_has_esc) = parse_canonical_string(bytes, pos)?;
            if key_has_esc {
                return None;
            }
            let key_bytes = &bytes[ks..ke];
            if let Some(prev) = last_key {
                if key_bytes <= prev {
                    return None;
                }
            }
            last_key = Some(key_bytes);

            if *pos >= bytes.len() || bytes[*pos] != b':' {
                return None;
            }
            *pos += 1;

            if capture_top && key_bytes == b"prev_hash" {
                let (vs, ve, v_esc) = parse_canonical_string(bytes, pos)?;
                if v_esc {
                    return None;
                }
                info.prev_hash = Some((vs, ve));
            } else if capture_top && key_bytes == b"entry_hash" {
                let (vs, ve, v_esc) = parse_canonical_string(bytes, pos)?;
                if v_esc {
                    return None;
                }
                let field_end = *pos;
                info.entry_hash_val = Some((vs, ve));
                info.entry_hash_span = Some((field_start, field_end));
            } else {
                parse_canonical_value(bytes, pos, depth)?;
            }
            info.field_count += 1;

            if *pos >= bytes.len() {
                return None;
            }
            if bytes[*pos] == b',' {
                *pos += 1;
            } else if bytes[*pos] == b'}' {
                *pos += 1;
                return Some(info);
            } else {
                return None;
            }
        }
    }

    fn encode_resume_response(
        offset: u64,
        line_num: u64,
        prev_hash: &str,
        errors: &[String],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + prev_hash.len() + errors.len() * 48);
        out.push(MODE_RESUME_PY);
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&line_num.to_le_bytes());
        wire_push_str(&mut out, prev_hash);
        out.extend_from_slice(&(errors.len() as u32).to_le_bytes());
        for err in errors {
            wire_push_str(&mut out, err);
        }
        out
    }

    /// Stream-verify a hash-chained JSONL WAL file in O(1) RAM (Opcode 16).
    pub fn verify_wal_chain_rpc(payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        let wal_path_str = wire_read_str(payload, &mut cursor)?;
        let genesis_hash = wire_read_str(payload, &mut cursor)?;
        if cursor != payload.len() {
            return Err("trailing bytes in wal_verify frame");
        }

        let wal_path = Path::new(wal_path_str);
        let file = match File::open(wal_path) {
            Ok(f) => f,
            Err(_) => {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(0, 1, genesis_hash, &[]),
                ));
            }
        };
        let file_len = match file.metadata() {
            Ok(m) if m.is_file() => m.len(),
            _ => {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(0, 1, genesis_hash, &[]),
                ));
            }
        };
        if file_len == 0 {
            return Ok((
                STATUS_OK,
                encode_resume_response(0, 1, genesis_hash, &[]),
            ));
        }

        let mut reader = BufReader::with_capacity(65536, file);
        let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut payload_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut prev_hash = genesis_hash.to_string();
        let mut errors: Vec<String> = Vec::new();
        let mut byte_offset: u64 = 0;
        let mut line_num: u64 = 1;

        loop {
            line_buf.clear();
            let n = match reader.read_until(b'\n', &mut line_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => {
                    return Ok((
                        STATUS_OK,
                        encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                    ));
                }
            };

            let mut end = line_buf.len();
            if end > 0 && line_buf[end - 1] == b'\n' {
                end -= 1;
            }
            if end > 0 && line_buf[end - 1] == b'\r' {
                end -= 1;
            }
            let raw = &line_buf[..end];
            if raw.contains(&b'\r') {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                ));
            }

            let raw_str = match std::str::from_utf8(raw) {
                Ok(s) => s,
                Err(_) => {
                    return Ok((
                        STATUS_OK,
                        encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                    ));
                }
            };

            if raw_str.trim().is_empty() {
                byte_offset = byte_offset.saturating_add(n as u64);
                line_num = line_num.saturating_add(1);
                continue;
            }

            let mut pos = 0usize;
            let parsed_opt = parse_canonical_object(raw, &mut pos, 0, true);
            let Some(info) = parsed_opt else {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                ));
            };
            if pos != raw.len() {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                ));
            }

            let (Some((ps, pe)), Some((es, ee)), Some((fs, fe))) = (
                info.prev_hash,
                info.entry_hash_val,
                info.entry_hash_span,
            ) else {
                return Ok((
                    STATUS_OK,
                    encode_resume_response(byte_offset, line_num, &prev_hash, &errors),
                ));
            };

            let recorded_prev = &raw[ps..pe];
            let recorded_hash = &raw[es..ee];

            if !constant_time_eq(recorded_prev, prev_hash.as_bytes()) {
                errors.push(format!("WAL prev_hash break at line {line_num}"));
            }

            payload_buf.clear();
            if info.field_count == 1 {
                payload_buf.extend_from_slice(b"{}");
            } else if fs == 1 {
                // First field followed by a comma at raw[fe]
                payload_buf.push(b'{');
                payload_buf.extend_from_slice(&raw[fe + 1..]);
            } else {
                // Preceded by a comma at raw[fs - 1]
                payload_buf.extend_from_slice(&raw[..fs - 1]);
                payload_buf.extend_from_slice(&raw[fe..]);
            }

            let expected_hash = sha256_hex(&payload_buf);
            if !constant_time_eq(recorded_hash, expected_hash.as_bytes()) {
                errors.push(format!("WAL entry_hash mismatch at line {line_num}"));
            }

            prev_hash = std::str::from_utf8(recorded_hash)
                .unwrap_or_default()
                .to_string();
            byte_offset = byte_offset.saturating_add(n as u64);
            line_num = line_num.saturating_add(1);
        }

        let mut out = Vec::with_capacity(8 + errors.len() * 48);
        out.push(MODE_COMPLETE);
        out.push(if errors.is_empty() { 1 } else { 0 });
        out.extend_from_slice(&(errors.len() as u32).to_le_bytes());
        for err in &errors {
            wire_push_str(&mut out, err);
        }
        Ok((STATUS_OK, out))
    }
}

/// Pure-stdlib batch file SHA-256 verifier and recursive regular-file collector (Opcode 17).
pub mod asset_scan {
    use std::fs::{self, File};
    use std::io::Read;
    use std::path::{Component, Path, PathBuf};

    use super::{
        constant_time_eq, wire_push_str, wire_read_str, wire_read_u32, wire_read_u8, Sha256State,
    };

    const STATUS_OK: u8 = 0;

    const SUBMODE_VERIFY_SHA256: u8 = 1;
    const SUBMODE_COLLECT_SUBDIRS: u8 = 2;

    const FILE_OK: u8 = 0;
    const FILE_MISSING: u8 = 1;
    const FILE_OUTSIDE_ROOTS: u8 = 2;
    const FILE_MISMATCH: u8 = 3;
    const FILE_IO_ERR: u8 = 4;

    fn lexical_normalize(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !out.pop() {
                        out.push(comp);
                    }
                }
                other => out.push(other),
            }
        }
        out
    }

    fn resolve_non_strict(path: &Path) -> PathBuf {
        let mut current = path.to_path_buf();
        for _ in 0..32 {
            if let Ok(canon) = fs::canonicalize(&current) {
                return canon;
            }
            if let Ok(meta) = fs::symlink_metadata(&current) {
                if meta.file_type().is_symlink() {
                    if let Ok(link_target) = fs::read_link(&current) {
                        current = if link_target.is_absolute() {
                            link_target
                        } else {
                            current
                                .parent()
                                .map(|p| p.join(&link_target))
                                .unwrap_or(link_target)
                        };
                        continue;
                    }
                }
            }
            break;
        }
        let abs = if current.is_absolute() {
            current
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&current))
                .unwrap_or(current)
        };
        let norm = lexical_normalize(&abs);
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = norm.as_path();
        loop {
            if let Ok(canon) = fs::canonicalize(cursor) {
                let mut rebuilt = canon;
                for part in tail.into_iter().rev() {
                    rebuilt.push(part);
                }
                return lexical_normalize(&rebuilt);
            }
            match (cursor.file_name(), cursor.parent()) {
                (Some(name), Some(parent)) if parent != cursor => {
                    tail.push(name.to_os_string());
                    cursor = parent;
                }
                _ => return norm,
            }
        }
    }

    fn sha256_file_stream(path: &Path) -> std::io::Result<(String, u64)> {
        let mut file = File::open(path)?;
        let mut hasher = Sha256State::new();
        let mut buf = [0u8; 65536];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        Ok((hasher.finalize_hex(), total))
    }

    fn walk_regular_files_rec(
        dir: &Path,
        rel_prefix: &str,
        out: &mut Vec<(String, String)>,
    ) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name_os = entry.file_name();
            let name_str = name_os.to_string_lossy();
            let full_path = entry.path();
            let rel_posix = if rel_prefix.is_empty() {
                name_str.into_owned()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            if ft.is_dir() {
                walk_regular_files_rec(&full_path, &rel_posix, out);
            } else if ft.is_file() {
                out.push((full_path.to_string_lossy().into_owned(), rel_posix));
            }
        }
    }

    /// Batch SHA-256 verification and recursive regular-file collection (Opcode 17).
    pub fn batch_hash_and_collect_rpc(payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        let submode = wire_read_u8(payload, &mut cursor)?;

        match submode {
            SUBMODE_VERIFY_SHA256 => {
                let roots_count = wire_read_u32(payload, &mut cursor)? as usize;
                let mut allowed_roots: Vec<PathBuf> = Vec::with_capacity(roots_count.min(256));
                for _ in 0..roots_count {
                    let r = wire_read_str(payload, &mut cursor)?;
                    allowed_roots.push(resolve_non_strict(Path::new(r)));
                }

                let entries_count = wire_read_u32(payload, &mut cursor)? as usize;
                let mut entries: Vec<(&str, &str, &str)> =
                    Vec::with_capacity(entries_count.min(4096));
                for _ in 0..entries_count {
                    let key = wire_read_str(payload, &mut cursor)?;
                    let path = wire_read_str(payload, &mut cursor)?;
                    let expected = wire_read_str(payload, &mut cursor)?;
                    entries.push((key, path, expected));
                }
                if cursor != payload.len() {
                    return Err("trailing bytes in asset_scan submode 1 frame");
                }

                let mut out = Vec::with_capacity(4 + entries.len() * 80);
                out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

                for (_key, path_str, expected_sha) in entries {
                    let target_path = Path::new(path_str);
                    if !allowed_roots.is_empty() {
                        let resolved = resolve_non_strict(target_path);
                        let within = allowed_roots.iter().any(|root| resolved.starts_with(root));
                        if !within {
                            out.push(FILE_OUTSIDE_ROOTS);
                            wire_push_str(&mut out, "");
                            out.extend_from_slice(&0u64.to_le_bytes());
                            continue;
                        }
                    }

                    let meta = match fs::metadata(target_path) {
                        Ok(m) => m,
                        Err(_) => {
                            out.push(FILE_MISSING);
                            wire_push_str(&mut out, "");
                            out.extend_from_slice(&0u64.to_le_bytes());
                            continue;
                        }
                    };
                    if !meta.is_file() {
                        out.push(FILE_MISSING);
                        wire_push_str(&mut out, "");
                        out.extend_from_slice(&0u64.to_le_bytes());
                        continue;
                    }

                    match sha256_file_stream(target_path) {
                        Ok((actual_sha, size_bytes)) => {
                            let expected_lower = expected_sha.to_ascii_lowercase();
                            let status = if constant_time_eq(
                                actual_sha.as_bytes(),
                                expected_lower.as_bytes(),
                            ) {
                                FILE_OK
                            } else {
                                FILE_MISMATCH
                            };
                            out.push(status);
                            wire_push_str(&mut out, &actual_sha);
                            out.extend_from_slice(&size_bytes.to_le_bytes());
                        }
                        Err(_) => {
                            out.push(FILE_IO_ERR);
                            wire_push_str(&mut out, "");
                            out.extend_from_slice(&0u64.to_le_bytes());
                        }
                    }
                }

                Ok((STATUS_OK, out))
            }
            SUBMODE_COLLECT_SUBDIRS => {
                let dirs_count = wire_read_u32(payload, &mut cursor)? as usize;
                let mut dirs: Vec<&str> = Vec::with_capacity(dirs_count.min(1024));
                for _ in 0..dirs_count {
                    dirs.push(wire_read_str(payload, &mut cursor)?);
                }
                if cursor != payload.len() {
                    return Err("trailing bytes in asset_scan submode 2 frame");
                }

                let mut out = Vec::with_capacity(4 + dirs.len() * 256);
                out.extend_from_slice(&(dirs.len() as u32).to_le_bytes());

                for base_str in dirs {
                    let base_path = Path::new(base_str);
                    let mut collected: Vec<(String, String)> = Vec::new();
                    if let Ok(meta) = fs::metadata(base_path) {
                        if meta.is_dir() {
                            let canon_base = fs::canonicalize(base_path)
                                .unwrap_or_else(|_| base_path.to_path_buf());
                            walk_regular_files_rec(&canon_base, "", &mut collected);
                            collected.sort_by(|a, b| a.1.cmp(&b.1));
                        }
                    }
                    out.extend_from_slice(&(collected.len() as u32).to_le_bytes());
                    for (abs_path, rel_posix) in &collected {
                        wire_push_str(&mut out, abs_path);
                        wire_push_str(&mut out, rel_posix);
                    }
                }

                Ok((STATUS_OK, out))
            }
            _ => Err("unknown submode in asset_scan frame"),
        }
    }
}
