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

/// Pure-safe FIPS 180-4 SHA-256 digest returned as 64 lowercase hexadecimal characters.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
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

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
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
