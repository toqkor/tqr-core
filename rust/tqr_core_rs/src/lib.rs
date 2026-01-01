#![forbid(unsafe_code)]
//! Pure-safe Rust dual-kernel crate for TQR Core.
//!
//! Exposes all twelve algorithmic primitives directly for `rlib` callers alongside the
//! deterministic binary wire framing (`stdio_rpc` / `dispatch_stdio_frame`) used by
//! the `tqr-core-rs --serve-stdio` worker binary.

pub mod algorithms;

/// Wire ABI version for the Rust kernel.
pub const ABI_VERSION: u32 = 2;

/// Binary stdio RPC protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum request or response frame size (64 MiB).
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Domain-agnostic byte scanner returning sorted `(pattern_index, byte_offset, line_number)` hits.
pub fn scan_bytes(data: &[u8], patterns: &[&[u8]]) -> Vec<(usize, usize, usize)> {
    algorithms::scan_bytes(data, patterns)
}

/// Pure-safe FIPS 180-4 SHA-256 digest returned as 64 lowercase hexadecimal characters.
pub fn sha256_hex(data: &[u8]) -> String {
    algorithms::sha256_hex(data)
}

/// Compute a deterministic binary SHA-256 Merkle root matching `tqr.kernel.fallback_py`.
pub fn merkle_root(leaves: &[&str]) -> String {
    algorithms::merkle_root(leaves)
}

/// Deterministic lexicographical Kahn DAG topological sorter.
pub fn kahn_toposort(nodes: &[&str], edges: &[(&str, &str)]) -> Result<Vec<String>, String> {
    algorithms::kahn_toposort(nodes, edges)
}

/// Reciprocal Rank Fusion scorer sorted deterministically by `(-score, doc_id)`.
pub fn rrf_score(rankings: &[&[&str]], k: usize) -> Result<Vec<(String, f64)>, String> {
    algorithms::rrf_score(rankings, k)
}

/// Fast bounded byte/text search returning `(byte_offset, 1_based_line)` hits.
pub fn fast_search_bytes(
    data: &[u8],
    needle: &[u8],
    case_insensitive: bool,
    max_hits: usize,
) -> Vec<(usize, usize)> {
    algorithms::fast_search_bytes(data, needle, case_insensitive, max_hits)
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
    algorithms::palace_ppr(nodes, edges, seeds, damping, max_iter, tol)
}

/// High-speed Pulse telemetry ring rollup `(total, rps, p50_ms, p95_ms, p99_ms, errors)`.
pub fn pulse_rollup(
    latencies_ms: &[f64],
    error_flags: &[u8],
    window_secs: f64,
) -> Result<(usize, f64, f64, f64, f64, usize), String> {
    algorithms::pulse_rollup(latencies_ms, error_flags, window_secs)
}

/// Select a bounded subset of palace items `(id, score, cost)` within `max_items` and `max_cost`.
pub fn palace_subset(
    items: &[(&str, f64, usize)],
    max_items: usize,
    max_cost: usize,
) -> Vec<String> {
    algorithms::palace_subset(items, max_items, max_cost)
}

/// Deterministic FSRS v5 review scheduler `(next_stability, next_difficulty, retrievability, scheduled_days)`.
pub fn palace_fsrs(
    stability: f64,
    difficulty: f64,
    rating: u8,
    elapsed_days: f64,
    desired_retention: f64,
) -> Result<(f64, f64, f64, u64), String> {
    algorithms::palace_fsrs(stability, difficulty, rating, elapsed_days, desired_retention)
}

/// Pure-safe PII redactor replacing emails, secret tokens, and IPv4 addresses.
pub fn redact_pii(text: &str) -> String {
    algorithms::redact_pii(text)
}

/// Extract code symbols `(kind, name, 1_based_line)` from UTF-8/ASCII source bytes.
pub fn symbol_extract(data: &[u8]) -> Vec<(String, String, usize)> {
    algorithms::symbol_extract(data)
}

/// Pure-safe binary wire framing for `tqr-core-rs --serve-stdio`.
pub mod stdio_rpc {
    use std::str;

    use crate::{algorithms, ABI_VERSION, MAX_FRAME_BYTES, PROTOCOL_VERSION};

    /// Status code indicating a successful RPC response.
    pub const STATUS_OK: u8 = 0;
    /// Status code indicating a domain validation error (UTF-8 payload).
    pub const STATUS_DOMAIN_ERR: u8 = 1;
    /// Status code indicating a wire framing or decoding error (UTF-8 payload).
    pub const STATUS_FRAMING_ERR: u8 = 2;

    /// Encode a response frame `[status: u8][len: u32_le][payload]`.
    pub fn encode_response(status: u8, payload: &[u8]) -> Vec<u8> {
        if payload.len() > MAX_FRAME_BYTES {
            let msg = b"response payload exceeds 64 MiB frame cap";
            let mut err = Vec::with_capacity(5 + msg.len());
            err.push(STATUS_FRAMING_ERR);
            err.extend_from_slice(&(msg.len() as u32).to_le_bytes());
            err.extend_from_slice(msg);
            return err;
        }
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(status);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Encode an error response frame with UTF-8 message payload.
    pub fn encode_error(status: u8, message: &str) -> Vec<u8> {
        encode_response(status, message.as_bytes())
    }

    fn read_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, &'static str> {
        if *cursor >= buf.len() {
            return Err("truncated u8 in stdio frame");
        }
        let val = buf[*cursor];
        *cursor += 1;
        Ok(val)
    }

    fn read_u32_le(buf: &[u8], cursor: &mut usize) -> Result<u32, &'static str> {
        let end = cursor.checked_add(4).ok_or("integer overflow in u32 read")?;
        if end > buf.len() {
            return Err("truncated u32 in stdio frame");
        }
        let val = u32::from_le_bytes([
            buf[*cursor],
            buf[*cursor + 1],
            buf[*cursor + 2],
            buf[*cursor + 3],
        ]);
        *cursor = end;
        Ok(val)
    }

    fn read_u64_le(buf: &[u8], cursor: &mut usize) -> Result<u64, &'static str> {
        let end = cursor.checked_add(8).ok_or("integer overflow in u64 read")?;
        if end > buf.len() {
            return Err("truncated u64 in stdio frame");
        }
        let arr: [u8; 8] = buf[*cursor..end]
            .try_into()
            .map_err(|_| "invalid u64 bytes")?;
        *cursor = end;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_usize_from_u64(buf: &[u8], cursor: &mut usize) -> Result<usize, &'static str> {
        let raw = read_u64_le(buf, cursor)?;
        usize::try_from(raw).map_err(|_| "u64 value exceeds usize::MAX")
    }

    fn read_f64_le(buf: &[u8], cursor: &mut usize) -> Result<f64, &'static str> {
        let end = cursor.checked_add(8).ok_or("integer overflow in f64 read")?;
        if end > buf.len() {
            return Err("truncated f64 in stdio frame");
        }
        let arr: [u8; 8] = buf[*cursor..end]
            .try_into()
            .map_err(|_| "invalid f64 bytes")?;
        *cursor = end;
        Ok(f64::from_le_bytes(arr))
    }

    fn read_bytes_slice<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], &'static str> {
        let len = read_u32_le(buf, cursor)? as usize;
        let start = *cursor;
        let end = start
            .checked_add(len)
            .ok_or("integer overflow in slice length")?;
        if end > buf.len() {
            return Err("truncated byte slice in stdio frame");
        }
        *cursor = end;
        Ok(&buf[start..end])
    }

    fn read_str_slice<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a str, &'static str> {
        let raw = read_bytes_slice(buf, cursor)?;
        str::from_utf8(raw).map_err(|_| "invalid UTF-8 sequence in stdio frame")
    }

    fn read_byte_vec<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<Vec<&'a [u8]>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            items.push(read_bytes_slice(buf, cursor)?);
        }
        Ok(items)
    }

    fn read_str_vec<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<Vec<&'a str>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            items.push(read_str_slice(buf, cursor)?);
        }
        Ok(items)
    }

    fn read_str_pairs<'a>(
        buf: &'a [u8],
        cursor: &mut usize,
    ) -> Result<Vec<(&'a str, &'a str)>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let src = read_str_slice(buf, cursor)?;
            let dst = read_str_slice(buf, cursor)?;
            items.push((src, dst));
        }
        Ok(items)
    }

    fn read_rankings<'a>(
        buf: &'a [u8],
        cursor: &mut usize,
    ) -> Result<Vec<Vec<&'a str>>, &'static str> {
        let outer_count = read_u32_le(buf, cursor)? as usize;
        let mut rankings = Vec::with_capacity(outer_count.min(256));
        for _ in 0..outer_count {
            let inner_count = read_u32_le(buf, cursor)? as usize;
            let mut ranking = Vec::with_capacity(inner_count.min(1024));
            for _ in 0..inner_count {
                ranking.push(read_str_slice(buf, cursor)?);
            }
            rankings.push(ranking);
        }
        Ok(rankings)
    }

    fn read_weighted_edges<'a>(
        buf: &'a [u8],
        cursor: &mut usize,
    ) -> Result<Vec<(&'a str, &'a str, f64, bool)>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let src = read_str_slice(buf, cursor)?;
            let dst = read_str_slice(buf, cursor)?;
            let weight = read_f64_le(buf, cursor)?;
            let bidir = read_u8(buf, cursor)? != 0;
            items.push((src, dst, weight, bidir));
        }
        Ok(items)
    }

    fn read_f64_vec(buf: &[u8], cursor: &mut usize) -> Result<Vec<f64>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(read_f64_le(buf, cursor)?);
        }
        Ok(out)
    }

    fn read_subset_items<'a>(
        buf: &'a [u8],
        cursor: &mut usize,
    ) -> Result<Vec<(&'a str, f64, usize)>, &'static str> {
        let count = read_u32_le(buf, cursor)? as usize;
        let mut items = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let id = read_str_slice(buf, cursor)?;
            let score = read_f64_le(buf, cursor)?;
            let cost = read_usize_from_u64(buf, cursor)?;
            items.push((id, score, cost));
        }
        Ok(items)
    }

    fn ensure_eof(buf: &[u8], cursor: usize) -> Result<(), &'static str> {
        if cursor != buf.len() {
            return Err("trailing bytes in stdio frame");
        }
        Ok(())
    }

    fn encode_str_vec(items: &[String]) -> Result<Vec<u8>, &'static str> {
        let count_u32 =
            u32::try_from(items.len()).map_err(|_| "string vector count exceeds u32::MAX")?;
        let mut out = Vec::with_capacity(4 + items.len().saturating_mul(16));
        out.extend_from_slice(&count_u32.to_le_bytes());
        for item in items {
            let bytes = item.as_bytes();
            let blen =
                u32::try_from(bytes.len()).map_err(|_| "string item length exceeds u32::MAX")?;
            out.extend_from_slice(&blen.to_le_bytes());
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    fn encode_hits(hits: &[(usize, usize, usize)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + hits.len().saturating_mul(24));
        out.extend_from_slice(&(hits.len() as u64).to_le_bytes());
        for &(pat_idx, offset, line_no) in hits {
            out.extend_from_slice(&(pat_idx as u64).to_le_bytes());
            out.extend_from_slice(&(offset as u64).to_le_bytes());
            out.extend_from_slice(&(line_no as u64).to_le_bytes());
        }
        out
    }

    fn encode_rrf(items: &[(String, f64)]) -> Result<Vec<u8>, &'static str> {
        let count_u32 =
            u32::try_from(items.len()).map_err(|_| "rrf item count exceeds u32::MAX")?;
        let mut out = Vec::with_capacity(4 + items.len().saturating_mul(24));
        out.extend_from_slice(&count_u32.to_le_bytes());
        for (doc_id, score) in items {
            let bytes = doc_id.as_bytes();
            let blen =
                u32::try_from(bytes.len()).map_err(|_| "rrf doc_id length exceeds u32::MAX")?;
            out.extend_from_slice(&blen.to_le_bytes());
            out.extend_from_slice(bytes);
            out.extend_from_slice(&score.to_le_bytes());
        }
        Ok(out)
    }

    fn encode_search_hits(hits: &[(usize, usize)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + hits.len() * 16);
        out.extend_from_slice(&(hits.len() as u64).to_le_bytes());
        for &(offset, line_no) in hits {
            out.extend_from_slice(&(offset as u64).to_le_bytes());
            out.extend_from_slice(&(line_no as u64).to_le_bytes());
        }
        out
    }

    fn encode_pulse_rollup(stats: (usize, f64, f64, f64, f64, usize)) -> Vec<u8> {
        let (total, rps, p50, p95, p99, errors) = stats;
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&(total as u64).to_le_bytes());
        out.extend_from_slice(&rps.to_le_bytes());
        out.extend_from_slice(&p50.to_le_bytes());
        out.extend_from_slice(&p95.to_le_bytes());
        out.extend_from_slice(&p99.to_le_bytes());
        out.extend_from_slice(&(errors as u64).to_le_bytes());
        out
    }

    fn encode_fsrs_result(res: (f64, f64, f64, u64)) -> Vec<u8> {
        let (next_s, next_d, ret, days) = res;
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&next_s.to_le_bytes());
        out.extend_from_slice(&next_d.to_le_bytes());
        out.extend_from_slice(&ret.to_le_bytes());
        out.extend_from_slice(&days.to_le_bytes());
        out
    }

    fn encode_symbols(symbols: &[(String, String, usize)]) -> Result<Vec<u8>, &'static str> {
        let count_u32 =
            u32::try_from(symbols.len()).map_err(|_| "symbol count exceeds u32::MAX")?;
        let mut out = Vec::with_capacity(4 + symbols.len().saturating_mul(32));
        out.extend_from_slice(&count_u32.to_le_bytes());
        for (kind, name, line_no) in symbols {
            let kb = kind.as_bytes();
            let nb = name.as_bytes();
            let klen =
                u32::try_from(kb.len()).map_err(|_| "symbol kind length exceeds u32::MAX")?;
            let nlen =
                u32::try_from(nb.len()).map_err(|_| "symbol name length exceeds u32::MAX")?;
            out.extend_from_slice(&klen.to_le_bytes());
            out.extend_from_slice(kb);
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(&(*line_no as u64).to_le_bytes());
        }
        Ok(out)
    }

    fn dispatch_inner(opcode: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
        let mut cursor = 0usize;
        match opcode {
            0 => {
                ensure_eof(payload, cursor)?;
                let mut out = Vec::with_capacity(8);
                out.extend_from_slice(&ABI_VERSION.to_le_bytes());
                out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
                Ok((STATUS_OK, out))
            }
            1 => {
                let data = read_bytes_slice(payload, &mut cursor)?;
                let patterns = read_byte_vec(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                Ok((STATUS_OK, encode_hits(&algorithms::scan_bytes(data, &patterns))))
            }
            2 => Ok((STATUS_OK, algorithms::sha256_hex(payload).into_bytes())),
            3 => {
                let leaves = read_str_vec(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                Ok((STATUS_OK, algorithms::merkle_root(&leaves).into_bytes()))
            }
            4 => {
                let nodes = read_str_vec(payload, &mut cursor)?;
                let edges = read_str_pairs(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                match algorithms::kahn_toposort(&nodes, &edges) {
                    Ok(order) => Ok((STATUS_OK, encode_str_vec(&order)?)),
                    Err(msg) => Ok((STATUS_DOMAIN_ERR, msg.into_bytes())),
                }
            }
            5 => {
                let k = read_usize_from_u64(payload, &mut cursor)?;
                let rankings = read_rankings(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                let slices: Vec<&[&str]> = rankings.iter().map(Vec::as_slice).collect();
                match algorithms::rrf_score(&slices, k) {
                    Ok(items) => Ok((STATUS_OK, encode_rrf(&items)?)),
                    Err(msg) => Ok((STATUS_DOMAIN_ERR, msg.into_bytes())),
                }
            }
            6 => {
                let case_insensitive = read_u8(payload, &mut cursor)? != 0;
                let max_hits = read_usize_from_u64(payload, &mut cursor)?;
                let data = read_bytes_slice(payload, &mut cursor)?;
                let needle = read_bytes_slice(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                let hits = algorithms::fast_search_bytes(data, needle, case_insensitive, max_hits);
                Ok((STATUS_OK, encode_search_hits(&hits)))
            }
            7 => {
                let damping = read_f64_le(payload, &mut cursor)?;
                let max_iter = read_usize_from_u64(payload, &mut cursor)?;
                let tol = read_f64_le(payload, &mut cursor)?;
                let nodes = read_str_vec(payload, &mut cursor)?;
                let edges = read_weighted_edges(payload, &mut cursor)?;
                let seeds = read_str_vec(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                match algorithms::palace_ppr(&nodes, &edges, &seeds, damping, max_iter, tol) {
                    Ok(items) => Ok((STATUS_OK, encode_rrf(&items)?)),
                    Err(msg) => Ok((STATUS_DOMAIN_ERR, msg.into_bytes())),
                }
            }
            8 => {
                let window_secs = read_f64_le(payload, &mut cursor)?;
                let latencies = read_f64_vec(payload, &mut cursor)?;
                let error_flags = read_bytes_slice(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                match algorithms::pulse_rollup(&latencies, error_flags, window_secs) {
                    Ok(stats) => Ok((STATUS_OK, encode_pulse_rollup(stats))),
                    Err(msg) => Ok((STATUS_DOMAIN_ERR, msg.into_bytes())),
                }
            }
            9 => {
                let max_items = read_usize_from_u64(payload, &mut cursor)?;
                let raw_max_cost = read_u64_le(payload, &mut cursor)?;
                let items = read_subset_items(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                let max_cost = usize::try_from(raw_max_cost).unwrap_or(usize::MAX);
                let selected = algorithms::palace_subset(&items, max_items, max_cost);
                Ok((STATUS_OK, encode_str_vec(&selected)?))
            }
            10 => {
                let stability = read_f64_le(payload, &mut cursor)?;
                let difficulty = read_f64_le(payload, &mut cursor)?;
                let rating = read_u8(payload, &mut cursor)?;
                let elapsed_days = read_f64_le(payload, &mut cursor)?;
                let desired_retention = read_f64_le(payload, &mut cursor)?;
                ensure_eof(payload, cursor)?;
                match algorithms::palace_fsrs(
                    stability,
                    difficulty,
                    rating,
                    elapsed_days,
                    desired_retention,
                ) {
                    Ok(res) => Ok((STATUS_OK, encode_fsrs_result(res))),
                    Err(msg) => Ok((STATUS_DOMAIN_ERR, msg.into_bytes())),
                }
            }
            11 => {
                let text = str::from_utf8(payload)
                    .map_err(|_| "invalid UTF-8 input to redact_pii")?;
                Ok((STATUS_OK, algorithms::redact_pii(text).into_bytes()))
            }
            12 => {
                let syms = algorithms::symbol_extract(payload);
                Ok((STATUS_OK, encode_symbols(&syms)?))
            }
            _ => Err("unknown stdio opcode"),
        }
    }

    /// Dispatch a single `[opcode: u8][payload...]` request frame, returning `[status: u8][len: u32_le][payload]`.
    pub fn dispatch_stdio_frame(frame: &[u8]) -> Vec<u8> {
        if frame.is_empty() {
            return encode_error(STATUS_FRAMING_ERR, "empty stdio request frame");
        }
        if frame.len() > MAX_FRAME_BYTES {
            return encode_error(STATUS_FRAMING_ERR, "stdio request frame exceeds 64 MiB cap");
        }
        let opcode = frame[0];
        let payload = &frame[1..];
        match dispatch_inner(opcode, payload) {
            Ok((status, out)) => encode_response(status, &out),
            Err(msg) => encode_error(STATUS_FRAMING_ERR, msg),
        }
    }
}

/// Dispatch a single binary stdio RPC request frame into `[status: u8][len: u32_le][payload]`.
pub fn dispatch_stdio_frame(frame: &[u8]) -> Vec<u8> {
    stdio_rpc::dispatch_stdio_frame(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn merkle_root_handles_empty_single_even_and_odd() {
        assert_eq!(merkle_root(&[]), sha256_hex(b""));
        assert_eq!(merkle_root(&["alpha"]), sha256_hex(b"alpha"));

        let h_a = sha256_hex(b"alpha");
        let h_b = sha256_hex(b"beta");
        let expected_two = sha256_hex(format!("{h_a}{h_b}").as_bytes());
        assert_eq!(merkle_root(&["alpha", "beta"]), expected_two);

        let h_c = sha256_hex(b"gamma");
        let left = sha256_hex(format!("{h_a}{h_b}").as_bytes());
        let right = sha256_hex(format!("{h_c}{h_c}").as_bytes());
        let expected_three = sha256_hex(format!("{left}{right}").as_bytes());
        assert_eq!(merkle_root(&["alpha", "beta", "gamma"]), expected_three);
    }

    #[test]
    fn byte_scanner_tracks_offsets_overlapping_and_lines() {
        let data = b"line1 alpha\nline2 beta alpha\nline3";
        let hits = scan_bytes(data, &[b"alpha", b"beta", b""]);
        assert_eq!(hits, vec![(0, 6, 1), (1, 18, 2), (0, 23, 2)]);

        let overlap = scan_bytes(b"aaa\naa", &[b"aa"]);
        assert_eq!(overlap, vec![(0, 0, 1), (0, 1, 1), (0, 4, 2)]);

        // Newline character itself belongs to the line it terminates.
        let nl_hits = scan_bytes(b"a\nb\n", &[b"\n"]);
        assert_eq!(nl_hits, vec![(0, 1, 1), (0, 3, 2)]);
    }

    #[test]
    fn kahn_toposort_sorts_deterministically_and_rejects_cycles() {
        let sorted = kahn_toposort(
            &["deploy", "build", "lint", "test"],
            &[("lint", "build"), ("build", "test"), ("test", "deploy")],
        )
        .expect("acyclic DAG must succeed");
        assert_eq!(sorted, vec!["lint", "build", "test", "deploy"]);

        let cycle = kahn_toposort(&["a", "b"], &[("a", "b"), ("b", "a")]);
        assert!(cycle.is_err());

        let unknown = kahn_toposort(&["a"], &[("a", "missing")]);
        assert!(unknown.is_err());
    }

    #[test]
    fn rrf_scorer_fuses_and_deduplicates_rankings() {
        let r1: &[&str] = &["doc_a", "doc_b", "doc_a"];
        let r2: &[&str] = &["doc_b", "doc_c"];
        let fused = rrf_score(&[r1, r2], 60).expect("valid k");
        assert_eq!(fused[0].0, "doc_b");
        assert!((fused[0].1 - (1.0 / 62.0 + 1.0 / 61.0)).abs() < 1e-12);
        assert_eq!(fused[1].0, "doc_a");
        assert_eq!(fused[2].0, "doc_c");
        assert!(rrf_score(&[r1], 0).is_err());
    }

    #[test]
    fn stdio_wire_handshake_roundtrip_and_error_handling() {
        let resp = dispatch_stdio_frame(&[0]);
        assert_eq!(resp[0], stdio_rpc::STATUS_OK);
        let len = u32::from_le_bytes(resp[1..5].try_into().unwrap()) as usize;
        assert_eq!(len, 8);
        assert_eq!(
            u32::from_le_bytes(resp[5..9].try_into().unwrap()),
            ABI_VERSION
        );
        assert_eq!(
            u32::from_le_bytes(resp[9..13].try_into().unwrap()),
            PROTOCOL_VERSION
        );

        let mut sha_req = vec![2u8];
        sha_req.extend_from_slice(b"abc");
        let sha_resp = dispatch_stdio_frame(&sha_req);
        assert_eq!(sha_resp[0], stdio_rpc::STATUS_OK);
        assert_eq!(
            std::str::from_utf8(&sha_resp[5..]).unwrap(),
            sha256_hex(b"abc")
        );

        // Empty frame and unknown opcode return framing error (status 2).
        let empty_resp = dispatch_stdio_frame(&[]);
        assert_eq!(empty_resp[0], stdio_rpc::STATUS_FRAMING_ERR);
        let bad_op = dispatch_stdio_frame(&[250]);
        assert_eq!(bad_op[0], stdio_rpc::STATUS_FRAMING_ERR);
    }

    #[test]
    fn fast_search_palace_ppr_and_pulse_rollup_work_deterministically() {
        let hits = fast_search_bytes(b"Alpha\nbeta ALPHA\nalpha", b"alpha", true, 10);
        assert_eq!(hits, vec![(0, 1), (11, 2), (17, 3)]);
        let capped = fast_search_bytes(b"Alpha\nbeta ALPHA\nalpha", b"alpha", true, 2);
        assert_eq!(capped.len(), 2);

        let ranked = palace_ppr(
            &["core", "quality", "science"],
            &[("core", "quality", 1.0, true), ("core", "science", 0.5, true)],
            &["core"],
            0.85,
            50,
            1e-6,
        )
        .expect("ppr should succeed");
        assert_eq!(ranked[0].0, "core");
        assert!(ranked[1].1 > ranked[2].1);
        let total: f64 = ranked.iter().map(|(_, s)| *s).sum();
        assert!((total - 1.0).abs() < 1e-6);

        let (count, rps, p50, p95, p99, errs) =
            pulse_rollup(&[10.0, 20.0, 30.0, 40.0, 100.0], &[0, 1, 0, 0, 1], 10.0)
                .expect("rollup should succeed");
        assert_eq!(count, 5);
        assert!((rps - 0.5).abs() < 1e-9);
        assert!((p50 - 30.0).abs() < 1e-9);
        assert!((p95 - 100.0).abs() < 1e-9);
        assert!((p99 - 100.0).abs() < 1e-9);
        assert_eq!(errs, 2);
    }

    #[test]
    fn palace_subset_fsrs_redact_and_symbol_extract_work() {
        let sub = palace_subset(
            &[("b", 0.5, 40), ("a", 0.9, 60), ("c", 0.8, 50)],
            3,
            100,
        );
        assert_eq!(sub, vec!["a", "b"]);
        assert!(palace_subset(&[("a", 0.9, 10), ("z", 0.5, 0)], 3, 0).is_empty());

        let (ns, nd, ret, days) =
            palace_fsrs(5.0, 5.0, 3, 5.0, 0.9).expect("fsrs should succeed");
        assert!(ns > 5.0);
        assert!((1.0..=10.0).contains(&nd));
        assert!(ret > 0.0 && ret <= 1.0);
        assert!(days >= 1);

        let redacted =
            redact_pii("Contact alice@example.com from 10.20.30.40 with sk-abcdefghijklmnop");
        assert_eq!(
            redacted,
            "Contact [REDACTED_EMAIL] from [REDACTED_IP] with [REDACTED_SECRET]"
        );
        assert_eq!(
            redact_pii("\u{0431}\u{043b}\u{043e}\u{043a}10.20.30.40"),
            "\u{0431}\u{043b}\u{043e}\u{043a}[REDACTED_IP]"
        );

        let syms =
            symbol_extract(b"pub fn hello() {}\nclass Demo:\n    def run(self):\n        pass\n");
        assert_eq!(
            syms,
            vec![
                ("fn".to_string(), "hello".to_string(), 1),
                ("class".to_string(), "Demo".to_string(), 2),
                ("def".to_string(), "run".to_string(), 3),
            ]
        );
    }
}
