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
            13 => crate::algorithms::tx_batch::apply_tx_batch_rpc(payload),
            14 => crate::algorithms::audit_scan::publish_audit_scan_rpc(payload),
            15 => crate::algorithms::gate0_batch::gate0_scan_batch_rpc(payload),
            16 => crate::algorithms::wal_verify::verify_wal_chain_rpc(payload),
            17 => crate::algorithms::asset_scan::batch_hash_and_collect_rpc(payload),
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

    #[test]
    fn tx_batch_escape_wal_tail_noop_skip_and_rollback_work() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        assert_eq!(
            algorithms::tx_batch::escape_json_ascii("a\"b\\c\n\t\u{041f}\u{1F600}"),
            "\"a\\\"b\\\\c\\n\\t\\u041f\\ud83d\\ude00\""
        );

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("tqr_tx_batch_test_{nonce}"));
        fs::create_dir_all(&tmp).unwrap();
        let wal = tmp.join("wal.jsonl");
        let f1 = tmp.join("sub").join("a.txt");

        let push_s = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        let build_req = |tx_id: &str, content: &[u8], bad_copy: bool| -> Vec<u8> {
            let mut req = vec![13u8];
            push_s(&mut req, wal.to_str().unwrap());
            push_s(&mut req, tx_id);
            push_s(&mut req, "2026-12-28T09:00:00Z");
            push_s(&mut req, tmp.to_str().unwrap());
            push_s(&mut req, "{\"operation\":\"adapt\",\"planned_actions\":1}");
            let count: u32 = if bad_copy { 2 } else { 1 };
            req.extend_from_slice(&count.to_le_bytes());
            // Action 1: WRITE_FILE
            req.push(2u8);
            push_s(&mut req, f1.to_str().unwrap());
            req.extend_from_slice(&0o644u32.to_le_bytes());
            req.push(0u8);
            push_s(&mut req, "tqr");
            req.extend_from_slice(&(content.len() as u32).to_le_bytes());
            req.extend_from_slice(content);
            if bad_copy {
                // Action 2: COPY_FILE from missing source -> triggers atomic rollback
                req.push(5u8);
                push_s(&mut req, tmp.join("never.txt").to_str().unwrap());
                push_s(&mut req, tmp.join("missing_src.txt").to_str().unwrap());
                req.extend_from_slice(&0o644u32.to_le_bytes());
                req.push(0u8);
            }
            req
        };

        // 1. First write creates file and WAL entries (seq=2: TX_BEGIN + WRITE_FILE).
        let r1 = dispatch_stdio_frame(&build_req("tx-1", b"hello-v1", false));
        assert_eq!(r1[0], stdio_rpc::STATUS_OK);
        assert_eq!(fs::read(&f1).unwrap(), b"hello-v1");
        let (seq1, _h1, _sz1, ex1) = algorithms::tx_batch::read_wal_tail_fast(&wal).unwrap();
        assert!(ex1);
        assert_eq!(seq1, 2);

        // 2. Second identical write skips disk write (written_count=0, skipped_count=1).
        let r2 = dispatch_stdio_frame(&build_req("tx-2", b"hello-v1", false));
        assert_eq!(r2[0], stdio_rpc::STATUS_OK);
        let p2 = &r2[5..];
        let mut c = 0usize;
        let seq2 = u64::from_le_bytes(p2[c..c + 8].try_into().unwrap());
        c += 8;
        let hlen = u32::from_le_bytes(p2[c..c + 4].try_into().unwrap()) as usize;
        c += 4 + hlen + 8 + 1;
        let written2 = u32::from_le_bytes(p2[c..c + 4].try_into().unwrap());
        let skipped2 = u32::from_le_bytes(p2[c + 4..c + 8].try_into().unwrap());
        assert_eq!(seq2, 4);
        assert_eq!(written2, 0);
        assert_eq!(skipped2, 1);

        // 3. Failing mid-batch restores f1 to "hello-v1" and leaves WAL at seq=4.
        let r3 = dispatch_stdio_frame(&build_req("tx-3", b"corrupted-v2", true));
        assert_eq!(r3[0], stdio_rpc::STATUS_DOMAIN_ERR);
        assert_eq!(fs::read(&f1).unwrap(), b"hello-v1");
        let (seq3, _, _, _) = algorithms::tx_batch::read_wal_tail_fast(&wal).unwrap();
        assert_eq!(seq3, 4);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn opcode_14_publish_audit_scan_covers_all_layers_and_edge_cases() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("tqr_op14_test_{nonce}"));
        fs::create_dir_all(tmp.join("docs")).unwrap();

        let gh_tok = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1");
        let bot_addr = format!("{}{}", "ci.agent@", "demo_bot");
        let high_ent = "aB3dE6gH9jK2mN5pQ8rS";
        let unquoted_ent = "zY9xW8vU7tS6rQ5pO4nM";
        let priv_tok_val = "secretprojectomega";
        let priv_tok_digest = sha256_hex(priv_tok_val.as_bytes());
        let priv_path_val = "/opt/vault/hidden";
        let priv_path_digest = sha256_hex(priv_path_val.as_bytes());
        let xdg_leak = format!("~/{}.config/mytool/bin/run", "");
        let conda_leak = format!("/{}/tester/mini{}conda3/bin", "home", "");

        let py_src = format!(
            "import tqr_pack_demo\n\
             k = \"{gh_tok}\"\n\
             b = \"{bot_addr}\"\n\
             api_key = \"{high_ent}\"\n\
             export token={unquoted_ent}\n\
             c = \"\u{041f}\u{0440}\u{0438}\u{0432}\"\n\
             s = \"secret\" + \"project\" + \"omega\"\n\
             p = \"/opt/vault/hidden/file.txt\"\n\
             x = \"{xdg_leak}\"\n\
             y = \"{conda_leak}\"\n"
        );
        fs::write(tmp.join("leak.py"), py_src).unwrap();

        let md_src = format!(
            "```html\n<{0}>alert(1)</{0}>\n**Diataxis {1}:** fenced ok\n```\n\
             **Diataxis {1}:** outside fence\n",
            "script", "register"
        );
        fs::write(tmp.join("docs/guide.md"), md_src).unwrap();
        // Non-UTF-8 file must be skipped silently without incrementing scanned_count.
        fs::write(tmp.join("broken.txt"), [0xffu8, 0xfe, 0x00]).unwrap();

        let push_s = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        let mut req = vec![14u8];
        push_s(&mut req, tmp.to_str().unwrap());
        req.extend_from_slice(&3u32.to_le_bytes());
        push_s(&mut req, "leak.py");
        push_s(&mut req, "docs/guide.md");
        push_s(&mut req, "broken.txt");
        req.extend_from_slice(&1u32.to_le_bytes());
        push_s(&mut req, &priv_tok_digest);
        push_s(&mut req, "tok_lbl");
        req.extend_from_slice(&1u32.to_le_bytes());
        push_s(&mut req, &priv_path_digest);
        push_s(&mut req, "path_lbl");
        req.push(1u8); // check_markdown = true

        let resp = dispatch_stdio_frame(&req);
        assert_eq!(resp[0], stdio_rpc::STATUS_OK);
        let p = &resp[5..];
        let mut c = 0usize;
        let read_u32 = |buf: &[u8], cur: &mut usize| -> u32 {
            let v = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
            *cur += 4;
            v
        };
        let read_s = |buf: &[u8], cur: &mut usize| -> String {
            let n = read_u32(buf, cur) as usize;
            let s = std::str::from_utf8(&buf[*cur..*cur + n]).unwrap().to_string();
            *cur += n;
            s
        };

        let scanned = read_u32(p, &mut c);
        assert_eq!(scanned, 2);

        let sec_count = read_u32(p, &mut c);
        let mut sec_rules = Vec::new();
        for _ in 0..sec_count {
            let rid = read_s(p, &mut c);
            let _path = read_s(p, &mut c);
            let has_line = p[c];
            c += 1;
            let _line = read_u32(p, &mut c);
            let _msg = read_s(p, &mut c);
            assert_eq!(has_line, 1);
            sec_rules.push(rid);
        }
        assert!(sec_rules.contains(&"SEC-001".to_string()));
        assert!(sec_rules.contains(&"SEC-007".to_string()));
        assert_eq!(
            sec_rules.iter().filter(|r| r.as_str() == "SEC-ENTROPY").count(),
            2
        );

        let priv_count = read_u32(p, &mut c);
        let mut priv_rules = Vec::new();
        for _ in 0..priv_count {
            let _layer = read_s(p, &mut c);
            let rid = read_s(p, &mut c);
            let _path = read_s(p, &mut c);
            let _has_line = p[c];
            c += 1;
            let _line = read_u32(p, &mut c);
            let _msg = read_s(p, &mut c);
            priv_rules.push(rid);
        }
        assert!(priv_rules.contains(&"LANG-001".to_string()));
        assert!(priv_rules.contains(&"PRIV-TOKEN".to_string()));
        assert!(priv_rules.contains(&"PRIV-PATH".to_string()));
        assert!(priv_rules.contains(&"PATH-XDG-001".to_string()));
        assert!(priv_rules.contains(&"PATH-CONDA-001".to_string()));

        let docs_count = read_u32(p, &mut c);
        let mut docs_rules = Vec::new();
        for _ in 0..docs_count {
            let rid = read_s(p, &mut c);
            let _path = read_s(p, &mut c);
            let _line = read_u32(p, &mut c);
            let _msg = read_s(p, &mut c);
            docs_rules.push(rid);
        }
        assert_eq!(docs_rules, vec!["DOC-001".to_string(), "DOC-006".to_string()]);

        let suspect_count = read_u32(p, &mut c);
        assert_eq!(suspect_count, 1);
        assert_eq!(read_s(p, &mut c), "leak.py");
        assert_eq!(c, p.len());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn opcode_15_gate0_batch_detects_bidi_secrets_loopback_shell_and_dom() {
        let sample = format!(
            "ok\u{202e}line\n\
             {}12345678901234567890\n\
             http://{}.{}.{}.{}:8000\n\
             run(cmd, {}={})\n\
             el.{} = x\n",
            "ghp_",
            "127",
            "0",
            "0",
            "1",
            "shell",
            "True",
            "innerHTML"
        );
        let push_s = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };

        let mut req = vec![15u8];
        req.extend_from_slice(&3u32.to_le_bytes());
        // Item 0: inline, allow_loopback=0
        req.push(0u8);
        req.push(0u8);
        push_s(&mut req, &sample);
        // Item 1: inline, allow_loopback=1
        req.push(0u8);
        req.push(1u8);
        push_s(&mut req, &sample);
        // Item 2: missing file path
        req.push(1u8);
        req.push(0u8);
        push_s(&mut req, "/tmp/nonexistent_gate0_file_99999999.txt");

        let resp = dispatch_stdio_frame(&req);
        assert_eq!(resp[0], stdio_rpc::STATUS_OK);
        let p = &resp[5..];
        let mut c = 0usize;
        let read_u32 = |buf: &[u8], cur: &mut usize| -> u32 {
            let v = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
            *cur += 4;
            v
        };
        let read_s = |buf: &[u8], cur: &mut usize| -> String {
            let n = read_u32(buf, cur) as usize;
            let s = std::str::from_utf8(&buf[*cur..*cur + n]).unwrap().to_string();
            *cur += n;
            s
        };

        assert_eq!(read_u32(p, &mut c), 3);

        // Item 0: all 5 violations
        assert_eq!(p[c], 1);
        c += 1;
        let v0_count = read_u32(p, &mut c);
        assert_eq!(v0_count, 5);
        let mut v0_ids = Vec::new();
        for _ in 0..v0_count {
            let rid = read_s(p, &mut c);
            let _msg = read_s(p, &mut c);
            let _line = read_u32(p, &mut c);
            let _sev = read_s(p, &mut c);
            v0_ids.push(rid);
        }
        assert_eq!(
            v0_ids,
            vec![
                "CWE_1333_TROJAN_BIDI",
                "RULE_07_SECRET_LEAK",
                "RULE_13_NO_LOCALHOST",
                "CWE_78_SHELL_INJECTION",
                "CWE_79_DOM_XSS",
            ]
        );

        // Item 1: allow_loopback=1 suppresses RULE_13_NO_LOCALHOST
        assert_eq!(p[c], 1);
        c += 1;
        let v1_count = read_u32(p, &mut c);
        assert_eq!(v1_count, 4);
        for _ in 0..v1_count {
            let rid = read_s(p, &mut c);
            assert_ne!(rid, "RULE_13_NO_LOCALHOST");
            let _msg = read_s(p, &mut c);
            let _line = read_u32(p, &mut c);
            let _sev = read_s(p, &mut c);
        }

        // Item 2: missing file -> read_ok=0, count=0
        assert_eq!(p[c], 0);
        c += 1;
        assert_eq!(read_u32(p, &mut c), 0);
        assert_eq!(c, p.len());
    }

    #[test]
    fn opcode_16_wal_verify_valid_tampered_and_resume_fallback() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("tqr_op16_test_{nonce}"));
        fs::create_dir_all(&tmp).unwrap();
        let genesis = "0".repeat(64);

        let make_line = |seq: u64, prev: &str, target: &str| -> (String, String) {
            let payload = format!(
                "{{\"action\":\"WRITE_FILE\",\"details\":{{\"size\":1}},\"prev_hash\":\"{prev}\",\"seq\":{seq},\"target\":\"{target}\",\"timestamp\":\"2026-12-28T10:00:00Z\",\"tx_id\":\"tx-1\"}}"
            );
            let h = sha256_hex(payload.as_bytes());
            let full = format!(
                "{{\"action\":\"WRITE_FILE\",\"details\":{{\"size\":1}},\"entry_hash\":\"{h}\",\"prev_hash\":\"{prev}\",\"seq\":{seq},\"target\":\"{target}\",\"timestamp\":\"2026-12-28T10:00:00Z\",\"tx_id\":\"tx-1\"}}\n"
            );
            (full, h)
        };

        let (l1, h1) = make_line(1, &genesis, "/a");
        let (l2, _h2) = make_line(2, &h1, "/b");
        let valid_wal = tmp.join("valid.jsonl");
        fs::write(&valid_wal, format!("{l1}{l2}")).unwrap();

        let call_op16 = |path: &std::path::Path| -> Vec<u8> {
            let mut req = vec![16u8];
            let ps = path.to_str().unwrap();
            req.extend_from_slice(&(ps.len() as u32).to_le_bytes());
            req.extend_from_slice(ps.as_bytes());
            req.extend_from_slice(&(genesis.len() as u32).to_le_bytes());
            req.extend_from_slice(genesis.as_bytes());
            let resp = dispatch_stdio_frame(&req);
            assert_eq!(resp[0], stdio_rpc::STATUS_OK);
            resp[5..].to_vec()
        };

        // 1. Valid canonical chain -> mode=0, valid=1, errors=0
        let r_ok = call_op16(&valid_wal);
        assert_eq!(r_ok[0], 0);
        assert_eq!(r_ok[1], 1);
        assert_eq!(u32::from_le_bytes(r_ok[2..6].try_into().unwrap()), 0);

        // 2. Tampered entry_hash -> mode=0, valid=0, exact mismatch error
        let tampered_wal = tmp.join("tampered.jsonl");
        let bad_l2 = l2.replace("/b", "/evil");
        fs::write(&tampered_wal, format!("{l1}{bad_l2}")).unwrap();
        let r_bad = call_op16(&tampered_wal);
        assert_eq!(r_bad[0], 0);
        assert_eq!(r_bad[1], 0);
        assert_eq!(u32::from_le_bytes(r_bad[2..6].try_into().unwrap()), 1);
        let elen = u32::from_le_bytes(r_bad[6..10].try_into().unwrap()) as usize;
        assert_eq!(
            std::str::from_utf8(&r_bad[10..10 + elen]).unwrap(),
            "WAL entry_hash mismatch at line 2"
        );

        // 3. Non-canonical line 2 -> mode=1 resume at exact offset of line 2 with prev_hash=h1
        let fallback_wal = tmp.join("fallback.jsonl");
        let pretty_l2 = "{ \"seq\": 2, \"action\": \"X\" }\n";
        fs::write(&fallback_wal, format!("{l1}{pretty_l2}")).unwrap();
        let r_fb = call_op16(&fallback_wal);
        assert_eq!(r_fb[0], 1);
        let resume_off = u64::from_le_bytes(r_fb[1..9].try_into().unwrap());
        let resume_line = u64::from_le_bytes(r_fb[9..17].try_into().unwrap());
        let ph_len = u32::from_le_bytes(r_fb[17..21].try_into().unwrap()) as usize;
        let resume_ph = std::str::from_utf8(&r_fb[21..21 + ph_len]).unwrap();
        assert_eq!(resume_off, l1.len() as u64);
        assert_eq!(resume_line, 2);
        assert_eq!(resume_ph, h1);

        // 4. Empty and missing WAL files return mode=1 resume at offset 0, line 1
        let empty_wal = tmp.join("empty.jsonl");
        fs::write(&empty_wal, b"").unwrap();
        let r_empty = call_op16(&empty_wal);
        assert_eq!(r_empty[0], 1);
        assert_eq!(u64::from_le_bytes(r_empty[1..9].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(r_empty[9..17].try_into().unwrap()), 1);

        let r_missing = call_op16(&tmp.join("does_not_exist.jsonl"));
        assert_eq!(r_missing[0], 1);
        assert_eq!(u64::from_le_bytes(r_missing[1..9].try_into().unwrap()), 0);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn opcode_17_asset_scan_verifies_hashes_and_collects_subdirs() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("tqr_op17_test_{nonce}"));
        let root_a = tmp.join("allowed");
        let outside = tmp.join("outside");
        fs::create_dir_all(root_a.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let f_ok = root_a.join("a.txt");
        let f_bad = root_a.join("sub").join("b.txt");
        let f_out = outside.join("esc.txt");
        fs::write(&f_ok, b"alpha").unwrap();
        fs::write(&f_bad, b"beta").unwrap();
        fs::write(&f_out, b"gamma").unwrap();

        let h_ok = sha256_hex(b"alpha");
        let h_wrong = "0".repeat(64);
        let push_s = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };

        // Submode 1: verify_files_sha256
        let mut req1 = vec![17u8, 1u8];
        req1.extend_from_slice(&1u32.to_le_bytes());
        push_s(&mut req1, root_a.to_str().unwrap());
        req1.extend_from_slice(&4u32.to_le_bytes());
        // 0: match
        push_s(&mut req1, "k1");
        push_s(&mut req1, f_ok.to_str().unwrap());
        push_s(&mut req1, &h_ok);
        // 1: mismatch
        push_s(&mut req1, "k2");
        push_s(&mut req1, f_bad.to_str().unwrap());
        push_s(&mut req1, &h_wrong);
        // 2: missing inside root
        push_s(&mut req1, "k3");
        push_s(&mut req1, root_a.join("missing.txt").to_str().unwrap());
        push_s(&mut req1, &h_ok);
        // 3: outside allowed_roots
        push_s(&mut req1, "k4");
        push_s(&mut req1, f_out.to_str().unwrap());
        push_s(&mut req1, &sha256_hex(b"gamma"));

        let resp1 = dispatch_stdio_frame(&req1);
        assert_eq!(resp1[0], stdio_rpc::STATUS_OK);
        let p1 = &resp1[5..];
        let mut c = 0usize;
        let read_u32 = |buf: &[u8], cur: &mut usize| -> u32 {
            let v = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
            *cur += 4;
            v
        };
        let read_s = |buf: &[u8], cur: &mut usize| -> String {
            let n = read_u32(buf, cur) as usize;
            let s = std::str::from_utf8(&buf[*cur..*cur + n]).unwrap().to_string();
            *cur += n;
            s
        };
        assert_eq!(read_u32(p1, &mut c), 4);

        let mut statuses = Vec::new();
        for _ in 0..4 {
            let st = p1[c];
            c += 1;
            let sha = read_s(p1, &mut c);
            let sz = u64::from_le_bytes(p1[c..c + 8].try_into().unwrap());
            c += 8;
            statuses.push((st, sha, sz));
        }
        assert_eq!(statuses[0], (0, h_ok.clone(), 5));
        assert_eq!(statuses[1], (3, sha256_hex(b"beta"), 4));
        assert_eq!(statuses[2], (1, String::new(), 0));
        assert_eq!(statuses[3], (2, String::new(), 0));
        assert_eq!(c, p1.len());

        // Submode 2: collect_pack_subdirs (ignores symlinks, sorts by rel_posix_path)
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&f_out, root_a.join("sym.txt"));
        }
        let mut req2 = vec![17u8, 2u8];
        req2.extend_from_slice(&2u32.to_le_bytes());
        push_s(&mut req2, root_a.to_str().unwrap());
        push_s(&mut req2, tmp.join("no_such_dir").to_str().unwrap());

        let resp2 = dispatch_stdio_frame(&req2);
        assert_eq!(resp2[0], stdio_rpc::STATUS_OK);
        let p2 = &resp2[5..];
        let mut c2 = 0usize;
        assert_eq!(read_u32(p2, &mut c2), 2);
        let fcount0 = read_u32(p2, &mut c2);
        assert_eq!(fcount0, 2);
        let (_abs0, rel0) = (read_s(p2, &mut c2), read_s(p2, &mut c2));
        let (_abs1, rel1) = (read_s(p2, &mut c2), read_s(p2, &mut c2));
        assert_eq!(rel0, "a.txt");
        assert_eq!(rel1, "sub/b.txt");
        assert_eq!(read_u32(p2, &mut c2), 0);
        assert_eq!(c2, p2.len());

        let _ = fs::remove_dir_all(&tmp);
    }
}
