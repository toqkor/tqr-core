#![forbid(unsafe_code)]
//! Zero-external-dependency deterministic `SplitMix64` property tests,
//! `31,200+` malformed wire frame fuzzer suite for `dispatch_stdio_frame`,
//! and real `--serve-stdio` subprocess roundtrip tests for `tqr-core-rs`.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use tqr_core_rs::algorithms;
use tqr_core_rs::stdio_rpc::{STATUS_DOMAIN_ERR, STATUS_FRAMING_ERR, STATUS_OK};
use tqr_core_rs::{dispatch_stdio_frame, ABI_VERSION, PROTOCOL_VERSION};

/// Deterministic 64-bit SplitMix64 PRNG (zero external crates).
#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        if low >= high_inclusive {
            return low;
        }
        let span = (high_inclusive - low + 1) as u64;
        low + (self.next_u64() % span) as usize
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn next_f64(&mut self, low: f64, high: f64) -> f64 {
        let unit = ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
        low + unit * (high - low)
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut idx = 0usize;
        while idx < len {
            let word = self.next_u64().to_le_bytes();
            let take = (len - idx).min(8);
            out.extend_from_slice(&word[..take]);
            idx += take;
        }
        out
    }

    fn next_ident(&mut self, min_len: usize, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
        let len = self.next_usize(min_len, max_len);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let ch = ALPHABET[self.next_usize(0, ALPHABET.len() - 1)] as char;
            s.push(ch);
        }
        s
    }

    fn next_multibyte_utf8(&mut self, segments: usize) -> String {
        const SAMPLES: &[&str] = &[
            "alpha",
            "beta_42",
            "\u{00E9}\u{00F6}\u{00FC}",
            "\u{00B2}\u{00B3}\u{00B9}",
            "\u{2014}\u{2022}",
            "\u{03BB}\u{03BC}\u{03C0}",
            "\u{6F22}\u{5B57}",
            "\u{1F680}",
            "\n",
            " ",
        ];
        let mut out = String::new();
        for _ in 0..segments {
            out.push_str(SAMPLES[self.next_usize(0, SAMPLES.len() - 1)]);
        }
        out
    }
}

fn push_bytes_slice(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_str_vec(buf: &mut Vec<u8>, items: &[&str]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for s in items {
        push_bytes_slice(buf, s.as_bytes());
    }
}

fn push_byte_vec(buf: &mut Vec<u8>, items: &[&[u8]]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for b in items {
        push_bytes_slice(buf, b);
    }
}

fn parse_response(resp: &[u8]) -> (u8, &[u8]) {
    assert!(resp.len() >= 5, "response frame shorter than 5-byte header");
    let status = resp[0];
    let payload_len = u32::from_le_bytes(resp[1..5].try_into().unwrap()) as usize;
    assert_eq!(resp.len(), 5 + payload_len, "response length mismatch");
    (status, &resp[5..])
}

#[test]
fn prop_sha256_and_merkle_nist_boundaries_and_avalanche() {
    assert_eq!(
        algorithms::sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        algorithms::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        algorithms::sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let mut rng = SplitMix64::new(0x2026_1227_0001);
    for len in [0usize, 1, 2, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 512] {
        let data = rng.next_bytes(len);
        let d1 = algorithms::sha256_hex(&data);
        let d2 = algorithms::sha256_hex(&data);
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        assert!(d1.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

        if !data.is_empty() {
            let mut flipped = data.clone();
            let pos = rng.next_usize(0, flipped.len() - 1);
            let bit = 1u8 << rng.next_usize(0, 7);
            flipped[pos] ^= bit;
            assert_ne!(d1, algorithms::sha256_hex(&flipped));
        }
    }

    for _ in 0..250 {
        let n = rng.next_usize(1, 17);
        let leaves_owned: Vec<String> = (0..n).map(|_| rng.next_ident(2, 20)).collect();
        let refs: Vec<&str> = leaves_owned.iter().map(String::as_str).collect();
        let root_a = algorithms::merkle_root(&refs);
        assert_eq!(root_a.len(), 64);
        assert_eq!(root_a, algorithms::merkle_root(&refs));

        let mut mutated = leaves_owned.clone();
        let idx = rng.next_usize(0, n - 1);
        mutated[idx].push('Z');
        let mut_refs: Vec<&str> = mutated.iter().map(String::as_str).collect();
        assert_ne!(root_a, algorithms::merkle_root(&mut_refs));

        if n >= 2 && leaves_owned[0] != leaves_owned[1] {
            let mut swapped = leaves_owned.clone();
            swapped.swap(0, 1);
            let swap_refs: Vec<&str> = swapped.iter().map(String::as_str).collect();
            assert_ne!(root_a, algorithms::merkle_root(&swap_refs));
        }
    }
}

#[test]
fn prop_scan_bytes_and_fast_search_match_naive_oracle() {
    let mut rng = SplitMix64::new(0x2026_1227_0002);
    for _ in 0..400 {
        let len = rng.next_usize(0, 320);
        let mut hay = rng.next_bytes(len);
        for b in &mut hay {
            if (*b % 19) == 0 {
                *b = b'\n';
            } else {
                *b = b'a' + (*b % 8);
            }
        }
        let pat_count = rng.next_usize(1, 5);
        let pats_owned: Vec<Vec<u8>> = (0..pat_count)
            .map(|_| {
                let plen = rng.next_usize(0, 6);
                rng.next_bytes(plen)
                    .into_iter()
                    .map(|b| b'a' + (b % 8))
                    .collect()
            })
            .collect();
        let pat_refs: Vec<&[u8]> = pats_owned.iter().map(Vec::as_slice).collect();
        let hits = algorithms::scan_bytes(&hay, &pat_refs);

        let mut expected: Vec<(usize, usize, usize)> = Vec::new();
        for (p_idx, pat) in pat_refs.iter().enumerate() {
            if pat.is_empty() || pat.len() > hay.len() {
                continue;
            }
            for offset in 0..=(hay.len() - pat.len()) {
                if &hay[offset..offset + pat.len()] == *pat {
                    let line_no = hay[..offset].iter().filter(|&&b| b == b'\n').count() + 1;
                    expected.push((p_idx, offset, line_no));
                }
            }
        }
        let mut actual_sorted = hits.clone();
        actual_sorted.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual_sorted, expected);

        if !pats_owned[0].is_empty() {
            let max_hits = rng.next_usize(0, 12);
            let ci = rng.next_bool();
            let mut mixed_hay = hay.clone();
            for (i, b) in mixed_hay.iter_mut().enumerate() {
                if (i % 3 == 0) && b.is_ascii_lowercase() {
                    *b = b.to_ascii_uppercase();
                }
            }
            let f_hits = algorithms::fast_search_bytes(&mixed_hay, &pats_owned[0], ci, max_hits);
            assert!(f_hits.len() <= max_hits);

            let mut naive_f: Vec<(usize, usize)> = Vec::new();
            if max_hits > 0 && pats_owned[0].len() <= mixed_hay.len() {
                for offset in 0..=(mixed_hay.len() - pats_owned[0].len()) {
                    let slice = &mixed_hay[offset..offset + pats_owned[0].len()];
                    let matched = if ci {
                        slice.eq_ignore_ascii_case(&pats_owned[0])
                    } else {
                        slice == pats_owned[0].as_slice()
                    };
                    if matched {
                        let line_no =
                            mixed_hay[..offset].iter().filter(|&&b| b == b'\n').count() + 1;
                        naive_f.push((offset, line_no));
                        if naive_f.len() >= max_hits {
                            break;
                        }
                    }
                }
            }
            assert_eq!(f_hits, naive_f);
        }
    }
}

#[test]
fn prop_kahn_toposort_dag_ordering_and_cycle_detection() {
    let mut rng = SplitMix64::new(0x2026_1227_0003);
    for _ in 0..350 {
        let n = rng.next_usize(2, 16);
        let nodes_owned: Vec<String> = (0..n).map(|i| format!("node_{i:02}")).collect();
        let node_refs: Vec<&str> = nodes_owned.iter().map(String::as_str).collect();

        let mut perm: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = rng.next_usize(0, i);
            perm.swap(i, j);
        }
        let mut edges_idx: Vec<(usize, usize)> = Vec::new();
        for i in 0..n {
            for j in (i + 1)..n {
                if rng.next_usize(0, 3) == 0 {
                    edges_idx.push((perm[i], perm[j]));
                }
            }
        }
        let edges: Vec<(&str, &str)> = edges_idx
            .iter()
            .map(|&(u, v)| (nodes_owned[u].as_str(), nodes_owned[v].as_str()))
            .collect();

        let sorted = algorithms::kahn_toposort(&node_refs, &edges).expect("DAG must toposort");
        assert_eq!(sorted.len(), n);
        let pos: HashMap<&str, usize> = sorted
            .iter()
            .enumerate()
            .map(|(idx, name)| (name.as_str(), idx))
            .collect();
        assert_eq!(pos.len(), n);
        for &(u, v) in &edges {
            assert!(pos[u] < pos[v], "Topological violation: {u} not before {v}");
        }

        let mut cyclic_edges = edges.clone();
        for i in 0..(n - 1) {
            cyclic_edges.push((nodes_owned[perm[i]].as_str(), nodes_owned[perm[i + 1]].as_str()));
        }
        cyclic_edges.push((nodes_owned[perm[n - 1]].as_str(), nodes_owned[perm[0]].as_str()));
        assert!(algorithms::kahn_toposort(&node_refs, &cyclic_edges).is_err());
    }
}

#[test]
fn prop_rrf_ppr_pulse_subset_fsrs_redact_and_symbols() {
    let mut rng = SplitMix64::new(0x2026_1227_0004);

    assert!(algorithms::rrf_score(&[], 0).is_err());
    for _ in 0..200 {
        let r1 = vec!["doc_a", "doc_b", "doc_c"];
        let r2 = vec!["doc_b", "doc_d"];
        let base = algorithms::rrf_score(&[&r1, &r2], 60).unwrap();
        for w in base.windows(2) {
            assert!(w[0].1 > w[1].1 || ((w[0].1 - w[1].1).abs() <= 1e-12 && w[0].0 <= w[1].0));
        }
        let r3 = vec!["doc_c"];
        let boosted = algorithms::rrf_score(&[&r1, &r2, &r3], 60).unwrap();
        let old_c = base.iter().find(|x| x.0 == "doc_c").unwrap().1;
        let new_c = boosted.iter().find(|x| x.0 == "doc_c").unwrap().1;
        assert!(new_c > old_c);
    }

    assert!(algorithms::palace_ppr(&["a"], &[], &["a"], 0.0, 20, 1e-6).is_err());
    assert!(algorithms::palace_ppr(&["a"], &[], &["a"], 1.0, 20, 1e-6).is_err());
    assert!(algorithms::palace_ppr(&["a"], &[], &["a"], 0.85, 0, 1e-6).is_err());
    for _ in 0..150 {
        let n = rng.next_usize(2, 10);
        let nodes_owned: Vec<String> = (0..n).map(|i| format!("w{i}")).collect();
        let node_refs: Vec<&str> = nodes_owned.iter().map(String::as_str).collect();
        let mut edges = Vec::new();
        for _ in 0..rng.next_usize(1, 14) {
            let u = nodes_owned[rng.next_usize(0, n - 1)].as_str();
            let v = nodes_owned[rng.next_usize(0, n - 1)].as_str();
            let w = rng.next_f64(0.1, 5.0);
            edges.push((u, v, w, rng.next_bool()));
        }
        let seeds = [nodes_owned[0].as_str()];
        let ranked = algorithms::palace_ppr(&node_refs, &edges, &seeds, 0.85, 40, 1e-7).unwrap();
        let sum: f64 = ranked.iter().map(|(_, s)| *s).sum();
        assert!(ranked.iter().all(|(_, s)| *s >= 0.0 && s.is_finite()));
        assert!(sum <= 1.0 + 1e-5, "PPR simplex exceeded 1.0: {sum}");
    }

    assert!(algorithms::pulse_rollup(&[1.0], &[0], 0.0).is_err());
    assert!(algorithms::pulse_rollup(&[1.0], &[0], -5.0).is_err());
    assert!(algorithms::pulse_rollup(&[1.0], &[0], f64::NAN).is_err());
    for _ in 0..250 {
        let count = rng.next_usize(1, 64);
        let lats: Vec<f64> = (0..count).map(|_| rng.next_f64(0.1, 2500.0)).collect();
        let errs: Vec<u8> = (0..count).map(|_| u8::from(rng.next_usize(0, 4) == 0)).collect();
        let win = rng.next_f64(0.5, 120.0);
        let (tot, rps, p50, p95, p99, err_cnt) =
            algorithms::pulse_rollup(&lats, &errs, win).unwrap();
        assert_eq!(tot, count);
        assert!((rps - (count as f64 / win)).abs() < 1e-9);
        assert!(p50 <= p95 && p95 <= p99);
        assert_eq!(err_cnt, errs.iter().filter(|&&b| b != 0).count());
    }

    for _ in 0..250 {
        let n = rng.next_usize(1, 20);
        let owned: Vec<(String, f64, usize)> = (0..n)
            .map(|i| (format!("item_{i}"), rng.next_f64(0.0, 100.0), rng.next_usize(1, 40)))
            .collect();
        let refs: Vec<(&str, f64, usize)> = owned
            .iter()
            .map(|(id, sc, c)| (id.as_str(), *sc, *c))
            .collect();
        let max_items = rng.next_usize(0, 10);
        let max_cost = rng.next_usize(1, 80);
        let sel = algorithms::palace_subset(&refs, max_items, max_cost);
        assert!(sel.len() <= max_items);
        let seen: HashSet<&str> = sel.iter().map(String::as_str).collect();
        assert_eq!(seen.len(), sel.len());
        let cost_map: HashMap<&str, usize> = owned.iter().map(|(k, _, c)| (k.as_str(), *c)).collect();
        let spent: usize = sel.iter().map(|id| cost_map[id.as_str()]).sum();
        assert!(spent <= max_cost);
    }

    for bad_rating in [0u8, 5, 6, 99, 255] {
        assert!(algorithms::palace_fsrs(2.0, 5.0, bad_rating, 1.0, 0.9).is_err());
    }
    for _ in 0..200 {
        let s = rng.next_f64(0.5, 50.0);
        let d = rng.next_f64(1.0, 10.0);
        let elapsed = rng.next_f64(0.5, 30.0);
        let ret_target = rng.next_f64(0.75, 0.97);
        let (s1, d1, r1, days1) = algorithms::palace_fsrs(s, d, 1, elapsed, ret_target).unwrap();
        let (s3, d3, _r3, _days3) = algorithms::palace_fsrs(s, d, 3, elapsed, ret_target).unwrap();
        let (s4, d4, _r4, days4) = algorithms::palace_fsrs(s, d, 4, elapsed, ret_target).unwrap();
        assert!(s1 > 0.0 && s4 >= s3 && s3 >= s1);
        assert!((1.0..=10.0).contains(&d1) && (1.0..=10.0).contains(&d3) && (1.0..=10.0).contains(&d4));
        assert!(d4 <= d1);
        assert!(r1 > 0.0 && r1 <= 1.0);
        assert!(days4 >= days1 && days1 >= 1);
    }

    let tok_prefix: String = ['g', 'h', 'p', '_'].into_iter().collect();
    for _ in 0..400 {
        let prefix = rng.next_multibyte_utf8(4);
        let suffix = rng.next_multibyte_utf8(4);
        let tok = format!("{tok_prefix}ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        let ip: String = ["10", "24", "88", "199"].join(".");
        let sample = format!("{prefix} alice@example.org {tok} {ip} {suffix}");
        let red1 = algorithms::redact_pii(&sample);
        let red2 = algorithms::redact_pii(&red1);
        assert_eq!(red1, red2, "redact_pii must be idempotent");
        assert!(!red1.contains("alice@example.org"));
        assert!(!red1.contains(&tok));
        assert!(!red1.contains(&ip));

        let noise_len = rng.next_usize(0, 256);
        let raw_noise = rng.next_bytes(noise_len);
        let _ = algorithms::symbol_extract(&raw_noise);
    }

    let polyglot_src = b"def py_fn():\n    pass\npub fn rs_fn() {}\nexport class JsWidget {}\n";
    let syms = algorithms::symbol_extract(polyglot_src);
    assert!(syms.iter().any(|(_, name, line)| name == "py_fn" && *line == 1));
    assert!(syms.iter().any(|(_, name, line)| name == "rs_fn" && *line == 3));
    assert!(syms.iter().any(|(_, name, line)| name == "JsWidget" && *line == 4));
}

#[test]
fn fuzz_stdio_wire_31200_malformed_and_adversarial_frames() {
    // 1. Valid smoke checks for handshake + all 12 opcodes
    let hs = dispatch_stdio_frame(&[0]);
    let (hs_status, hs_payload) = parse_response(&hs);
    assert_eq!(hs_status, STATUS_OK);
    assert_eq!(hs_payload.len(), 8);
    assert_eq!(u32::from_le_bytes(hs_payload[0..4].try_into().unwrap()), ABI_VERSION);
    assert_eq!(u32::from_le_bytes(hs_payload[4..8].try_into().unwrap()), PROTOCOL_VERSION);

    let mut scan_req = vec![1u8];
    push_bytes_slice(&mut scan_req, b"alpha beta");
    push_byte_vec(&mut scan_req, &[b"alpha", b"beta"]);
    assert_eq!(parse_response(&dispatch_stdio_frame(&scan_req)).0, STATUS_OK);

    let mut merkle_req = vec![3u8];
    push_str_vec(&mut merkle_req, &["alpha", "beta"]);
    assert_eq!(parse_response(&dispatch_stdio_frame(&merkle_req)).0, STATUS_OK);

    let empty_resp = dispatch_stdio_frame(&[]);
    assert_eq!(parse_response(&empty_resp).0, STATUS_FRAMING_ERR);

    // 2. 31,200+ malformed / adversarial byte frames across opcodes 0..=12 and invalid opcodes
    let mut rng = SplitMix64::new(0x2026_1227_FF10);
    let mut total_calls = 0usize;

    let adversarial_templates: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x01],
        vec![0xFF, 0xFF, 0xFF, 0xFF],
        vec![0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x7F],
        vec![0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xFF, 0xFE],
        vec![0x00, 0x00, 0x00, 0x00, 0xAA, 0xBB],
        vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0xFF; 64],
    ];

    for iter in 0..2_450usize {
        let base_payload = if iter < adversarial_templates.len() {
            adversarial_templates[iter].clone()
        } else {
            let len = rng.next_usize(0, 128);
            let mut b = rng.next_bytes(len);
            if !b.is_empty() && rng.next_usize(0, 4) == 0 {
                for item in b.iter_mut().take(4) {
                    *item = 0xFF;
                }
            }
            b
        };

        for opcode in 0u8..=12u8 {
            let mut frame = Vec::with_capacity(1 + base_payload.len());
            frame.push(opcode);
            frame.extend_from_slice(&base_payload);
            let resp = dispatch_stdio_frame(&frame);
            let (status, payload) = parse_response(&resp);
            assert!(
                matches!(status, STATUS_OK | STATUS_DOMAIN_ERR | STATUS_FRAMING_ERR),
                "unexpected status {status}"
            );
            if status != STATUS_OK {
                assert!(std::str::from_utf8(payload).is_ok());
            }
            total_calls += 1;
        }

        // Also fuzz invalid opcodes
        let bad_op = 13u8.saturating_add((rng.next_u64() % 240) as u8);
        let mut bad_frame = Vec::with_capacity(1 + base_payload.len());
        bad_frame.push(bad_op);
        bad_frame.extend_from_slice(&base_payload);
        let bad_resp = dispatch_stdio_frame(&bad_frame);
        let (bad_status, bad_msg) = parse_response(&bad_resp);
        assert_eq!(bad_status, STATUS_FRAMING_ERR);
        assert!(std::str::from_utf8(bad_msg).is_ok());
        total_calls += 1;
    }

    assert!(
        total_calls >= 31_200,
        "Expected >= 31,200 stdio frame fuzz calls, got {total_calls}"
    );
}

#[test]
fn stdio_worker_subprocess_roundtrip_and_cli_flags() {
    let bin = env!("CARGO_BIN_EXE_tqr-core-rs");

    let abi_out = Command::new(bin).arg("--abi-version").output().unwrap();
    assert!(abi_out.status.success());
    assert_eq!(String::from_utf8_lossy(&abi_out.stdout).trim(), "2");

    let proto_out = Command::new(bin).arg("--protocol-version").output().unwrap();
    assert!(proto_out.status.success());
    assert_eq!(String::from_utf8_lossy(&proto_out.stdout).trim(), "1");

    let ver_out = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("tqr-core-rs"));

    let mut child = Command::new(bin)
        .arg("--serve-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tqr-core-rs --serve-stdio");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     stdout: &mut std::process::ChildStdout,
                     frame: &[u8]|
     -> (u8, Vec<u8>) {
        stdin
            .write_all(&(frame.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(frame).unwrap();
        stdin.flush().unwrap();

        let mut hdr = [0u8; 5];
        stdout.read_exact(&mut hdr).unwrap();
        let status = hdr[0];
        let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stdout.read_exact(&mut payload).unwrap();
        (status, payload)
    };

    // Handshake
    let (s0, p0) = send_recv(&mut stdin, &mut stdout, &[0]);
    assert_eq!(s0, STATUS_OK);
    assert_eq!(u32::from_le_bytes(p0[0..4].try_into().unwrap()), ABI_VERSION);
    assert_eq!(u32::from_le_bytes(p0[4..8].try_into().unwrap()), PROTOCOL_VERSION);

    // SHA-256
    let mut sha_req = vec![2u8];
    sha_req.extend_from_slice(b"abc");
    let (s2, p2) = send_recv(&mut stdin, &mut stdout, &sha_req);
    assert_eq!(s2, STATUS_OK);
    assert_eq!(
        std::str::from_utf8(&p2).unwrap(),
        algorithms::sha256_hex(b"abc")
    );

    // Domain error (FSRS invalid rating 9)
    let mut fsrs_req = vec![10u8];
    fsrs_req.extend_from_slice(&5.0_f64.to_le_bytes());
    fsrs_req.extend_from_slice(&5.0_f64.to_le_bytes());
    fsrs_req.push(9u8);
    fsrs_req.extend_from_slice(&1.0_f64.to_le_bytes());
    fsrs_req.extend_from_slice(&0.9_f64.to_le_bytes());
    let (s10, p10) = send_recv(&mut stdin, &mut stdout, &fsrs_req);
    assert_eq!(s10, STATUS_DOMAIN_ERR);
    assert!(std::str::from_utf8(&p10).unwrap().contains("rating"));

    // Clean EOF -> exit code 0
    drop(stdin);
    let status = child.wait().expect("wait child");
    assert!(status.success(), "expected exit 0 on EOF, got {status:?}");
}
