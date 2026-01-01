#![forbid(unsafe_code)]
//! Persistent pure-safe stdio worker binary (`tqr-core-rs`) for TQR Core.

use std::env;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process;

use tqr_core_rs::stdio_rpc::{encode_error, STATUS_FRAMING_ERR};
use tqr_core_rs::{dispatch_stdio_frame, ABI_VERSION, MAX_FRAME_BYTES, PROTOCOL_VERSION};

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame length header before EOF",
                ));
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(true)
}

fn serve_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    let mut len_buf = [0u8; 4];
    while read_exact_or_eof(&mut reader, &mut len_buf)? {
        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > MAX_FRAME_BYTES {
            let err_resp = encode_error(
                STATUS_FRAMING_ERR,
                &format!(
                    "invalid stdio frame length {frame_len} (must be 1..={MAX_FRAME_BYTES})"
                ),
            );
            writer.write_all(&err_resp)?;
            writer.flush()?;
            if frame_len > MAX_FRAME_BYTES {
                break;
            }
            continue;
        }

        let mut frame = vec![0u8; frame_len];
        if let Err(err) = reader.read_exact(&mut frame) {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                let err_resp = encode_error(
                    STATUS_FRAMING_ERR,
                    "truncated stdio request frame before EOF",
                );
                let _ = writer.write_all(&err_resp);
                let _ = writer.flush();
            }
            return Err(err);
        }

        let response = dispatch_stdio_frame(&frame);
        writer.write_all(&response)?;
        writer.flush()?;
    }

    Ok(())
}

fn print_usage() {
    println!(
        "Usage: tqr-core-rs [--version | --abi-version | --protocol-version | --serve-stdio]"
    );
}

fn main() {
    let mut args = env::args().skip(1);
    let flag = args.next();
    if args.next().is_some() {
        eprintln!("Unexpected extra argument; expected exactly one option.");
        process::exit(2);
    }

    match flag.as_deref() {
        Some("--version") => println!("tqr-core-rs {}", env!("CARGO_PKG_VERSION")),
        Some("--abi-version") => println!("{ABI_VERSION}"),
        Some("--protocol-version") => println!("{PROTOCOL_VERSION}"),
        Some("--help") | Some("-h") => print_usage(),
        Some("--serve-stdio") => {
            if let Err(err) = serve_stdio() {
                if err.kind() != io::ErrorKind::BrokenPipe {
                    eprintln!("tqr-core-rs stdio error: {err}");
                    process::exit(1);
                }
            }
        }
        _ => {
            eprintln!(
                "Usage: tqr-core-rs [--version | --abi-version | --protocol-version | --serve-stdio]"
            );
            process::exit(2);
        }
    }
}
