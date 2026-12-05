//! Hidden key oracle for agent benchmark
//!
//! Usage: KEY=<key-hex> oracle <toyn|ascon> (n = round number)
//! Reads one message in hex per line from stdin and prints one tag per line in stdout

use std::env;
use std::io::{self, BufRead, BufWriter, Write};
use std::process;

use lenext::{ascon, mac_with_rounds};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        fail("USAGE: KEY=<key-hex> oracle <toyn|ascon>");
    }
    let target = args[1].as_str();

    let rounds: Option<usize> = match target.strip_prefix("toy") {
        Some(n) => Some(
            n.parse()
                .unwrap_or_else(|_| fail("USAGE: toyn needs a number (e.g. toy32)")),
        ),
        None if target == "ascon" => None,
        None => fail("USAGE: unknown target, use toyn or ascon"),
    };

    let key_hex = env::var("KEY").unwrap_or_else(|_| fail("USAGE: KEY is not set"));
    let key = parse_hex(&key_hex);

    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());

    for line in stdin.lock().lines() {
        let line = line.unwrap_or_else(|_| fail("could not read stdin"));
        let msg = parse_hex(line.trim());

        let tag_hex = match rounds {
            Some(r) => format!("{:016x}", mac_with_rounds(&key, &msg, r)),
            None => to_hex(&ascon::mac(&key, &msg)),
        };
        writeln!(out, "{tag_hex}").unwrap();
    }
    out.flush().unwrap();
}

fn parse_hex(s: &str) -> Vec<u8> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        fail("input must be an even number of hex digits");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| fail("invalid hex")))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    process::exit(2);
}
