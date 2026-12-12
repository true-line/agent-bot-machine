//! `agent-bot-keyd enclave-seal` and `enclave-open`: Machine's Secure Enclave
//! secret store (v1 step 1). Machine runs this bundled, code-verified helper
//! with the secret on stdin and stores only the sealed blob. Each blob names
//! its own Secure Enclave key-agreement key, which never leaves the enclave,
//! so a blob opens only on the Mac that sealed it.

use std::io::{Read, Write};

/// Plaintext secrets are bounded; a sealed blob adds the enclave reference,
/// the ephemeral point and the AES-GCM framing.
pub const PLAIN_LIMIT: usize = 65536;
const SEALED_LIMIT: usize = PLAIN_LIMIT + 8192;

#[cfg(target_os = "macos")]
extern "C" {
    fn keyd_enclave_secret(op: i32, input: *const u8, n: isize, out: *mut u8, cap: isize) -> isize;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Seal,
    Open,
}

impl Op {
    pub fn parse(command: &str) -> Option<Op> {
        match command {
            "enclave-seal" => Some(Op::Seal),
            "enclave-open" => Some(Op::Open),
            _ => None,
        }
    }

    fn input_limit(self) -> usize {
        match self {
            Op::Seal => PLAIN_LIMIT,
            Op::Open => SEALED_LIMIT,
        }
    }
}

/// Read stdin to EOF, refusing empty or oversized input before any enclave use.
pub fn read_input(op: Op, reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let limit = op.input_limit();
    let mut buf = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read input".to_owned())?;
    if buf.is_empty() {
        return Err("input is empty".into());
    }
    if buf.len() > limit {
        return Err(format!("input exceeds {limit} bytes"));
    }
    Ok(buf)
}

#[cfg(target_os = "macos")]
fn transform(op: Op, input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; SEALED_LIMIT];
    let code = match op {
        Op::Seal => 0,
        Op::Open => 1,
    };
    let n = unsafe {
        keyd_enclave_secret(
            code,
            input.as_ptr(),
            input.len() as isize,
            out.as_mut_ptr(),
            out.len() as isize,
        )
    };
    match n {
        -2 => Err("the Secure Enclave is not available on this Mac".into()),
        n if n <= 0 => Err(match op {
            Op::Seal => "Secure Enclave sealing failed".into(),
            Op::Open => {
                "Secure Enclave opening failed (wrong Mac, damaged blob or locked key)".into()
            }
        }),
        n => {
            out.truncate(n as usize);
            Ok(out)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn transform(_: Op, _: &[u8]) -> Result<Vec<u8>, String> {
    Err("Secure Enclave secrets require macOS".into())
}

pub fn command(op: Op) -> Result<(), String> {
    let mut input = read_input(op, &mut std::io::stdin().lock())?;
    let result = transform(op, &input);
    input.iter_mut().for_each(|b| *b = 0);
    let mut output = result?;
    let mut stdout = std::io::stdout().lock();
    let written = stdout.write_all(&output).and_then(|_| stdout.flush());
    output.iter_mut().for_each(|b| *b = 0);
    written.map_err(|_| "cannot write output".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_the_two_commands() {
        assert_eq!(Op::parse("enclave-seal"), Some(Op::Seal));
        assert_eq!(Op::parse("enclave-open"), Some(Op::Open));
        assert_eq!(Op::parse("enclave"), None);
    }

    #[test]
    fn input_is_bounded_and_nonempty() {
        assert!(read_input(Op::Seal, &mut &b""[..]).is_err());
        let ok = vec![7u8; PLAIN_LIMIT];
        assert_eq!(
            read_input(Op::Seal, &mut &ok[..]).unwrap().len(),
            PLAIN_LIMIT
        );
        let big = vec![7u8; PLAIN_LIMIT + 1];
        assert!(read_input(Op::Seal, &mut &big[..]).is_err());
        assert!(read_input(Op::Open, &mut &big[..]).is_ok());
    }
}
