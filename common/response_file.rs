//! Response files. If a command line argument is in the form of
//! `@path/to/some/file` (i.e. it starts with an at sign), the linker reads
//! the given file and interprets its contents as a list of command line
//! arguments. A file containing command line arguments is called a
//! "response file".
//!
//! A response file is often used to pass a very large number of arguments
//! to the linker without exceeding the kernel's command line length limit.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use bstr::ByteVec;

use crate::bytes::{display, is_space, os_str};
use crate::fatal;
use crate::mapped_file::MappedFile;

/// Appends one quoted argument, escaping the bytes the reader treats
/// specially inside double quotes.
pub fn append_argument(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &byte in bytes {
        if byte == b'"' || byte == b'\\' {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.extend_from_slice(b"\"\n");
}

/// Replaces each "@path/to/some/text/file" argument with the arguments
/// the file holds. For the Mach-O linker (`macho`), an argument starting
/// with "@rpath", "@loader_path" or "@executable_path" is a dylib path,
/// not a response file, wherever it is, even an option's argument.
pub fn expand_response_files(argv: Vec<OsString>, macho: bool) -> Vec<Cow<'static, OsStr>> {
    let mut args = Vec::new();
    for arg in argv {
        if let Some(path) = response_file(arg.as_encoded_bytes(), macho) {
            args.extend(read_response_file(path, 1, macho));
        } else {
            args.push(Cow::Owned(arg));
        }
    }
    args
}

/// The response file an argument names, if it names one (see
/// expand_response_files).
fn response_file(arg: &[u8], macho: bool) -> Option<&Path> {
    const DYLIB_PATHS: [&[u8]; 3] = [b"@rpath", b"@loader_path", b"@executable_path"];
    if macho && DYLIB_PATHS.iter().any(|prefix| arg.starts_with(prefix)) {
        return None;
    }
    arg.strip_prefix(b"@")
        .filter(|p| !p.is_empty())
        .map(|path| Path::new(os_str(path)))
}

/// Opens a response file, tokenizes its contents, and returns the tokens.
fn read_response_file(path: &Path, depth: usize, macho: bool) -> Vec<Cow<'static, OsStr>> {
    if depth > 10 {
        fatal!("{}: response file nesting too deep", path.display());
    }

    let mf = MappedFile::must_open(path);
    mf.set_dependency(false);
    let data = mf.data();

    // Arguments are passed on as C strings, e.g. to the LTO plugin, so they
    // must not contain a NUL byte. Arguments given by the OS never do.
    if data.contains(&0) {
        fatal!("{}: response file contains a NUL byte", path.display());
    }

    let mut expanded = Vec::new();
    let mut i = 0;

    while i < data.len() {
        if is_space(data[i]) {
            i += 1;
            continue;
        }

        // Plain tokens can borrow the mapping, which lives for the complete
        // link. Copy only when removing quotes or backslashes.
        let start = i;
        while i < data.len() && !is_space(data[i]) && !matches!(data[i], b'\\' | b'\'' | b'"') {
            i += 1;
        }
        let mut tok = Cow::Borrowed(&data[start..i]);
        let mut quote = None;
        while i < data.len() {
            let c = data[i];
            if c == b'\\' {
                if i + 1 == data.len() {
                    fatal!("{}: premature end of input", path.display());
                }
                tok.to_mut().push(data[i + 1]);
                i += 2;
            } else if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else {
                    tok.to_mut().push(c);
                }
                i += 1;
            } else if c == b'\'' || c == b'"' {
                quote = Some(c);
                i += 1;
            } else if is_space(c) {
                break;
            } else {
                tok.to_mut().push(c);
                i += 1;
            }
        }
        if quote.is_some() {
            fatal!("{}: premature end of input", path.display());
        }
        if let Some(nested) = response_file(&tok, macho) {
            expanded.extend(read_response_file(nested, depth + 1, macho));
        } else {
            expanded.push(match tok {
                Cow::Borrowed(bytes) => Cow::Borrowed(os_str(bytes)),
                Cow::Owned(bytes) => Cow::Owned(
                    bytes
                        .into_os_string()
                        .unwrap_or_else(|e| fatal!("invalid OS string: {}", display(e.as_bytes()))),
                ),
            });
        }
    }
    expanded
}

/// Tokenizes a Windows-style command line or `.drectve` section where `\` is
/// literal except in `\"` (and `\\"` -> `\"` per MSVC/LLVM Windows rules).
pub fn tokenize_windows_args(data: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < data.len() {
        while i < data.len() && (is_space(data[i]) || data[i] == 0) {
            i += 1;
        }
        if i == data.len() {
            break;
        }
        let mut tok = Vec::new();
        let mut in_quote = false;
        while i < data.len() {
            let c = data[i];
            if !in_quote && (is_space(c) || c == 0) {
                break;
            }
            if c == b'\\' {
                let mut slashes = 0;
                while i + slashes < data.len() && data[i + slashes] == b'\\' {
                    slashes += 1;
                }
                if i + slashes < data.len() && data[i + slashes] == b'"' {
                    tok.extend(std::iter::repeat_n(b'\\', slashes / 2));
                    if slashes % 2 == 1 {
                        tok.push(b'"');
                        i += slashes + 1;
                    } else {
                        i += slashes;
                        in_quote = !in_quote;
                        i += 1;
                    }
                } else {
                    tok.extend(std::iter::repeat_n(b'\\', slashes));
                    i += slashes;
                }
            } else if c == b'"' {
                in_quote = !in_quote;
                i += 1;
            } else {
                tok.push(c);
                i += 1;
            }
        }
        if in_quote {
            return Err("premature end of input");
        }
        tokens.push(tok);
    }
    Ok(tokens)
}

/// Replaces `@file` arguments using Windows `link.exe` / `lld-link` response-file
/// rules, including UTF-16 LE BOM and UTF-8 BOM decoding.
pub fn expand_windows_response_files(argv: Vec<OsString>) -> Vec<Cow<'static, OsStr>> {
    let mut args = Vec::new();
    for arg in argv {
        if let Some(path) = response_file(arg.as_encoded_bytes(), false) {
            args.extend(read_windows_response_file(path, 1));
        } else {
            args.push(Cow::Owned(arg));
        }
    }
    args
}

pub fn try_decode_windows_response_bytes<'a>(data: &'a [u8]) -> Result<Cow<'a, [u8]>, &'static str> {
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err("truncated UTF-16 LE response file");
        }
        let units: Vec<u16> =
            rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text = String::from_utf16(&units).map_err(|_| "invalid UTF-16 LE response file")?;
        Ok(Cow::Owned(text.into_bytes()))
    } else if let Some(rest) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Ok(Cow::Borrowed(rest))
    } else {
        Ok(Cow::Borrowed(data))
    }
}

pub fn decode_windows_response_bytes<'a>(path: &Path, data: &'a [u8]) -> Cow<'a, [u8]> {
    try_decode_windows_response_bytes(data).unwrap_or_else(|e| fatal!("{}: {e}", path.display()))
}

fn read_windows_response_file(path: &Path, depth: usize) -> Vec<Cow<'static, OsStr>> {
    if depth > 10 {
        fatal!("{}: response file nesting too deep", path.display());
    }
    let mf = MappedFile::must_open(path);
    mf.set_dependency(false);
    let bytes = decode_windows_response_bytes(path, mf.data());
    if bytes.contains(&0) {
        fatal!("{}: response file contains a NUL byte", path.display());
    }
    let tokens = tokenize_windows_args(&bytes).unwrap_or_else(|e| fatal!("{}: {e}", path.display()));
    let mut expanded = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if let Some(nested) = response_file(&tok, false) {
            expanded.extend(read_windows_response_file(nested, depth + 1));
        } else {
            let os = tok
                .into_os_string()
                .unwrap_or_else(|e| fatal!("invalid OS string: {}", display(e.as_bytes())));
            expanded.push(Cow::Owned(os));
        }
    }
    expanded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_response_file_supports_utf16le_and_backslashes() {
        let dir = std::env::temp_dir().join(format!("mold-rsp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rsp = dir.join("flags.rsp");
        let text = r#"/OUT:"C:\out dir\app.exe" C:\src\main.obj /SUBSYSTEM:CONSOLE"#;
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&rsp, bytes).unwrap();

        let mut at_arg = OsString::from("@");
        at_arg.push(&rsp);
        let out = expand_windows_response_files(vec![OsString::from("lld-link"), at_arg]);
        assert_eq!(
            out.iter().map(|s| s.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            vec![
                "lld-link",
                r"/OUT:C:\out dir\app.exe",
                r"C:\src\main.obj",
                "/SUBSYSTEM:CONSOLE",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
