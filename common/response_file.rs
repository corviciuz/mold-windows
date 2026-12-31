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

/// Replaces each "@path/to/some/text/file" argument after `argv[0]` with
/// the arguments the file holds. For Mach-O (`macho`), an argument starting
/// with "@rpath", "@loader_path" or "@executable_path" is a dylib path,
/// not a response file, wherever it is, even an option's argument.
pub fn expand_response_files(argv: Vec<OsString>, macho: bool) -> Vec<Cow<'static, OsStr>> {
    let mut args = Vec::with_capacity(argv.len());
    for (i, arg) in argv.into_iter().enumerate() {
        if i != 0
            && let Some(path) = response_file(arg.as_encoded_bytes(), macho)
        {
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

/// Tokenizes a GNU-style response file where `\` escapes the next byte and
/// both single and double quotes are supported.
pub fn try_tokenize_gnu_args(data: &[u8]) -> Result<Vec<Cow<'_, [u8]>>, &'static str> {
    let mut tokens = Vec::new();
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
                    return Err("premature end of input");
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
            return Err("premature end of input");
        }
        tokens.push(tok);
    }
    Ok(tokens)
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

    let tokens = try_tokenize_gnu_args(data).unwrap_or_else(|e| fatal!("{}: {e}", path.display()));
    let mut expanded = Vec::with_capacity(tokens.len());
    for tok in tokens {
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

fn windows_sep(c: u8) -> bool {
    is_space(c) || c == 0
}

fn next_windows_arg<'a>(
    data: &mut &'a [u8],
    comment: Option<u8>,
    strict: bool,
) -> Result<Option<Cow<'a, [u8]>>, &'static str> {
    let Some(start) = data.iter().position(|&c| !windows_sep(c)) else {
        *data = &[];
        return Ok(None);
    };
    let slice = &data[start..];
    if comment == Some(slice[0]) {
        *data = &[];
        return Ok(None);
    }
    let mut quoted = false;
    let mut buf = Vec::new();
    let mut begin = 0;
    let mut i = 0;
    while i < slice.len() {
        let c = slice[i];
        if c == b'"' {
            // 2n backslashes followed by a quote represent n backslashes
            // and a delimiter. The (2n+1)th escapes the quote instead.
            let mut j = i;
            while j > begin && slice[j - 1] == b'\\' {
                j -= 1;
            }
            let n = i - j;
            buf.extend_from_slice(&slice[begin..j + n / 2]);
            if n % 2 != 0 {
                buf.push(b'"');
            } else if quoted && slice.get(i + 1) == Some(&b'"') && comment.is_none() {
                buf.push(b'"');
                i += 1;
            } else {
                quoted = !quoted;
            }
            begin = i + 1;
        } else if !quoted && (windows_sep(c) || comment == Some(c)) {
            break;
        }
        i += 1;
    }
    if strict && quoted {
        return Err("premature end of input");
    }
    let (token, rest) = slice.split_at(i);
    *data = rest;
    if begin == 0 {
        Ok(Some(Cow::Borrowed(token)))
    } else {
        buf.extend_from_slice(&token[begin..]);
        Ok(Some(Cow::Owned(buf)))
    }
}

/// Response files, LINK, _LINK_ and .drectve all use Windows quoting
/// rules. Unquoted arguments can borrow the input even when they contain
/// backslashes, so most filenames and directives need no copying.
pub fn split_windows_args(mut data: &[u8]) -> impl Iterator<Item = Cow<'_, [u8]>> {
    std::iter::from_fn(move || next_windows_arg(&mut data, None, false).unwrap())
}

/// Strict variant of [`split_windows_args`] that errors on unterminated quotes
/// and stops at an unquoted line comment byte (e.g. `Some(b';')` for MRI).
pub fn try_split_windows_args(
    mut data: &[u8],
    comment: Option<u8>,
) -> Result<Vec<Cow<'_, [u8]>>, &'static str> {
    let mut tokens = Vec::new();
    while let Some(tok) = next_windows_arg(&mut data, comment, true)? {
        tokens.push(tok);
    }
    Ok(tokens)
}

/// Decodes UTF-16 LE/BE or strips a UTF-8 BOM. MSVC tools and rustc emit
/// UTF-16LE with a BOM when a Windows command line exceeds OS limits.
pub fn decode_windows_text(data: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    let little = data.starts_with(&[0xff, 0xfe]);
    if !little && !data.starts_with(&[0xfe, 0xff]) {
        return Ok(Cow::Borrowed(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)));
    }
    let (words, tail) = data[2..].as_chunks::<2>();
    if !tail.is_empty() {
        return Err("odd number of bytes in UTF-16 input");
    }
    let units = words
        .iter()
        .map(|&bytes| if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) });
    let text = char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| "invalid UTF-16 input")?;
    Ok(Cow::Owned(text.into_bytes()))
}

/// Replaces `@file` arguments using Windows `link.exe` / `lld-link` response-file
/// rules, including UTF-16 LE/BE BOM and UTF-8 BOM decoding.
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

fn read_windows_response_file(path: &Path, depth: usize) -> Vec<Cow<'static, OsStr>> {
    if depth > 10 {
        fatal!("{}: response file nesting too deep", path.display());
    }
    let mf = MappedFile::must_open(path);
    mf.set_dependency(false);
    let bytes = decode_windows_text(mf.data()).unwrap_or_else(|e| fatal!("{}: {e}", path.display()));
    if bytes.contains(&0) {
        fatal!("{}: response file contains a NUL byte", path.display());
    }
    let tokens =
        try_split_windows_args(&bytes, None).unwrap_or_else(|e| fatal!("{}: {e}", path.display()));
    let mut expanded = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if let Some(nested) = response_file(&tok, false) {
            expanded.extend(read_windows_response_file(nested, depth + 1));
        } else {
            let os = tok
                .into_owned()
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

    #[test]
    fn gnu_tokenize_and_strict_windows_split() {
        let gnu = try_tokenize_gnu_args(br#"-m i386pep foo\ bar.o 'a b'"#).unwrap();
        assert_eq!(
            gnu.iter().map(|s| s.as_ref()).collect::<Vec<_>>(),
            vec![b"-m".as_slice(), b"i386pep", b"foo bar.o", b"a b"]
        );
        assert!(try_split_windows_args(br#"ADDMOD "unterminated"#, Some(b';')).is_err());
        let mri = try_split_windows_args(br#"ADDMOD "a b.obj" ; comment"#, Some(b';')).unwrap();
        assert_eq!(mri.iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec![b"ADDMOD".as_slice(), b"a b.obj"]);
    }
}
