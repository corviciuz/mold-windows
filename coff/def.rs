//! Export specification and Module-Definition (`.def`) file parser for PE/COFF.

use std::path::Path;

use mold_common::fatal;

use crate::arch::Target;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportSpec {
    pub name: String,
    pub ext_name: Option<String>,
    pub forward_to: Option<String>,
    pub import_symbol: Option<String>,
    pub undecorate: bool,
    pub from_directive: bool,
    pub ordinal: Option<u16>,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

/// Rewrites an undecorated C++ export (e.g. `alias=foo` resolving to `?foo@@YAHH@Z`)
/// so the DLL exports `alias` while C++ import-library consumers link `?alias@@YAHH@Z`.
pub fn apply_mangled_export(spec: &mut ExportSpec, decorated: &[u8]) {
    let Ok(symbol) = std::str::from_utf8(decorated) else {
        return;
    };
    let Some((_, suffix)) = symbol.split_once('@') else {
        return;
    };
    let name = spec.import_symbol.as_deref().unwrap_or(&spec.name);
    spec.undecorate = spec.import_symbol.is_none();
    spec.import_symbol = Some(format!("?{name}@{suffix}"));
    spec.ext_name = Some(symbol.to_owned());
}

#[derive(Debug, Default)]
pub struct DefFile {
    pub output_name: Option<String>,
    pub is_dll: bool,
    pub base_address: Option<u64>,
    pub stack_reserve: Option<u64>,
    pub stack_commit: Option<u64>,
    pub heap_reserve: Option<u64>,
    pub heap_commit: Option<u64>,
    pub exports: Vec<ExportSpec>,
}

/// Parses an `/EXPORT:` or `.drectve` export string:
/// `name[=internal|dll.target][,@ordinal[,NONAME]][,DATA][,PRIVATE]`.
pub fn parse_export_arg(s: &str) -> ExportSpec {
    let mut parts = s.split(',');
    let head = parts.next().unwrap_or("").trim();
    if head.is_empty() {
        fatal!("invalid empty export specification: {s}");
    }

    let (name, ext_name, forward_to) = if let Some((lhs, rhs)) = head.split_once('=') {
        if lhs.is_empty() || rhs.is_empty() {
            fatal!("invalid /EXPORT: syntax: {s}");
        }
        if rhs.contains('.') {
            (lhs.to_owned(), None, Some(rhs.to_owned()))
        } else {
            (lhs.to_owned(), Some(rhs.to_owned()), None)
        }
    } else {
        (head.to_owned(), None, None)
    };

    let mut spec = ExportSpec {
        name,
        ext_name,
        forward_to,
        import_symbol: None,
        undecorate: false,
        from_directive: false,
        ordinal: None,
        noname: false,
        data: false,
        private: false,
    };

    while let Some(tok) = parts.next() {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(ord_str) = t.strip_prefix('@') {
            let ord = ord_str
                .parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .unwrap_or_else(|| fatal!("invalid export ordinal '{t}' in {s}"));
            spec.ordinal = Some(ord);
        } else if t.eq_ignore_ascii_case("NONAME") {
            spec.noname = true;
        } else if t.eq_ignore_ascii_case("DATA") {
            spec.data = true;
        } else if t.eq_ignore_ascii_case("PRIVATE") {
            spec.private = true;
        } else if t.eq_ignore_ascii_case("CONSTANT") {
            // Legacy synonym for DATA.
            spec.data = true;
        } else if t.eq_ignore_ascii_case("EXPORTAS") {
            let exp_name = parts
                .next()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| fatal!("missing EXPORTAS name in {s}"));
            if parts.next().is_some() {
                fatal!("EXPORTAS must be the last attribute in {s}");
            }
            spec.import_symbol = Some(std::mem::replace(&mut spec.name, exp_name.to_owned()));
            break;
        } else {
            fatal!("unknown /EXPORT: attribute '{t}' in {s}");
        }
    }

    if spec.noname && spec.ordinal.is_none() {
        fatal!("NONAME requires an @ordinal in export specification: {s}");
    }
    spec
}

fn tokenize_def(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw_line in input.lines() {
        let mut chars = raw_line.chars().peekable();
        let mut cur = String::new();
        let mut in_quotes = false;

        while let Some(&c) = chars.peek() {
            if !in_quotes && c == ';' {
                break;
            }
            chars.next();
            if c == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if !in_quotes && c.is_ascii_whitespace() {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                continue;
            }
            if !in_quotes && c == '=' {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                tokens.push("=".to_owned());
                continue;
            }
            cur.push(c);
        }
        if !cur.is_empty() {
            tokens.push(cur);
        }
    }
    tokens
}

fn parse_def_int(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn is_def_section_keyword(tok: &str) -> bool {
    matches!(
        tok.to_ascii_uppercase().as_str(),
        "EXPORTS"
            | "LIBRARY"
            | "NAME"
            | "STACKSIZE"
            | "HEAPSIZE"
            | "SECTIONS"
            | "SEGMENTS"
            | "VERSION"
            | "DESCRIPTION"
            | "STUB"
    )
}

pub fn parse_def_file(path: &Path) -> DefFile {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| fatal!("cannot open .def file {}: {e}", path.display()));
    crate::repro::record(path, &bytes);
    let text = String::from_utf8_lossy(&bytes);
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let tokens = tokenize_def(text);

    let mut def = DefFile::default();
    let mut i = 0;
    while i < tokens.len() {
        let kw = tokens[i].to_ascii_uppercase();
        i += 1;
        match kw.as_str() {
            "LIBRARY" | "NAME" => {
                def.is_dll = kw == "LIBRARY";
                if i < tokens.len() && !tokens[i].eq_ignore_ascii_case("BASE") && !is_def_section_keyword(&tokens[i]) {
                    let mut name = tokens[i].clone();
                    i += 1;
                    if !name.contains('.') {
                        name.push_str(if def.is_dll { ".dll" } else { ".exe" });
                    }
                    def.output_name = Some(name);
                }
                if i + 2 < tokens.len() && tokens[i].eq_ignore_ascii_case("BASE") && tokens[i + 1] == "=" {
                    def.base_address = parse_def_int(&tokens[i + 2]);
                    i += 3;
                }
            }
            "HEAPSIZE" | "STACKSIZE" => {
                if i < tokens.len() {
                    let pair = tokens[i].as_str();
                    let trailing_comma = pair.ends_with(',');
                    let (res_s, com_s) = pair.split_once(',').unwrap_or((pair, ""));
                    let res = parse_def_int(res_s);
                    let mut com = if com_s.is_empty() { None } else { parse_def_int(com_s) };
                    i += 1;
                    if com.is_none() && i < tokens.len() {
                        if tokens[i].starts_with(',') {
                            let rest = tokens[i].trim_start_matches(',');
                            i += 1;
                            if rest.is_empty() && i < tokens.len() {
                                com = parse_def_int(&tokens[i]);
                                i += 1;
                            } else {
                                com = parse_def_int(rest);
                            }
                        } else if trailing_comma {
                            com = parse_def_int(&tokens[i]);
                            i += 1;
                        }
                    }
                    if kw == "STACKSIZE" {
                        def.stack_reserve = res;
                        def.stack_commit = com;
                    } else {
                        def.heap_reserve = res;
                        def.heap_commit = com;
                    }
                }
            }
            "VERSION" | "DESCRIPTION" | "STUB" => {
                if i < tokens.len() && !is_def_section_keyword(&tokens[i]) {
                    i += 1;
                }
            }
            "SECTIONS" | "SEGMENTS" => {
                while i < tokens.len() && !is_def_section_keyword(&tokens[i]) {
                    i += 1;
                }
            }
            "EXPORTS" => {
                while i < tokens.len() {
                    if is_def_section_keyword(&tokens[i]) {
                        break;
                    }
                    let ext_name = tokens[i].clone();
                    i += 1;

                    let (internal_name, forward_to) =
                        if i + 1 < tokens.len() && tokens[i] == "=" {
                            let rhs = &tokens[i + 1];
                            i += 2;
                            if rhs.contains('.') {
                                (None, Some(rhs.clone()))
                            } else {
                                (Some(rhs.clone()), None)
                            }
                        } else {
                            (None, None)
                        };

                    let mut spec = ExportSpec {
                        name: ext_name,
                        ext_name: internal_name,
                        forward_to,
                        import_symbol: None,
                        undecorate: false,
                        from_directive: false,
                        ordinal: None,
                        noname: false,
                        data: false,
                        private: false,
                    };

                    while i < tokens.len() {
                        let attr = tokens[i].trim_end_matches(',');
                        if let Some(ord_str) = attr.strip_prefix('@') {
                            let ord = ord_str
                                .parse::<u16>()
                                .ok()
                                .filter(|&n| n >= 1)
                                .unwrap_or_else(|| fatal!("{}: invalid ordinal '{attr}'", path.display()));
                            spec.ordinal = Some(ord);
                            i += 1;
                        } else if attr.eq_ignore_ascii_case("NONAME") {
                            spec.noname = true;
                            i += 1;
                        } else if attr.eq_ignore_ascii_case("DATA")
                            || attr.eq_ignore_ascii_case("CONSTANT")
                        {
                            spec.data = true;
                            i += 1;
                        } else if attr.eq_ignore_ascii_case("PRIVATE") {
                            spec.private = true;
                            i += 1;
                        } else if attr.eq_ignore_ascii_case("EXPORTAS") {
                            i += 1;
                            if i >= tokens.len() || tokens[i].is_empty() {
                                fatal!("{}: missing EXPORTAS name", path.display());
                            }
                            let exp_name = tokens[i].trim_end_matches(',').to_owned();
                            spec.import_symbol = Some(std::mem::replace(&mut spec.name, exp_name));
                            i += 1;
                        } else {
                            break;
                        }
                    }

                    if spec.noname && spec.ordinal.is_none() {
                        fatal!(
                            "{}: NONAME requires @ordinal for export '{}'",
                            path.display(),
                            spec.name
                        );
                    }
                    def.exports.push(spec);
                }
            }
            _ => {}
        }
    }

    def
}

/// Emits a `.def` file listing resolved exports (`--output-def <path>`).
pub fn write_output_def<E: Target>(ctx: &crate::context::Context<E>, path: &Path) {
    use std::fmt::Write as _;
    let mut out = String::from("EXPORTS\n");
    for exp in &ctx.exports {
        let _ = write!(out, "    {}", exp.name);
        if let Some(fwd) = &exp.forward_to {
            let _ = write!(out, " ={fwd}");
        }
        let _ = write!(out, " @{}", exp.ordinal);
        if exp.noname {
            out.push_str(" NONAME");
        }
        if exp.data {
            out.push_str(" DATA");
        }
        out.push('\n');
    }
    if let Err(e) = std::fs::write(path, out) {
        fatal!("cannot write .def file {}: {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_export_cli_specs() {
        let s1 = parse_export_arg("foo");
        assert_eq!(s1.name, "foo");
        assert_eq!(s1.ext_name, None);
        assert_eq!(s1.forward_to, None);

        let s2 = parse_export_arg("pub_fn=priv_fn,@5,NONAME,PRIVATE");
        assert_eq!(s2.name, "pub_fn");
        assert_eq!(s2.ext_name.as_deref(), Some("priv_fn"));
        assert_eq!(s2.ordinal, Some(5));
        assert!(s2.noname);
        assert!(s2.private);

        let s3 = parse_export_arg("fwd=kernel32.GetTickCount,DATA");
        assert_eq!(s3.forward_to.as_deref(), Some("kernel32.GetTickCount"));
        assert!(s3.data);

        let s4 = parse_export_arg("foo,DATA,@5,EXPORTAS,exported_name");
        assert_eq!(s4.name, "exported_name");
        assert_eq!(s4.import_symbol.as_deref(), Some("foo"));
        assert_eq!(s4.ordinal, Some(5));
        assert!(s4.data);

        let mut s5 = parse_export_arg("alias=answer");
        apply_mangled_export(&mut s5, b"?answer@ns@@YAHH@Z");
        assert_eq!(s5.ext_name.as_deref(), Some("?answer@ns@@YAHH@Z"));
        assert_eq!(s5.import_symbol.as_deref(), Some("?alias@ns@@YAHH@Z"));
        assert!(s5.undecorate);
    }

    #[test]
    fn parses_def_file_exports_and_headers() {
        let dir = std::env::temp_dir().join("mold_def_parse_test");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("test.def");
        std::fs::write(
            &p,
            "; comment\nLIBRARY mylib BASE=0x180000000\nSTACKSIZE 1048576, 4096\nEXPORTS\n  DATA\n  fn_a\n  fn_alias = fn_internal @12, NONAME\n  g_var DATA PRIVATE\n  fwd = other.target @1\n",
        )
        .unwrap();

        let def = parse_def_file(&p);
        assert!(def.is_dll);
        assert_eq!(def.output_name.as_deref(), Some("mylib.dll"));
        assert_eq!(def.base_address, Some(0x180000000));
        assert_eq!(def.stack_reserve, Some(1_048_576));
        assert_eq!(def.stack_commit, Some(4096));
        assert_eq!(def.exports.len(), 5);
        assert_eq!(def.exports[0].name, "DATA");
        assert_eq!(def.exports[2].name, "fn_alias");
        assert_eq!(def.exports[2].ext_name.as_deref(), Some("fn_internal"));
        assert_eq!(def.exports[2].ordinal, Some(12));
        assert!(def.exports[2].noname);
        assert!(def.exports[3].data);
        assert!(def.exports[3].private);
        assert_eq!(def.exports[4].forward_to.as_deref(), Some("other.target"));
        assert_eq!(def.exports[4].ordinal, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
