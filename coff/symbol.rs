//! Global symbol table and symbol resolution state for PE/COFF.

use std::sync::atomic::{AtomicBool, Ordering};

use msvc_demangler::DemangleFlags;

use crate::fxhash::{FxBuildHasher, FxHashMap};

pub type SymbolId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileId {
    Obj(u32),
    Lto(u32),
    Import(u32),
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Undefined,
    DefinedSection,
    DefinedLto,
    DefinedAbsolute,
    DefinedImageBase,
    DefinedCommon,
    DefinedSynthetic,
    ImportSlot,
    ImportThunk,
    ImportDataPseudo,
    WeakExternal,
    Alias(SymbolId),
}

#[derive(Debug)]
pub struct Symbol {
    pub name: &'static [u8],
    pub kind: SymbolKind,
    pub file: Option<FileId>,
    /// Section index inside `ObjectFile::sections` for `DefinedSection`,
    /// or `ImportMember` index for `ImportSlot` / `ImportThunk`,
    /// or target `SymbolId` for `WeakExternal`.
    pub index: u32,
    /// Offset within input section (for `DefinedSection`), absolute value (for
    /// `DefinedAbsolute`), size (for `DefinedCommon`), or weak characteristics.
    pub value: u64,
    pub comdat_selection: u8,
    pub common_align: u32,
    /// Set during relocation scanning / root marking to track live references.
    pub is_referenced: AtomicBool,
    /// Assigned output RVA after layout (or absolute value for `DefinedAbsolute`).
    pub rva: u64,
    /// Assigned 1-based output section index (for `IMAGE_REL_AMD64_SECTION`),
    /// or 0 for absolute/unassigned.
    pub out_sec_idx: u16,
    /// Output section RVA (for `IMAGE_REL_AMD64_SECREL`).
    pub out_sec_rva: u64,
}

impl Symbol {
    pub fn new(name: &'static [u8]) -> Self {
        Self {
            name,
            kind: SymbolKind::Undefined,
            file: None,
            index: 0,
            value: 0,
            comdat_selection: 0,
            common_align: 1,
            is_referenced: AtomicBool::new(false),
            rva: 0,
            out_sec_idx: 0,
            out_sec_rva: 0,
        }
    }

    #[inline]
    pub fn is_defined(&self) -> bool {
        !matches!(self.kind, SymbolKind::Undefined | SymbolKind::WeakExternal)
    }

    #[inline]
    pub fn is_strong(&self) -> bool {
        matches!(
            self.kind,
            SymbolKind::DefinedSection
                | SymbolKind::DefinedLto
                | SymbolKind::DefinedAbsolute
                | SymbolKind::DefinedImageBase
                | SymbolKind::DefinedSynthetic
                | SymbolKind::ImportSlot
                | SymbolKind::ImportThunk
                | SymbolKind::ImportDataPseudo
        )
    }

    #[inline]
    pub fn is_abs(&self) -> bool {
        self.kind == SymbolKind::DefinedAbsolute
    }

    #[inline]
    pub fn mark_referenced(&self) {
        self.is_referenced.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_referenced(&self) -> bool {
        self.is_referenced.load(Ordering::Relaxed)
    }
}

pub struct SymbolTable {
    pub map: FxHashMap<&'static [u8], SymbolId>,
    pub syms: Vec<Symbol>,
}

impl Default for SymbolTable {
    fn default() -> Self {
        Self {
            map: FxHashMap::with_capacity_and_hasher(16384, FxBuildHasher::default()),
            syms: Vec::with_capacity(16384),
        }
    }
}

impl SymbolTable {
    pub fn get_or_intern(&mut self, name: &'static [u8]) -> SymbolId {
        if let Some(&id) = self.map.get(name) {
            return id;
        }
        let id = self.syms.len() as SymbolId;
        self.syms.push(Symbol::new(name));
        self.map.insert(name, id);
        id
    }

    pub fn lookup(&self, name: &[u8]) -> Option<SymbolId> {
        self.map.get(name).copied()
    }

    /// Resolves alias chains of arbitrary length to the concrete target `SymbolId`.
    /// Stops cleanly on cycles (returning the cycle entry node).
    pub fn resolve_alias(&self, mut id: SymbolId) -> SymbolId {
        let mut slow = id;
        let mut step = false;
        while let SymbolKind::Alias(target) = self.syms[id as usize].kind {
            id = target;
            if step {
                if let SymbolKind::Alias(next_slow) = self.syms[slow as usize].kind {
                    slow = next_slow;
                }
                if id == slow {
                    break;
                }
            }
            step = !step;
        }
        id
    }

    /// Returns `true` if following `SymbolKind::Alias` edges from `start` enters a cycle.
    pub fn has_alias_cycle(&self, start: SymbolId) -> bool {
        let mut slow = start;
        let mut fast = start;
        while let SymbolKind::Alias(t1) = self.syms[fast as usize].kind {
            let SymbolKind::Alias(t2) = self.syms[t1 as usize].kind else {
                return false;
            };
            let SymbolKind::Alias(s1) = self.syms[slow as usize].kind else {
                return false;
            };
            slow = s1;
            fast = t2;
            if slow == fast {
                return true;
            }
        }
        false
    }
}

/// Demangles an MSVC (`?`), Rust (`_R`/`_ZN`), or Itanium C++ (`_Z`) symbol name.
pub fn demangle_name(name: &[u8]) -> Option<String> {
    if name.starts_with(b"?") {
        let s = std::str::from_utf8(name).ok()?;
        return msvc_demangler::demangle(s, DemangleFlags::llvm()).ok();
    }
    let candidate = if name.starts_with(b"__Z") || name.starts_with(b"__R") {
        &name[1..]
    } else {
        name
    };
    if (candidate.starts_with(b"_R") || candidate.starts_with(b"_ZN"))
        && let Some(s) = mold_common::demangle::demangle_rust(candidate)
    {
        return Some(s);
    }
    if candidate.starts_with(b"_Z") {
        return mold_common::demangle::demangle_cpp(candidate);
    }
    None
}

/// Formats a symbol name for diagnostics, demangling when enabled.
pub fn format_symbol_name(name: &[u8]) -> String {
    if mold_common::error::demangle_enabled()
        && let Some(s) = demangle_name(name)
    {
        return s;
    }
    String::from_utf8_lossy(name).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_msvc_itanium_and_rust_symbols() {
        assert_eq!(demangle_name(b"?foo@@YAHH@Z").as_deref(), Some("int __cdecl foo(int)"));
        assert_eq!(demangle_name(b"_Z3fooi").as_deref(), Some("foo(int)"));
        assert_eq!(demangle_name(b"__Z3fooi").as_deref(), Some("foo(int)"));
        assert_eq!(demangle_name(b"_ZN3foo3barE").as_deref(), Some("foo::bar"));
        assert_eq!(demangle_name(b"plain_c_sym"), None);
    }

    #[test]
    fn resolves_long_alias_chains_and_detects_cycles() {
        let mut st = SymbolTable::default();
        let mut ids = Vec::new();
        for i in 0..310 {
            let name: &'static [u8] = Vec::leak(format!("x{i}").into_bytes());
            ids.push(st.get_or_intern(name));
        }
        for i in 0..300 {
            st.syms[ids[i] as usize].kind = SymbolKind::Alias(ids[i + 1]);
        }
        st.syms[ids[300] as usize].kind = SymbolKind::DefinedSection;
        assert!(!st.has_alias_cycle(ids[0]));
        assert_eq!(st.resolve_alias(ids[0]), ids[300]);

        // Introduce cycle x300 -> x137.
        st.syms[ids[300] as usize].kind = SymbolKind::Alias(ids[137]);
        assert!(st.has_alias_cycle(ids[0]));
    }
}
