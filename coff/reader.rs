//! Parallel input reading and symbol resolution for PE/COFF.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use mold_common::mapped_file::MappedFile;
use mold_common::parallel::rayon::prelude::*;
use mold_common::{error, fatal, notice, warn};

use crate::arch::Target;
use crate::archive::ArchiveFile;
use crate::cmdline::{ManifestMode, Subsystem, find_library, normalize_lib_name, parse_directives};
use crate::context::{Context, GuardTarget, PseudoRelocEntry, ResolvedExport};
use crate::def::{ExportSpec, parse_def_file};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::input_files::{
    FileKind, ImportMember, ObjectFile, RelocTarget, identify_file, parse_import_object,
    parse_object,
};
use crate::pe::*;
use crate::rsrc::{ResKey, ResourceEntry, build_manifest_xml, parse_res_bytes};
use crate::symbol::{FileId, Symbol, SymbolId, SymbolKind, format_symbol_name};

enum ParsedInput {
    Obj(ObjectFile),
    Bitcode(PathBuf, &'static [u8]),
    Import(ImportMember),
    Archive(ArchiveFile),
    Res(Vec<ResourceEntry>),
}

fn parse_mapped_input<E: Target>(mf: &'static MappedFile) -> ParsedInput {
    let data = mf.data();
    match identify_file(data) {
        FileKind::Archive => ParsedInput::Archive(ArchiveFile::parse(mf)),
        FileKind::CoffObj => ParsedInput::Obj(parse_object(mf.name.clone(), data, E::MACHINE, false)),
        FileKind::BigObj => ParsedInput::Obj(parse_object(mf.name.clone(), data, E::MACHINE, true)),
        FileKind::ImportObj => ParsedInput::Import(parse_import_object(mf.name.clone(), data, E::MACHINE)),
        FileKind::Res => ParsedInput::Res(parse_res_bytes(&mf.name, data)),
        FileKind::MsvcGlLtcg => fatal!(
            "{}: MSVC /GL (LTCG/CIL) object files are not supported; recompile without /GL or use Clang LTO",
            mf.name.display()
        ),
        FileKind::LlvmBitcode => ParsedInput::Bitcode(mf.name.clone(), data),
        FileKind::Unknown => fatal!("{}: unknown input file format", mf.name.display()),
    }
}

fn parse_member_bytes<E: Target>(name: PathBuf, data: &'static [u8]) -> ParsedInput {
    match identify_file(data) {
        FileKind::CoffObj => ParsedInput::Obj(parse_object(name, data, E::MACHINE, false)),
        FileKind::BigObj => ParsedInput::Obj(parse_object(name, data, E::MACHINE, true)),
        FileKind::ImportObj => ParsedInput::Import(parse_import_object(name, data, E::MACHINE)),
        FileKind::MsvcGlLtcg => fatal!(
            "{}: MSVC /GL (LTCG/CIL) object files are not supported; recompile without /GL or use Clang LTO",
            name.display()
        ),
        FileKind::LlvmBitcode => ParsedInput::Bitcode(name, data),
        _ => fatal!("{}: unsupported archive member format", name.display()),
    }
}

struct ResolutionState {
    comdat_winners: FxHashMap<SymbolId, (u32, u32)>,
    undef_queue: VecDeque<SymbolId>,
    unresolved_refs: Vec<SymbolId>,
    defaultlib_queue: VecDeque<String>,
    visited_libs: FxHashSet<String>,
    fail_if_mismatch: HashMap<String, String>,
    alternates: Vec<(SymbolId, SymbolId)>,
    weak_externals: Vec<(SymbolId, SymbolId, u32)>,
    /// `(private_id, public_id, fallback_id, characteristics)` for non-ALIAS weak externals.
    private_weaks: Vec<(SymbolId, SymbolId, SymbolId, u32)>,
    /// `(sym_id, is_private)` for weak externals whose tag index pointed to an aux record.
    invalid_weak_aux: Vec<(SymbolId, bool)>,
    /// `(archive_idx, member_offset)` of the member currently being loaded.
    pending_archive_pos: Option<(usize, usize)>,
    /// Archive order `(archive_idx, member_offset)` per loaded `obj_idx`.
    archive_pos: FxHashMap<u32, (usize, usize)>,
    /// Strong non-weak non-comdat definitions emitted from previous LTO rounds.
    retired_lto_strong: FxHashSet<&'static [u8]>,
    /// Symbol names that must be preserved on LTO retry.
    lto_extra_preserve: FxHashSet<&'static [u8]>,
    /// Symbols from `retired_lto_strong` that were requested after LTO codegen.
    lto_retry_needed: bool,
}

impl ResolutionState {
    fn new() -> Self {
        Self {
            comdat_winners: FxHashMap::default(),
            undef_queue: VecDeque::new(),
            unresolved_refs: Vec::new(),
            defaultlib_queue: VecDeque::new(),
            visited_libs: FxHashSet::default(),
            fail_if_mismatch: HashMap::new(),
            alternates: Vec::new(),
            weak_externals: Vec::new(),
            private_weaks: Vec::new(),
            invalid_weak_aux: Vec::new(),
            pending_archive_pos: None,
            archive_pos: FxHashMap::default(),
            retired_lto_strong: FxHashSet::default(),
            lto_extra_preserve: FxHashSet::default(),
            lto_retry_needed: false,
        }
    }
}

fn seed_linker_symbols<E: Target>(ctx: &mut Context<E>) {
    let ib_names: &[&'static [u8]] = if E::IS_64 {
        &[b"__ImageBase"]
    } else {
        &[b"__ImageBase", b"___ImageBase"]
    };
    for &ib_name in ib_names {
        let ib_id = ctx.symbols.get_or_intern(ib_name);
        let sym = &mut ctx.symbols.syms[ib_id as usize];
        sym.kind = SymbolKind::DefinedImageBase;
        sym.file = Some(FileId::Internal);
        sym.value = ctx.image_base;
        sym.rva = 0;
    }

    let mut add_abs = |name: &'static [u8], value: u64| {
        let id = ctx.symbols.get_or_intern(name);
        let sym = &mut ctx.symbols.syms[id as usize];
        sym.kind = SymbolKind::DefinedAbsolute;
        sym.file = Some(FileId::Internal);
        sym.value = value;
        sym.rva = value;
    };

    add_abs(b"__AbsoluteZero", 0);
    add_abs(b"__guard_fids_table", 0);
    add_abs(b"__guard_fids_count", 0);
    add_abs(b"__guard_flags", 0);
    add_abs(b"__guard_iat_table", 0);
    add_abs(b"__guard_iat_count", 0);
    add_abs(b"__guard_longjmp_table", 0);
    add_abs(b"__guard_longjmp_count", 0);
    add_abs(b"__guard_eh_cont_table", 0);
    add_abs(b"__guard_eh_cont_count", 0);
    add_abs(b"__enclave_config", 0);
    add_abs(b"__guard_memcpy_fptr", 0);
    add_abs(b"__volatile_metadata", 0);
    add_abs(b"__safe_se_handler_table", 0);
    add_abs(b"__safe_se_handler_count", 0);
    if !E::IS_64 {
        add_abs(b"___guard_fids_table", 0);
        add_abs(b"___guard_fids_count", 0);
        add_abs(b"___guard_flags", 0);
        add_abs(b"___guard_iat_table", 0);
        add_abs(b"___guard_iat_count", 0);
        add_abs(b"___guard_longjmp_table", 0);
        add_abs(b"___guard_longjmp_count", 0);
        add_abs(b"___guard_eh_cont_table", 0);
        add_abs(b"___guard_eh_cont_count", 0);
        add_abs(b"___enclave_config", 0);
        add_abs(b"___guard_memcpy_fptr", 0);
        add_abs(b"___volatile_metadata", 0);
        add_abs(b"___safe_se_handler_table", 0);
        add_abs(b"___safe_se_handler_count", 0);
    }

    for (name, value) in std::mem::take(&mut ctx.args.abs_defs) {
        add_abs(Vec::leak(name.into_bytes()), value);
    }

    if ctx.args.mingw {
        let img_base_alias = ctx.symbols.get_or_intern(b"__image_base__");
        let sym = &mut ctx.symbols.syms[img_base_alias as usize];
        sym.kind = SymbolKind::DefinedImageBase;
        sym.file = Some(FileId::Internal);
        sym.value = ctx.image_base;
        sym.rva = 0;

        for name in [
            b"__CTOR_LIST__".as_slice(),
            b"___CTOR_LIST__",
            b"__DTOR_LIST__",
            b"___DTOR_LIST__",
            b"__RUNTIME_PSEUDO_RELOC_LIST__",
            b"__RUNTIME_PSEUDO_RELOC_LIST_END__",
            b"__bss_start__",
            b"__bss_end__",
            b"__data_start__",
            b"__data_end__",
            b"__end__",
            b"_end",
            b"__IAT_start__",
            b"__IAT_end__",
        ] {
            let id = ctx.symbols.get_or_intern(name);
            let sym = &mut ctx.symbols.syms[id as usize];
            sym.kind = SymbolKind::DefinedSynthetic;
            sym.file = Some(FileId::Internal);
        }
    }
}

fn flush_pending_directives<E: Target>(ctx: &mut Context<E>, state: &mut ResolutionState) {
    for name in std::mem::take(&mut ctx.args.forced_undefined) {
        let id = ctx.symbols.get_or_intern(Vec::leak(name.into_bytes()));
        ctx.forced_roots.push(id);
        state.undef_queue.push_back(id);
    }
    for (from, to) in std::mem::take(&mut ctx.args.alternate_names) {
        let from_id = ctx.symbols.get_or_intern(Vec::leak(from.into_bytes()));
        let to_id = ctx.symbols.get_or_intern(Vec::leak(to.into_bytes()));
        state.alternates.push((from_id, to_id));
    }
}

#[inline]
fn should_report_lto_duplicate(
    existing_is_archive: bool,
    incoming_is_archive: bool,
    existing_is_weak_or_comdat: bool,
    incoming_is_weak_or_comdat: bool,
) -> bool {
    !existing_is_archive
        && !incoming_is_archive
        && !(existing_is_weak_or_comdat && incoming_is_weak_or_comdat)
}

fn add_object<E: Target>(
    ctx: &mut Context<E>,
    state: &mut ResolutionState,
    mut obj: ObjectFile,
) {
    let obj_idx = ctx.objs.len() as u32;
    if let Some(pos) = state.pending_archive_pos.take() {
        state.archive_pos.insert(obj_idx, pos);
    }

    if ctx.args.strip_debug {
        for sec in &mut obj.sections {
            if sec.base_name.starts_with(b".debug_") {
                sec.live = false;
            }
        }
    }

    if !obj.drectve.is_empty() {
        let added = parse_directives(
            &obj.name,
            obj.drectve,
            &mut ctx.args,
            &mut state.fail_if_mismatch,
        );
        for lib in added {
            state.defaultlib_queue.push_back(lib);
        }
        flush_pending_directives(ctx, state);
    }

    let mut local_to_global: Vec<Option<SymbolId>> = vec![None; obj.num_raw_syms];
    let mut private_weak_pub: FxHashMap<SymbolId, SymbolId> = FxHashMap::default();
    for ext in &obj.ext_symbols {
        let pub_gid = ctx.symbols.get_or_intern(ext.name);
        if ext.sec_num == IMAGE_SYM_UNDEFINED
            && ext.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
            && ext.weak_characteristics != IMAGE_WEAK_EXTERN_SEARCH_ALIAS
        {
            // Non-ALIAS weak externals are private references: they must not define the public symbol.
            let mut s = Symbol::new(ext.name);
            s.kind = SymbolKind::WeakExternal;
            s.file = Some(FileId::Obj(obj_idx));
            s.value = u64::from(ext.weak_characteristics);
            let priv_id = ctx.symbols.syms.len() as SymbolId;
            ctx.symbols.syms.push(s);
            local_to_global[ext.sym_idx as usize] = Some(priv_id);
            obj.reloc_targets[ext.sym_idx as usize] = RelocTarget::Global(priv_id);
            private_weak_pub.insert(priv_id, pub_gid);
        } else {
            local_to_global[ext.sym_idx as usize] = Some(pub_gid);
            obj.reloc_targets[ext.sym_idx as usize] = RelocTarget::Global(pub_gid);
        }
    }

    for sec_idx in 0..obj.sections.len() {
        let sec = &obj.sections[sec_idx];
        if !sec.live || (sec.characteristics & IMAGE_SCN_LNK_COMDAT) == 0 {
            continue;
        }
        if sec.comdat_selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
            continue;
        }
        let Some(leader_raw_idx) = sec.comdat_leader_sym else {
            continue;
        };
        let Some(leader_gid) = local_to_global[leader_raw_idx as usize] else {
            continue;
        };

        if let Some(&(win_obj, win_sec)) = state.comdat_winners.get(&leader_gid) {
            let winner = &ctx.objs[win_obj as usize].sections[win_sec as usize];
            let incoming_sel = sec.comdat_selection;
            let winner_sel = winner.comdat_selection;

            if incoming_sel == IMAGE_COMDAT_SELECT_NODUPLICATES
                || winner_sel == IMAGE_COMDAT_SELECT_NODUPLICATES
            {
                error!(
                    "duplicate COMDAT symbol: {} in {} and {}",
                    String::from_utf8_lossy(ctx.symbols.syms[leader_gid as usize].name),
                    ctx.objs[win_obj as usize].name.display(),
                    obj.name.display()
                );
                obj.sections[sec_idx].live = false;
                continue;
            }

            if incoming_sel == IMAGE_COMDAT_SELECT_SAME_SIZE && sec.raw_size != winner.raw_size {
                error!(
                    "COMDAT size mismatch for {}: {} vs {}",
                    String::from_utf8_lossy(ctx.symbols.syms[leader_gid as usize].name),
                    winner.raw_size,
                    sec.raw_size
                );
                obj.sections[sec_idx].live = false;
                continue;
            }

            if incoming_sel == IMAGE_COMDAT_SELECT_EXACT_MATCH
                && (sec.raw_size != winner.raw_size || sec.data != winner.data)
            {
                error!(
                    "COMDAT exact-match content mismatch for {}",
                    String::from_utf8_lossy(ctx.symbols.syms[leader_gid as usize].name),
                );
                obj.sections[sec_idx].live = false;
                continue;
            }

            // Prefer standalone object over archive member, and LARGEST over ANY.
            let winner_is_archive = ctx.objs[win_obj as usize].is_archive_member;
            let replace_winner = if winner_is_archive && !obj.is_archive_member {
                true
            } else if !winner_is_archive && obj.is_archive_member {
                false
            } else {
                match (winner_sel, incoming_sel) {
                    (IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_LARGEST) => true,
                    (IMAGE_COMDAT_SELECT_LARGEST, IMAGE_COMDAT_SELECT_ANY) => false,
                    (_, IMAGE_COMDAT_SELECT_LARGEST) if sec.raw_size > winner.raw_size => true,
                    _ => false,
                }
            };
            if replace_winner {
                ctx.objs[win_obj as usize].sections[win_sec as usize].live = false;
                propagate_associative(&mut ctx.objs[win_obj as usize]);
                state.comdat_winners.insert(leader_gid, (obj_idx, sec_idx as u32));
            } else {
                obj.sections[sec_idx].live = false;
            }
        } else {
            state.comdat_winners.insert(leader_gid, (obj_idx, sec_idx as u32));
        }
    }

    propagate_associative(&mut obj);

    for ext in &obj.ext_symbols {
        let gid = local_to_global[ext.sym_idx as usize].unwrap();
        if ext.sec_num > 0 {
            let sec_idx = (ext.sec_num - 1) as usize;
            if !obj.sections.get(sec_idx).is_some_and(|s| s.live) {
                continue;
            }
            let sym = &mut ctx.symbols.syms[gid as usize];
            let incoming_is_comdat =
                (obj.sections[sec_idx].characteristics & IMAGE_SCN_LNK_COMDAT) != 0;
            match sym.kind {
                SymbolKind::Undefined
                | SymbolKind::DefinedCommon
                | SymbolKind::WeakExternal
                | SymbolKind::Alias(_) => {
                    sym.kind = SymbolKind::DefinedSection;
                    sym.file = Some(FileId::Obj(obj_idx));
                    sym.index = sec_idx as u32;
                    sym.value = u64::from(ext.value);
                    sym.comdat_selection = obj.sections[sec_idx].comdat_selection;
                }
                SymbolKind::DefinedLto => {
                    let existing_is_archive = matches!(
                        sym.file,
                        Some(FileId::Lto(mi)) if ctx.lto_modules[mi as usize].is_archive_member
                    );
                    if sym.value == 1 || (sym.value == 2 && incoming_is_comdat) {
                        sym.kind = SymbolKind::DefinedSection;
                        sym.file = Some(FileId::Obj(obj_idx));
                        sym.index = sec_idx as u32;
                        sym.value = u64::from(ext.value);
                        sym.comdat_selection = obj.sections[sec_idx].comdat_selection;
                    } else if should_report_lto_duplicate(
                        existing_is_archive,
                        obj.is_archive_member,
                        sym.value == 1,
                        incoming_is_comdat,
                    ) {
                        if ctx.args.force_multiple {
                            warn!(
                                "duplicate symbol: {} in {}",
                                String::from_utf8_lossy(sym.name),
                                obj.name.display()
                            );
                        } else {
                            error!(
                                "duplicate symbol: {} in {}",
                                String::from_utf8_lossy(sym.name),
                                obj.name.display()
                            );
                        }
                    }
                }
                SymbolKind::DefinedSection => {
                    let local_comdat_leader = incoming_is_comdat
                        && obj.sections[sec_idx]
                            .comdat_leader_sym
                            .is_some_and(|raw| {
                                local_to_global.get(raw as usize).copied().flatten().is_none()
                            });
                    if incoming_is_comdat && sym.comdat_selection != 0 && !local_comdat_leader {
                        if state.comdat_winners.get(&gid) == Some(&(obj_idx, sec_idx as u32)) {
                            sym.file = Some(FileId::Obj(obj_idx));
                            sym.index = sec_idx as u32;
                            sym.value = u64::from(ext.value);
                            sym.comdat_selection = obj.sections[sec_idx].comdat_selection;
                        }
                    } else {
                        let prev_owner = match sym.file {
                            Some(FileId::Obj(oi)) => ctx.objs[oi as usize].name.display().to_string(),
                            Some(FileId::Lto(mi)) => ctx.lto_modules[mi as usize].name.display().to_string(),
                            Some(FileId::Import(ii)) => ctx.imports[ii as usize].name.display().to_string(),
                            _ => "<internal>".to_owned(),
                        };
                        if ctx.args.force_multiple {
                            warn!(
                                "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                                String::from_utf8_lossy(sym.name),
                                prev_owner,
                                obj.name.display()
                            );
                        } else {
                            error!(
                                "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                                String::from_utf8_lossy(sym.name),
                                prev_owner,
                                obj.name.display()
                            );
                        }
                    }
                }
                SymbolKind::DefinedAbsolute
                | SymbolKind::DefinedImageBase
                | SymbolKind::DefinedSynthetic
                | SymbolKind::ImportSlot
                | SymbolKind::ImportThunk
                | SymbolKind::ImportDataPseudo => {
                    if sym.file == Some(FileId::Internal) {
                        sym.kind = SymbolKind::DefinedSection;
                        sym.file = Some(FileId::Obj(obj_idx));
                        sym.index = sec_idx as u32;
                        sym.value = u64::from(ext.value);
                        sym.comdat_selection = obj.sections[sec_idx].comdat_selection;
                    } else {
                        let prev_owner = match sym.file {
                            Some(FileId::Obj(oi)) => ctx.objs[oi as usize].name.display().to_string(),
                            Some(FileId::Lto(mi)) => ctx.lto_modules[mi as usize].name.display().to_string(),
                            Some(FileId::Import(ii)) => ctx.imports[ii as usize].name.display().to_string(),
                            _ => "<internal>".to_owned(),
                        };
                        if ctx.args.force_multiple {
                            warn!(
                                "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                                String::from_utf8_lossy(sym.name),
                                prev_owner,
                                obj.name.display()
                            );
                        } else {
                            error!(
                                "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                                String::from_utf8_lossy(sym.name),
                                prev_owner,
                                obj.name.display()
                            );
                        }
                    }
                }
            }
        } else if ext.sec_num == IMAGE_SYM_ABSOLUTE {
            let sym = &mut ctx.symbols.syms[gid as usize];
            let is_guard = sym.file == Some(FileId::Internal)
                && (sym.name.starts_with(b"__guard_") || sym.name.starts_with(b"___guard_"));
            if is_guard && ext.value != 0 {
                error!(
                    "duplicate symbol: {}\n>>> defined in {}\n>>> defined by the linker",
                    String::from_utf8_lossy(sym.name),
                    obj.name.display()
                );
            } else if !sym.is_strong() || sym.file == Some(FileId::Internal) {
                sym.kind = SymbolKind::DefinedAbsolute;
                sym.file = Some(FileId::Obj(obj_idx));
                sym.value = u64::from(ext.value);
                sym.rva = u64::from(ext.value);
            }
        } else if ext.sec_num == IMAGE_SYM_UNDEFINED {
            if ext.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                let target_raw = ext.weak_tag_index.unwrap_or(0) as usize;
                let target_gid = local_to_global.get(target_raw).and_then(|o| *o).or_else(|| {
                    match obj.reloc_targets.get(target_raw).copied() {
                        Some(RelocTarget::Section { sec_idx, value }) => {
                            let mut s = Symbol::new(b"<weak-static-target>");
                            s.kind = SymbolKind::DefinedSection;
                            s.file = Some(FileId::Obj(obj_idx));
                            s.index = sec_idx;
                            s.value = value;
                            let id = ctx.symbols.syms.len() as SymbolId;
                            ctx.symbols.syms.push(s);
                            Some(id)
                        }
                        Some(RelocTarget::Absolute(val)) => {
                            let mut s = Symbol::new(b"<weak-abs-target>");
                            s.kind = SymbolKind::DefinedAbsolute;
                            s.file = Some(FileId::Obj(obj_idx));
                            s.value = val;
                            s.rva = val;
                            let id = ctx.symbols.syms.len() as SymbolId;
                            ctx.symbols.syms.push(s);
                            Some(id)
                        }
                        _ => None,
                    }
                });
                if let Some(tgid) = target_gid {
                    if let Some(&pub_gid) = private_weak_pub.get(&gid) {
                        ctx.symbols.syms[gid as usize].index = tgid;
                        state.private_weaks.push((
                            gid,
                            pub_gid,
                            tgid,
                            ext.weak_characteristics,
                        ));
                    } else {
                        let sym = &mut ctx.symbols.syms[gid as usize];
                        if matches!(sym.kind, SymbolKind::Undefined) {
                            sym.kind = SymbolKind::WeakExternal;
                            sym.file = Some(FileId::Obj(obj_idx));
                            sym.index = tgid;
                            sym.value = u64::from(ext.weak_characteristics);
                            state.weak_externals.push((gid, tgid, ext.weak_characteristics));
                        }
                    }
                } else {
                    let is_private = private_weak_pub.contains_key(&gid);
                    state.invalid_weak_aux.push((gid, is_private));
                }
            } else if ext.value > 0 {
                let size = u64::from(ext.value);
                let align = 1u32 << (63 - size.leading_zeros()).min(5);
                let sym = &mut ctx.symbols.syms[gid as usize];
                match sym.kind {
                    SymbolKind::Undefined | SymbolKind::WeakExternal | SymbolKind::DefinedImageBase => {
                        sym.kind = SymbolKind::DefinedCommon;
                        sym.file = Some(FileId::Obj(obj_idx));
                        sym.value = size;
                        sym.common_align = align;
                    }
                    SymbolKind::DefinedCommon => {
                        if size > sym.value {
                            sym.value = size;
                            sym.file = Some(FileId::Obj(obj_idx));
                        }
                        sym.common_align = sym.common_align.max(align);
                    }
                    _ => {}
                }
            } else if !ctx.symbols.syms[gid as usize].is_defined() {
                state.undef_queue.push_back(gid);
            }
        }
    }

    ctx.objs.push(obj);
}

fn propagate_associative(obj: &mut ObjectFile) {
    loop {
        let mut changed = false;
        for i in 0..obj.sections.len() {
            if obj.sections[i].live
                && let Some(target) = obj.sections[i].comdat_assoc_sec
            {
                let target_live = obj.sections.get(target as usize).is_some_and(|s| s.live);
                if !target_live {
                    obj.sections[i].live = false;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn add_bitcode<E: Target>(
    ctx: &mut Context<E>,
    state: &mut ResolutionState,
    name: PathBuf,
    data: &'static [u8],
    is_archive_member: bool,
) {
    let plugin = *ctx
        .lto_plugin
        .get_or_insert_with(|| crate::lto::load_plugin(ctx.args.lto_library.as_deref()));
    let mut module = crate::lto::parse_bitcode_module::<E>(plugin, name, data);
    module.is_archive_member = is_archive_member;
    if !module.drectve.is_empty() {
        let added = parse_directives(
            &module.name,
            module.drectve,
            &mut ctx.args,
            &mut state.fail_if_mismatch,
        );
        for lib in added {
            state.defaultlib_queue.push_back(lib);
        }
        flush_pending_directives(ctx, state);
    }

    let mod_idx = ctx.lto_modules.len() as u32;
    for entry in &module.syms {
        let gid = ctx.symbols.get_or_intern(entry.name);
        let sym = &mut ctx.symbols.syms[gid as usize];
        if entry.is_defined {
            let incoming_coalescible = entry.is_weak || entry.is_common || entry.is_comdat;
            let incoming_tag = if entry.is_comdat {
                2u64
            } else if entry.is_weak || entry.is_common {
                1u64
            } else {
                0u64
            };
            let replace = match sym.kind {
                SymbolKind::Undefined | SymbolKind::WeakExternal | SymbolKind::Alias(_) => true,
                SymbolKind::DefinedCommon => !entry.is_common,
                SymbolKind::DefinedLto => !incoming_coalescible && sym.value == 1,
                _ => sym.file == Some(FileId::Internal),
            };
            if replace {
                sym.kind = SymbolKind::DefinedLto;
                sym.file = Some(FileId::Lto(mod_idx));
                sym.index = 0;
                sym.value = incoming_tag;
            } else {
                let is_dup = match sym.kind {
                    SymbolKind::DefinedSection => {
                        let existing_is_archive = matches!(sym.file, Some(FileId::Obj(oi)) if ctx.objs[oi as usize].is_archive_member);
                        let existing_comdat = sym.comdat_selection != 0;
                        should_report_lto_duplicate(
                            existing_is_archive,
                            is_archive_member,
                            existing_comdat,
                            incoming_coalescible,
                        )
                    }
                    SymbolKind::DefinedLto => {
                        let existing_is_archive = matches!(sym.file, Some(FileId::Lto(mi)) if ctx.lto_modules[mi as usize].is_archive_member);
                        let both_comdat = sym.value == 2 && incoming_tag == 2;
                        let any_weak = sym.value == 1 || incoming_tag == 1;
                        !both_comdat
                            && !any_weak
                            && should_report_lto_duplicate(
                                existing_is_archive,
                                is_archive_member,
                                false,
                                false,
                            )
                    }
                    _ => false,
                };
                if is_dup {
                    if ctx.args.force_multiple {
                        warn!(
                            "duplicate symbol: {} in {}",
                            String::from_utf8_lossy(sym.name),
                            module.name.display()
                        );
                    } else {
                        error!(
                            "duplicate symbol: {} in {}",
                            String::from_utf8_lossy(sym.name),
                            module.name.display()
                        );
                    }
                }
            }
        } else if !sym.is_defined() {
            state.undef_queue.push_back(gid);
        }
    }
    ctx.lto_modules.push(module);
}

fn add_import<E: Target>(ctx: &mut Context<E>, mut imp: ImportMember) {
    let imp_idx = ctx.imports.len() as u32;
    let imp_gid = ctx.symbols.get_or_intern(imp.imp_name);
    imp.imp_sym_id = imp_gid;
    {
        let sym = &mut ctx.symbols.syms[imp_gid as usize];
        if !sym.is_strong() {
            sym.kind = SymbolKind::ImportSlot;
            sym.file = Some(FileId::Import(imp_idx));
            sym.index = imp_idx;
        } else {
            let msg = format!(
                "duplicate symbol: {} in {}",
                String::from_utf8_lossy(sym.name),
                String::from_utf8_lossy(imp.dll_name)
            );
            if ctx.args.force_multiple {
                warn!("{msg}");
            } else {
                error!("{msg}");
            }
        }
    }
    if imp.import_type == IMPORT_CODE {
        let gid = ctx.symbols.get_or_intern(imp.symbol_name);
        imp.sym_id = Some(gid);
        let sym = &mut ctx.symbols.syms[gid as usize];
        if !sym.is_strong() {
            sym.kind = SymbolKind::ImportThunk;
            sym.file = Some(FileId::Import(imp_idx));
            sym.index = imp_idx;
        } else {
            let msg = format!(
                "duplicate symbol: {} in {}",
                String::from_utf8_lossy(sym.name),
                String::from_utf8_lossy(imp.dll_name)
            );
            if ctx.args.force_multiple {
                warn!("{msg}");
            } else {
                error!("{msg}");
            }
        }
    }
    ctx.imports.push(imp);
}

fn try_register_import_table_obj<E: Target>(ctx: &mut Context<E>, obj: &ObjectFile) -> bool {
    if obj.sections.is_empty() || !obj.sections.iter().all(|s| s.base_name == b".idata") {
        return false;
    }
    let mut defs = obj.ext_symbols.iter().filter(|s| s.sec_num > 0);
    let Some(def) = defs.next() else {
        return false;
    };
    if defs.next().is_some() {
        return false;
    }
    let sec_idx = (def.sec_num - 1) as usize;
    let Some(sec) = obj.sections.get(sec_idx) else {
        return false;
    };
    let kind = match sec.name {
        b".idata$2" if def.name.starts_with(b"__IMPORT_DESCRIPTOR_") => {
            let Some(idata6) = obj.sections.iter().find(|s| s.name == b".idata$6") else {
                return false;
            };
            let end = idata6.data.iter().position(|&b| b == 0).unwrap_or(idata6.data.len());
            if end == 0 {
                return false;
            }
            crate::context::ImportTableKind::Descriptor(&idata6.data[..end])
        }
        b".idata$3" if def.name == b"__NULL_IMPORT_DESCRIPTOR" => {
            crate::context::ImportTableKind::NullDescriptor
        }
        b".idata$5" => {
            let Some(stem) = def.name.strip_prefix(b"\x7f").and_then(|r| r.strip_suffix(b"_NULL_THUNK_DATA")) else {
                return false;
            };
            crate::context::ImportTableKind::NullThunk(stem)
        }
        _ => return false,
    };
    let gid = ctx.symbols.get_or_intern(def.name);
    let sym = &mut ctx.symbols.syms[gid as usize];
    if !sym.is_strong() {
        sym.kind = SymbolKind::DefinedSynthetic;
        sym.file = Some(FileId::Internal);
        ctx.idata.table_syms.push((gid, kind));
    }
    true
}

fn consume_parsed_non_container<E: Target>(
    ctx: &mut Context<E>,
    state: &mut ResolutionState,
    item: ParsedInput,
    is_archive_member: bool,
) {
    match item {
        ParsedInput::Obj(mut obj) => {
            if is_archive_member && try_register_import_table_obj(ctx, &obj) {
                return;
            }
            if ctx.args.fat_lto_objects
                && let Some(bitcode) = obj.llvm_lto_bitcode
            {
                add_bitcode(ctx, state, obj.name, bitcode, is_archive_member);
            } else {
                obj.is_archive_member = is_archive_member;
                add_object(ctx, state, obj);
            }
        }
        ParsedInput::Bitcode(bname, data) => {
            add_bitcode(ctx, state, bname, data, is_archive_member)
        }
        ParsedInput::Import(imp) => add_import(ctx, imp),
        ParsedInput::Archive(_) | ParsedInput::Res(_) => unreachable!(),
    }
}

fn open_default_libs<E: Target>(ctx: &mut Context<E>, state: &mut ResolutionState) -> bool {
    let mut batch = Vec::new();
    while let Some(lib_name) = state.defaultlib_queue.pop_front() {
        if ctx.args.nodefaultlib_all || ctx.args.no_default_libs.contains(&lib_name) {
            continue;
        }
        if !state.visited_libs.insert(lib_name.clone()) {
            continue;
        }
        let Some(path) = find_library(&lib_name, &ctx.args.lib_paths) else {
            fatal!("cannot open {lib_name}");
        };
        let canonical = path.to_string_lossy().to_ascii_lowercase();
        if canonical != lib_name && !state.visited_libs.insert(canonical) {
            continue;
        }
        if ctx.args.verbose {
            notice!("mold-coff: loading defaultlib {}", path.display());
        }
        batch.push(path);
    }

    if batch.is_empty() {
        return false;
    }

    let mapped: Vec<(&PathBuf, &'static MappedFile)> =
        batch.iter().map(|path| (path, MappedFile::must_open(path))).collect();
    if crate::repro::enabled() {
        for (path, mf) in &mapped {
            crate::repro::record(path, mf.data());
        }
    }
    let parsed: Vec<ParsedInput> = if mapped.len() >= 2 {
        mapped.par_iter().map(|(_, mf)| parse_mapped_input::<E>(mf)).collect()
    } else {
        mapped.iter().map(|(_, mf)| parse_mapped_input::<E>(mf)).collect()
    };

    let mut added_archive = false;
    for input in parsed {
        match input {
            ParsedInput::Archive(ar) => {
                ctx.archives.push(ar);
                added_archive = true;
            }
            ParsedInput::Res(res) => ctx.resources.extend(res),
            other => {
                consume_parsed_non_container(ctx, state, other, true);
                added_archive = true;
            }
        }
    }
    added_archive
}

fn sym_satisfied_for_archive(sym: &Symbol) -> bool {
    sym.is_defined()
        || (sym.kind == SymbolKind::WeakExternal
            && sym.value != u64::from(IMAGE_WEAK_EXTERN_SEARCH_LIBRARY))
}

fn pull_archives<E: Target>(ctx: &mut Context<E>, state: &mut ResolutionState) -> bool {
    let mut loaded_any = false;
    let mut imp_buf = Vec::new();
    let mut pending: Vec<SymbolId> = Vec::new();
    let mut next_pending: Vec<SymbolId> = Vec::new();
    while !state.undef_queue.is_empty() || !pending.is_empty() {
        while let Some(sym_id) = state.undef_queue.pop_front() {
            if !sym_satisfied_for_archive(&ctx.symbols.syms[sym_id as usize]) {
                pending.push(sym_id);
            }
        }
        if pending.is_empty() {
            break;
        }
        // Scan archives in command-line order so earlier libraries satisfy
        // references before later ones (matching link.exe / lld-link).
        let mut loaded_this_pass = false;
        let mut restart_from_zero = false;
        for ar_idx in 0..ctx.archives.len() {
            if pending.is_empty() {
                break;
            }
            let mut loaded_from_ar = false;
            next_pending.clear();
            for &sym_id in &pending {
                if sym_satisfied_for_archive(&ctx.symbols.syms[sym_id as usize]) {
                    continue;
                }
                let sym_name = ctx.symbols.syms[sym_id as usize].name;
                if state.retired_lto_strong.contains(sym_name) {
                    // Retired strong bitcode definition takes precedence over lazy archive members.
                    state.lto_extra_preserve.insert(sym_name);
                    state.lto_retry_needed = true;
                    continue;
                }
                let strip_imp = sym_name.strip_prefix(b"__imp_");
                let has_imp =
                    if (ctx.args.mingw || !ctx.lto_modules.is_empty()) && strip_imp.is_none() {
                        imp_buf.clear();
                        imp_buf.extend_from_slice(b"__imp_");
                        imp_buf.extend_from_slice(sym_name);
                        true
                    } else {
                        false
                    };
                let ar = &ctx.archives[ar_idx];
                let lookup_off = ar
                    .lookup(sym_name)
                    .or_else(|| strip_imp.and_then(|base| ar.lookup(base)))
                    .or_else(|| if has_imp { ar.lookup(&imp_buf) } else { None });
                if let Some(off) = lookup_off
                    && !ar.loaded_offsets.contains(&off)
                {
                    ctx.archives[ar_idx].loaded_offsets.insert(off);
                    if let Some((member_name, member_bytes)) = ctx.archives[ar_idx].read_member(off)
                    {
                        if ctx.args.verbose {
                            notice!(
                                "mold-coff: loaded {} for {}",
                                member_name.display(),
                                String::from_utf8_lossy(sym_name)
                            );
                        }
                        state.pending_archive_pos = Some((ar_idx, off));
                        consume_parsed_non_container(
                            ctx,
                            state,
                            parse_member_bytes::<E>(member_name, member_bytes),
                            true,
                        );
                        state.pending_archive_pos = None;
                        loaded_any = true;
                        loaded_this_pass = true;
                        loaded_from_ar = true;
                        continue;
                    }
                }
                next_pending.push(sym_id);
            }
            std::mem::swap(&mut pending, &mut next_pending);
            if loaded_from_ar && !state.undef_queue.is_empty() && ar_idx > 0 {
                restart_from_zero = true;
                break;
            }
        }
        if !loaded_this_pass {
            state.unresolved_refs.extend(pending.drain(..));
            break;
        }
        if !restart_from_zero && state.undef_queue.is_empty() {
            state.unresolved_refs.extend(pending.drain(..));
            break;
        }
    }
    loaded_any
}

fn select_entry_symbol<E: Target>(ctx: &mut Context<E>) -> Option<SymbolId> {
    if ctx.args.no_entry {
        if ctx.args.subsystem == Subsystem::Unknown {
            ctx.args.subsystem = if ctx.args.dll {
                Subsystem::Windows
            } else {
                Subsystem::Console
            };
        }
        return None;
    }

    let is_defined = |name: &[u8]| {
        ctx.symbols.lookup(name).is_some_and(|id| ctx.symbols.syms[id as usize].is_defined())
    };
    let in_archive = |name: &[u8]| ctx.archives.iter().any(|ar| ar.lookup(name).is_some());

    if let Some(entry) = &ctx.args.entry {
        if ctx.args.subsystem == Subsystem::Unknown {
            ctx.args.subsystem = if ctx.args.dll {
                Subsystem::Windows
            } else {
                let console_mains = [b"main".as_slice(), b"wmain", b"mainCRTStartup", b"wmainCRTStartup", b"_main", b"_wmain"];
                let gui_mains = [b"WinMain".as_slice(), b"wWinMain", b"WinMainCRTStartup", b"wWinMainCRTStartup", b"_WinMain@16", b"_wWinMain@16"];
                if console_mains.iter().any(|n| is_defined(n)) {
                    Subsystem::Console
                } else if gui_mains.iter().any(|n| is_defined(n)) {
                    Subsystem::Windows
                } else {
                    Subsystem::Console
                }
            };
        }
        if is_defined(entry.as_bytes()) || in_archive(entry.as_bytes()) {
            let name: &'static [u8] = Vec::leak(entry.clone().into_bytes());
            return Some(ctx.symbols.get_or_intern(name));
        }
        // Match link.exe / origin/main: allow undecorated C++ entry names (exact/weak/alias beats mangled).
        if !entry.starts_with('?') && ctx.symbols.lookup(entry.as_bytes()).is_none() {
            let mut prefix = Vec::with_capacity(entry.len() + 2);
            prefix.push(b'?');
            prefix.extend_from_slice(entry.as_bytes());
            prefix.push(b'@');
            if let Some(id) = ctx
                .symbols
                .syms
                .iter()
                .enumerate()
                .find(|(_, s)| s.is_defined() && s.name.starts_with(&prefix))
                .map(|(i, _)| i as SymbolId)
            {
                return Some(id);
            }
        }
        if E::IS_64 {
            let name: &'static [u8] = Vec::leak(entry.clone().into_bytes());
            return Some(ctx.symbols.get_or_intern(name));
        }
        if !entry.starts_with('_') && !entry.starts_with('@') {
            let candidates = [
                format!("_{entry}"),
                format!("_{entry}@12"),
                format!("_{entry}@16"),
                format!("_{entry}@8"),
                format!("_{entry}@4"),
                format!("_{entry}@0"),
            ];
            for cand in &candidates {
                if is_defined(cand.as_bytes()) || in_archive(cand.as_bytes()) {
                    let name: &'static [u8] = Vec::leak(cand.clone().into_bytes());
                    return Some(ctx.symbols.get_or_intern(name));
                }
            }
            let name: &'static [u8] = Vec::leak(format!("_{entry}").into_bytes());
            return Some(ctx.symbols.get_or_intern(name));
        }
        let name: &'static [u8] = Vec::leak(entry.clone().into_bytes());
        return Some(ctx.symbols.get_or_intern(name));
    }

    if ctx.args.dll {
        if ctx.args.subsystem == Subsystem::Unknown {
            ctx.args.subsystem = Subsystem::Windows;
        }
        let name: &'static [u8] = if !E::IS_64 {
            if is_defined(b"__DllMainCRTStartup@12") || in_archive(b"__DllMainCRTStartup@12") {
                b"__DllMainCRTStartup@12"
            } else if is_defined(b"DllMainCRTStartup") && !is_defined(b"_DllMainCRTStartup") {
                b"DllMainCRTStartup"
            } else {
                b"_DllMainCRTStartup"
            }
        } else if is_defined(b"DllMainCRTStartup") && !is_defined(b"_DllMainCRTStartup") {
            b"DllMainCRTStartup"
        } else {
            b"_DllMainCRTStartup"
        };
        return Some(ctx.symbols.get_or_intern(name));
    }

    let (entry_name, default_sub): (&'static [u8], Subsystem) = if !E::IS_64 {
        if is_defined(b"_main") || is_defined(b"_mainCRTStartup") || in_archive(b"_mainCRTStartup") {
            (b"_mainCRTStartup", Subsystem::Console)
        } else if is_defined(b"_wmain") || is_defined(b"_wmainCRTStartup") || in_archive(b"_wmainCRTStartup") {
            (b"_wmainCRTStartup", Subsystem::Console)
        } else if is_defined(b"_WinMain@16") || is_defined(b"_WinMainCRTStartup") || in_archive(b"_WinMainCRTStartup") {
            (b"_WinMainCRTStartup", Subsystem::Windows)
        } else if is_defined(b"_wWinMain@16") || is_defined(b"_wWinMainCRTStartup") || in_archive(b"_wWinMainCRTStartup") {
            (b"_wWinMainCRTStartup", Subsystem::Windows)
        } else if is_defined(b"main") || is_defined(b"mainCRTStartup") {
            (b"mainCRTStartup", Subsystem::Console)
        } else {
            (b"_mainCRTStartup", Subsystem::Console)
        }
    } else if is_defined(b"main") {
        (b"mainCRTStartup", Subsystem::Console)
    } else if is_defined(b"wmain") {
        (b"wmainCRTStartup", Subsystem::Console)
    } else if is_defined(b"WinMain") {
        (b"WinMainCRTStartup", Subsystem::Windows)
    } else if is_defined(b"wWinMain") {
        (b"wWinMainCRTStartup", Subsystem::Windows)
    } else if in_archive(b"main") {
        (b"mainCRTStartup", Subsystem::Console)
    } else if in_archive(b"wmain") {
        (b"wmainCRTStartup", Subsystem::Console)
    } else if in_archive(b"WinMain") {
        (b"WinMainCRTStartup", Subsystem::Windows)
    } else if in_archive(b"wWinMain") {
        (b"wWinMainCRTStartup", Subsystem::Windows)
    } else if is_defined(b"mainCRTStartup") {
        (b"mainCRTStartup", Subsystem::Console)
    } else if is_defined(b"wmainCRTStartup") {
        (b"wmainCRTStartup", Subsystem::Console)
    } else if is_defined(b"WinMainCRTStartup") {
        (b"WinMainCRTStartup", Subsystem::Windows)
    } else if is_defined(b"wWinMainCRTStartup") {
        (b"wWinMainCRTStartup", Subsystem::Windows)
    } else {
        (b"mainCRTStartup", Subsystem::Console)
    };

    if ctx.args.subsystem == Subsystem::Unknown {
        ctx.args.subsystem = default_sub;
    }
    Some(ctx.symbols.get_or_intern(entry_name))
}

pub fn read_and_resolve<E: Target>(ctx: &mut Context<E>) {
    let _t = ctx.timer("read_and_resolve");

    let def_files = std::mem::take(&mut ctx.args.def_files);
    for def_path in def_files {
        let def = parse_def_file(&def_path);
        if def.is_dll {
            ctx.args.dll = true;
        }
        if ctx.args.output.is_none() {
            if let Some(out_name) = def.output_name {
                ctx.args.output = Some(PathBuf::from(out_name));
            } else if let Some(stem) = def_path.file_stem() {
                let ext = if ctx.args.dll { "dll" } else { "exe" };
                ctx.args.output = Some(PathBuf::from(stem).with_extension(ext));
            }
        }
        if ctx.args.image_base.is_none()
            && let Some(base) = def.base_address
        {
            ctx.args.image_base = Some(base);
            ctx.image_base = base;
        }
        if let Some(sr) = def.stack_reserve {
            ctx.args.stack_reserve = sr;
        }
        if let Some(sc) = def.stack_commit {
            ctx.args.stack_commit = sc;
        }
        if let Some(hr) = def.heap_reserve {
            ctx.args.heap_reserve = hr;
        }
        if let Some(hc) = def.heap_commit {
            ctx.args.heap_commit = hc;
        }
        ctx.args.exports.extend(def.exports);
    }

    if ctx.args.dll && ctx.args.image_base.is_none() {
        ctx.image_base = E::DEFAULT_DLL_IMAGE_BASE;
    }

    seed_linker_symbols(ctx);

    let mut state = ResolutionState::new();
    for lib in std::mem::take(&mut ctx.args.default_libs) {
        state.defaultlib_queue.push_back(lib);
    }
    flush_pending_directives(ctx, &mut state);

    let mut queued_export_count = 0usize;
    let queue_new_exports = |ctx: &mut Context<E>, state: &mut ResolutionState, cursor: &mut usize| {
        while *cursor < ctx.args.exports.len() {
            let exp = &ctx.args.exports[*cursor];
            if exp.forward_to.is_none() {
                let target = exp.ext_name.as_deref().unwrap_or(&exp.name).to_owned();
                let id = ctx.symbols.get_or_intern(Vec::leak(target.into_bytes()));
                if !ctx.symbols.syms[id as usize].is_defined() {
                    state.undef_queue.push_back(id);
                }
            }
            *cursor += 1;
        }
    };
    queue_new_exports(ctx, &mut state, &mut queued_export_count);

    let input_paths: Vec<PathBuf> = ctx
        .args
        .inputs
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            if let Some(found) = find_library(&p.to_string_lossy(), &ctx.args.lib_paths) {
                found
            } else if p.extension().is_none() {
                let ext = if ctx.args.whole_archive_indices.contains(&idx) { "lib" } else { "obj" };
                let with_ext = p.with_extension(ext);
                if let Some(found) = find_library(&with_ext.to_string_lossy(), &ctx.args.lib_paths) {
                    found
                } else {
                    fatal!("cannot open input file: {}", p.display());
                }
            } else {
                fatal!("cannot open input file: {}", p.display());
            }
        })
        .collect();

    // Deduplicate repeated CLI input paths while preserving `/wholearchive` flags.
    let mut seen_inputs: FxHashSet<String> = FxHashSet::default();
    let mut unique_inputs: Vec<(usize, PathBuf)> = Vec::with_capacity(input_paths.len());
    for (idx, p) in input_paths.into_iter().enumerate() {
        let cleaned = mold_common::path::clean_path(&p);
        let key = cleaned.to_string_lossy().to_ascii_lowercase();
        if seen_inputs.insert(key) {
            unique_inputs.push((idx, p));
        }
    }
    let input_indices: Vec<usize> = unique_inputs.iter().map(|(i, _)| *i).collect();
    let input_paths: Vec<PathBuf> = unique_inputs.into_iter().map(|(_, p)| p).collect();

    for p in &input_paths {
        let norm = normalize_lib_name(&p.file_name().unwrap_or_default().to_string_lossy());
        state.visited_libs.insert(norm);
        state.visited_libs.insert(p.to_string_lossy().to_ascii_lowercase());
    }

    let mapped: Vec<&'static MappedFile> =
        input_paths.par_iter().map(MappedFile::must_open).collect();
    if crate::repro::enabled() {
        for (path, mf) in input_paths.iter().zip(&mapped) {
            crate::repro::record(path, mf.data());
        }
    }
    let parsed: Vec<ParsedInput> = mapped.par_iter().map(|mf| parse_mapped_input::<E>(mf)).collect();

    for (pos, item) in parsed.into_iter().enumerate() {
        let idx = input_indices[pos];
        match item {
            ParsedInput::Res(res) => ctx.resources.extend(res),
            ParsedInput::Archive(ar) => {
                let fname_lower = input_paths[pos]
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_whole = ctx.args.whole_archive_all
                    || ctx.args.whole_archive_indices.contains(&idx)
                    || ctx.args.whole_archive_libs.contains(&fname_lower)
                    || ctx.args.whole_archive_libs.contains(&normalize_lib_name(&fname_lower));
                if is_whole {
                    let members = ar.member_offsets();
                    let mut kept_lazy = false;
                    for (off, member_name) in members {
                        if member_name.ends_with(b".rmeta") {
                            continue;
                        }
                        if let Some((full_name, member_bytes)) = ar.read_member(off) {
                            let parsed_member = parse_member_bytes::<E>(full_name, member_bytes);
                            let is_import_member = match &parsed_member {
                                ParsedInput::Import(_) => true,
                                ParsedInput::Obj(obj) => {
                                    let is_table_sym = obj.ext_symbols.iter().any(|s| {
                                        s.sec_num > 0
                                            && (s.name.starts_with(b"__IMPORT_DESCRIPTOR_")
                                                || s.name == b"__NULL_IMPORT_DESCRIPTOR"
                                                || (s.name.starts_with(b"\x7f")
                                                    && s.name.ends_with(b"_NULL_THUNK_DATA")))
                                    });
                                    is_table_sym
                                        || (!obj.sections.is_empty()
                                            && obj.sections.iter().all(|s| {
                                                s.base_name == b".idata"
                                                    || s.name == b".drectve"
                                                    || s.name == b".debug$S"
                                            }))
                                }
                                _ => false,
                            };
                            if is_import_member {
                                kept_lazy = true;
                                continue;
                            }
                            consume_parsed_non_container(
                                ctx,
                                &mut state,
                                parsed_member,
                                true,
                            );
                        }
                    }
                    if kept_lazy {
                        ctx.archives.push(ar);
                    }
                } else {
                    ctx.archives.push(ar);
                }
            }
            other => consume_parsed_non_container(ctx, &mut state, other, false),
        }
    }

    let resolve_loop = |ctx: &mut Context<E>,
                        state: &mut ResolutionState,
                        queued_export_count: &mut usize,
                        entry_seeded: &mut bool,
                        delay_helper_seeded: &mut bool,
                        load_config_seeded: &mut bool| {
        loop {
            queue_new_exports(ctx, state, queued_export_count);
            if !*delay_helper_seeded
                && !ctx.args.delay_loads.is_empty()
                && ctx.imports.iter().any(|imp| {
                    let dll = String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase();
                    ctx.args.delay_loads.contains(&dll)
                })
            {
                *delay_helper_seeded = true;
                let helper_name: &'static [u8] = if E::IS_64 {
                    b"__delayLoadHelper2"
                } else {
                    [
                        b"___delayLoadHelper2@8".as_slice(),
                        b"__delayLoadHelper2@8",
                        b"___delayLoadHelper2",
                        b"__delayLoadHelper2",
                    ]
                    .into_iter()
                    .find(|&cand| {
                        ctx.symbols
                            .lookup(cand)
                            .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined())
                            || ctx.archives.iter().any(|ar| ar.lookup(cand).is_some())
                    })
                    .unwrap_or(b"___delayLoadHelper2@8")
                };
                let helper_id = ctx.symbols.get_or_intern(helper_name);
                if !ctx.symbols.syms[helper_id as usize].is_defined() {
                    state.undef_queue.push_back(helper_id);
                }
            }
            let progress = open_default_libs(ctx, state);
            if progress {
                for id in state.unresolved_refs.drain(..) {
                    if !ctx.symbols.syms[id as usize].is_defined() {
                        state.undef_queue.push_back(id);
                    }
                }
            }
            if !*load_config_seeded && !ctx.args.mingw {
                let lc_name: &'static [u8] =
                    if E::IS_64 { b"_load_config_used" } else { b"__load_config_used" };
                let is_def = ctx
                    .symbols
                    .lookup(lc_name)
                    .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined());
                if is_def {
                    *load_config_seeded = true;
                } else if ctx.archives.iter().any(|ar| ar.lookup(lc_name).is_some()) {
                    *load_config_seeded = true;
                    let lc_id = ctx.symbols.get_or_intern(lc_name);
                    state.undef_queue.push_back(lc_id);
                }
            }
            if pull_archives(ctx, state) {
                continue;
            }
            if progress {
                continue;
            }

            if !*entry_seeded {
                *entry_seeded = true;
                if let Some(entry_id) = select_entry_symbol(ctx) {
                    ctx.entry_sym = Some(entry_id);
                    if !ctx.symbols.syms[entry_id as usize].is_defined() {
                        state.undef_queue.push_back(entry_id);
                        continue;
                    }
                }
            }

            // Let SEARCH_LIBRARY private weak references probe archives directly
            // without turning the public name into an ordinary reference for /alternatename:.
            let mut priv_lib_pulled = false;
            for i in 0..state.private_weaks.len() {
                let (priv_id, pub_gid, _, chars) = state.private_weaks[i];
                if chars == IMAGE_WEAK_EXTERN_SEARCH_LIBRARY
                    && ctx.symbols.syms[priv_id as usize].kind == SymbolKind::WeakExternal
                    && !ctx.symbols.syms[pub_gid as usize].is_defined()
                {
                    let sym_name = ctx.symbols.syms[pub_gid as usize].name;
                    for ar_idx in 0..ctx.archives.len() {
                        if let Some(off) = ctx.archives[ar_idx].lookup(sym_name)
                            && !ctx.archives[ar_idx].loaded_offsets.contains(&off)
                        {
                            ctx.archives[ar_idx].loaded_offsets.insert(off);
                            if let Some((member_name, member_bytes)) =
                                ctx.archives[ar_idx].read_member(off)
                            {
                                state.pending_archive_pos = Some((ar_idx, off));
                                consume_parsed_non_container(
                                    ctx,
                                    state,
                                    parse_member_bytes::<E>(member_name, member_bytes),
                                    true,
                                );
                                state.pending_archive_pos = None;
                                priv_lib_pulled = true;
                            }
                            break;
                        }
                    }
                }
            }
            if priv_lib_pulled {
                continue;
            }

            let mut weak_activated = false;
            for &(sym_id, target_id, chars) in &state.weak_externals {
                if ctx.symbols.syms[sym_id as usize].kind == SymbolKind::WeakExternal {
                    ctx.symbols.syms[sym_id as usize].kind = SymbolKind::Alias(target_id);
                    if ctx.symbols.resolve_alias(target_id) != sym_id {
                        if chars == IMAGE_WEAK_EXTERN_SEARCH_ALIAS
                            && !ctx.symbols.syms[target_id as usize].is_defined()
                        {
                            state.undef_queue.push_back(target_id);
                        }
                        weak_activated = true;
                    }
                }
            }
            for &(priv_id, pub_gid, fallback_id, _chars) in &state.private_weaks {
                if ctx.symbols.syms[priv_id as usize].kind == SymbolKind::WeakExternal {
                    let target = if ctx.symbols.syms[pub_gid as usize].is_defined() {
                        pub_gid
                    } else {
                        fallback_id
                    };
                    ctx.symbols.syms[priv_id as usize].kind = SymbolKind::Alias(target);
                    if ctx.symbols.resolve_alias(target) != priv_id {
                        weak_activated = true;
                    }
                }
            }
            if weak_activated {
                continue;
            }

            let mut alias_activated = false;
            for &(from_id, to_id) in &state.alternates {
                if !ctx.symbols.syms[from_id as usize].is_defined() {
                    let is_ref = state.unresolved_refs.contains(&from_id)
                        || ctx.forced_roots.contains(&from_id)
                        || ctx.entry_sym == Some(from_id);
                    ctx.symbols.syms[from_id as usize].kind = SymbolKind::Alias(to_id);
                    let leaf = ctx.symbols.resolve_alias(to_id);
                    if leaf != from_id {
                        if is_ref && !ctx.symbols.syms[leaf as usize].is_defined() {
                            state.unresolved_refs.push(leaf);
                            state.undef_queue.push_back(leaf);
                        }
                        alias_activated = true;
                    }
                }
            }
            if alias_activated {
                continue;
            }

            // Pull archive members for undecorated C++ CLI/DEF exports only after exact
            // resolution finishes (so exact matches and /alternatename: win first).
            let mut cxx_export_pulled = false;
            for exp in &ctx.args.exports {
                if exp.from_directive || exp.forward_to.is_some() {
                    continue;
                }
                let target_name = exp.ext_name.as_deref().unwrap_or(&exp.name);
                if target_name.starts_with('?') {
                    continue;
                }
                let already_def = ctx
                    .symbols
                    .lookup(target_name.as_bytes())
                    .map(|id| ctx.symbols.resolve_alias(id))
                    .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined());
                if already_def {
                    continue;
                }
                let mut prefix = Vec::with_capacity(target_name.len() + 2);
                prefix.push(b'?');
                prefix.extend_from_slice(target_name.as_bytes());
                prefix.push(b'@');
                if ctx.symbols.syms.iter().any(|s| s.is_strong() && s.name.starts_with(&prefix)) {
                    continue;
                }
                let mut hits: Vec<(usize, usize, &'static [u8])> = Vec::new();
                for (ar_idx, ar) in ctx.archives.iter().enumerate() {
                    for (&sym_name, &off) in &ar.sym_to_offset {
                        if sym_name.starts_with(&prefix) && !ar.loaded_offsets.contains(&off) {
                            hits.push((ar_idx, off, sym_name));
                        }
                    }
                }
                if hits.len() == 1 {
                    let (ar_idx, off, sym_name) = hits[0];
                    ctx.archives[ar_idx].loaded_offsets.insert(off);
                    if let Some((member_name, member_bytes)) = ctx.archives[ar_idx].read_member(off) {
                        if ctx.args.verbose {
                            notice!(
                                "mold-coff: loaded {} for {}",
                                member_name.display(),
                                String::from_utf8_lossy(sym_name)
                            );
                        }
                        state.pending_archive_pos = Some((ar_idx, off));
                        consume_parsed_non_container(
                            ctx,
                            state,
                            parse_member_bytes::<E>(member_name, member_bytes),
                            true,
                        );
                        state.pending_archive_pos = None;
                        cxx_export_pulled = true;
                        break;
                    }
                }
            }
            if cxx_export_pulled {
                continue;
            }

            break;
        }
    };

    let mut entry_seeded = false;
    let mut delay_helper_seeded = false;
    let mut load_config_seeded = false;
    resolve_loop(
        ctx,
        &mut state,
        &mut queued_export_count,
        &mut entry_seeded,
        &mut delay_helper_seeded,
        &mut load_config_seeded,
    );

    let mut lto_rounds = 0usize;
    let mut prev_lto_batches: Vec<(Vec<(PathBuf, &'static [u8], bool)>, std::ops::Range<usize>)> =
        Vec::new();
    while !ctx.lto_modules.is_empty() && lto_rounds < 16 {
        lto_rounds += 1;
        state.lto_retry_needed = false;
        let saved_inputs: Vec<(PathBuf, &'static [u8], bool)> = ctx
            .lto_modules
            .iter()
            .map(|m| (m.name.clone(), m.data, m.is_archive_member))
            .collect();
        let gen_range = run_lto_pass(ctx, &mut state);
        prev_lto_batches.push((saved_inputs, gen_range));
        resolve_loop(
            ctx,
            &mut state,
            &mut queued_export_count,
            &mut entry_seeded,
            &mut delay_helper_seeded,
            &mut load_config_seeded,
        );

        // If a post-codegen archive/runtime member referenced or weakly defined a retired
        // strong bitcode symbol, replay the affected LTO batch with that symbol preserved.
        let mut need_retry = state.lto_retry_needed;
        for &name in &state.retired_lto_strong {
            if let Some(id) = ctx.symbols.lookup(name) {
                let kind = ctx.symbols.syms[id as usize].kind;
                let is_weak_def = matches!(kind, SymbolKind::WeakExternal | SymbolKind::Alias(_))
                    || (kind == SymbolKind::DefinedLto && ctx.symbols.syms[id as usize].value == 1);
                if is_weak_def {
                    state.lto_extra_preserve.insert(name);
                    need_retry = true;
                }
            }
        }
        if !need_retry {
            for id in &state.unresolved_refs {
                let name = ctx.symbols.syms[*id as usize].name;
                if state.retired_lto_strong.contains(name) {
                    state.lto_extra_preserve.insert(name);
                    need_retry = true;
                }
            }
        }
        if need_retry && lto_rounds < 16 {
            let mut readd = Vec::new();
            let retired_ranges: Vec<std::ops::Range<usize>> = prev_lto_batches
                .drain(..)
                .map(|(inputs, range)| {
                    readd.extend(inputs);
                    range
                })
                .collect();
            for range in &retired_ranges {
                for oi in range.clone() {
                    if let Some(obj) = ctx.objs.get_mut(oi) {
                        for sec in &mut obj.sections {
                            sec.live = false;
                        }
                    }
                }
            }
            state.comdat_winners.retain(|_, &mut (wo, _)| {
                !retired_ranges.iter().any(|r| r.contains(&(wo as usize)))
            });
            for sym in &mut ctx.symbols.syms {
                if let Some(FileId::Obj(oi)) = sym.file
                    && retired_ranges.iter().any(|r| r.contains(&(oi as usize)))
                {
                    sym.kind = SymbolKind::Undefined;
                    sym.file = None;
                    sym.index = 0;
                    sym.value = 0;
                }
            }
            state.retired_lto_strong.clear();
            for (name, data, is_archive) in readd {
                add_bitcode(ctx, &mut state, name, data, is_archive);
            }
            // Keep weak/alias overrides resolved before the next LTO pass.
            let mut retry_entry_seeded = true;
            let mut retry_delay_seeded = delay_helper_seeded;
            let mut retry_lc_seeded = load_config_seeded;
            resolve_loop(
                ctx,
                &mut state,
                &mut queued_export_count,
                &mut retry_entry_seeded,
                &mut retry_delay_seeded,
                &mut retry_lc_seeded,
            );
        }
    }

    if ctx.args.mingw {
        pull_mingw_auto_import_stubs(ctx, &mut state);
        resolve_loop(
            ctx,
            &mut state,
            &mut queued_export_count,
            &mut entry_seeded,
            &mut delay_helper_seeded,
            &mut load_config_seeded,
        );
        resolve_mingw_auto_imports(ctx);
    }

    for &(gid, is_private) in &state.invalid_weak_aux {
        if is_private || !ctx.symbols.syms[gid as usize].is_defined() {
            error!("weak external refers to an auxiliary record");
        }
    }

    resolve_local_imports(ctx);
    finalize_exports(ctx);

    let do_gc = ctx.args.opt_ref.unwrap_or(!ctx.args.mingw && !ctx.args.debug_info);
    if do_gc {
        crate::gc::gc_sections(ctx);
        // Compact `local_imports` to only slots referenced by live sections so no holes remain.
        if !ctx.local_imports.is_empty() {
            let mut live_imps: HashSet<SymbolId> = HashSet::new();
            for obj in &ctx.objs {
                for sec in &obj.sections {
                    if !sec.live {
                        continue;
                    }
                    for rel in sec.relocs {
                        let si = rel.symbol_table_index.get() as usize;
                        if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(si) {
                            let res = ctx.symbols.resolve_alias(*gid);
                            if ctx.symbols.syms[res as usize].kind == SymbolKind::DefinedSynthetic {
                                live_imps.insert(res);
                            }
                        }
                    }
                }
            }
            let mut next_idx = 0u32;
            ctx.local_imports.retain(|&(imp_id, _)| {
                if live_imps.contains(&imp_id) {
                    ctx.symbols.syms[imp_id as usize].index = next_idx;
                    next_idx += 1;
                    true
                } else {
                    false
                }
            });
        }
    }
    crate::icf::fold_sections(ctx);

    if let Some(entry_id) = ctx.entry_sym {
        let resolved = ctx.symbols.resolve_alias(entry_id);
        ctx.symbols.syms[resolved as usize].mark_referenced();
        if !ctx.symbols.syms[resolved as usize].is_defined() {
            error!(
                "undefined entry symbol: {}",
                format_symbol_name(ctx.symbols.syms[resolved as usize].name)
            );
        }
    }

    let symbols = &ctx.symbols;
    let objs = &ctx.objs;
    objs.par_iter().for_each(|obj| {
        for sec in &obj.sections {
            if !sec.live {
                continue;
            }
            for rel in sec.relocs {
                let sym_idx = rel.symbol_table_index.get() as usize;
                if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                    let resolved = symbols.resolve_alias(*gid);
                    symbols.syms[resolved as usize].mark_referenced();
                }
            }
        }
    });

    let mut undef_map: HashMap<&'static [u8], usize> = HashMap::new();
    struct UndefSite {
        file: PathBuf,
        sec: &'static [u8],
        off: u32,
    }
    struct UndefEntry {
        name: &'static [u8],
        sites: Vec<UndefSite>,
        omitted: usize,
    }
    let mut undef_entries: Vec<UndefEntry> = Vec::new();
    let mut diag_obj_order: Vec<usize> = (0..ctx.objs.len()).collect();
    diag_obj_order.sort_by_key(|&oi| match state.archive_pos.get(&(oi as u32)) {
        Some(&(ar_idx, off)) => (1usize, ar_idx, off),
        None => (0usize, oi, 0usize),
    });
    for obj_idx in diag_obj_order {
        let obj = &ctx.objs[obj_idx];
        for (sec_idx, sec) in obj.sections.iter().enumerate() {
            if !sec.live {
                continue;
            }
            for rel in sec.relocs {
                let sym_idx = rel.symbol_table_index.get() as usize;
                if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                    let resolved = ctx.symbols.resolve_alias(*gid);
                    let sym = &ctx.symbols.syms[resolved as usize];
                    if !sym.is_defined() || ctx.symbols.has_alias_cycle(*gid) {
                        if ctx.symbols.has_alias_cycle(*gid) {
                            let start_name = ctx.symbols.syms[*gid as usize].name;
                            fatal!("cyclic alias for {}", format_symbol_name(start_name));
                        }
                        let slot = *undef_map.entry(sym.name).or_insert_with(|| {
                            let i = undef_entries.len();
                            undef_entries.push(UndefEntry {
                                name: sym.name,
                                sites: Vec::new(),
                                omitted: 0,
                            });
                            i
                        });
                        let entry = &mut undef_entries[slot];
                        if entry.sites.len() < 3 {
                            entry.sites.push(UndefSite {
                                file: obj.name.clone(),
                                sec: sec.name,
                                off: rel.virtual_address.get(),
                            });
                        } else {
                            entry.omitted += 1;
                        }
                    } else if sym.kind == SymbolKind::ImportThunk {
                        let imp_idx = sym.index as usize;
                        ctx.imports[imp_idx].needs_thunk = true;
                        let imp_slot_id = ctx.imports[imp_idx].imp_sym_id;
                        ctx.symbols.syms[imp_slot_id as usize].mark_referenced();
                    } else if sym.kind == SymbolKind::ImportDataPseudo {
                        let imp_slot_id = sym.index;
                        ctx.symbols.syms[imp_slot_id as usize].mark_referenced();
                        let bits = match rel.reloc_type.get() {
                            IMAGE_REL_AMD64_ADDR64 => 64,
                            _ => 32,
                        };
                        ctx.mingw.pseudo_relocs.push(PseudoRelocEntry {
                            imp_sym_id: imp_slot_id,
                            target_obj: obj_idx as u32,
                            target_sec: sec_idx as u32,
                            reloc_off: rel.virtual_address.get(),
                            bits,
                        });
                    }
                }
            }
        }
    }

    for &gid in &ctx.forced_roots {
        let resolved = ctx.symbols.resolve_alias(gid);
        let sym = &ctx.symbols.syms[resolved as usize];
        if ctx.symbols.has_alias_cycle(gid) {
            let start_name = ctx.symbols.syms[gid as usize].name;
            fatal!("cyclic alias for {}", format_symbol_name(start_name));
        } else if !sym.is_defined() && !undef_map.contains_key(sym.name) {
            let msg = format!("undefined symbol: {}", format_symbol_name(sym.name));
            if ctx.args.force_unresolved {
                warn!("{msg}");
            } else {
                error!("{msg}");
            }
        }
    }

    for entry in undef_entries {
        let mut msg = format!("undefined symbol: {}", format_symbol_name(entry.name));
        for site in entry.sites {
            msg.push_str(&format!(
                "\n>>> referenced by {}({}+{:#x})",
                site.file.display(),
                String::from_utf8_lossy(site.sec),
                site.off
            ));
        }
        if entry.omitted != 0 {
            msg.push_str(&format!("\n>>> referenced {} more times", entry.omitted));
        }
        if ctx.args.force_unresolved {
            warn!("{msg}");
        } else {
            error!("{msg}");
        }
    }

    finalize_delay_loads(ctx);
    finalize_resources(ctx);
    finalize_guard_cf(ctx);
    ctx.symbols.syms.shrink_to_fit();
}

fn finalize_resources<E: Target>(ctx: &mut Context<E>) {
    if ctx.args.manifest_mode == ManifestMode::Embed {
        let manifest_id = ResKey::Id(if ctx.args.dll { 2 } else { 1 });
        let already_has_manifest = ctx
            .resources
            .iter()
            .any(|r| r.res_type == ResKey::Id(24) && r.res_name == manifest_id);
        if !already_has_manifest || ctx.args.manifest_input.is_some() {
            if ctx.args.manifest_input.is_some() {
                ctx.resources
                    .retain(|r| !(r.res_type == ResKey::Id(24) && r.res_name == manifest_id));
            }
            let xml = build_manifest_xml(
                ctx.args.manifest_uac.as_deref(),
                &ctx.args.manifest_deps,
                ctx.args.manifest_input.as_deref(),
            );
            ctx.resources.push(ResourceEntry {
                res_type: ResKey::Id(24),
                res_name: manifest_id,
                lang: 1033,
                data: xml,
                code_page: 0,
            });
        }
    }
}

fn finalize_guard_cf<E: Target>(ctx: &mut Context<E>) {
    let resolve_list = |ctx: &Context<E>, obj_idx: u32, raw_indices: &[u32], out: &mut Vec<GuardTarget>| {
        let obj = &ctx.objs[obj_idx as usize];
        for &sym_idx in raw_indices {
            let Some(&raw_target) = obj.reloc_targets.get(sym_idx as usize) else {
                continue;
            };
            match raw_target {
                RelocTarget::Section { sec_idx, .. } => {
                    if obj.sections.get(sec_idx as usize).is_some_and(|s| s.live || s.folded_into.is_some()) {
                        out.push(GuardTarget { obj_idx, target: raw_target });
                    }
                }
                RelocTarget::Global(gid) => {
                    let resolved = ctx.symbols.resolve_alias(gid);
                    let sym = &ctx.symbols.syms[resolved as usize];
                    match sym.kind {
                        SymbolKind::DefinedSection => {
                            if let Some(FileId::Obj(oi)) = sym.file
                                && {
                                    let sec = &ctx.objs[oi as usize].sections[sym.index as usize];
                                    sec.live || sec.folded_into.is_some()
                                }
                            {
                                out.push(GuardTarget {
                                    obj_idx,
                                    target: RelocTarget::Global(resolved),
                                });
                            }
                        }
                        SymbolKind::ImportThunk => {
                            out.push(GuardTarget {
                                obj_idx,
                                target: RelocTarget::Global(resolved),
                            });
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    };

    if ctx.args.guard_cf {
        let mut fids = Vec::new();
        let mut longjmp = Vec::new();
        let mut iat = Vec::new();
        let mut ehcont = Vec::new();

        for obj_idx in 0..ctx.objs.len() as u32 {
            let gf = std::mem::take(&mut ctx.objs[obj_idx as usize].guard_fids);
            let gl = std::mem::take(&mut ctx.objs[obj_idx as usize].guard_longjmp);
            let gi = std::mem::take(&mut ctx.objs[obj_idx as usize].guard_iat);
            let ge = std::mem::take(&mut ctx.objs[obj_idx as usize].guard_ehcont);
            resolve_list(ctx, obj_idx, &gf, &mut fids);
            if ctx.args.guard_longjmp {
                resolve_list(ctx, obj_idx, &gl, &mut longjmp);
            }
            resolve_list(ctx, obj_idx, &gi, &mut iat);
            if ctx.args.guard_ehcont {
                resolve_list(ctx, obj_idx, &ge, &mut ehcont);
            }

            // Entry, exports, TLS callbacks, and address-taken code from non-CFG objects must be valid CFG targets.
            let obj = &ctx.objs[obj_idx as usize];
            let obj_has_cfg = (obj.feat_00.unwrap_or(0) & 0x800) != 0;
            for sec in &obj.sections {
                if !sec.live
                    || (sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
                    || matches!(sec.base_name, b".pdata" | b".xdata" | b".debug" | b".reloc")
                    || sec.name.starts_with(b".debug")
                {
                    continue;
                }
                let is_tls_cb = sec.name.starts_with(b".CRT$XL");
                if obj_has_cfg && !is_tls_cb {
                    continue;
                }
                for rel in sec.relocs {
                    let sym_idx = rel.symbol_table_index.get() as usize;
                    let Some(&target) = obj.reloc_targets.get(sym_idx) else {
                        continue;
                    };
                    match target {
                        RelocTarget::Global(gid) => {
                            let resolved = ctx.symbols.resolve_alias(gid);
                            let sym = &ctx.symbols.syms[resolved as usize];
                            if sym.kind == SymbolKind::DefinedSection
                                && let Some(FileId::Obj(oi)) = sym.file
                            {
                                let tsec = &ctx.objs[oi as usize].sections[sym.index as usize];
                                if (tsec.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0 {
                                    fids.push(GuardTarget {
                                        obj_idx,
                                        target: RelocTarget::Global(resolved),
                                    });
                                }
                            } else if sym.kind == SymbolKind::ImportThunk {
                                fids.push(GuardTarget {
                                    obj_idx,
                                    target: RelocTarget::Global(resolved),
                                });
                            }
                        }
                        RelocTarget::Section { sec_idx, .. } if is_tls_cb => {
                            let tsec = &obj.sections[sec_idx as usize];
                            if (tsec.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0 {
                                fids.push(GuardTarget { obj_idx, target });
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if let Some(entry_id) = ctx.entry_sym {
            let resolved = ctx.symbols.resolve_alias(entry_id);
            let sym = &ctx.symbols.syms[resolved as usize];
            if sym.kind == SymbolKind::DefinedSection {
                fids.push(GuardTarget { obj_idx: 0, target: RelocTarget::Global(resolved) });
            }
        }
        for exp in &ctx.exports {
            if !exp.data
                && let Some(sym_id) = exp.sym_id
            {
                let resolved = ctx.symbols.resolve_alias(sym_id);
                let sym = &ctx.symbols.syms[resolved as usize];
                if matches!(sym.kind, SymbolKind::DefinedSection | SymbolKind::ImportThunk) {
                    fids.push(GuardTarget { obj_idx: 0, target: RelocTarget::Global(resolved) });
                }
            }
        }

        ctx.guard.fids = fids;
        ctx.guard.longjmp = longjmp;
        ctx.guard.iat = iat;
        ctx.guard.ehcont = ehcont;

        let mut mark_synth = |cond: bool, names: &[&'static [u8]]| {
            if cond {
                for &name in names {
                    let id = ctx.symbols.get_or_intern(name);
                    let sym = &mut ctx.symbols.syms[id as usize];
                    sym.kind = SymbolKind::DefinedSynthetic;
                    sym.file = Some(FileId::Internal);
                }
            }
        };
        if E::IS_64 {
            mark_synth(!ctx.guard.fids.is_empty(), &[b"__guard_fids_table"]);
            mark_synth(!ctx.guard.longjmp.is_empty(), &[b"__guard_longjmp_table"]);
            mark_synth(!ctx.guard.iat.is_empty(), &[b"__guard_iat_table"]);
            mark_synth(!ctx.guard.ehcont.is_empty(), &[b"__guard_eh_cont_table"]);
        } else {
            mark_synth(!ctx.guard.fids.is_empty(), &[b"__guard_fids_table", b"___guard_fids_table"]);
            mark_synth(!ctx.guard.longjmp.is_empty(), &[b"__guard_longjmp_table", b"___guard_longjmp_table"]);
            mark_synth(!ctx.guard.iat.is_empty(), &[b"__guard_iat_table", b"___guard_iat_table"]);
            mark_synth(!ctx.guard.ehcont.is_empty(), &[b"__guard_eh_cont_table", b"___guard_eh_cont_table"]);
        }
    }

    if !E::IS_64 && ctx.args.safeseh != Some(false) {
        let mut all_compatible = true;
        for obj in &ctx.objs {
            if !obj.sections.is_empty() && (obj.feat_00.unwrap_or(0) & 1) == 0 {
                all_compatible = false;
                if ctx.args.safeseh == Some(true) {
                    error!(
                        "{}: module is unsafe for SAFESEH image (missing '@feat.00' bit 0)",
                        obj.name.display()
                    );
                }
            }
        }
        if all_compatible || ctx.args.safeseh == Some(true) {
            let mut safeseh = Vec::new();
            for obj_idx in 0..ctx.objs.len() as u32 {
                let sx = std::mem::take(&mut ctx.objs[obj_idx as usize].sxdata);
                resolve_list(ctx, obj_idx, &sx, &mut safeseh);
            }
            if !safeseh.is_empty() {
                for name in [b"__safe_se_handler_table".as_slice(), b"___safe_se_handler_table"] {
                    let id = ctx.symbols.get_or_intern(name);
                    let sym = &mut ctx.symbols.syms[id as usize];
                    sym.kind = SymbolKind::DefinedSynthetic;
                    sym.file = Some(FileId::Internal);
                }
            }
            ctx.guard.safeseh = safeseh;
        }
    }
}

fn obj_archive_name(obj: &ObjectFile) -> Option<String> {
    let s = obj.name.to_string_lossy();
    let paren = s.rfind('(')?;
    if !s.ends_with(')') {
        return None;
    }
    let archive_path = &s[..paren];
    let fname = std::path::Path::new(archive_path)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(archive_path);
    Some(fname.to_ascii_lowercase())
}

fn is_mingw_auto_export_excluded(
    ctx: &Context<impl Target>,
    sym: &crate::symbol::Symbol,
    is_64: bool,
) -> bool {
    let name = String::from_utf8_lossy(sym.name);
    if name.starts_with('.')
        || name.starts_with("__imp_")
        || name.starts_with("_imp__")
        || name.starts_with("_head_")
        || name.starts_with("__crt")
        || name.starts_with("___crt")
        || name.starts_with("__mingw_")
        || name.starts_with("__gcc_")
        || name.starts_with("___chkstk")
        || name.starts_with("__chkstk")
        || name.ends_with("_iname")
        || matches!(
            name.as_ref(),
            "_DllMainCRTStartup"
                | "DllMainCRTStartup"
                | "__DllMainCRTStartup"
                | "DllMain"
                | "_DllMain@12"
                | "DllEntryPoint"
                | "_CRT_INIT"
                | "_initterm"
                | "_initterm_e"
                | "__acrt_iob_func"
                | "_execute_onexit_table"
                | "_initialize_onexit_table"
                | "_register_onexit_function"
                | "_pei386_runtime_relocator"
                | "__do_global_ctors"
                | "__do_global_dtors"
                | "__CTOR_LIST__"
                | "___CTOR_LIST__"
                | "__DTOR_LIST__"
                | "___DTOR_LIST__"
                | "__RUNTIME_PSEUDO_RELOC_LIST__"
                | "__RUNTIME_PSEUDO_RELOC_LIST_END__"
                | "_tls_used"
                | "__tls_used"
                | "_load_config_used"
                | "__load_config_used"
                | "__alloca"
        )
    {
        return true;
    }

    if ctx.args.exclude_symbols.contains(name.as_ref())
        || (!is_64
            && name
                .strip_prefix('_')
                .is_some_and(|stripped| ctx.args.exclude_symbols.contains(stripped)))
    {
        return true;
    }

    if let Some(FileId::Obj(oi)) = sym.file {
        let obj = &ctx.objs[oi as usize];
        // Never re-export imported DLL stub functions from `.dll.a` objects
        if obj.sections.iter().any(|s| s.name == b".idata$7") {
            return true;
        }
        let fname_only = obj
            .name
            .file_name()
            .and_then(|f| f.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            fname_only.as_str(),
            "crt2.o" | "crt2u.o" | "dllcrt2.o" | "crtbegin.o" | "crtend.o" | "crtdll.o"
        ) {
            return true;
        }
        if let Some(lib_lower) = obj_archive_name(obj) {
            if ctx.args.exclude_libs.contains("all")
                || ctx.args.exclude_libs.contains(&lib_lower)
                || matches!(
                    lib_lower.as_str(),
                    "libgcc.a"
                        | "libgcc_s.a"
                        | "libgcc_eh.a"
                        | "libstdc++.a"
                        | "libstdc++.dll.a"
                        | "libmingw32.a"
                        | "libmingwex.a"
                        | "libmoldname.a"
                        | "libmsvcrt.a"
                        | "libmsvcrt-os.a"
                        | "libucrt.a"
                        | "libucrtbase.a"
                        | "libpthread.a"
                        | "libpthread.dll.a"
                        | "libwinpthread.a"
                        | "libwinpthread.dll.a"
                        | "libkernel32.a"
                        | "libuser32.a"
                        | "libadvapi32.a"
                        | "libshell32.a"
                        | "libgfortran.a"
                        | "libquadmath.a"
                        | "libc++.a"
                        | "libunwind.a"
                )
                || lib_lower.starts_with("libclang_rt.")
            {
                return true;
            }
        }
    }
    false
}

fn kill_stdcall_at(name: &str) -> Option<&str> {
    let pos = name.rfind('@')?;
    let digits = &name[pos + 1..];
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(&name[..pos])
    } else {
        None
    }
}

fn next_free_ordinal(used_ordinals: &HashSet<u16>, next_auto: &mut u32) -> Option<u16> {
    while *next_auto <= u32::from(u16::MAX) && used_ordinals.contains(&(*next_auto as u16)) {
        *next_auto += 1;
    }
    if *next_auto > u32::from(u16::MAX) {
        return None;
    }
    let assigned = *next_auto as u16;
    *next_auto += 1;
    Some(assigned)
}

fn finalize_exports<E: Target>(ctx: &mut Context<E>) {
    let mut raw_exports = std::mem::take(&mut ctx.args.exports);
    if ctx.args.dll
        && !ctx.args.exclude_all_symbols
        && (ctx.args.export_all_symbols || (ctx.args.mingw && raw_exports.is_empty()))
    {
        for sym in &ctx.symbols.syms {
            if matches!(sym.kind, SymbolKind::DefinedSection | SymbolKind::DefinedLto) {
                if is_mingw_auto_export_excluded(ctx, sym, E::IS_64) {
                    continue;
                }
                let s = String::from_utf8_lossy(sym.name);
                let (exp_name, ext_name) = if !E::IS_64 {
                    if let Some(stripped) = s.strip_prefix('_') {
                        (stripped.to_owned(), Some(s.into_owned()))
                    } else {
                        (s.into_owned(), None)
                    }
                } else {
                    (s.into_owned(), None)
                };
                let data = match sym.file {
                    Some(FileId::Obj(oi)) => ctx.objs[oi as usize]
                        .sections
                        .get(sym.index as usize)
                        .is_some_and(|sec| (sec.characteristics & IMAGE_SCN_CNT_CODE) == 0),
                    _ => false,
                };
                raw_exports.push(ExportSpec {
                    name: exp_name,
                    ext_name,
                    forward_to: None,
                    import_symbol: None,
                    undecorate: false,
                    from_directive: false,
                    ordinal: None,
                    noname: false,
                    data,
                    private: false,
                });
            }
        }
    }

    if raw_exports.is_empty() {
        return;
    }

    if ctx.args.kill_at {
        for exp in &mut raw_exports {
            if exp.forward_to.is_none()
                && let Some(stripped) = kill_stdcall_at(&exp.name)
            {
                let orig = exp.name.clone();
                if exp.ext_name.is_none() {
                    exp.ext_name = Some(orig);
                }
                exp.name = stripped.to_owned();
            }
        }
    }

    let mut deduped: Vec<ExportSpec> = Vec::with_capacity(raw_exports.len());
    let mut seen_names: HashSet<String> = HashSet::new();
    for exp in raw_exports {
        if seen_names.insert(exp.name.clone()) {
            deduped.push(exp);
        }
    }

    // Resolve C++ undecorated export aliases before assigning automatic ordinals.
    for exp in &mut deduped {
        if exp.forward_to.is_some() {
            continue;
        }
        let target_name = exp.ext_name.as_deref().unwrap_or(&exp.name);
        let found_literal = ctx
            .symbols
            .lookup(target_name.as_bytes())
            .map(|id| ctx.symbols.resolve_alias(id))
            .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined())
            || (!E::IS_64
                && ctx
                    .symbols
                    .lookup(format!("_{target_name}").as_bytes())
                    .map(|id| ctx.symbols.resolve_alias(id))
                    .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined()));
        if !found_literal && !exp.from_directive && !target_name.starts_with('?') {
            let mut prefix = Vec::with_capacity(target_name.len() + 2);
            prefix.push(b'?');
            prefix.extend_from_slice(target_name.as_bytes());
            prefix.push(b'@');
            let matches: Vec<&'static [u8]> = ctx
                .symbols
                .syms
                .iter()
                .filter(|s| s.is_strong() && s.name.starts_with(&prefix))
                .map(|s| s.name)
                .collect();
            match matches.as_slice() {
                [only] => crate::def::apply_mangled_export(exp, only),
                [] => {}
                _ => {
                    error!("cannot find unique match for export {target_name}");
                    continue;
                }
            }
        }
    }

    let mut used_ordinals: HashSet<u16> = HashSet::new();
    for exp in &deduped {
        if let Some(ord) = exp.ordinal {
            if !used_ordinals.insert(ord) {
                error!("duplicate export ordinal @{ord}");
            }
        }
    }

    // Match link.exe / origin/main: fill gaps starting from min(min_explicit, 65535 - count + 1)
    // and sort automatic exports by symbol name when lowering base or using EXPORTAS.
    let mut order: Vec<usize> = (0..deduped.len()).collect();
    if deduped.iter().any(|e| e.import_symbol.is_some())
        || deduped.iter().any(|e| e.ordinal.is_some())
    {
        order.sort_by(|&a, &b| {
            let ka = deduped[a].import_symbol.as_deref().unwrap_or(&deduped[a].name);
            let kb = deduped[b].import_symbol.as_deref().unwrap_or(&deduped[b].name);
            ka.cmp(kb)
        });
    }

    let mut assigned_ordinals = vec![0u16; deduped.len()];
    let count = deduped.len() as u16;
    let mut next_auto: u32 = match used_ordinals.iter().copied().min() {
        None => 1,
        Some(m) => u32::from(m.min(u16::MAX.saturating_sub(count).saturating_add(1))),
    };
    for idx in order {
        let exp = &deduped[idx];
        assigned_ordinals[idx] = if let Some(ord) = exp.ordinal {
            ord
        } else {
            let assigned = next_free_ordinal(&used_ordinals, &mut next_auto)
                .unwrap_or_else(|| fatal!("too many exports: ordinal space (1..=65535) exhausted"));
            used_ordinals.insert(assigned);
            assigned
        };
    }

    let mut resolved = Vec::with_capacity(deduped.len());
    for (exp, ordinal) in deduped.into_iter().zip(assigned_ordinals) {
        let sym_id = if exp.forward_to.is_some() {
            None
        } else {
            let target_name = exp.ext_name.as_deref().unwrap_or(&exp.name);
            let mut gid = ctx
                .symbols
                .lookup(target_name.as_bytes())
                .map(|id| ctx.symbols.resolve_alias(id));
            if !E::IS_64 && !gid.is_some_and(|id| ctx.symbols.syms[id as usize].is_defined()) {
                let decorated = format!("_{target_name}");
                gid = ctx
                    .symbols
                    .lookup(decorated.as_bytes())
                    .map(|id| ctx.symbols.resolve_alias(id));
            }
            match gid {
                Some(id) if ctx.symbols.syms[id as usize].is_defined() => {
                    ctx.symbols.syms[id as usize].mark_referenced();
                    if ctx.symbols.syms[id as usize].kind == SymbolKind::ImportThunk {
                        let imp_idx = ctx.symbols.syms[id as usize].index as usize;
                        ctx.imports[imp_idx].needs_thunk = true;
                        let slot_id = ctx.imports[imp_idx].imp_sym_id;
                        ctx.symbols.syms[slot_id as usize].mark_referenced();
                    }
                    Some(id)
                }
                _ => {
                    error!("undefined symbol: {target_name}");
                    None
                }
            }
        };

        resolved.push(ResolvedExport {
            name: exp.name,
            import_symbol: exp.import_symbol,
            undecorate: exp.undecorate,
            sym_id,
            forward_to: exp.forward_to,
            ordinal,
            noname: exp.noname,
            data: exp.data,
            private: exp.private,
        });
    }

    resolved.sort_by_key(|e| e.ordinal);
    ctx.exports = resolved;
}

/// Synthesizes local pointer slots in `.rdata` for undefined `__imp_<X>` references
/// when `<X>` is defined locally (or via alias / import thunk).
/// Follows origin/main 928732327: prefer a local pointer to `f` over an unresolved
/// `/alternatename:__imp_f=__imp_g`, while letting a real `__imp_g` win.
fn resolve_local_imports<E: Target>(ctx: &mut Context<E>) {
    let mut pairs: Vec<(SymbolId, SymbolId)> = Vec::new();
    for id in 0..ctx.symbols.syms.len() {
        let sym = &ctx.symbols.syms[id];
        let is_unresolved = match sym.kind {
            SymbolKind::Undefined => true,
            SymbolKind::Alias(_) if sym.file.is_none() && !ctx.symbols.has_alias_cycle(id as SymbolId) => {
                let res = ctx.symbols.resolve_alias(id as SymbolId);
                !ctx.symbols.syms[res as usize].is_defined()
            }
            _ => false,
        };
        if !is_unresolved {
            continue;
        }
        let Some(base_name) = sym.name.strip_prefix(b"__imp_") else {
            continue;
        };
        let Some(target_id) = ctx.symbols.lookup(base_name) else {
            continue;
        };
        let resolved_target = ctx.symbols.resolve_alias(target_id);
        if ctx.symbols.syms[resolved_target as usize].is_defined() {
            pairs.push((id as SymbolId, resolved_target));
        }
    }
    if pairs.is_empty() {
        return;
    }
    pairs.sort_unstable_by_key(|&(imp_id, _)| ctx.symbols.syms[imp_id as usize].name);
    for (slot_idx, &(imp_id, target_id)) in pairs.iter().enumerate() {
        let sym = &mut ctx.symbols.syms[imp_id as usize];
        sym.kind = SymbolKind::DefinedSynthetic;
        sym.file = Some(FileId::Internal);
        sym.index = slot_idx as u32;
        if ctx.symbols.syms[target_id as usize].kind == SymbolKind::ImportThunk {
            let imp_idx = ctx.symbols.syms[target_id as usize].index as usize;
            ctx.imports[imp_idx].needs_thunk = true;
            let imp_slot_id = ctx.imports[imp_idx].imp_sym_id;
            ctx.symbols.syms[imp_slot_id as usize].mark_referenced();
        }
        ctx.symbols.syms[target_id as usize].mark_referenced();
    }
    ctx.local_imports = pairs;
}

fn finalize_delay_loads<E: Target>(ctx: &mut Context<E>) {
    if ctx.args.delay_loads.is_empty() {
        return;
    }
    let mut any_delay = false;
    for imp in &mut ctx.imports {
        let dll_lower = String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase();
        if !ctx.args.delay_loads.contains(&dll_lower) {
            continue;
        }
        let slot_ref = ctx.symbols.syms[imp.imp_sym_id as usize].is_referenced();
        if !imp.needs_thunk && !slot_ref {
            continue;
        }
        if imp.import_type != IMPORT_CODE {
            error!(
                "cannot delay-load {} due to import of data: {}",
                String::from_utf8_lossy(imp.dll_name),
                String::from_utf8_lossy(imp.symbol_name)
            );
            continue;
        }
        imp.is_delay = true;
        imp.needs_thunk = true;
        any_delay = true;
    }

    if any_delay {
        let helper_id = if E::IS_64 {
            ctx.symbols.lookup(b"__delayLoadHelper2")
        } else {
            ctx.symbols
                .lookup(b"___delayLoadHelper2@8")
                .or_else(|| ctx.symbols.lookup(b"__delayLoadHelper2@8"))
                .or_else(|| ctx.symbols.lookup(b"___delayLoadHelper2"))
                .or_else(|| ctx.symbols.lookup(b"__delayLoadHelper2"))
        }
        .map(|id| ctx.symbols.resolve_alias(id));
        match helper_id {
            Some(id) if ctx.symbols.syms[id as usize].is_defined() => {
                ctx.symbols.syms[id as usize].mark_referenced();
                ctx.delay.helper_sym_id = Some(id);
            }
            _ => {
                error!("undefined symbol: __delayLoadHelper2 (required by /DELAYLOAD)");
            }
        }
    }
}

fn pull_mingw_auto_import_stubs<E: Target>(
    ctx: &mut Context<E>,
    state: &mut ResolutionState,
) {
    let mut undef_names: Vec<&'static [u8]> = Vec::new();
    for obj in &ctx.objs {
        for sec in &obj.sections {
            if !sec.live {
                continue;
            }
            for rel in sec.relocs {
                let sym_idx = rel.symbol_table_index.get() as usize;
                if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                    let resolved = ctx.symbols.resolve_alias(*gid);
                    let sym = &ctx.symbols.syms[resolved as usize];
                    if !sym.is_defined() || ctx.symbols.has_alias_cycle(*gid) {
                        if ctx.symbols.has_alias_cycle(*gid) {
                            let start_name = ctx.symbols.syms[*gid as usize].name;
                            fatal!("cyclic alias for {}", format_symbol_name(start_name));
                        }
                        undef_names.push(sym.name);
                    }
                }
            }
        }
    }
    undef_names.sort_unstable();
    undef_names.dedup();

    for name in undef_names {
        let mut imp_cand = Vec::with_capacity(6 + name.len());
        imp_cand.extend_from_slice(b"__imp_");
        imp_cand.extend_from_slice(name);
        let found_in_sym = ctx
            .symbols
            .lookup(&imp_cand)
            .is_some_and(|id| ctx.symbols.syms[id as usize].is_defined());
        if !found_in_sym && ctx.archives.iter().any(|ar| ar.lookup(&imp_cand).is_some()) {
            let imp_id = ctx.symbols.get_or_intern(Vec::leak(imp_cand));
            state.undef_queue.push_back(imp_id);
        } else if !E::IS_64 {
            let mut imp32 = Vec::with_capacity(5 + name.len());
            imp32.extend_from_slice(b"_imp_");
            imp32.extend_from_slice(name);
            if ctx.archives.iter().any(|ar| ar.lookup(&imp32).is_some()) {
                let imp_id = ctx.symbols.get_or_intern(Vec::leak(imp32));
                state.undef_queue.push_back(imp_id);
            }
        }
    }
}

fn resolve_mingw_auto_imports<E: Target>(ctx: &mut Context<E>) {
    for (imp_idx, imp) in ctx.imports.iter().enumerate() {
        if imp.import_type != IMPORT_DATA {
            continue;
        }
        if let Some(gid) = ctx.symbols.lookup(imp.symbol_name) {
            let sym = &mut ctx.symbols.syms[gid as usize];
            if !sym.is_defined() {
                sym.kind = SymbolKind::ImportDataPseudo;
                sym.file = Some(FileId::Import(imp_idx as u32));
                sym.index = imp.imp_sym_id;
            }
        }
    }

    // Also resolve undefined symbols via classic GNU `dlltool` `__imp_*` `.idata$5` symbols!
    let mut updates: Vec<(usize, u32)> = Vec::new();
    for (gid, sym) in ctx.symbols.syms.iter().enumerate() {
        if sym.kind != SymbolKind::Undefined || sym.name.is_empty() {
            continue;
        }
        let mut imp_cand = Vec::with_capacity(6 + sym.name.len());
        imp_cand.extend_from_slice(b"__imp_");
        imp_cand.extend_from_slice(sym.name);
        let mut found_imp = ctx.symbols.lookup(&imp_cand).map(|id| ctx.symbols.resolve_alias(id));
        if !E::IS_64 && !found_imp.is_some_and(|id| ctx.symbols.syms[id as usize].is_defined()) {
            let mut imp32 = Vec::with_capacity(5 + sym.name.len());
            imp32.extend_from_slice(b"_imp_");
            imp32.extend_from_slice(sym.name);
            found_imp = ctx.symbols.lookup(&imp32).map(|id| ctx.symbols.resolve_alias(id));
        }
        if let Some(imp_slot_id) = found_imp {
            let slot_sym = &ctx.symbols.syms[imp_slot_id as usize];
            let is_classic_idata_slot = slot_sym.kind == SymbolKind::DefinedSection
                && matches!(slot_sym.file, Some(FileId::Obj(oi)) if ctx.objs[oi as usize]
                    .sections
                    .get(slot_sym.index as usize)
                    .is_some_and(|sec| sec.base_name == b".idata"));
            if slot_sym.kind == SymbolKind::ImportSlot || is_classic_idata_slot {
                updates.push((gid, imp_slot_id));
            }
        }
    }
    for (gid, imp_slot_id) in updates {
        let sym = &mut ctx.symbols.syms[gid];
        sym.kind = SymbolKind::ImportDataPseudo;
        sym.file = Some(FileId::Internal);
        sym.index = imp_slot_id;
    }

    for (obj_idx, obj) in ctx.objs.iter_mut().enumerate() {
        for (sec_idx, sec) in obj.sections.iter_mut().enumerate() {
            if !sec.live || !sec.name.starts_with(b".rdata$.refptr.") && !sec.name.starts_with(b".refptr.") {
                continue;
            }
            let ptr_sz = if E::IS_64 { 8 } else { 4 };
            let ptr_rel = if E::IS_64 {
                if E::MACHINE == IMAGE_FILE_MACHINE_ARM64 {
                    IMAGE_REL_ARM64_ADDR64
                } else {
                    IMAGE_REL_AMD64_ADDR64
                }
            } else {
                IMAGE_REL_I386_DIR32
            };
            if sec.data.len() != ptr_sz
                || sec.data.iter().any(|&b| b != 0)
                || sec.relocs.len() != 1
                || sec.relocs[0].virtual_address.get() != 0
                || sec.relocs[0].reloc_type.get() != ptr_rel
            {
                continue;
            }
            let target_idx = sec.relocs[0].symbol_table_index.get() as usize;
            let Some(RelocTarget::Global(target_gid)) = obj.reloc_targets.get(target_idx) else {
                continue;
            };
            let resolved_target = ctx.symbols.resolve_alias(*target_gid);
            if ctx.symbols.syms[resolved_target as usize].kind != SymbolKind::ImportDataPseudo {
                continue;
            }
            let imp_slot_id = ctx.symbols.syms[resolved_target as usize].index;

            let Some(leader_idx) = sec.comdat_leader_sym else {
                continue;
            };
            let Some(RelocTarget::Global(leader_gid)) = obj.reloc_targets.get(leader_idx as usize) else {
                continue;
            };
            let sym = &mut ctx.symbols.syms[*leader_gid as usize];
            if sym.kind == SymbolKind::DefinedSection
                && sym.file == Some(FileId::Obj(obj_idx as u32))
                && sym.index == sec_idx as u32
            {
                sym.kind = SymbolKind::Alias(imp_slot_id);
                sec.live = false;
            }
        }
    }
}

fn run_lto_pass<E: Target>(
    ctx: &mut Context<E>,
    state: &mut ResolutionState,
) -> std::ops::Range<usize> {
    let _t = ctx.timer("lto");
    let all_thin = ctx.lto_modules.iter().all(|m| m.is_thin);

    let mut preserve_set: HashSet<&'static [u8]> = HashSet::new();
    let mut cross_set: HashSet<&'static [u8]> = HashSet::new();
    for &name in &state.lto_extra_preserve {
        preserve_set.insert(name);
    }

    let maybe_preserve = |id: SymbolId, preserve_set: &mut HashSet<&'static [u8]>| {
        let resolved = ctx.symbols.resolve_alias(id);
        let sym = &ctx.symbols.syms[resolved as usize];
        if sym.kind == SymbolKind::DefinedLto {
            preserve_set.insert(sym.name);
        } else if let Some(base) = sym.name.strip_prefix(b"__imp_")
            && let Some(base_id) = ctx.symbols.lookup(base)
        {
            let base_res = ctx.symbols.resolve_alias(base_id);
            if ctx.symbols.syms[base_res as usize].kind == SymbolKind::DefinedLto {
                preserve_set.insert(ctx.symbols.syms[base_res as usize].name);
            }
        }
    };

    if let Some(entry_id) = ctx.entry_sym {
        maybe_preserve(entry_id, &mut preserve_set);
    }
    for &id in &ctx.forced_roots {
        maybe_preserve(id, &mut preserve_set);
    }
    for &(_, to_id) in &state.alternates {
        maybe_preserve(to_id, &mut preserve_set);
    }
    for &(_, target_id, _) in &state.weak_externals {
        maybe_preserve(target_id, &mut preserve_set);
    }

    for exp in &ctx.args.exports {
        if exp.forward_to.is_some() {
            continue;
        }
        let target_name = exp.ext_name.as_deref().unwrap_or(&exp.name);
        if let Some(id) = ctx.symbols.lookup(target_name.as_bytes()) {
            maybe_preserve(id, &mut preserve_set);
        }
        if !E::IS_64 {
            let dec = format!("_{target_name}");
            if let Some(id) = ctx.symbols.lookup(dec.as_bytes()) {
                maybe_preserve(id, &mut preserve_set);
            }
        }
    }

    if ctx.args.dll
        && !ctx.args.exclude_all_symbols
        && (ctx.args.export_all_symbols || (ctx.args.mingw && ctx.args.exports.is_empty()))
    {
        for sym in &ctx.symbols.syms {
            if sym.kind == SymbolKind::DefinedLto && !is_mingw_auto_export_excluded(ctx, sym, E::IS_64) {
                preserve_set.insert(sym.name);
            }
        }
    }

    for special in [
        b"_tls_used".as_slice(),
        b"__tls_used",
        b"_load_config_used",
        b"__load_config_used",
        b"__CTOR_LIST__",
        b"___CTOR_LIST__",
        b"__DTOR_LIST__",
        b"___DTOR_LIST__",
        b"__delayLoadHelper2",
        b"___delayLoadHelper2@8",
        b"__delayLoadHelper2@8",
        b"main",
        b"_main",
        b"wmain",
        b"_wmain",
        b"WinMain",
        b"_WinMain@16",
        b"wWinMain",
        b"_wWinMain@16",
        b"DllMain",
        b"_DllMain@12",
    ] {
        if let Some(id) = ctx.symbols.lookup(special) {
            maybe_preserve(id, &mut preserve_set);
        }
    }

    // Any LTO symbol referenced by live native objects must survive LTO internalization.
    for obj in &ctx.objs {
        for sec in &obj.sections {
            if !sec.live {
                continue;
            }
            for rel in sec.relocs {
                let sym_idx = rel.symbol_table_index.get() as usize;
                if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                    maybe_preserve(*gid, &mut preserve_set);
                }
            }
        }
        for &raw_idx in obj
            .guard_fids
            .iter()
            .chain(&obj.guard_longjmp)
            .chain(&obj.guard_iat)
            .chain(&obj.guard_ehcont)
            .chain(&obj.sxdata)
        {
            if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(raw_idx as usize) {
                maybe_preserve(*gid, &mut preserve_set);
            }
        }
    }

    // Track cross-module references between bitcode modules and native definitions,
    // and preserve COMDAT alias mismatches across ThinLTO (origin/main 4084592ea).
    let mut comdat_alias_flags: FxHashMap<&'static [u8], u8> = FxHashMap::default();
    for m in &ctx.lto_modules {
        for entry in &m.syms {
            if entry.is_defined && entry.is_comdat {
                let bit = if entry.is_alias { 2u8 } else { 1u8 };
                let e = comdat_alias_flags.entry(entry.name).or_insert(0);
                *e |= bit;
            }
        }
    }
    for (name, mask) in comdat_alias_flags {
        if mask == 3 {
            preserve_set.insert(name);
            cross_set.insert(name);
        }
    }

    let mut prev_commons: FxHashMap<&'static [u8], (u64, u32)> = FxHashMap::default();
    for m in &ctx.lto_modules {
        for entry in &m.syms {
            if entry.is_common && entry.common_size > 0 {
                let align = 1u32 << (63 - entry.common_size.leading_zeros()).min(5);
                let e = prev_commons.entry(entry.name).or_insert((0, 1));
                e.0 = e.0.max(entry.common_size);
                e.1 = e.1.max(align);
            }
        }
    }

    for (mod_idx, m) in ctx.lto_modules.iter().enumerate() {
        for entry in &m.syms {
            let Some(gid) = ctx.symbols.lookup(entry.name) else {
                continue;
            };
            let resolved = ctx.symbols.resolve_alias(gid);
            let sym = &ctx.symbols.syms[resolved as usize];
            if !entry.is_defined {
                if sym.kind == SymbolKind::DefinedLto {
                    cross_set.insert(sym.name);
                    if all_thin {
                        preserve_set.insert(sym.name);
                    }
                } else if !entry.name.starts_with(b"__imp_") {
                    let mut imp = Vec::with_capacity(6 + entry.name.len());
                    imp.extend_from_slice(b"__imp_");
                    imp.extend_from_slice(entry.name);
                    if let Some(imp_id) = ctx.symbols.lookup(&imp) {
                        let imp_res = ctx.symbols.resolve_alias(imp_id);
                        let imp_sym = &ctx.symbols.syms[imp_res as usize];
                        if imp_sym.kind == SymbolKind::DefinedLto {
                            cross_set.insert(imp_sym.name);
                            preserve_set.insert(imp_sym.name);
                        }
                    }
                }
            } else if entry.name.starts_with(b"__imp_") {
                // LLVM lowers dllimport calls to __imp_* after internalization; always preserve.
                preserve_set.insert(entry.name);
                cross_set.insert(entry.name);
            } else if entry.is_common {
                // Preserve tentative COMMON definitions so LLVM does not fold loads to 0
                // before a competing or late runtime initializer is linked.
                preserve_set.insert(entry.name);
            } else if sym.file != Some(FileId::Lto(mod_idx as u32)) {
                // Preserve overridden COMMON/weak/regular LTO defs so LLVM won't fold or inline them
                // instead of emitting a preemptible reference to the prevailing definition.
                preserve_set.insert(entry.name);
                if sym.kind == SymbolKind::DefinedLto {
                    cross_set.insert(sym.name);
                }
            }
        }
    }

    let preserve: Vec<&'static [u8]> = preserve_set.into_iter().collect();
    let cross_refs: Vec<&'static [u8]> = cross_set.into_iter().collect();
    let compiled = crate::lto::compile_lto_modules(ctx, &preserve, &cross_refs);

    for sym in &mut ctx.symbols.syms {
        if sym.kind == SymbolKind::DefinedCommon {
            let e = prev_commons.entry(sym.name).or_insert((0, 1));
            e.0 = e.0.max(sym.value);
            e.1 = e.1.max(sym.common_align);
        }
        if matches!(sym.file, Some(FileId::Lto(_))) {
            if sym.kind == SymbolKind::DefinedLto && sym.value == 0 {
                state.retired_lto_strong.insert(sym.name);
            }
            sym.kind = SymbolKind::Undefined;
            sym.file = None;
            sym.index = 0;
            sym.value = 0;
        }
    }

    let lto_obj_start = ctx.objs.len();
    for (name, bytes) in compiled {
        let obj = match identify_file(bytes) {
            FileKind::BigObj => parse_object(name, bytes, E::MACHINE, true),
            _ => parse_object(name, bytes, E::MACHINE, false),
        };
        add_object(ctx, state, obj);
    }
    let lto_obj_end = ctx.objs.len();

    // Preserve the largest tentative COMMON size/alignment across ThinLTO (origin/main 1522fe047).
    for (name, (prev_sz, prev_align)) in prev_commons {
        if let Some(id) = ctx.symbols.lookup(name) {
            let sym = &mut ctx.symbols.syms[id as usize];
            if sym.kind == SymbolKind::DefinedCommon {
                sym.value = sym.value.max(prev_sz);
                sym.common_align = sym.common_align.max(prev_align);
            } else if sym.kind == SymbolKind::DefinedSection
                && let Some(FileId::Obj(oi)) = sym.file
                && (oi as usize) >= lto_obj_start
                && let Some(sec) = ctx.objs[oi as usize].sections.get_mut(sym.index as usize)
                && (sec.data.len() as u64) < prev_sz
            {
                let mut padded = sec.data.to_vec();
                padded.resize(prev_sz as usize, 0);
                sec.data = mold_common::mem::leak_bytes(padded);
                sec.raw_size = prev_sz as u32;
                sec.align = sec.align.max(prev_align);
            }
        }
    }
    lto_obj_start..lto_obj_end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_gracefully_when_export_ordinals_exhausted() {
        let mut used: HashSet<u16> = (1..=u16::MAX - 1).collect();
        let mut next = 1u32;
        assert_eq!(next_free_ordinal(&used, &mut next), Some(u16::MAX));
        used.insert(u16::MAX);
        assert_eq!(next_free_ordinal(&used, &mut next), None);
    }

    #[test]
    fn strong_object_definition_overrides_alias() {
        use crate::cmdline::ParsedArgs;
        use crate::input_files::{InputSection, ObjectFile, ParsedObjSymbol};
        use crate::x86_64::X86_64;

        let mut ctx = Context::<X86_64>::new(ParsedArgs::default());
        let a_id = ctx.symbols.get_or_intern(b"weak_or_alt");
        let b_id = ctx.symbols.get_or_intern(b"fallback");
        ctx.symbols.syms[a_id as usize].kind = SymbolKind::Alias(b_id);

        let obj = ObjectFile {
            name: PathBuf::from("strong.obj"),
            sections: vec![InputSection {
                name: b".text",
                base_name: b".text",
                suffix: b"",
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                align: 16,
                raw_size: 1,
                data: &[0xC3],
                relocs: &[],
                comdat_selection: 0,
                comdat_assoc_sec: None,
                comdat_leader_sym: None,
                live: true,
                addrsig: false,
                folded_into: None,
                out_sec_idx: 0,
                out_offset: 0,
            }],
            drectve: &[],
            ext_symbols: vec![ParsedObjSymbol {
                sym_idx: 0,
                name: b"weak_or_alt",
                value: 0,
                sec_num: 1,
                storage_class: IMAGE_SYM_CLASS_EXTERNAL,
                weak_tag_index: None,
                weak_characteristics: 0,
            }],
            reloc_targets: vec![RelocTarget::Section { sec_idx: 0, value: 0 }],
            num_raw_syms: 1,
            guard_fids: Vec::new(),
            guard_longjmp: Vec::new(),
            guard_iat: Vec::new(),
            guard_ehcont: Vec::new(),
            sxdata: Vec::new(),
            feat_00: None,
            has_addrsig: false,
            addrsig_syms: Vec::new(),
            llvm_lto_bitcode: None,
            is_archive_member: false,
        };

        let mut state = ResolutionState::new();
        add_object(&mut ctx, &mut state, obj);
        assert_eq!(ctx.symbols.syms[a_id as usize].kind, SymbolKind::DefinedSection);
        assert_eq!(ctx.symbols.syms[a_id as usize].file, Some(FileId::Obj(0)));
    }

    #[test]
    fn reports_lto_duplicates_for_non_archive_and_comdat_vs_regular() {
        assert!(should_report_lto_duplicate(false, false, false, false));
        assert!(!should_report_lto_duplicate(true, false, false, false));
        assert!(!should_report_lto_duplicate(false, true, false, false));
        // COMDAT vs regular conflicts; COMDAT vs COMDAT coalesces (matching lto-selectany).
        assert!(should_report_lto_duplicate(false, false, true, false));
        assert!(should_report_lto_duplicate(false, false, false, true));
        assert!(!should_report_lto_duplicate(false, false, true, true));
    }
}
