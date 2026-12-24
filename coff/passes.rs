//! Layout, relocation, and parallel output-writing passes for PE/COFF.

use std::collections::HashMap;
use std::ops::Range;

use mold_common::bits::align_to;
use mold_common::{fatal, warn};
use mold_common::output_file::{OutputFile, split_ranges};
use mold_common::parallel::rayon::prelude::*;

use crate::arch::Target;
use crate::chunks::{
    build_base_relocs, build_delay_rdata, build_edata, build_idata, count_short_import_dlls,
    total_headers_size, write_pe_checksum, write_pe_headers,
};
use crate::context::{Context, DelayDllLayout, GuardTarget, OutputSection, RangeIsland};
use crate::input_files::RelocTarget;
use crate::pe::*;
use crate::rsrc::build_rsrc_section;
use crate::symbol::{FileId, SymbolKind};

fn compute_idata_groups<E: Target>(ctx: &Context<E>) -> Vec<(u32, u8)> {
    let mut groups = vec![(0u32, 1u8); ctx.objs.len()];
    let mut iname_to_tail: HashMap<u32, u32> = HashMap::new();

    for (gid, sym) in ctx.symbols.syms.iter().enumerate() {
        if sym.kind == SymbolKind::DefinedSection
            && sym.name.ends_with(b"_iname")
            && let Some(FileId::Obj(oi)) = sym.file
        {
            let obj = &ctx.objs[oi as usize];
            if !obj.sections.iter().any(|s| s.name == b".idata$2") {
                iname_to_tail.insert(gid as u32, oi);
                groups[oi as usize] = (oi, 2);
            }
        }
    }
    if iname_to_tail.is_empty() {
        return groups;
    }

    let mut head_to_tail: HashMap<u32, u32> = HashMap::new();
    for (oi, obj) in ctx.objs.iter().enumerate() {
        let mut group = None;
        for sec in &obj.sections {
            if sec.name == b".idata$2" {
                for r in sec.relocs {
                    let sym_idx = r.symbol_table_index.get() as usize;
                    if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                        let res = ctx.symbols.resolve_alias(*gid);
                        if let Some(&tail_oi) = iname_to_tail.get(&res) {
                            group = Some(tail_oi);
                            break;
                        }
                    }
                }
            }
        }
        if let Some(tail_oi) = group {
            groups[oi] = (tail_oi, 0);
            for ext in &obj.ext_symbols {
                if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(ext.sym_idx as usize) {
                    let res = ctx.symbols.resolve_alias(*gid);
                    if ctx.symbols.syms[res as usize].file == Some(FileId::Obj(oi as u32)) {
                        head_to_tail.insert(res, tail_oi);
                    }
                }
            }
        }
    }

    for (oi, obj) in ctx.objs.iter().enumerate() {
        if groups[oi].1 != 1 {
            continue;
        }
        'sec_loop: for sec in &obj.sections {
            if sec.base_name == b".idata" {
                for r in sec.relocs {
                    let sym_idx = r.symbol_table_index.get() as usize;
                    if let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) {
                        let res = ctx.symbols.resolve_alias(*gid);
                        if let Some(&tail_oi) = head_to_tail.get(&res) {
                            groups[oi] = (tail_oi, 1);
                            break 'sec_loop;
                        }
                    }
                }
            }
        }
    }
    groups
}

fn resolve_merge_target<'a>(
    name: &'a [u8],
    merges: &'a [(Vec<u8>, Vec<u8>)],
    mingw: bool,
) -> &'a [u8] {
    let mut cur = name;
    for _ in 0..8 {
        if let Some((_, to)) = merges.iter().find(|(from, _)| from.as_slice() == cur) {
            cur = to.as_slice();
        } else {
            break;
        }
    }
    if mingw {
        if is_ctor_sec(cur) || is_dtor_sec(cur) || cur.starts_with(b".xdata.") || cur.starts_with(b".rdata.") || cur == b".rodata" || cur.starts_with(b".rodata.") {
            return b".rdata";
        }
        if cur.starts_with(b".pdata.") {
            return b".pdata";
        }
        if cur.starts_with(b".text.") {
            return b".text";
        }
        if cur.starts_with(b".data.") || cur.starts_with(b".bss.") {
            return b".data";
        }
    }
    cur
}

#[inline]
fn is_ctor_sec(name: &[u8]) -> bool {
    name == b".ctors" || name.starts_with(b".ctors.")
}

#[inline]
fn is_dtor_sec(name: &[u8]) -> bool {
    name == b".dtors" || name.starts_with(b".dtors.")
}

#[inline]
fn is_text_startup_sec(name: &[u8]) -> bool {
    name == b".text.startup" || name.starts_with(b".text.startup.")
}

#[inline]
fn is_text_exit_sec(name: &[u8]) -> bool {
    name == b".text.exit" || name.starts_with(b".text.exit.")
}

fn section_order_rank(name: &[u8], chars: u32) -> (u8, &[u8]) {
    let cat = if name == b".text.startup" {
        0
    } else if name == b".text.exit" {
        1
    } else if name == b".text" || (chars & IMAGE_SCN_MEM_EXECUTE) != 0 {
        2
    } else if name == b".rdata" {
        3
    } else if name == b".data" {
        4
    } else if name == b".pdata" {
        5
    } else if (chars & IMAGE_SCN_MEM_DISCARDABLE) != 0 || name.starts_with(b".debug_") {
        8
    } else if (chars & IMAGE_SCN_MEM_WRITE) == 0 {
        6
    } else {
        7
    };
    (cat, name)
}

pub fn layout_sections<E: Target>(ctx: &mut Context<E>) {
    let _t = ctx.timer("layout_sections");

    // Build merge map: user /MERGE: plus implicit .CRT->.rdata and .bss->.data.
    let mut merges: Vec<(Vec<u8>, Vec<u8>)> = ctx
        .args
        .merges
        .iter()
        .map(|(f, t)| (f.as_bytes().to_vec(), t.as_bytes().to_vec()))
        .collect();
    if !merges.iter().any(|(f, _)| f == b".CRT") {
        merges.push((b".CRT".to_vec(), b".rdata".to_vec()));
    }
    if !merges.iter().any(|(f, _)| f == b".bss") {
        merges.push((b".bss".to_vec(), b".data".to_vec()));
    }
    if !merges.iter().any(|(f, _)| f == b".xdata") {
        merges.push((b".xdata".to_vec(), b".rdata".to_vec()));
    }
    if ctx.args.mingw {
        if !merges.iter().any(|(f, _)| f == b".ctors") {
            merges.push((b".ctors".to_vec(), b".rdata".to_vec()));
        }
        if !merges.iter().any(|(f, _)| f == b".dtors") {
            merges.push((b".dtors".to_vec(), b".rdata".to_vec()));
        }
    }

    let mut grouped: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut osecs: Vec<OutputSection> = Vec::new();

    macro_rules! ensure_osec_impl {
        ($name:expr, $chars:expr, $merge_flags:expr, $osecs:expr) => {{
            let _name: &[u8] = $name;
            let _chars: u32 = $chars;
            if let Some(&idx) = grouped.get(_name) {
                if $merge_flags {
                    $osecs[idx].characteristics |= _chars;
                }
                idx
            } else {
                let idx = $osecs.len();
                grouped.insert(_name.to_vec(), idx);
                $osecs.push(OutputSection {
                    name: _name.to_vec(),
                    name_off: 0,
                    characteristics: _chars,
                    rva: 0,
                    vsize: 0,
                    file_off: 0,
                    raw_size: 0,
                    members: Vec::new(),
                    thunk_offset: 0,
                    thunk_size: 0,
                    bss_size: 0,
                    bss_offset: 0,
                });
                idx
            }
        }};
    }

    // First pass creates output sections with native (unmerged) characteristics so
    // /merge:FROM=TO keeps TO's permissions (matching origin/main 7123f2161).
    for (obj_idx, obj) in ctx.objs.iter().enumerate() {
        for (sec_idx, sec) in obj.sections.iter().enumerate() {
            if !sec.live {
                continue;
            }
            let target_name = resolve_merge_target(sec.base_name, &merges, ctx.args.mingw);
            if target_name == sec.base_name {
                let clean_chars = sec.characteristics
                    & !(IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_LNK_COMDAT | IMAGE_SCN_LNK_INFO);
                let osec_idx = ensure_osec_impl!(target_name, clean_chars, true, osecs);
                osecs[osec_idx].members.push((obj_idx as u32, sec_idx as u32));
            }
        }
    }
    for (obj_idx, obj) in ctx.objs.iter().enumerate() {
        for (sec_idx, sec) in obj.sections.iter().enumerate() {
            if !sec.live {
                continue;
            }
            let target_name = resolve_merge_target(sec.base_name, &merges, ctx.args.mingw);
            if target_name != sec.base_name {
                let clean_chars = sec.characteristics
                    & !(IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_LNK_COMDAT | IMAGE_SCN_LNK_INFO);
                let is_implicit_bss = sec.base_name == b".bss" && target_name == b".data";
                let osec_idx = ensure_osec_impl!(
                    target_name,
                    clean_chars,
                    is_implicit_bss,
                    osecs
                );
                osecs[osec_idx].members.push((obj_idx as u32, sec_idx as u32));
            }
        }
    }

    let mut ensure_osec = |name: &[u8], chars: u32, osecs: &mut Vec<OutputSection>| -> usize {
        ensure_osec_impl!(name, chars, true, osecs)
    };

    // Reserve import thunks in `.text` if any direct-call import thunks are needed.
    let thunk_count = ctx.imports.iter().filter(|i| i.needs_thunk).count() as u32;
    let has_delay = ctx.imports.iter().any(|i| i.is_delay);
    if thunk_count > 0 || has_delay {
        let text_idx = ensure_osec(
            b".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            &mut osecs,
        );
        osecs[text_idx].thunk_size = thunk_count * E::IMPORT_THUNK_SIZE;
    }

    if has_delay {
        let mut by_delay_dll: std::collections::BTreeMap<String, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (idx, imp) in ctx.imports.iter().enumerate() {
            if imp.is_delay {
                let key = String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase();
                by_delay_dll.entry(key).or_default().push(idx);
            }
        }
        ctx.delay.dlls = by_delay_dll
            .into_values()
            .map(|indices| DelayDllLayout {
                dll_name: ctx.imports[indices[0]].dll_name.to_vec(),
                import_indices: indices,
                ..DelayDllLayout::default()
            })
            .collect();
        build_delay_rdata(ctx, 0, 0);
        let n_delay_imports: u32 =
            ctx.delay.dlls.iter().map(|d| d.import_indices.len() as u32).sum();
        let n_delay_dlls = ctx.delay.dlls.len() as u32;
        let slot_sz = if E::IS_64 { 8u32 } else { 4u32 };
        ctx.delay.text_size =
            n_delay_imports * E::DELAY_THUNK_SIZE + n_delay_dlls * E::DELAY_TAIL_MERGE_SIZE;
        ctx.delay.data_size = (n_delay_dlls + n_delay_imports) * slot_sz;

        ensure_osec(
            b".rdata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            &mut osecs,
        );
        ensure_osec(
            b".data",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            &mut osecs,
        );
        if !E::DELAY_UNWIND.is_empty() && E::PDATA_ENTRY_SIZE > 0 {
            let pdata_target = resolve_merge_target(b".pdata", &merges, ctx.args.mingw);
            ensure_osec(
                pdata_target,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                &mut osecs,
            );
        }
    }

    let has_local_imports = !ctx.local_imports.is_empty();
    if has_local_imports {
        ensure_osec(
            b".rdata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            &mut osecs,
        );
    }

    // Check if any COMMON symbols exist and reserve them in `.data` (bss tail).
    let mut common_syms: Vec<u32> = Vec::new();
    for (id, sym) in ctx.symbols.syms.iter().enumerate() {
        if sym.kind == SymbolKind::DefinedCommon {
            common_syms.push(id as u32);
        }
    }
    let has_bss_members = osecs.iter().any(|o| {
        o.members.iter().any(|&(oi, si)| ctx.objs[oi as usize].sections[si as usize].is_bss())
    });
    // Order COMMON symbols by winning owner object, alignment, then symbol table order.
    common_syms.sort_by_key(|&sid| {
        let sym = &ctx.symbols.syms[sid as usize];
        let f = match sym.file {
            Some(FileId::Obj(oi)) => oi,
            _ => u32::MAX,
        };
        (f, sym.common_align, sid)
    });
    if !common_syms.is_empty() || has_bss_members {
        ensure_osec(
            b".data",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            &mut osecs,
        );
    }

    let sym_ref = |name: &[u8]| {
        ctx.symbols.lookup(name).is_some_and(|id| ctx.symbols.syms[id as usize].is_referenced())
    };
    let need_mingw_rdata = ctx.args.mingw
        && (!ctx.mingw.pseudo_relocs.is_empty()
            || sym_ref(b"__CTOR_LIST__")
            || sym_ref(b"__DTOR_LIST__")
            || (!E::IS_64 && (sym_ref(b"___CTOR_LIST__") || sym_ref(b"___DTOR_LIST__")))
            || osecs.iter().any(|o| {
                o.members.iter().any(|&(oi, si)| {
                    let bn = ctx.objs[oi as usize].sections[si as usize].base_name;
                    is_ctor_sec(bn) || is_dtor_sec(bn)
                })
            }));
    let has_safeseh = !E::IS_64 && ctx.args.safeseh != Some(false) && !ctx.guard.safeseh.is_empty();
    let has_guard_tables = has_safeseh
        || (ctx.args.guard_cf
            && (!ctx.guard.fids.is_empty()
                || !ctx.guard.longjmp.is_empty()
                || !ctx.guard.iat.is_empty()
                || !ctx.guard.ehcont.is_empty()));
    let has_debug_dir = ctx.args.cet_compat || ctx.args.brepro || ctx.wants_pdb();
    if ctx.wants_pdb() {
        crate::pdb::init_debug_layout(ctx);
    }
    let need_rdata = need_mingw_rdata || has_delay || has_guard_tables || has_debug_dir;
    if need_rdata {
        ensure_osec(
            b".rdata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            &mut osecs,
        );
    }

    // Apply /section:<name>,<flags> (last wins, matching origin/main 7123f2161).
    const SECTION_PERM_MASK: u32 = IMAGE_SCN_MEM_READ
        | IMAGE_SCN_MEM_WRITE
        | IMAGE_SCN_MEM_EXECUTE
        | IMAGE_SCN_MEM_SHARED
        | IMAGE_SCN_MEM_DISCARDABLE
        | IMAGE_SCN_MEM_NOT_PAGED
        | IMAGE_SCN_MEM_NOT_CACHED;
    for (sec_name, flags) in &ctx.args.sections {
        if let Some(&idx) = grouped.get(sec_name.as_bytes()) {
            osecs[idx].characteristics = (osecs[idx].characteristics & !SECTION_PERM_MASK) | flags;
        }
    }

    let idata_groups = compute_idata_groups(ctx);

    // Sort members within each output section: initialized before BSS, then by
    // original base name (keeping `.CRT$XCA`..`.CRT$XCZ` contiguous!), then `$`-suffix.
    // For MinGW `.rdata`, place normal `.rdata`/`.CRT`/`.xdata` first, then `.ctors*`, then `.dtors*`.
    // For `.idata`, keep classic GNU `dlltool` members grouped per DLL as `(Head, Stubs..., Tail)`.
    for osec in &mut osecs {
        let is_text = osec.name == b".text";
        let is_mingw_rdata = ctx.args.mingw && osec.name == b".rdata";
        let is_idata = osec.name == b".idata";
        osec.members.sort_by(|&(ao, as_idx), &(bo, bs_idx)| {
            let sa = &ctx.objs[ao as usize].sections[as_idx as usize];
            let sb = &ctx.objs[bo as usize].sections[bs_idx as usize];
            let group_rank = |base: &[u8]| -> u8 {
                if is_text {
                    if is_text_startup_sec(base) {
                        0
                    } else if is_text_exit_sec(base) {
                        1
                    } else {
                        2
                    }
                } else if is_mingw_rdata {
                    if is_ctor_sec(base) {
                        1
                    } else if is_dtor_sec(base) {
                        2
                    } else {
                        0
                    }
                } else {
                    0
                }
            };
            let a_tls_rank = u8::from(sa.base_name != b".tls");
            let b_tls_rank = u8::from(sb.base_name != b".tls");
            let a_other = sa.base_name != osec.name.as_slice();
            let b_other = sb.base_name != osec.name.as_slice();
            let (ag, ar) = if is_idata { idata_groups[ao as usize] } else { (0, 0) };
            let (bg, br) = if is_idata { idata_groups[bo as usize] } else { (0, 0) };
            (sa.is_bss() && sa.base_name != b".tls")
                .cmp(&(sb.is_bss() && sb.base_name != b".tls"))
                .then(a_tls_rank.cmp(&b_tls_rank))
                .then(group_rank(sa.base_name).cmp(&group_rank(sb.base_name)))
                .then(a_other.cmp(&b_other))
                .then(sa.base_name.cmp(sb.base_name))
                .then(sa.name.contains(&b'$').cmp(&sb.name.contains(&b'$')))
                .then(sa.suffix.cmp(sb.suffix))
                .then(ag.cmp(&bg))
                .then(ar.cmp(&br))
                .then(ao.cmp(&bo))
                .then(as_idx.cmp(&bs_idx))
        });
    }

    // Sort output sections into canonical PE order.
    osecs.sort_by(|a, b| {
        section_order_rank(&a.name, a.characteristics)
            .cmp(&section_order_rank(&b.name, b.characteristics))
    });

    let pdata_target = resolve_merge_target(b".pdata", &merges, ctx.args.mingw);
    let delay_pdata_size = if has_delay && !E::DELAY_UNWIND.is_empty() && E::PDATA_ENTRY_SIZE > 0 {
        (ctx.delay.dlls.len() * E::PDATA_ENTRY_SIZE) as u64
    } else {
        0
    };

    // Drop empty output sections (Windows PE loader rejects VirtualSize == 0)
    // before assigning intra-section offsets and appending `.idata` / `.edata`.
    osecs.retain(|o| {
        o.thunk_size > 0
            || (o.name == b".text" && has_delay)
            || (o.name == pdata_target && delay_pdata_size > 0)
            || (o.name == b".data" && (!common_syms.is_empty() || has_delay))
            || (o.name == b".rdata" && (need_mingw_rdata || has_delay || has_guard_tables || has_debug_dir || has_local_imports))
            || o.members
                .iter()
                .any(|&(oi, si)| {
                    let s = &ctx.objs[oi as usize].sections[si as usize];
                    !s.data.is_empty() || s.raw_size > 0
                })
    });

    // Determine whether `.idata` is needed (short imports, import table symbols, and/or classic GNU `dlltool` `.idata$*` objects).
    let has_imports = !ctx.idata.table_syms.is_empty()
        || ctx.imports.iter().any(|imp| {
            !imp.is_delay && (imp.needs_thunk || ctx.symbols.syms[imp.imp_sym_id as usize].is_referenced())
        });
    let existing_idata = osecs.iter().position(|o| o.name == b".idata");
    ctx.idata.has_classic = existing_idata.is_some();
    if let Some(pos) = existing_idata {
        osecs[pos].characteristics |=
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        ctx.idata.sec_idx = Some(pos);
    } else if has_imports {
        ctx.idata.sec_idx = Some(osecs.len());
        osecs.push(OutputSection {
            name: b".idata".to_vec(),
            name_off: 0,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
            rva: 0,
            vsize: 0,
            file_off: 0,
            raw_size: 0,
            members: Vec::new(),
            thunk_offset: 0,
            thunk_size: 0,
            bss_size: 0,
            bss_offset: 0,
        });
    }

    if !ctx.exports.is_empty() {
        build_edata(ctx, 0);
        let len = ctx.edata.bytes.len() as u32;
        ctx.edata.sec_idx = Some(osecs.len());
        osecs.push(OutputSection {
            name: b".edata".to_vec(),
            name_off: 0,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            vsize: len,
            file_off: 0,
            raw_size: align_to(u64::from(len), u64::from(ctx.args.file_align)) as u32,
            members: Vec::new(),
            thunk_offset: 0,
            thunk_size: 0,
            bss_size: 0,
            bss_offset: 0,
        });
    }

    if !ctx.resources.is_empty() {
        let initial = build_rsrc_section(&ctx.resources, 0, ctx.args.timestamp);
        let len = initial.len() as u32;
        ctx.rsrc.bytes = initial;
        ctx.rsrc.sec_idx = Some(osecs.len());
        osecs.push(OutputSection {
            name: b".rsrc".to_vec(),
            name_off: 0,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            vsize: len,
            file_off: 0,
            raw_size: align_to(u64::from(len), u64::from(ctx.args.file_align)) as u32,
            members: Vec::new(),
            thunk_offset: 0,
            thunk_size: 0,
            bss_size: 0,
            bss_offset: 0,
        });
    }

    // Compute intra-section offsets for all input sections, thunks, and COMMON symbols.
    for (osec_idx, osec) in osecs.iter_mut().enumerate() {
        if (Some(osec_idx) == ctx.idata.sec_idx && !ctx.idata.has_classic)
            || Some(osec_idx) == ctx.edata.sec_idx
            || Some(osec_idx) == ctx.rsrc.sec_idx
        {
            continue;
        }
        let mut init_off: u64 = 0;
        let mut has_init = false;
        let mut has_bss = false;
        let is_mingw_rdata = ctx.args.mingw && osec.name == b".rdata";
        let is_classic_idata = Some(osec_idx) == ctx.idata.sec_idx && ctx.idata.has_classic;
        let mut in_ctors = false;
        let mut in_dtors = false;
        let mut has_ctor_trailer = false;

        let n_short_dlls = if is_classic_idata { count_short_import_dlls(ctx) } else { 0 };
        let has_classic_idata3 = is_classic_idata
            && osec
                .members
                .iter()
                .any(|&(oi, si)| ctx.objs[oi as usize].sections[si as usize].suffix == b"3");
        if is_classic_idata {
            ctx.idata.has_classic_terminator = has_classic_idata3;
        }
        let short_idt_reserve = if is_classic_idata {
            if n_short_dlls > 0 {
                (n_short_dlls + 1) * size_of::<ImportDescriptor>()
            } else if !has_classic_idata3 {
                size_of::<ImportDescriptor>()
            } else {
                0
            }
        } else {
            0
        };
        let mut idt_inserted = false;
        let mut seen_suffix4 = false;
        let mut seen_suffix5 = false;
        let mut classic_iat_start: Option<u32> = None;
        let mut classic_iat_end: u32 = 0;

        let slot_sz = if E::IS_64 { 8u64 } else { 4u64 };
        let mut pdata_range: Option<(u32, u32)> = None;
        let is_pdata_osec = osec.name == pdata_target;
        let mut delay_pdata_inserted = false;
        for (m_pos, &(obj_idx, sec_idx)) in osec.members.iter().enumerate() {
            let sec = &mut ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            if sec.is_bss() && sec.base_name != b".tls" {
                continue;
            }
            if is_pdata_osec
                && delay_pdata_size > 0
                && !delay_pdata_inserted
                && pdata_range.is_some()
                && !(sec.base_name == b".pdata" || sec.base_name.starts_with(b".pdata."))
            {
                init_off = align_to(init_off, 4);
                let start = init_off as u32;
                ctx.delay.pdata_off = start;
                init_off += delay_pdata_size;
                let end = init_off as u32;
                pdata_range = Some((pdata_range.unwrap().0, end));
                delay_pdata_inserted = true;
            }
            if sec.base_name == b".tls" {
                ctx.tls_align = ctx.tls_align.max(sec.align);
            }
            if is_classic_idata {
                if !idt_inserted && sec.suffix != b"2" {
                    ctx.idata.classic_idt_bytes_len = init_off as u32;
                    ctx.idata.short_idt_off = init_off as u32;
                    init_off += short_idt_reserve as u64;
                    idt_inserted = true;
                }
                if !seen_suffix4 && sec.suffix == b"4" {
                    seen_suffix4 = true;
                    init_off = align_to(init_off, slot_sz);
                }
                if !seen_suffix5 && sec.suffix == b"5" {
                    seen_suffix5 = true;
                    init_off = align_to(init_off, slot_sz);
                    classic_iat_start = Some(init_off as u32);
                }
            }
            if is_mingw_rdata {
                if is_ctor_sec(sec.base_name) && !in_ctors {
                    in_ctors = true;
                    init_off = align_to(init_off, slot_sz);
                    ctx.mingw.ctor_header_off = Some(init_off as u32);
                    init_off += slot_sz;
                } else if is_dtor_sec(sec.base_name) && !in_dtors {
                    if !in_ctors {
                        in_ctors = true;
                        init_off = align_to(init_off, slot_sz);
                        ctx.mingw.ctor_header_off = Some(init_off as u32);
                        init_off += slot_sz;
                    }
                    if !has_ctor_trailer {
                        has_ctor_trailer = true;
                        init_off = align_to(init_off, slot_sz);
                        init_off += slot_sz;
                    }
                    in_dtors = true;
                    init_off = align_to(init_off, slot_sz);
                    ctx.mingw.dtor_header_off = Some(init_off as u32);
                    init_off += slot_sz;
                }
            }
            has_init = true;
            let align = u64::from(sec.align.max(1));
            sec.out_sec_idx = osec_idx as u32;
            init_off = align_to(init_off, align);
            sec.out_offset = init_off;
            let member_len = if sec.is_bss() { u64::from(sec.raw_size) } else { sec.data.len() as u64 };
            if (sec.base_name == b".pdata" || sec.base_name.starts_with(b".pdata.")) && member_len > 0 {
                let start = init_off as u32;
                let end = (init_off + member_len) as u32;
                pdata_range = Some(match pdata_range {
                    Some((prev_s, _)) => (prev_s, end),
                    None => (start, end),
                });
            }
            init_off += member_len;
            if is_classic_idata && sec.suffix == b"5" {
                classic_iat_end = init_off as u32;
            }
            let _ = m_pos;
        }
        if is_pdata_osec && delay_pdata_size > 0 && !delay_pdata_inserted {
            init_off = align_to(init_off, 4);
            let start = init_off as u32;
            ctx.delay.pdata_off = start;
            init_off += delay_pdata_size;
            let end = init_off as u32;
            pdata_range = Some(match pdata_range {
                Some((prev_s, _)) => (prev_s, end),
                None => (start, end),
            });
            has_init = true;
        }
        if let Some((start, end)) = pdata_range {
            ctx.exception_sec_idx = Some(osec_idx);
            ctx.exception_sec_off = start;
            ctx.exception_size = end - start;
        }

        if is_classic_idata {
            has_init = true;
            if !idt_inserted {
                ctx.idata.classic_idt_bytes_len = init_off as u32;
                ctx.idata.short_idt_off = init_off as u32;
                init_off += short_idt_reserve as u64;
            }
            if let Some(start) = classic_iat_start {
                ctx.idata.classic_iat_off = start;
                ctx.idata.classic_iat_len = classic_iat_end.saturating_sub(start);
            }
            init_off = align_to(init_off, slot_sz);
            ctx.idata.short_tail_off = init_off as u32;
            build_idata(ctx, 0);
            init_off += ctx.idata.bytes.len() as u64;
        }

        if is_mingw_rdata && need_mingw_rdata {
            ctx.mingw.rdata_sec_idx = Some(osec_idx);
            has_init = true;
            if !in_ctors {
                init_off = align_to(init_off, slot_sz);
                ctx.mingw.ctor_header_off = Some(init_off as u32);
                init_off += slot_sz;
            }
            if !has_ctor_trailer {
                init_off = align_to(init_off, slot_sz);
                init_off += slot_sz;
            }
            if !in_dtors {
                init_off = align_to(init_off, slot_sz);
                ctx.mingw.dtor_header_off = Some(init_off as u32);
                init_off += slot_sz;
            }
            init_off = align_to(init_off, slot_sz);
            init_off += slot_sz;
            init_off = align_to(init_off, 4);
            ctx.mingw.pseudo_off = init_off as u32;
            if !ctx.mingw.pseudo_relocs.is_empty() {
                init_off += 12 + (ctx.mingw.pseudo_relocs.len() as u64) * 12;
            }
        }

        if osec.name == b".rdata" && has_delay {
            has_init = true;
            init_off = align_to(init_off, 4);
            ctx.delay.rdata_off = init_off as u32;
            init_off += u64::from(ctx.delay.rdata_size);
        }

        if osec.name == b".rdata" && has_local_imports {
            has_init = true;
            let slot_sz = if E::IS_64 { 8u64 } else { 4u64 };
            init_off = align_to(init_off, slot_sz);
            ctx.local_imports_rdata_off = init_off as u32;
            init_off += (ctx.local_imports.len() as u64) * slot_sz;
        }

        if osec.name == b".rdata" && has_guard_tables {
            has_init = true;
            init_off = align_to(init_off, 4);
            ctx.guard.rdata_off = init_off as u32;
            let mut total_entries = if ctx.args.guard_cf {
                ctx.guard.fids.len()
                    + ctx.guard.longjmp.len()
                    + ctx.guard.iat.len()
                    + ctx.guard.ehcont.len()
            } else {
                0
            };
            if has_safeseh {
                total_entries += ctx.guard.safeseh.len();
            }
            init_off += (total_entries * 4) as u64;
        }

        if osec.name == b".rdata" && has_debug_dir {
            has_init = true;
            init_off = align_to(init_off, 4);
            ctx.debug.dir_off = init_off as u32;
            let n_entries = usize::from(ctx.wants_pdb())
                + usize::from(ctx.args.cet_compat)
                + usize::from(ctx.args.brepro);
            let rsds_payload = if ctx.wants_pdb() {
                align_to(24 + ctx.debug.rsds_path.len() as u64 + 1, 4) as usize
            } else {
                0
            };
            let ex_payload = if ctx.args.cet_compat { 4 } else { 0 };
            ctx.debug.dir_size = (n_entries * size_of::<DebugDirectoryEntry>()) as u32;
            init_off += (n_entries * size_of::<DebugDirectoryEntry>() + rsds_payload + ex_payload) as u64;
        }

        if osec.name == b".data" && has_delay {
            has_init = true;
            init_off = align_to(init_off, slot_sz);
            ctx.delay.data_off = init_off as u32;
            for dll in &mut ctx.delay.dlls {
                dll.module_handle_off = init_off as u32;
                init_off += slot_sz;
                dll.iat_off = init_off as u32;
                init_off += (dll.import_indices.len() as u64) * slot_sz;
            }
        }

        if osec.thunk_size > 0 {
            has_init = true;
            init_off = align_to(init_off, 16);
            osec.thunk_offset = init_off as u32;
            init_off += u64::from(osec.thunk_size);
        }

        if osec.name == b".text" && ctx.delay.text_size > 0 {
            has_init = true;
            init_off = align_to(init_off, 4);
            ctx.delay.text_off = init_off as u32;
            init_off += u64::from(ctx.delay.text_size);
        }

        let mut bss_cursor = init_off;
        for &(obj_idx, sec_idx) in &osec.members {
            let sec = &mut ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            if !sec.is_bss() || sec.base_name == b".tls" {
                continue;
            }
            has_bss = true;
            let align = u64::from(sec.align.max(1));
            sec.out_sec_idx = osec_idx as u32;
            bss_cursor = align_to(bss_cursor, align);
            sec.out_offset = bss_cursor;
            bss_cursor += u64::from(sec.raw_size);
        }

        if osec.name == b".data" && !common_syms.is_empty() {
            has_bss = true;
            for &sym_id in &common_syms {
                let sym = &mut ctx.symbols.syms[sym_id as usize];
                let sz = sym.value;
                bss_cursor = align_to(bss_cursor, u64::from(sym.common_align.max(1)));
                sym.rva = bss_cursor;
                sym.index = osec_idx as u32;
                bss_cursor += sz;
            }
        }

        osec.bss_offset = init_off as u32;
        osec.bss_size = (bss_cursor - init_off) as u32;
        osec.vsize = bss_cursor as u32;
        osec.raw_size = if init_off == 0 {
            0
        } else {
            align_to(init_off, u64::from(ctx.args.file_align)) as u32
        };

        if has_init && has_bss {
            osec.characteristics &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
            osec.characteristics |= IMAGE_SCN_CNT_INITIALIZED_DATA;
        } else if !has_init && has_bss {
            osec.characteristics |= IMAGE_SCN_CNT_UNINITIALIZED_DATA;
            osec.characteristics &= !IMAGE_SCN_CNT_INITIALIZED_DATA;
        }
    }

    ctx.output_sections = osecs;
    propagate_folded_offsets(ctx);

    // Assign tentative RVAs (skipping `.edata`, whose size is already known).
    let sec_align = u64::from(ctx.args.section_align);
    let file_align = u64::from(ctx.args.file_align);
    let mut rva_cursor = align_to(
        u64::from(total_headers_size(E::IS_64, ctx.output_sections.len(), ctx.args.file_align)),
        sec_align,
    );
    for idx in 0..ctx.output_sections.len() {
        ctx.output_sections[idx].rva = rva_cursor as u32;
        if Some(idx) == ctx.idata.sec_idx {
            let rva = ctx.output_sections[idx].rva;
            build_idata(ctx, rva);
            if !ctx.idata.has_classic {
                let len = ctx.idata.bytes.len() as u32;
                ctx.output_sections[idx].vsize = len;
                ctx.output_sections[idx].raw_size = align_to(u64::from(len), file_align) as u32;
            }
        }
        let vsize = ctx.output_sections[idx].vsize;
        rva_cursor += align_to(u64::from(vsize.max(1)), sec_align);
    }

    assign_symbol_rvas(ctx);
    if E::RANGE_THUNK_SIZE > 0 {
        insert_range_islands(ctx);
        propagate_folded_offsets(ctx);
        assign_symbol_rvas(ctx);
    }

    // Collect base relocations unless /FIXED.
    if !ctx.args.fixed {
        let mut reloc_entries: Vec<(u32, u16)> = ctx
            .objs
            .par_iter()
            .flat_map(|obj| {
                let mut local = Vec::new();
                for sec in &obj.sections {
                    if !sec.live || sec.is_bss() {
                        continue;
                    }
                    let osec = &ctx.output_sections[sec.out_sec_idx as usize];
                    if (osec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0 {
                        continue;
                    }
                    let sec_rva = u64::from(osec.rva) + sec.out_offset;
                    for rel in sec.relocs {
                        let rty = rel.reloc_type.get();
                        let Some(base_ty) = E::base_reloc_type(rty) else {
                            continue;
                        };
                        let sym_idx = rel.symbol_table_index.get() as usize;
                        let is_abs = match obj.reloc_targets.get(sym_idx) {
                            Some(RelocTarget::Absolute(_)) => true,
                            Some(RelocTarget::Global(gid)) => {
                                let resolved = ctx.symbols.resolve_alias(*gid);
                                ctx.symbols.syms[resolved as usize].is_abs()
                            }
                            _ => false,
                        };
                        if !is_abs {
                            local.push(((sec_rva + u64::from(rel.virtual_address.get())) as u32, base_ty));
                        }
                    }
                }
                local
            })
            .collect();

        if let Some(rel_off) = E::IMPORT_THUNK_RELOC_OFFSET {
            for imp in &ctx.imports {
                if imp.needs_thunk {
                    reloc_entries.push((imp.thunk_rva + rel_off, IMAGE_REL_BASED_HIGHLOW));
                }
            }
        }

        if !ctx.local_imports.is_empty() {
            let rdata_rva =
                ctx.output_sections.iter().find(|o| o.name == b".rdata").map_or(0, |o| o.rva);
            let rel_ty = if E::IS_64 { IMAGE_REL_BASED_DIR64 } else { IMAGE_REL_BASED_HIGHLOW };
            let slot_sz = if E::IS_64 { 8u32 } else { 4u32 };
            for (i, &(_, target_id)) in ctx.local_imports.iter().enumerate() {
                let resolved = ctx.symbols.resolve_alias(target_id);
                if !ctx.symbols.syms[resolved as usize].is_abs() {
                    reloc_entries.push((
                        rdata_rva + ctx.local_imports_rdata_off + (i as u32) * slot_sz,
                        rel_ty,
                    ));
                }
            }
        }

        if !ctx.delay.dlls.is_empty() {
            let data_rva =
                ctx.output_sections.iter().find(|o| o.name == b".data").map_or(0, |o| o.rva);
            let rdata_rva =
                ctx.output_sections.iter().find(|o| o.name == b".rdata").map_or(0, |o| o.rva);
            let text_rva =
                ctx.output_sections.iter().find(|o| o.name == b".text").map_or(0, |o| o.rva);
            let slot_sz = if E::IS_64 { 8u32 } else { 4u32 };
            let iat_rel_ty =
                if E::IS_64 { IMAGE_REL_BASED_DIR64 } else { IMAGE_REL_BASED_HIGHLOW };
            let desc_tbl_sz = (ctx.delay.dlls.len() + 1) * size_of::<DelayLoadDescriptor>();
            let total_int_entries: usize =
                ctx.delay.dlls.iter().map(|d| d.import_indices.len() + 1).sum();
            let mut unload_cursor_rva = rdata_rva
                + ctx.delay.rdata_off
                + (desc_tbl_sz + total_int_entries * slot_sz as usize) as u32;
            let mut thunk_cursor_rva = text_rva + ctx.delay.text_off;
            for dll in &ctx.delay.dlls {
                for k in 0..dll.import_indices.len() {
                    reloc_entries
                        .push((data_rva + dll.iat_off + (k as u32) * slot_sz, iat_rel_ty));
                    if ctx.args.delay_unload {
                        reloc_entries.push((unload_cursor_rva, iat_rel_ty));
                        unload_cursor_rva += slot_sz;
                    }
                    for &off in E::delay_thunk_relocs(thunk_cursor_rva) {
                        reloc_entries.push((thunk_cursor_rva + off, IMAGE_REL_BASED_HIGHLOW));
                    }
                    thunk_cursor_rva += E::DELAY_THUNK_SIZE;
                }
                if ctx.args.delay_unload {
                    unload_cursor_rva += slot_sz;
                }
                for &off in E::delay_tail_merge_relocs(thunk_cursor_rva) {
                    reloc_entries.push((thunk_cursor_rva + off, IMAGE_REL_BASED_HIGHLOW));
                }
                thunk_cursor_rva += E::DELAY_TAIL_MERGE_SIZE;
            }
        }

        let reloc_bytes = build_base_relocs(reloc_entries);
        if !reloc_bytes.is_empty() {
            let reloc_idx = ctx.output_sections.len();
            ctx.reloc.sec_idx = Some(reloc_idx);
            let vsize = reloc_bytes.len() as u32;
            ctx.reloc.bytes = reloc_bytes;
            ctx.output_sections.push(OutputSection {
                name: b".reloc".to_vec(),
                name_off: 0,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA
                    | IMAGE_SCN_MEM_DISCARDABLE
                    | IMAGE_SCN_MEM_READ,
                rva: 0,
                vsize,
                file_off: 0,
                raw_size: align_to(u64::from(vsize), file_align) as u32,
                members: Vec::new(),
                thunk_offset: 0,
                thunk_size: 0,
                bss_size: 0,
                bss_offset: 0,
            });
        }
    }

    // Finalize RVAs, file offsets, and OptionalHeader summary sizes.
    let headers_size = total_headers_size(E::IS_64, ctx.output_sections.len(), ctx.args.file_align);
    ctx.size_of_headers = headers_size;
    let mut rva_cursor = align_to(u64::from(headers_size), sec_align);
    let mut file_cursor = u64::from(headers_size);

    ctx.base_of_code = 0;
    ctx.size_of_code = 0;
    ctx.size_of_initialized_data = 0;
    ctx.size_of_uninitialized_data = 0;

    for osec in &mut ctx.output_sections {
        osec.rva = rva_cursor as u32;
        osec.file_off = if osec.raw_size == 0 { 0 } else { file_cursor as u32 };
        rva_cursor += align_to(u64::from(osec.vsize.max(1)), sec_align);
        file_cursor += u64::from(osec.raw_size);

        if (osec.characteristics & IMAGE_SCN_CNT_CODE) != 0 {
            if ctx.base_of_code == 0 {
                ctx.base_of_code = osec.rva;
            }
            ctx.size_of_code = ctx.size_of_code.saturating_add(osec.raw_size);
        }
        if (osec.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 {
            ctx.size_of_initialized_data =
                ctx.size_of_initialized_data.saturating_add(osec.raw_size);
        }
        if (osec.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0 {
            ctx.size_of_uninitialized_data =
                ctx.size_of_uninitialized_data.saturating_add(osec.vsize);
        }
    }
    ctx.size_of_image = rva_cursor as u32;

    if ctx.output_sections.iter().any(|s| s.name.len() > 8) {
        let mut strtab = Vec::with_capacity(256);
        strtab.extend_from_slice(&0u32.to_le_bytes());
        for osec in &mut ctx.output_sections {
            if osec.name.len() > 8 {
                osec.name_off = strtab.len() as u32;
                strtab.extend_from_slice(&osec.name);
                strtab.push(0);
            }
        }
        let total_len = strtab.len() as u32;
        strtab[..4].copy_from_slice(&total_len.to_le_bytes());
        ctx.coff_strtab = strtab;
    } else {
        ctx.coff_strtab.clear();
    }

    // Recompute symbol RVAs with final section RVAs (in case adding `.reloc` shifted header size).
    if let Some(idata_idx) = ctx.idata.sec_idx {
        let idata_rva = ctx.output_sections[idata_idx].rva;
        if idata_rva != ctx.idata.idt_rva {
            build_idata(ctx, idata_rva);
        }
    }
    assign_symbol_rvas(ctx);
    if !ctx.delay.dlls.is_empty() {
        let rdata_rva = ctx.output_sections.iter().find(|o| o.name == b".rdata").map_or(0, |o| o.rva);
        let data_rva = ctx.output_sections.iter().find(|o| o.name == b".data").map_or(0, |o| o.rva);
        build_delay_rdata(ctx, rdata_rva, data_rva);
    }
    if let Some(edata_idx) = ctx.edata.sec_idx {
        let edata_rva = ctx.output_sections[edata_idx].rva;
        build_edata(ctx, edata_rva);
    }
    if let Some(rsrc_idx) = ctx.rsrc.sec_idx {
        let rsrc_sec = &ctx.output_sections[rsrc_idx];
        ctx.rsrc.rva = rsrc_sec.rva;
        ctx.rsrc.size = rsrc_sec.vsize;
        ctx.rsrc.bytes = build_rsrc_section(&ctx.resources, rsrc_sec.rva, ctx.args.timestamp);
    } else if let Some(rsrc_sec) = ctx.output_sections.iter().find(|o| o.name == b".rsrc") {
        ctx.rsrc.rva = rsrc_sec.rva;
        ctx.rsrc.size = rsrc_sec.vsize;
    }
    let has_cf_feat = ctx.objs.iter().any(|o| o.feat_00.is_some_and(|f| (f & 0x800) != 0));
    if ctx.args.guard_cf || has_safeseh || has_cf_feat {
        build_guard_tables(ctx);
        assign_symbol_rvas(ctx);
    }
    if has_debug_dir {
        build_debug_directory(ctx);
    }
    if ctx.args.mingw && !ctx.mingw.pseudo_relocs.is_empty() {
        build_pseudo_relocs(ctx);
    }

    if let Some(entry_id) = ctx.entry_sym {
        let resolved = ctx.symbols.resolve_alias(entry_id);
        ctx.entry_rva = ctx.symbols.syms[resolved as usize].rva as u32;
    }

    let lc_names: &[&[u8]] = if E::IS_64 {
        &[b"_load_config_used"]
    } else {
        &[b"_load_config_used", b"__load_config_used"]
    };
    if let Some(lc_id) = find_defined_section_sym(ctx, lc_names) {
        let sym = &ctx.symbols.syms[lc_id as usize];
        let lc_rva = sym.rva as u32;
        let obj = &ctx.objs[match sym.file.unwrap() {
            crate::symbol::FileId::Obj(i) => i as usize,
            _ => 0,
        }];
        let sec_data = obj.sections[sym.index as usize].data;
        let avail = (sec_data.len() as u32).saturating_sub(sym.value as u32);
        let decl_sz = sec_data
            .get(sym.value as usize..sym.value as usize + 4)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        if avail < 4 || decl_sz < 4 || decl_sz > avail {
            fatal!("invalid _load_config_used size: {decl_sz}");
        }
        ctx.load_config_rva = lc_rva;
        ctx.load_config_size = decl_sz.min(320);
    }
    let tls_names: &[&[u8]] = if E::IS_64 {
        &[b"_tls_used"]
    } else {
        &[b"_tls_used", b"__tls_used"]
    };
    if let Some(tls_id) = find_defined_section_sym(ctx, tls_names) {
        ctx.tls_rva = ctx.symbols.syms[tls_id as usize].rva as u32;
        ctx.tls_size = if E::IS_64 { 40 } else { 24 };
    }
    if let Some(ei) = ctx.exception_sec_idx {
        ctx.exception_rva = ctx.output_sections[ei].rva + ctx.exception_sec_off;
    }
}

fn assign_symbol_rvas<E: Target>(ctx: &mut Context<E>) {
    // Update import thunk RVAs
    let mut thunk_cursor = 0u32;
    let text_rva = ctx
        .output_sections
        .iter()
        .find(|o| o.name == b".text")
        .map_or(0, |o| o.rva + o.thunk_offset);
    let text_sec_idx = ctx
        .output_sections
        .iter()
        .position(|o| o.name == b".text")
        .map_or(0, |i| (i + 1) as u16);
    let text_sec_rva = ctx.output_sections.iter().find(|o| o.name == b".text").map_or(0, |o| o.rva);

    for imp in &mut ctx.imports {
        if imp.needs_thunk {
            imp.thunk_rva = text_rva + thunk_cursor;
            thunk_cursor += E::IMPORT_THUNK_SIZE;
        }
    }

    let rdata_pos = ctx.output_sections.iter().position(|o| o.name == b".rdata");
    let rdata_rva = rdata_pos.map_or(0, |i| ctx.output_sections[i].rva);
    let rdata_sec_1based = rdata_pos.map_or(0, |i| (i + 1) as u16);
    let data_pos = ctx.output_sections.iter().position(|o| o.name == b".data");
    let data_rva = data_pos.map_or(0, |i| ctx.output_sections[i].rva);
    let data_sec_1based = data_pos.map_or(0, |i| (i + 1) as u16);
    let data_bss_off = data_pos.map_or(0, |i| ctx.output_sections[i].bss_offset);
    let data_vsize = data_pos.map_or(0, |i| ctx.output_sections[i].vsize);
    let idata_sec_1based = ctx.idata.sec_idx.map_or(0, |i| (i + 1) as u16);
    let idata_sec_rva = ctx.idata.sec_idx.map_or(0, |i| ctx.output_sections[i].rva);

    // Assign Delay IAT slot RVAs (in `.data`) and tail-merge RVAs (in `.text`).
    let slot_sz = if E::IS_64 { 8u32 } else { 4u32 };
    if !ctx.delay.dlls.is_empty() {
        let mut text_cursor = text_sec_rva + ctx.delay.text_off;
        for dll in &mut ctx.delay.dlls {
            for (k, &imp_idx) in dll.import_indices.iter().enumerate() {
                let slot_rva = data_rva + dll.iat_off + (k as u32) * slot_sz;
                ctx.imports[imp_idx].iat_rva = slot_rva;
                let imp_sym_id = ctx.imports[imp_idx].imp_sym_id;
                ctx.symbols.syms[imp_sym_id as usize].rva = u64::from(slot_rva);
                ctx.symbols.syms[imp_sym_id as usize].out_sec_idx = data_sec_1based;
                ctx.symbols.syms[imp_sym_id as usize].out_sec_rva = u64::from(data_rva);
                text_cursor += E::DELAY_THUNK_SIZE;
            }
            dll.tail_merge_rva = text_cursor;
            text_cursor += E::DELAY_TAIL_MERGE_SIZE;
        }
    }
    let pseudo_len = if ctx.mingw.pseudo_relocs.is_empty() {
        0u32
    } else {
        12 + (ctx.mingw.pseudo_relocs.len() as u32) * 12
    };

    for sym_i in 0..ctx.symbols.syms.len() {
        let kind = ctx.symbols.syms[sym_i].kind;
        match kind {
            SymbolKind::DefinedSection => {
                let sym = &mut ctx.symbols.syms[sym_i];
                if let Some(crate::symbol::FileId::Obj(obj_idx)) = sym.file {
                    let sec = &ctx.objs[obj_idx as usize].sections[sym.index as usize];
                    let osec = &ctx.output_sections[sec.out_sec_idx as usize];
                    sym.rva = u64::from(osec.rva) + sec.out_offset + sym.value;
                    sym.out_sec_idx = (sec.out_sec_idx + 1) as u16;
                    sym.out_sec_rva = u64::from(osec.rva);
                }
            }
            SymbolKind::DefinedCommon => {
                let sym = &mut ctx.symbols.syms[sym_i];
                let osec = &ctx.output_sections[sym.index as usize];
                // Note: for DefinedCommon we stored section-relative offset in `sym.rva` only once;
                // recompute carefully by tracking `out_sec_rva` so repeated calls stay idempotent!
                if sym.out_sec_idx == 0 {
                    sym.rva += u64::from(osec.rva);
                    sym.out_sec_idx = (sym.index + 1) as u16;
                    sym.out_sec_rva = u64::from(osec.rva);
                } else {
                    let off = sym.rva - sym.out_sec_rva;
                    sym.rva = u64::from(osec.rva) + off;
                    sym.out_sec_rva = u64::from(osec.rva);
                }
            }
            SymbolKind::ImportThunk => {
                let sym = &mut ctx.symbols.syms[sym_i];
                let imp = &ctx.imports[sym.index as usize];
                sym.rva = u64::from(imp.thunk_rva);
                sym.out_sec_idx = text_sec_idx;
                sym.out_sec_rva = u64::from(text_sec_rva);
            }
            SymbolKind::ImportDataPseudo => {
                let slot_id = ctx.symbols.syms[sym_i].index as usize;
                let slot = &ctx.symbols.syms[slot_id];
                let (rva, out_sec, out_sec_rva) = if slot.kind == SymbolKind::ImportSlot {
                    let imp = &ctx.imports[slot.index as usize];
                    (u64::from(imp.iat_rva), idata_sec_1based, u64::from(idata_sec_rva))
                } else if slot.kind == SymbolKind::DefinedSection {
                    if let Some(FileId::Obj(oi)) = slot.file {
                        let sec = &ctx.objs[oi as usize].sections[slot.index as usize];
                        let osec_rva = ctx.output_sections[sec.out_sec_idx as usize].rva;
                        (
                            u64::from(osec_rva) + sec.out_offset + slot.value,
                            (sec.out_sec_idx + 1) as u16,
                            u64::from(osec_rva),
                        )
                    } else {
                        (slot.rva, slot.out_sec_idx, slot.out_sec_rva)
                    }
                } else {
                    (slot.rva, slot.out_sec_idx, slot.out_sec_rva)
                };
                let sym = &mut ctx.symbols.syms[sym_i];
                sym.rva = rva;
                sym.out_sec_idx = out_sec;
                sym.out_sec_rva = out_sec_rva;
            }
            SymbolKind::DefinedSynthetic => {
                let sym = &mut ctx.symbols.syms[sym_i];
                let (rva, sec_1based, sec_rva) = match sym.name {
                    b"__CTOR_LIST__" | b"___CTOR_LIST__" => (
                        rdata_rva + ctx.mingw.ctor_header_off.unwrap_or(0),
                        rdata_sec_1based,
                        rdata_rva,
                    ),
                    b"__DTOR_LIST__" | b"___DTOR_LIST__" => (
                        rdata_rva + ctx.mingw.dtor_header_off.unwrap_or(0),
                        rdata_sec_1based,
                        rdata_rva,
                    ),
                    b"__RUNTIME_PSEUDO_RELOC_LIST__" => (
                        rdata_rva + ctx.mingw.pseudo_off,
                        rdata_sec_1based,
                        rdata_rva,
                    ),
                    b"__RUNTIME_PSEUDO_RELOC_LIST_END__" => (
                        rdata_rva + ctx.mingw.pseudo_off + pseudo_len,
                        rdata_sec_1based,
                        rdata_rva,
                    ),
                    b"__guard_fids_table" | b"___guard_fids_table" => {
                        (ctx.guard.fids_rva, rdata_sec_1based, rdata_rva)
                    }
                    b"__guard_longjmp_table" | b"___guard_longjmp_table" => {
                        (ctx.guard.longjmp_rva, rdata_sec_1based, rdata_rva)
                    }
                    b"__guard_iat_table" | b"___guard_iat_table" => {
                        (ctx.guard.iat_rva, rdata_sec_1based, rdata_rva)
                    }
                    b"__guard_eh_cont_table" | b"___guard_eh_cont_table" => {
                        (ctx.guard.ehcont_rva, rdata_sec_1based, rdata_rva)
                    }
                    b"__safe_se_handler_table" | b"___safe_se_handler_table" => {
                        (ctx.guard.safeseh_rva, rdata_sec_1based, rdata_rva)
                    }
                    b"__data_start__" => (data_rva, data_sec_1based, data_rva),
                    b"__data_end__" | b"__bss_start__" => {
                        (data_rva + data_bss_off, data_sec_1based, data_rva)
                    }
                    b"__bss_end__" => (data_rva + data_vsize, data_sec_1based, data_rva),
                    b"__end__" | b"_end" => (ctx.size_of_image, 0, 0),
                    b"__IAT_start__" => (ctx.idata.iat_rva, idata_sec_1based, idata_sec_rva),
                    b"__IAT_end__" => {
                        (ctx.idata.iat_rva + ctx.idata.iat_size, idata_sec_1based, idata_sec_rva)
                    }
                    _ => {
                        if let Some(&(_, rva)) =
                            ctx.idata.table_sym_rvas.iter().find(|&&(id, _)| id == sym_i as u32)
                        {
                            (rva, idata_sec_1based, idata_sec_rva)
                        } else {
                            (0, 0, 0)
                        }
                    }
                };
                sym.rva = u64::from(rva);
                sym.out_sec_idx = sec_1based;
                sym.out_sec_rva = u64::from(sec_rva);
            }
            SymbolKind::DefinedAbsolute => {
                let sym = &mut ctx.symbols.syms[sym_i];
                sym.rva = sym.value;
                sym.out_sec_idx = 0;
                sym.out_sec_rva = 0;
            }
            SymbolKind::DefinedImageBase => {
                let sym = &mut ctx.symbols.syms[sym_i];
                sym.rva = 0;
                sym.out_sec_idx = 0;
                sym.out_sec_rva = 0;
            }
            SymbolKind::ImportSlot
            | SymbolKind::DefinedLto
            | SymbolKind::Undefined
            | SymbolKind::WeakExternal
            | SymbolKind::Alias(_) => {}
        }
    }

    for (i, &(imp_id, _)) in ctx.local_imports.iter().enumerate() {
        let sym = &mut ctx.symbols.syms[imp_id as usize];
        sym.rva = u64::from(rdata_rva + ctx.local_imports_rdata_off + (i as u32) * slot_sz);
        sym.out_sec_idx = rdata_sec_1based;
        sym.out_sec_rva = u64::from(rdata_rva);
    }
}

fn resolve_guard_rvas<E: Target>(ctx: &Context<E>, targets: &[GuardTarget]) -> Vec<u32> {
    let mut rvas: Vec<u32> = targets
        .iter()
        .filter_map(|t| match t.target {
            RelocTarget::Section { sec_idx, value } => {
                let sec = &ctx.objs[t.obj_idx as usize].sections[sec_idx as usize];
                if !sec.live && sec.folded_into.is_none() {
                    return None;
                }
                let osec_rva = ctx.output_sections[sec.out_sec_idx as usize].rva;
                Some(osec_rva + sec.out_offset as u32 + value as u32)
            }
            RelocTarget::Global(gid) => {
                let resolved = ctx.symbols.resolve_alias(gid);
                let sym = &ctx.symbols.syms[resolved as usize];
                if sym.kind == SymbolKind::DefinedSection
                    && let Some(FileId::Obj(oi)) = sym.file
                {
                    let sec = &ctx.objs[oi as usize].sections[sym.index as usize];
                    if !sec.live && sec.folded_into.is_none() {
                        return None;
                    }
                }
                Some(sym.rva as u32)
            }
            _ => None,
        })
        .collect();
    rvas.sort_unstable();
    rvas.dedup();
    rvas
}

fn build_guard_tables<E: Target>(ctx: &mut Context<E>) {
    let rdata_rva = ctx.output_sections.iter().find(|o| o.name == b".rdata").map_or(0, |o| o.rva);
    let fids = if ctx.args.guard_cf { resolve_guard_rvas(ctx, &ctx.guard.fids) } else { Vec::new() };
    let longjmp =
        if ctx.args.guard_cf { resolve_guard_rvas(ctx, &ctx.guard.longjmp) } else { Vec::new() };
    let iat = if ctx.args.guard_cf { resolve_guard_rvas(ctx, &ctx.guard.iat) } else { Vec::new() };
    let ehcont =
        if ctx.args.guard_cf { resolve_guard_rvas(ctx, &ctx.guard.ehcont) } else { Vec::new() };
    let safeseh = if !E::IS_64 && ctx.args.safeseh != Some(false) {
        resolve_guard_rvas(ctx, &ctx.guard.safeseh)
    } else {
        Vec::new()
    };

    let reserved_bytes = (if ctx.args.guard_cf {
        ctx.guard.fids.len() + ctx.guard.longjmp.len() + ctx.guard.iat.len() + ctx.guard.ehcont.len()
    } else {
        0
    } + if !E::IS_64 && ctx.args.safeseh != Some(false) {
        ctx.guard.safeseh.len()
    } else {
        0
    }) * 4;
    let mut bytes = Vec::with_capacity(reserved_bytes);
    let base_rva = rdata_rva + ctx.guard.rdata_off;

    let mut push_table = |rvas: &[u32]| -> (u32, u64) {
        if rvas.is_empty() {
            (0, 0)
        } else {
            let table_rva = base_rva + bytes.len() as u32;
            for &r in rvas {
                bytes.extend_from_slice(&r.to_le_bytes());
            }
            (table_rva, rvas.len() as u64)
        }
    };

    let (fids_rva, fids_count) = push_table(&fids);
    let (longjmp_rva, longjmp_count) = push_table(&longjmp);
    let (iat_rva, iat_count) = push_table(&iat);
    let (ehcont_rva, ehcont_count) = push_table(&ehcont);
    let (safeseh_rva, safeseh_count) = push_table(&safeseh);
    bytes.resize(reserved_bytes, 0);

    let any_cf_feat = ctx.objs.iter().any(|o| o.feat_00.is_some_and(|f| (f & 0x800) != 0));
    let mut flags = if ctx.args.guard_cf || any_cf_feat { IMAGE_GUARD_CF_INSTRUMENTED } else { 0 };
    if fids_count > 0 {
        flags |= IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT;
    }
    if longjmp_count > 0 {
        flags |= IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT;
    }
    if ehcont_count > 0 {
        flags |= IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT;
    }

    ctx.guard.fids_rva = fids_rva;
    ctx.guard.longjmp_rva = longjmp_rva;
    ctx.guard.iat_rva = iat_rva;
    ctx.guard.ehcont_rva = ehcont_rva;
    ctx.guard.safeseh_rva = safeseh_rva;
    ctx.guard.rdata_bytes = bytes;

    let mut set_abs = |name: &[u8], val: u64| {
        if let Some(id) = ctx.symbols.lookup(name) {
            let sym = &mut ctx.symbols.syms[id as usize];
            // Both implicit and explicit-zero guard symbols are linker placeholders (44114c1c4).
            if sym.file == Some(FileId::Internal)
                || (sym.kind == SymbolKind::DefinedAbsolute && sym.value == 0)
            {
                sym.value = val;
                sym.rva = val;
            }
        }
    };
    set_abs(b"__guard_fids_count", fids_count);
    set_abs(b"__guard_longjmp_count", longjmp_count);
    set_abs(b"__guard_iat_count", iat_count);
    set_abs(b"__guard_eh_cont_count", ehcont_count);
    set_abs(b"__guard_flags", u64::from(flags));
    if !E::IS_64 {
        set_abs(b"___guard_fids_count", fids_count);
        set_abs(b"___guard_longjmp_count", longjmp_count);
        set_abs(b"___guard_iat_count", iat_count);
        set_abs(b"___guard_eh_cont_count", ehcont_count);
        set_abs(b"___guard_flags", u64::from(flags));
        set_abs(b"___safe_se_handler_count", safeseh_count);
        set_abs(b"__safe_se_handler_count", safeseh_count);
    }
}

fn propagate_folded_offsets<E: Target>(ctx: &mut Context<E>) {
    for oi in 0..ctx.objs.len() {
        for si in 0..ctx.objs[oi].sections.len() {
            if let Some((mut lo, mut ls)) = ctx.objs[oi].sections[si].folded_into {
                while let Some((no, ns)) = ctx.objs[lo as usize].sections[ls as usize].folded_into {
                    lo = no;
                    ls = ns;
                }
                let (out_sec_idx, out_offset) = {
                    let lsec = &ctx.objs[lo as usize].sections[ls as usize];
                    (lsec.out_sec_idx, lsec.out_offset)
                };
                let sec = &mut ctx.objs[oi].sections[si];
                sec.out_sec_idx = out_sec_idx;
                sec.out_offset = out_offset;
            }
        }
    }
}

fn resolve_reloc_rva<E: Target>(
    ctx: &Context<E>,
    obj_idx: u32,
    target: RelocTarget,
) -> Option<u32> {
    match target {
        RelocTarget::Section { sec_idx, value } => {
            let tsec = &ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            let tosec = &ctx.output_sections[tsec.out_sec_idx as usize];
            Some(tosec.rva + tsec.out_offset as u32 + value as u32)
        }
        RelocTarget::Global(gid) => {
            let resolved = ctx.symbols.resolve_alias(gid);
            let sym = &ctx.symbols.syms[resolved as usize];
            if sym.is_abs() { None } else { Some(sym.rva as u32) }
        }
        _ => None,
    }
}

/// Inserts ARM64 range-extension thunk islands into `.text` whenever a `BRANCH26`
/// relocation exceeds ±128 MiB.
fn insert_range_islands<E: Target>(ctx: &mut Context<E>) {
    let Some(text_idx) = ctx.output_sections.iter().position(|o| o.name == b".text") else {
        return;
    };
    let text_members = ctx.output_sections[text_idx].members.clone();
    if text_members.is_empty() {
        return;
    }

    let sec_align = u64::from(ctx.args.section_align);
    let file_align = u64::from(ctx.args.file_align);

    let mut islands_by_pos: std::collections::BTreeMap<usize, Vec<(u32, GuardTarget)>> =
        std::collections::BTreeMap::new();
    let mut assigned: HashMap<(u32, u32, u32), (usize, usize)> = HashMap::new(); // reloc -> (after_pos, slot_idx)

    for _iter in 0..3 {
        let mut added_any = false;
        let text_rva = ctx.output_sections[text_idx].rva;

        for (m_pos, &(obj_idx, sec_idx)) in text_members.iter().enumerate() {
            let sec = &ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            if sec.is_bss() && sec.base_name != b".tls" {
                continue;
            }
            let sec_data_len = sec.data.len();
            let sec_rva = text_rva + sec.out_offset as u32;
            for rel in sec.relocs {
                let rty = rel.reloc_type.get();
                if !E::is_range_extensible_reloc(rty) {
                    continue;
                }
                let rel_off = rel.virtual_address.get();
                let key = (obj_idx, sec_idx, rel_off);
                let sym_idx = rel.symbol_table_index.get() as usize;
                let Some(&target) = ctx.objs[obj_idx as usize].reloc_targets.get(sym_idx) else {
                    continue;
                };
                let canon_target = match target {
                    RelocTarget::Global(gid) => RelocTarget::Global(ctx.symbols.resolve_alias(gid)),
                    other => other,
                };
                let Some(s_rva) = resolve_reloc_rva(ctx, obj_idx, canon_target) else {
                    continue;
                };
                let p_rva = sec_rva + rel_off;

                if let Some(&(after_pos, slot_idx)) = assigned.get(&key) {
                    let thunk_off = ctx
                        .range_islands
                        .iter()
                        .find(|isl| isl.after_member_count == after_pos)
                        .map_or(0, |isl| isl.offset + (slot_idx as u32) * E::RANGE_THUNK_SIZE);
                    let thunk_rva = text_rva + thunk_off;
                    let disp = i64::from(thunk_rva) - i64::from(p_rva);
                    if (-134_217_728..134_217_728).contains(&disp) {
                        continue;
                    }
                } else {
                    let disp = i64::from(s_rva) - i64::from(p_rva);
                    if (-134_217_728..134_217_728).contains(&disp) {
                        continue;
                    }
                }

                // Choose a boundary within 64 MiB of `p_rva`: before large member if in first half,
                // else immediately after this member.
                let after_pos =
                    if sec_data_len > 32 * 1024 * 1024 && (rel_off as usize) < sec_data_len / 2 {
                        m_pos
                    } else {
                        m_pos + 1
                    };

                // Reuse an existing island within ±48 MiB if one already hosts or can accept target.
                let chosen_pos = islands_by_pos
                    .keys()
                    .copied()
                    .find(|&cand_pos| {
                        let cand_off = if cand_pos == 0 {
                            0u32
                        } else {
                            let (po, ps) = text_members[cand_pos - 1];
                            let psec = &ctx.objs[po as usize].sections[ps as usize];
                            (psec.out_offset + psec.data.len() as u64) as u32
                        };
                        let dist = (i64::from(text_rva + cand_off) - i64::from(p_rva)).abs();
                        dist < 48 * 1024 * 1024
                    })
                    .unwrap_or(after_pos);

                let entries = islands_by_pos.entry(chosen_pos).or_default();
                let gt = GuardTarget { obj_idx, target: canon_target };
                let slot_idx = if let Some(pos) = entries.iter().position(|(_, e)| {
                    e.obj_idx == gt.obj_idx && match (e.target, gt.target) {
                        (
                            RelocTarget::Section { sec_idx: sa, value: va },
                            RelocTarget::Section { sec_idx: sb, value: vb },
                        ) => sa == sb && va == vb,
                        (RelocTarget::Global(ga), RelocTarget::Global(gb)) => ga == gb,
                        _ => false,
                    }
                }) {
                    pos
                } else {
                    let idx = entries.len();
                    entries.push((0, gt));
                    idx
                };
                assigned.insert(key, (chosen_pos, slot_idx));
                added_any = true;
            }
        }

        if !added_any {
            break;
        }

        // Re-layout `.text` with islands inserted at their `after_member_count` positions.
        ctx.range_islands = islands_by_pos
            .iter()
            .map(|(&pos, entries)| RangeIsland {
                after_member_count: pos,
                offset: 0,
                entries: entries.clone(),
            })
            .collect();

        let mut init_off = 0u64;
        let mut island_idx = 0usize;
        for (m_pos, &(obj_idx, sec_idx)) in text_members.iter().enumerate() {
            while island_idx < ctx.range_islands.len()
                && ctx.range_islands[island_idx].after_member_count == m_pos
            {
                init_off = align_to(init_off, 4);
                ctx.range_islands[island_idx].offset = init_off as u32;
                let sz = (ctx.range_islands[island_idx].entries.len() as u64)
                    * u64::from(E::RANGE_THUNK_SIZE);
                init_off += sz;
                island_idx += 1;
            }
            let sec = &mut ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            if sec.is_bss() && sec.base_name != b".tls" {
                continue;
            }
            let align = u64::from(sec.align.max(1));
            init_off = align_to(init_off, align);
            sec.out_offset = init_off;
            init_off += if sec.is_bss() { u64::from(sec.raw_size) } else { sec.data.len() as u64 };
        }
        while island_idx < ctx.range_islands.len() {
            init_off = align_to(init_off, 4);
            ctx.range_islands[island_idx].offset = init_off as u32;
            let sz = (ctx.range_islands[island_idx].entries.len() as u64)
                * u64::from(E::RANGE_THUNK_SIZE);
            init_off += sz;
            island_idx += 1;
        }

        let osec = &mut ctx.output_sections[text_idx];
        if osec.thunk_size > 0 {
            init_off = align_to(init_off, 16);
            osec.thunk_offset = init_off as u32;
            init_off += u64::from(osec.thunk_size);
        }
        if ctx.delay.text_size > 0 {
            init_off = align_to(init_off, 4);
            ctx.delay.text_off = init_off as u32;
            init_off += u64::from(ctx.delay.text_size);
        }
        osec.bss_offset = init_off as u32;
        osec.vsize = (init_off + u64::from(osec.bss_size)) as u32;
        osec.raw_size =
            if init_off == 0 { 0 } else { align_to(init_off, file_align) as u32 };

        let mut rva_cursor = u64::from(ctx.output_sections[text_idx].rva);
        for idx in text_idx..ctx.output_sections.len() {
            ctx.output_sections[idx].rva = rva_cursor as u32;
            let vsize = ctx.output_sections[idx].vsize;
            rva_cursor += align_to(u64::from(vsize.max(1)), sec_align);
        }
        assign_symbol_rvas(ctx);
    }

    ctx.range_thunk_map.clear();
    for (key, (after_pos, slot_idx)) in assigned {
        if let Some(isl) = ctx.range_islands.iter().find(|i| i.after_member_count == after_pos) {
            let thunk_text_off = isl.offset + (slot_idx as u32) * E::RANGE_THUNK_SIZE;
            ctx.range_thunk_map.insert(key, thunk_text_off);
        }
    }
}

fn build_debug_directory<E: Target>(ctx: &mut Context<E>) {
    let Some(rdata) = ctx.output_sections.iter().find(|o| o.name == b".rdata") else {
        return;
    };
    let n_entries = usize::from(ctx.wants_pdb())
        + usize::from(ctx.args.cet_compat)
        + usize::from(ctx.args.brepro);
    if n_entries == 0 {
        return;
    }
    let dir_sz = n_entries * size_of::<DebugDirectoryEntry>();
    let mut bytes = vec![0u8; dir_sz];
    let mut idx = 0usize;

    if ctx.wants_pdb() {
        let payload_off = ctx.debug.dir_off + bytes.len() as u32;
        let payload_start = bytes.len();
        bytes.extend_from_slice(b"RSDS");
        bytes.extend_from_slice(&ctx.debug.pdb_guid);
        bytes.extend_from_slice(&ctx.debug.pdb_age.to_le_bytes());
        bytes.extend_from_slice(&ctx.debug.rsds_path);
        bytes.push(0);
        while (bytes.len() - payload_start) % 4 != 0 {
            bytes.push(0);
        }
        let payload_len = (bytes.len() - payload_start) as u32;
        let entry = DebugDirectoryEntry {
            characteristics: U32::new(0),
            time_date_stamp: U32::new(ctx.args.timestamp),
            major_version: U16::new(0),
            minor_version: U16::new(0),
            debug_type: U32::new(IMAGE_DEBUG_TYPE_CODEVIEW),
            size_of_data: U32::new(payload_len),
            address_of_raw_data: U32::new(rdata.rva + payload_off),
            pointer_to_raw_data: U32::new(rdata.file_off + payload_off),
        };
        let off = idx * size_of::<DebugDirectoryEntry>();
        entry.write(&mut bytes[off..off + size_of::<DebugDirectoryEntry>()]);
        idx += 1;
    }

    if ctx.args.cet_compat {
        let payload_off = ctx.debug.dir_off + bytes.len() as u32;
        bytes.extend_from_slice(&IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT.to_le_bytes());
        let entry = DebugDirectoryEntry {
            characteristics: U32::new(0),
            time_date_stamp: U32::new(ctx.args.timestamp),
            major_version: U16::new(0),
            minor_version: U16::new(0),
            debug_type: U32::new(IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS),
            size_of_data: U32::new(4),
            address_of_raw_data: U32::new(rdata.rva + payload_off),
            pointer_to_raw_data: U32::new(rdata.file_off + payload_off),
        };
        let off = idx * size_of::<DebugDirectoryEntry>();
        entry.write(&mut bytes[off..off + size_of::<DebugDirectoryEntry>()]);
        idx += 1;
    }
    if ctx.args.brepro {
        let entry = DebugDirectoryEntry {
            characteristics: U32::new(0),
            time_date_stamp: U32::new(ctx.args.timestamp),
            major_version: U16::new(0),
            minor_version: U16::new(0),
            debug_type: U32::new(IMAGE_DEBUG_TYPE_REPRO),
            size_of_data: U32::new(0),
            address_of_raw_data: U32::new(0),
            pointer_to_raw_data: U32::new(0),
        };
        let off = idx * size_of::<DebugDirectoryEntry>();
        entry.write(&mut bytes[off..off + size_of::<DebugDirectoryEntry>()]);
    }

    ctx.debug.dir_rva = rdata.rva + ctx.debug.dir_off;
    ctx.debug.dir_size = dir_sz as u32;
    ctx.debug.bytes = bytes;
}

fn build_pseudo_relocs<E: Target>(ctx: &mut Context<E>) {
    let mut bytes = Vec::with_capacity(12 + ctx.mingw.pseudo_relocs.len() * 12);
    // MinGW runtime pseudo-relocation v2 header: (addend=0, target=0, version=1)
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for pr in &ctx.mingw.pseudo_relocs {
        let sym_rva = ctx.symbols.syms[pr.imp_sym_id as usize].rva as u32;
        let sec = &ctx.objs[pr.target_obj as usize].sections[pr.target_sec as usize];
        let osec_rva = ctx.output_sections[sec.out_sec_idx as usize].rva;
        let target_rva = osec_rva + sec.out_offset as u32 + pr.reloc_off;
        bytes.extend_from_slice(&sym_rva.to_le_bytes());
        bytes.extend_from_slice(&target_rva.to_le_bytes());
        bytes.extend_from_slice(&pr.bits.to_le_bytes());
    }
    ctx.mingw.pseudo_bytes = bytes;
}

pub fn write_output<E: Target>(ctx: &Context<E>) {
    let _t = ctx.timer("write_output");
    let sections_end = u64::from(ctx.size_of_headers)
        + ctx.output_sections.iter().map(|s| u64::from(s.raw_size)).sum::<u64>();
    let total_size = sections_end + ctx.coff_strtab.len() as u64;

    let out_path = ctx.resolved_output_path();

    let mut out = OutputFile::open(&out_path, total_size, 0o755, false, true);
    let buf = out.buf();
    let hdr_len = (ctx.size_of_headers as usize).min(buf.len());
    buf[..hdr_len].fill(0);

    write_pe_headers(ctx, buf);

    // Split output buffer into disjoint per-section ranges for parallel copy + relocation.
    let mut jobs: Vec<(usize, Range<u64>)> = Vec::new();
    for (idx, osec) in ctx.output_sections.iter().enumerate() {
        if osec.raw_size > 0 {
            jobs.push((idx, u64::from(osec.file_off)..u64::from(osec.file_off + osec.raw_size)));
        }
    }
    let ranges: Vec<Range<u64>> = jobs.iter().map(|(_, r)| r.clone()).collect();
    let slices = split_ranges(buf, &ranges);

    let reloc_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    jobs.into_par_iter().zip(slices).for_each(|((osec_idx, _), sec_buf)| {
        if Some(osec_idx) == ctx.idata.sec_idx && !ctx.idata.has_classic {
            sec_buf[..ctx.idata.bytes.len()].copy_from_slice(&ctx.idata.bytes);
            return;
        }
        if Some(osec_idx) == ctx.edata.sec_idx {
            sec_buf[..ctx.edata.bytes.len()].copy_from_slice(&ctx.edata.bytes);
            return;
        }
        if Some(osec_idx) == ctx.rsrc.sec_idx {
            sec_buf[..ctx.rsrc.bytes.len()].copy_from_slice(&ctx.rsrc.bytes);
            return;
        }
        if Some(osec_idx) == ctx.reloc.sec_idx {
            sec_buf[..ctx.reloc.bytes.len()].copy_from_slice(&ctx.reloc.bytes);
            return;
        }

        let osec = &ctx.output_sections[osec_idx];
        // Split section buffer into disjoint per-member slices so sections inside `.text`/`.rdata`
        // can be copied and relocated in parallel too!
        let mut member_ranges = Vec::new();
        let mut init_members = Vec::new();
        for &(obj_idx, sec_idx) in &osec.members {
            let sec = &ctx.objs[obj_idx as usize].sections[sec_idx as usize];
            if sec.is_bss() || sec.data.is_empty() {
                continue;
            }
            init_members.push((obj_idx, sec_idx));
            member_ranges.push(sec.out_offset..sec.out_offset + sec.data.len() as u64);
        }

        let member_slices = split_ranges(sec_buf, &member_ranges);
        init_members.into_par_iter().zip(member_slices).for_each(|((obj_idx, sec_idx), dst)| {
            let obj = &ctx.objs[obj_idx as usize];
            let sec = &obj.sections[sec_idx as usize];
            dst.copy_from_slice(sec.data);

            let sec_va = ctx.image_base + u64::from(osec.rva) + sec.out_offset;
            for rel in sec.relocs {
                let off = rel.virtual_address.get() as usize;
                let rty = rel.reloc_type.get();
                let p_va = sec_va + off as u64;
                let sym_idx = rel.symbol_table_index.get() as usize;
                let Some(&target) = obj.reloc_targets.get(sym_idx) else {
                    *reloc_err.lock().unwrap() = Some(format!(
                        "{}: invalid relocation symbol index {sym_idx}",
                        obj.name.display()
                    ));
                    return;
                };

                let (mut s_va, mut s_sec_va, mut s_sec_idx, mut s_is_abs) = match target {
                    RelocTarget::Section { sec_idx: tsec_idx, value } => {
                        let tsec = &obj.sections[tsec_idx as usize];
                        if !tsec.live && tsec.folded_into.is_none() && is_discardable_debug_sec(sec) {
                            // Tombstone (0) for DWARF references to discarded COMDAT/GC'd sections,
                            // matching lld-link instead of aliasing output_sections[0].
                            (0, 0, 0, true)
                        } else {
                            let tosec = &ctx.output_sections[tsec.out_sec_idx as usize];
                            let sec_va = ctx.image_base + u64::from(tosec.rva);
                            (
                                sec_va + tsec.out_offset + value,
                                sec_va,
                                (tsec.out_sec_idx + 1) as u16,
                                false,
                            )
                        }
                    }
                    RelocTarget::Absolute(val) => (val, 0, 0, true),
                    RelocTarget::Global(gid) => {
                        let resolved = ctx.symbols.resolve_alias(gid);
                        let sym = &ctx.symbols.syms[resolved as usize];
                        let s_va = if sym.is_abs() {
                            sym.rva
                        } else {
                            ctx.image_base + sym.rva
                        };
                        let s_sec_va = if sym.is_abs() {
                            0
                        } else {
                            ctx.image_base + sym.out_sec_rva
                        };
                        let sec_idx = if sym.is_abs() || sym.kind == SymbolKind::DefinedImageBase {
                            (ctx.output_sections.len() + 1) as u16
                        } else {
                            sym.out_sec_idx
                        };
                        (s_va, s_sec_va, sec_idx, sym.is_abs())
                    }
                    RelocTarget::None => {
                        *reloc_err.lock().unwrap() = Some(format!(
                            "{}: unresolved relocation symbol index {sym_idx}",
                            obj.name.display()
                        ));
                        return;
                    }
                };

                if let Some(&thunk_off) = ctx.range_thunk_map.get(&(obj_idx, sec_idx, off as u32)) {
                    let osec_va = ctx.image_base + u64::from(osec.rva);
                    s_va = osec_va + u64::from(thunk_off);
                    s_sec_va = osec_va;
                    s_sec_idx = (osec_idx + 1) as u16;
                    s_is_abs = false;
                }

                let width = E::reloc_width(rty);
                if off + width > dst.len() {
                    *reloc_err.lock().unwrap() = Some(format!(
                        "{}: relocation at 0x{off:x} out of section bounds (0x{:x})",
                        obj.name.display(),
                        dst.len()
                    ));
                    return;
                }
                // On PE/COFF, ADDR32NB (@IMGREL) is always relative to image_base, even for absolute symbols.
                let _ = s_is_abs;
                if let Err(e) = E::apply_reloc(
                    rty,
                    &mut dst[off..off + width],
                    p_va,
                    s_va,
                    s_sec_va,
                    s_sec_idx,
                    ctx.image_base,
                ) {
                    *reloc_err.lock().unwrap() = Some(format!("{}: {e}", obj.name.display()));
                    return;
                }
            }
        });

        if Some(osec_idx) == ctx.idata.sec_idx && ctx.idata.has_classic {
            if !ctx.idata.short_idt_bytes.is_empty() {
                let off = ctx.idata.short_idt_off as usize;
                sec_buf[off..off + ctx.idata.short_idt_bytes.len()]
                    .copy_from_slice(&ctx.idata.short_idt_bytes);
            }
            if !ctx.idata.bytes.is_empty() {
                let off = ctx.idata.short_tail_off as usize;
                sec_buf[off..off + ctx.idata.bytes.len()].copy_from_slice(&ctx.idata.bytes);
            }
        }

        // Write synthetic MinGW ctor/dtor sentinels and pseudo-reloc table in `.rdata`.
        if Some(osec_idx) == ctx.mingw.rdata_sec_idx {
            let slot_sz = if E::IS_64 { 8 } else { 4 };
            let neg_one = u64::MAX.to_le_bytes();
            if let Some(off) = ctx.mingw.ctor_header_off {
                let off = off as usize;
                sec_buf[off..off + slot_sz].copy_from_slice(&neg_one[..slot_sz]);
            }
            if let Some(off) = ctx.mingw.dtor_header_off {
                let off = off as usize;
                sec_buf[off..off + slot_sz].copy_from_slice(&neg_one[..slot_sz]);
            }
            if !ctx.mingw.pseudo_bytes.is_empty() {
                let off = ctx.mingw.pseudo_off as usize;
                sec_buf[off..off + ctx.mingw.pseudo_bytes.len()]
                    .copy_from_slice(&ctx.mingw.pseudo_bytes);
            }
        }

        // Write delay-import descriptor + INT + strings, Guard CF / SafeSEH tables, and Debug directory in `.rdata`.
        if osec.name == b".rdata" {
            if !ctx.delay.rdata_bytes.is_empty() {
                let off = ctx.delay.rdata_off as usize;
                sec_buf[off..off + ctx.delay.rdata_bytes.len()]
                    .copy_from_slice(&ctx.delay.rdata_bytes);
            }
            if !ctx.guard.rdata_bytes.is_empty() {
                let off = ctx.guard.rdata_off as usize;
                sec_buf[off..off + ctx.guard.rdata_bytes.len()]
                    .copy_from_slice(&ctx.guard.rdata_bytes);
            }
            if !ctx.debug.bytes.is_empty() {
                let off = ctx.debug.dir_off as usize;
                sec_buf[off..off + ctx.debug.bytes.len()]
                    .copy_from_slice(&ctx.debug.bytes);
            }
            if !ctx.local_imports.is_empty() {
                let slot_sz = if E::IS_64 { 8usize } else { 4usize };
                let base_off = ctx.local_imports_rdata_off as usize;
                for (i, &(_, target_id)) in ctx.local_imports.iter().enumerate() {
                    let resolved = ctx.symbols.resolve_alias(target_id);
                    let tsym = &ctx.symbols.syms[resolved as usize];
                    let target_va = if tsym.is_abs() {
                        tsym.rva
                    } else {
                        ctx.image_base + tsym.rva
                    };
                    let off = base_off + i * slot_sz;
                    if E::IS_64 {
                        sec_buf[off..off + 8].copy_from_slice(&target_va.to_le_bytes());
                    } else {
                        sec_buf[off..off + 4].copy_from_slice(&(target_va as u32).to_le_bytes());
                    }
                }
            }
        }

        // Initialize writable Delay IAT slots in `.data` to their delay-load thunks.
        if osec.name == b".data" && !ctx.delay.dlls.is_empty() {
            let text_rva =
                ctx.output_sections.iter().find(|o| o.name == b".text").map_or(0, |o| o.rva);
            let slot_sz = if E::IS_64 { 8 } else { 4 };
            let mut thunk_cursor_rva = text_rva + ctx.delay.text_off;
            for dll in &ctx.delay.dlls {
                for k in 0..dll.import_indices.len() {
                    let slot_off = (dll.iat_off as usize) + k * slot_sz;
                    let target_va = ctx.image_base + u64::from(thunk_cursor_rva);
                    if E::IS_64 {
                        sec_buf[slot_off..slot_off + 8].copy_from_slice(&target_va.to_le_bytes());
                    } else {
                        sec_buf[slot_off..slot_off + 4]
                            .copy_from_slice(&(target_va as u32).to_le_bytes());
                    }
                    thunk_cursor_rva += E::DELAY_THUNK_SIZE;
                }
                thunk_cursor_rva += E::DELAY_TAIL_MERGE_SIZE;
            }
        }

        // Write synthetic `.pdata` entries for delay-load `__tailMerge` stubs before sorting.
        if ctx.exception_sec_idx == Some(osec_idx)
            && !E::DELAY_UNWIND.is_empty()
            && E::PDATA_ENTRY_SIZE > 0
            && !ctx.delay.dlls.is_empty()
        {
            let rdata_rva = ctx
                .output_sections
                .iter()
                .find(|o| o.name == b".rdata")
                .map_or(0, |o| o.rva);
            let unwind_rva = rdata_rva + ctx.delay.unwind_off;
            let mut cursor = ctx.delay.pdata_off as usize;
            for dll in &ctx.delay.dlls {
                E::write_delay_pdata(
                    &mut sec_buf[cursor..cursor + E::PDATA_ENTRY_SIZE],
                    dll.tail_merge_rva,
                    unwind_rva,
                );
                cursor += E::PDATA_ENTRY_SIZE;
            }
        }

        // Sort `.pdata` entries by `begin_address` (12B for x86_64, 8B for ARM64).
        if ctx.exception_sec_idx == Some(osec_idx)
            && E::PDATA_ENTRY_SIZE > 0
            && ctx.exception_size >= E::PDATA_ENTRY_SIZE as u32
        {
            let start = ctx.exception_sec_off as usize;
            let count = (ctx.exception_size as usize) / E::PDATA_ENTRY_SIZE;
            let end = start + count * E::PDATA_ENTRY_SIZE;
            if end <= sec_buf.len() {
                if E::PDATA_ENTRY_SIZE == size_of::<RuntimeFunction>() {
                    let entries = records_from_bytes_mut::<RuntimeFunction>(&mut sec_buf[start..end]);
                    entries.sort_unstable_by_key(|rf| rf.begin_address.get());
                } else if E::PDATA_ENTRY_SIZE == size_of::<RuntimeFunctionArm64>() {
                    let entries =
                        records_from_bytes_mut::<RuntimeFunctionArm64>(&mut sec_buf[start..end]);
                    entries.sort_unstable_by_key(|rf| rf.begin_address.get());
                }
            }
        }

        // Write ARM64 range-extension thunk islands inserted into `.text`.
        if osec.name == b".text" && !ctx.range_islands.is_empty() {
            let thunk_sz = E::RANGE_THUNK_SIZE as usize;
            for isl in &ctx.range_islands {
                let mut cursor = isl.offset as usize;
                for &(_, gt) in &isl.entries {
                    let Some(target_rva) = resolve_reloc_rva(ctx, gt.obj_idx, gt.target) else {
                        continue;
                    };
                    let thunk_va = ctx.image_base + u64::from(osec.rva) + cursor as u64;
                    let target_va = ctx.image_base + u64::from(target_rva);
                    E::write_range_thunk(&mut sec_buf[cursor..cursor + thunk_sz], thunk_va, target_va);
                    cursor += thunk_sz;
                }
            }
        }

        // Write synthetic import thunks appended to `.text`.
        if osec.thunk_size > 0 {
            let mut cursor = osec.thunk_offset as usize;
            let sz = E::IMPORT_THUNK_SIZE as usize;
            for imp in &ctx.imports {
                if imp.needs_thunk {
                    let thunk_va = ctx.image_base + u64::from(imp.thunk_rva);
                    let iat_va = ctx.image_base + u64::from(imp.iat_rva);
                    E::write_import_thunk(&mut sec_buf[cursor..cursor + sz], thunk_va, iat_va);
                    cursor += sz;
                }
            }
        }

        // Write delay-load thunks and per-DLL `__tailMerge` stubs in `.text`.
        if osec.name == b".text" && ctx.delay.text_size > 0 {
            let helper_va = ctx
                .delay
                .helper_sym_id
                .map_or(0, |id| ctx.image_base + ctx.symbols.syms[id as usize].rva);
            let mut cursor = ctx.delay.text_off as usize;
            for dll in &ctx.delay.dlls {
                let tail_va = ctx.image_base + u64::from(dll.tail_merge_rva);
                for &imp_idx in &dll.import_indices {
                    let thunk_va = ctx.image_base + u64::from(osec.rva) + cursor as u64;
                    let iat_va = ctx.image_base + u64::from(ctx.imports[imp_idx].iat_rva);
                    E::write_delay_thunk(
                        &mut sec_buf[cursor..cursor + E::DELAY_THUNK_SIZE as usize],
                        thunk_va,
                        iat_va,
                        tail_va,
                    );
                    cursor += E::DELAY_THUNK_SIZE as usize;
                }
                let stub_va = ctx.image_base + u64::from(dll.tail_merge_rva);
                let desc_va = ctx.image_base + u64::from(dll.desc_rva);
                E::write_delay_tail_merge(
                    &mut sec_buf[cursor..cursor + E::DELAY_TAIL_MERGE_SIZE as usize],
                    stub_va,
                    desc_va,
                    helper_va,
                );
                cursor += E::DELAY_TAIL_MERGE_SIZE as usize;
            }
        }
    });

    if let Some(err) = reloc_err.into_inner().unwrap() {
        fatal!("{err}");
    }

    if ctx.tls_rva != 0 && ctx.tls_align > 1 && ctx.tls_align.is_power_of_two() && ctx.tls_align <= 8192 {
        let chars_rel = if E::IS_64 { 36u32 } else { 20u32 };
        if let Some(osec) = ctx.output_sections.iter().find(|o| {
            ctx.tls_rva >= o.rva && ctx.tls_rva - o.rva + chars_rel + 4 <= o.raw_size
        }) {
            let off = (osec.file_off + (ctx.tls_rva - osec.rva) + chars_rel) as usize;
            let align_bits = (ctx.tls_align.trailing_zeros() + 1) << 20;
            let cur = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            let next = (cur & !IMAGE_SCN_ALIGN_MASK) | align_bits;
            buf[off..off + 4].copy_from_slice(&next.to_le_bytes());
        }
    }

    check_load_config(ctx, buf);

    if !ctx.coff_strtab.is_empty() {
        let off = sections_end as usize;
        buf[off..off + ctx.coff_strtab.len()].copy_from_slice(&ctx.coff_strtab);
    }

    if ctx.args.release {
        write_pe_checksum(buf);
    }

    out.close();
}

#[derive(Clone, Copy)]
struct ExpectedLoadConfig {
    is_64: bool,
    image_base: u64,
    fids: (u32, u64),
    iat: (u32, u64),
    longjmp: (u32, u64),
    ehcont: (u32, u64),
    flags: u32,
    check_longjmp: bool,
    check_ehcont: bool,
}

fn validate_load_config_bytes(
    exp: ExpectedLoadConfig,
    align: u32,
    off: u32,
    data: &[u8],
) -> Vec<String> {
    let mut warns = Vec::new();
    let req_align = if exp.is_64 { 8u32 } else { 4u32 };
    if align < req_align {
        warns.push(format!(
            "'_load_config_used' requires {req_align}-byte alignment (section alignment is {align})"
        ));
    } else if !off.is_multiple_of(req_align) {
        warns.push(format!(
            "'_load_config_used' section offset {off:#x} is not aligned to {req_align} bytes"
        ));
    }

    let read_ptr = |o: usize| -> u64 {
        if exp.is_64 {
            u64::from_le_bytes(data[o..o + 8].try_into().unwrap())
        } else {
            u64::from(u32::from_le_bytes(data[o..o + 4].try_into().unwrap()))
        }
    };
    let read_u32 = |o: usize| -> u32 { u32::from_le_bytes(data[o..o + 4].try_into().unwrap()) };
    let ptr_sz = if exp.is_64 { 8usize } else { 4usize };

    let (min_flags, off_fids, off_flags, min_iat, off_iat, min_lj, off_lj, min_eh, off_eh) =
        if exp.is_64 {
            (148, 128, 144, 176, 160, 192, 176, 280, 264)
        } else {
            (92, 80, 88, 112, 104, 120, 112, 172, 164)
        };

    let size = data.len();
    if size < min_flags {
        warns.push("'_load_config_used' structure too small to include GuardFlags".into());
        return warns;
    }

    let check_pair = |warns: &mut Vec<String>, table: (u32, u64), o: usize, field: &str| {
        let exp_ptr = if table.0 == 0 { 0 } else { exp.image_base + u64::from(table.0) };
        if read_ptr(o) != exp_ptr {
            warns.push(format!("{field}Table not set correctly in '_load_config_used'"));
        }
        if read_ptr(o + ptr_sz) != table.1 {
            warns.push(format!("{field}Count not set correctly in '_load_config_used'"));
        }
    };

    check_pair(&mut warns, exp.fids, off_fids, "GuardCFFunction");
    if read_u32(off_flags) != exp.flags {
        warns.push("GuardFlags not set correctly in '_load_config_used'".into());
    }
    if size >= min_iat {
        check_pair(&mut warns, exp.iat, off_iat, "GuardAddressTakenIatEntry");
    }
    if exp.check_longjmp {
        if size < min_lj {
            warns.push(
                "'_load_config_used' structure too small to include GuardLongJumpTargetCount"
                    .into(),
            );
            return warns;
        }
        check_pair(&mut warns, exp.longjmp, off_lj, "GuardLongJumpTarget");
    }
    if exp.check_ehcont {
        if size < min_eh {
            warns.push(
                "'_load_config_used' structure too small to include GuardEHContinuationCount"
                    .into(),
            );
            return warns;
        }
        check_pair(&mut warns, exp.ehcont, off_eh, "GuardEHContinuation");
    }
    warns
}

/// Validates relocated CFG fields in `_load_config_used` across x86_64, ARM64, and i386.
fn check_load_config<E: Target>(ctx: &Context<E>, buf: &[u8]) {
    if !ctx.args.guard_cf || ctx.load_config_rva == 0 {
        return;
    }
    let lc_names: &[&[u8]] = if E::IS_64 {
        &[b"_load_config_used"]
    } else {
        &[b"_load_config_used", b"__load_config_used"]
    };
    let Some(lc_id) = find_defined_section_sym(ctx, lc_names) else {
        return;
    };
    let sym = &ctx.symbols.syms[lc_id as usize];
    let Some(FileId::Obj(oi)) = sym.file else {
        return;
    };
    let sec = &ctx.objs[oi as usize].sections[sym.index as usize];
    let Some(osec) = ctx.output_sections.iter().find(|o| {
        ctx.load_config_rva >= o.rva && ctx.load_config_rva < o.rva.saturating_add(o.raw_size)
    }) else {
        return;
    };
    let file_off = osec.file_off as usize + (ctx.load_config_rva - osec.rva) as usize;
    let end = file_off.saturating_add(ctx.load_config_size as usize);
    let Some(data) = buf.get(file_off..end) else {
        return;
    };
    let sym_val = |name: &[u8]| -> u64 {
        ctx.symbols
            .lookup(name)
            .map_or(0, |id| ctx.symbols.syms[id as usize].value)
    };
    let sym_pair = |rva: u32, count_name: &[u8]| (rva, sym_val(count_name));
    let flags_name: &[u8] = if E::IS_64 { b"__guard_flags" } else { b"___guard_flags" };
    let exp = ExpectedLoadConfig {
        is_64: E::IS_64,
        image_base: ctx.image_base,
        fids: sym_pair(
            ctx.guard.fids_rva,
            if E::IS_64 { b"__guard_fids_count" } else { b"___guard_fids_count" },
        ),
        iat: sym_pair(
            ctx.guard.iat_rva,
            if E::IS_64 { b"__guard_iat_count" } else { b"___guard_iat_count" },
        ),
        longjmp: sym_pair(
            ctx.guard.longjmp_rva,
            if E::IS_64 { b"__guard_longjmp_count" } else { b"___guard_longjmp_count" },
        ),
        ehcont: sym_pair(
            ctx.guard.ehcont_rva,
            if E::IS_64 { b"__guard_eh_cont_count" } else { b"___guard_eh_cont_count" },
        ),
        flags: sym_val(flags_name) as u32,
        check_longjmp: ctx.args.guard_longjmp,
        check_ehcont: ctx.args.guard_ehcont,
    };
    for msg in validate_load_config_bytes(exp, sec.align, sym.value as u32, data) {
        warn!("{msg}");
    }
}

#[inline]
fn is_discardable_debug_sec(sec: &crate::input_files::InputSection) -> bool {
    (sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0 && sec.name.starts_with(b".debug_")
}

/// Writes a linker map file enabled by `/MAP[:<path>]`.
pub fn write_map<E: Target>(ctx: &Context<E>) {
    use std::io::{BufWriter, Write};
    let Some(raw) = &ctx.args.map else { return };
    let out_path = ctx.resolved_output_path();
    let map_path = if raw.as_os_str().is_empty() {
        out_path.with_extension("map")
    } else {
        raw.clone()
    };
    let file = match std::fs::File::create(&map_path) {
        Ok(f) => f,
        Err(e) => fatal!("cannot create map file {}: {e}", map_path.display()),
    };
    let mut out = BufWriter::new(file);
    let _ = writeln!(
        out,
        " {}\n\n Preferred load address is {:016x}\n",
        out_path.display(),
        ctx.image_base
    );
    let _ = writeln!(out, " Start         Length     Name                   Class");
    for (i, sec) in ctx.output_sections.iter().enumerate() {
        let class = if sec.characteristics & IMAGE_SCN_CNT_CODE != 0 { "CODE" } else { "DATA" };
        let _ = writeln!(
            out,
            " {:04x}:00000000 {:08x}H {:22} {class}",
            i + 1,
            sec.vsize,
            String::from_utf8_lossy(&sec.name)
        );
    }
    let _ = writeln!(
        out,
        "\n  Address         Publics by Value              Rva+Base             Lib:Object\n"
    );
    let mut syms: Vec<(u64, &[u8], u16, u64, String)> = ctx
        .symbols
        .syms
        .iter()
        .filter_map(|s| {
            if !s.is_defined() || s.out_sec_idx == 0 {
                return None;
            }
            let file_label = match s.file? {
                FileId::Obj(i) => ctx.objs[i as usize].name.display().to_string(),
                FileId::Import(i) => String::from_utf8_lossy(ctx.imports[i as usize].dll_name).into_owned(),
                FileId::Lto(_) => "<lto>".to_owned(),
                FileId::Internal => "<internal>".to_owned(),
            };
            let sec_off = s.rva.saturating_sub(s.out_sec_rva);
            Some((s.rva, s.name, s.out_sec_idx, sec_off, file_label))
        })
        .collect();
    syms.sort_unstable_by_key(|v| (v.0, v.1));
    for (rva, name, sec_idx, sec_off, file_label) in syms {
        let _ = writeln!(
            out,
            " {:04x}:{:08x}       {:26} {:016x}     {}",
            sec_idx,
            sec_off,
            String::from_utf8_lossy(name),
            ctx.image_base + rva,
            file_label
        );
    }
    let _ = out.flush();
}

/// Prints linker statistics enabled by `/stats`, matching `origin/main` keys.
pub fn show_stats<E: Target>(ctx: &Context<E>) {
    let mut total_input_bytes = 0i64;
    let mut input_sections = 0i64;
    let mut selected_sections = 0i64;
    let mut symbol_records = 0i64;
    let mut live_sections = 0i64;
    let mut relocations = 0i64;
    for obj in &ctx.objs {
        input_sections += obj.sections.len() as i64;
        symbol_records += obj.num_raw_syms as i64;
        for sec in &obj.sections {
            total_input_bytes += sec.data.len() as i64;
            if sec.folded_into.is_none() && (sec.live || (sec.characteristics & IMAGE_SCN_LNK_COMDAT) == 0) {
                selected_sections += 1;
            }
            if sec.live {
                live_sections += 1;
                relocations += sec.relocs.len() as i64;
            }
        }
    }
    for ar in &ctx.archives {
        for (off, _) in ar.member_offsets() {
            if ar.loaded_offsets.contains(&off) {
                continue;
            }
            if let Some((_, mdata)) = ar.read_member(off)
                && crate::input_files::identify_file(mdata) == crate::input_files::FileKind::CoffObj
                && mdata.len() >= 4
            {
                input_sections += u16::from_le_bytes([mdata[2], mdata[3]]) as i64;
            }
        }
    }
    let selected_files = ctx.objs.len() as i64 + ctx.imports.len() as i64;
    mold_common::perf::Counter::print([
        ("total_input_bytes", total_input_bytes),
        ("input_files", selected_files + ctx.archives.len() as i64),
        ("selected_files", selected_files),
        ("symbol_records", symbol_records),
        ("global_symbols", ctx.symbols.syms.len() as i64),
        ("input_sections", input_sections),
        ("selected_sections", selected_sections),
        ("live_sections", live_sections),
        ("relocations", relocations),
    ]);
}

fn find_defined_section_sym<E: Target>(
    ctx: &Context<E>,
    names: &[&[u8]],
) -> Option<crate::symbol::SymbolId> {
    for &name in names {
        if let Some(id) = ctx.symbols.lookup(name) {
            let resolved = ctx.symbols.resolve_alias(id);
            if ctx.symbols.syms[resolved as usize].kind == SymbolKind::DefinedSection {
                return Some(resolved);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdline::ParsedArgs;
    use crate::i386::I386;

    #[test]
    fn i386_load_config_lookup_skips_undefined_alias_candidate() {
        let mut ctx = Context::<I386>::new(ParsedArgs::default());
        let _undef = ctx.symbols.get_or_intern(b"_load_config_used");
        let def_id = ctx.symbols.get_or_intern(b"__load_config_used");
        ctx.symbols.syms[def_id as usize].kind = SymbolKind::DefinedSection;
        ctx.symbols.syms[def_id as usize].rva = 0x5000;

        let id = find_defined_section_sym(&ctx, &[b"_load_config_used", b"__load_config_used"]).unwrap();
        assert_eq!(ctx.symbols.syms[id as usize].rva, 0x5000);
    }

    #[test]
    fn detects_discardable_debug_sections_for_tombstones() {
        let mk = |name: &'static [u8], chars: u32| crate::input_files::InputSection {
            name,
            base_name: name,
            suffix: &[],
            characteristics: chars,
            align: 1,
            raw_size: 0,
            data: &[],
            relocs: &[],
            comdat_selection: 0,
            comdat_assoc_sec: None,
            comdat_leader_sym: None,
            live: true,
            addrsig: false,
            folded_into: None,
            out_sec_idx: 0,
            out_offset: 0,
        };
        assert!(is_discardable_debug_sec(&mk(b".debug_info", IMAGE_SCN_MEM_DISCARDABLE)));
        assert!(!is_discardable_debug_sec(&mk(b".debug_info", 0)));
        assert!(!is_discardable_debug_sec(&mk(b".text", IMAGE_SCN_MEM_DISCARDABLE)));
    }

    #[test]
    fn validates_load_config_64_and_32_bit() {
        // Valid 64-bit layout (x86_64 / arm64)
        let mut lc64 = vec![0u8; 280];
        lc64[128..136].copy_from_slice(&(0x14000_2000u64).to_le_bytes());
        lc64[136..144].copy_from_slice(&3u64.to_le_bytes());
        lc64[144..148].copy_from_slice(&0x500u32.to_le_bytes());
        let exp64 = ExpectedLoadConfig {
            is_64: true,
            image_base: 0x14000_0000,
            fids: (0x2000, 3),
            iat: (0, 0),
            longjmp: (0, 0),
            ehcont: (0, 0),
            flags: 0x500,
            check_longjmp: true,
            check_ehcont: true,
        };
        assert!(validate_load_config_bytes(exp64, 8, 0, &lc64).is_empty());
        // Bad alignment + wrong flags + missing ehcont size
        let w = validate_load_config_bytes(exp64, 4, 4, &lc64[..192]);
        assert!(w.iter().any(|s| s.contains("8-byte alignment")));
        assert!(w.iter().any(|s| s.contains("GuardEHContinuationCount")));

        // Valid 32-bit layout (i386)
        let mut lc32 = vec![0u8; 172];
        lc32[80..84].copy_from_slice(&0x40_2000u32.to_le_bytes());
        lc32[84..88].copy_from_slice(&2u32.to_le_bytes());
        lc32[88..92].copy_from_slice(&0x500u32.to_le_bytes());
        let exp32 = ExpectedLoadConfig {
            is_64: false,
            image_base: 0x40_0000,
            fids: (0x2000, 2),
            iat: (0, 0),
            longjmp: (0, 0),
            ehcont: (0, 0),
            flags: 0x500,
            check_longjmp: true,
            check_ehcont: true,
        };
        assert!(validate_load_config_bytes(exp32, 4, 0, &lc32).is_empty());
        lc32[88..92].copy_from_slice(&0u32.to_le_bytes());
        let w32 = validate_load_config_bytes(exp32, 4, 0, &lc32);
        assert!(w32.iter().any(|s| s.contains("GuardFlags")));
    }
}
