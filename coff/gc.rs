//! Garbage collection of unreferenced sections (`/OPT:REF` / `--gc-sections`).

use std::sync::atomic::{AtomicBool, Ordering};

use mold_common::parallel::rayon::prelude::*;

use crate::arch::Target;
use crate::context::Context;
use crate::input_files::{ObjectFile, RelocTarget};
use crate::pe::*;
use crate::symbol::{FileId, SymbolId, SymbolKind};

fn is_always_kept_section(base_name: &[u8]) -> bool {
    base_name == b".CRT"
        || base_name.starts_with(b".CRT.")
        || base_name == b".tls"
        || base_name == b".ctors"
        || base_name.starts_with(b".ctors.")
        || base_name == b".dtors"
        || base_name.starts_with(b".dtors.")
        || base_name == b".rsrc"
        || base_name.starts_with(b".idata")
}

fn mark_sec(
    objs: &[ObjectFile],
    obj_offsets: &[usize],
    assoc_children: &[Vec<(u32, u32)>],
    visited: &[AtomicBool],
    frontier: &mut Vec<(u32, u32)>,
    oi: u32,
    si: u32,
) {
    let mut stack = vec![(oi, si)];
    while let Some((co, cs)) = stack.pop() {
        let Some(sec) = objs.get(co as usize).and_then(|o| o.sections.get(cs as usize)) else {
            continue;
        };
        if !sec.live {
            continue;
        }
        let flat = obj_offsets[co as usize] + cs as usize;
        if !visited[flat].swap(true, Ordering::Relaxed) {
            frontier.push((co, cs));
            for &child in &assoc_children[flat] {
                stack.push(child);
            }
        }
    }
}

fn target_section<E: Target>(
    ctx: &Context<E>,
    src_obj: u32,
    target: RelocTarget,
) -> Option<(u32, u32)> {
    match target {
        RelocTarget::Section { sec_idx, .. } => Some((src_obj, sec_idx)),
        RelocTarget::Global(gid) => {
            let mut resolved = ctx.symbols.resolve_alias(gid);
            if ctx.symbols.syms[resolved as usize].kind == SymbolKind::DefinedSynthetic
                && let Some(&(_, target_id)) =
                    ctx.local_imports.iter().find(|&&(imp_id, _)| imp_id == resolved)
            {
                resolved = ctx.symbols.resolve_alias(target_id);
            }
            let sym = &ctx.symbols.syms[resolved as usize];
            if sym.kind == SymbolKind::DefinedSection
                && let Some(FileId::Obj(oi)) = sym.file
            {
                return Some((oi, sym.index));
            }
            None
        }
        _ => None,
    }
}

/// Removes unreachable sections starting from entry point, exports, forced roots,
/// CRT initializers, TLS/LoadConfig directories, and live-support `.pdata`.
pub fn gc_sections<E: Target>(ctx: &mut Context<E>) {
    if ctx.objs.is_empty() {
        return;
    }
    let _t = ctx.timer("gc_sections");

    let mut obj_offsets = Vec::with_capacity(ctx.objs.len());
    let mut total_secs = 0usize;
    for obj in &ctx.objs {
        obj_offsets.push(total_secs);
        total_secs += obj.sections.len();
    }
    if total_secs == 0 {
        return;
    }

    let mut assoc_children = vec![Vec::<(u32, u32)>::new(); total_secs];
    for (oi, obj) in ctx.objs.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.live
                && sec.comdat_selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE
                && let Some(parent) = sec.comdat_assoc_sec
                && let Some(p_sec) = obj.sections.get(parent as usize)
                && p_sec.live
            {
                let parent_flat = obj_offsets[oi] + parent as usize;
                assoc_children[parent_flat].push((oi as u32, si as u32));
            }
        }
    }

    let visited: Vec<AtomicBool> = (0..total_secs).map(|_| AtomicBool::new(false)).collect();
    let mut frontier: Vec<(u32, u32)> = Vec::with_capacity(256);

    let mark_sym_root = |sym_id: SymbolId, frontier: &mut Vec<(u32, u32)>| {
        let resolved = ctx.symbols.resolve_alias(sym_id);
        let sym = &ctx.symbols.syms[resolved as usize];
        if sym.kind == SymbolKind::DefinedSection
            && let Some(FileId::Obj(oi)) = sym.file
        {
            mark_sec(&ctx.objs, &obj_offsets, &assoc_children, &visited, frontier, oi, sym.index);
        }
    };

    if let Some(entry_id) = ctx.entry_sym {
        mark_sym_root(entry_id, &mut frontier);
    }
    for &root_id in &ctx.forced_roots {
        mark_sym_root(root_id, &mut frontier);
    }
    for exp in &ctx.exports {
        if let Some(sym_id) = exp.sym_id {
            mark_sym_root(sym_id, &mut frontier);
        }
    }
    for name in [
        b"_tls_used".as_slice(),
        b"__tls_used",
        b"_load_config_used",
        b"__load_config_used",
        b"__CTOR_LIST__",
        b"___CTOR_LIST__",
        b"__DTOR_LIST__",
        b"___DTOR_LIST__",
    ] {
        if let Some(id) = ctx.symbols.lookup(name) {
            mark_sym_root(id, &mut frontier);
        }
    }
    let delay_helper_names: [&[u8]; 4] = [
        b"__delayLoadHelper2",
        b"___delayLoadHelper2@8",
        b"__delayLoadHelper2@8",
        b"___delayLoadHelper2",
    ];

    for (oi, obj) in ctx.objs.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let is_discardable_debug = (sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
                && sec.name.starts_with(b".debug_");
            let is_non_comdat = (sec.characteristics & IMAGE_SCN_LNK_COMDAT) == 0
                && sec.comdat_selection != IMAGE_COMDAT_SELECT_ASSOCIATIVE
                && sec.base_name != b".pdata"
                && !is_discardable_debug;
            if sec.live && (is_always_kept_section(sec.base_name) || is_non_comdat) {
                mark_sec(
                    &ctx.objs,
                    &obj_offsets,
                    &assoc_children,
                    &visited,
                    &mut frontier,
                    oi as u32,
                    si as u32,
                );
            }
        }
    }

    let run_wavefront = |mut frontier: Vec<(u32, u32)>| {
        while !frontier.is_empty() {
            frontier = frontier
                .par_iter()
                .flat_map(|&(oi, si)| {
                    let mut next = Vec::new();
                    let sec = &ctx.objs[oi as usize].sections[si as usize];
                    for rel in sec.relocs {
                        let sym_idx = rel.symbol_table_index.get() as usize;
                        let Some(&target) = ctx.objs[oi as usize].reloc_targets.get(sym_idx) else {
                            continue;
                        };
                        if let Some((toi, tsi)) = target_section(ctx, oi, target) {
                            mark_sec(
                                &ctx.objs,
                                &obj_offsets,
                                &assoc_children,
                                &visited,
                                &mut next,
                                toi,
                                tsi,
                            );
                        }
                    }
                    next
                })
                .collect();
        }
    };

    run_wavefront(frontier);

    // Only keep `__delayLoadHelper2` (and its deps) alive when at least one delayed import is live.
    if !ctx.args.delay_loads.is_empty() {
        let delay_live = ctx.objs.iter().enumerate().any(|(oi, obj)| {
            obj.sections.iter().enumerate().any(|(si, sec)| {
                if !sec.live || !visited[obj_offsets[oi] + si].load(Ordering::Relaxed) {
                    return false;
                }
                sec.relocs.iter().any(|rel| {
                    let sym_idx = rel.symbol_table_index.get() as usize;
                    let Some(RelocTarget::Global(gid)) = obj.reloc_targets.get(sym_idx) else {
                        return false;
                    };
                    let mut resolved = ctx.symbols.resolve_alias(*gid);
                    if ctx.symbols.syms[resolved as usize].kind == SymbolKind::DefinedSynthetic
                        && let Some(&(_, target_id)) =
                            ctx.local_imports.iter().find(|&&(imp_id, _)| imp_id == resolved)
                    {
                        resolved = ctx.symbols.resolve_alias(target_id);
                    }
                    let sym = &ctx.symbols.syms[resolved as usize];
                    matches!(sym.kind, SymbolKind::ImportSlot | SymbolKind::ImportThunk)
                        && ctx.imports.get(sym.index as usize).is_some_and(|imp| {
                            imp.is_delay
                                || ctx.args.delay_loads.contains(
                                    &String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase(),
                                )
                        })
                })
            })
        });
        if delay_live {
            let mut df = Vec::new();
            for name in delay_helper_names {
                if let Some(id) = ctx.symbols.lookup(name) {
                    mark_sym_root(id, &mut df);
                }
            }
            if !df.is_empty() {
                run_wavefront(df);
            }
        }
    }

    // Live-support fixed-point pass for `.pdata` sections: `.pdata` marks `.xdata`, which
    // may mark personality routines and helpers whose own `.pdata` sections must then stay live.
    loop {
        let mut pdata_frontier = Vec::new();
        for (oi, obj) in ctx.objs.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                let flat = obj_offsets[oi] + si;
                if !sec.live || visited[flat].load(Ordering::Relaxed) {
                    continue;
                }
                if sec.base_name == b".pdata" {
                    let any_target_live = sec.relocs.iter().any(|rel| {
                        let sym_idx = rel.symbol_table_index.get() as usize;
                        obj.reloc_targets
                            .get(sym_idx)
                            .and_then(|&t| target_section(ctx, oi as u32, t))
                            .is_some_and(|(toi, tsi)| {
                                visited[obj_offsets[toi as usize] + tsi as usize]
                                    .load(Ordering::Relaxed)
                            })
                    });
                    if any_target_live {
                        mark_sec(
                            &ctx.objs,
                            &obj_offsets,
                            &assoc_children,
                            &visited,
                            &mut pdata_frontier,
                            oi as u32,
                            si as u32,
                        );
                    }
                }
            }
        }
        if pdata_frontier.is_empty() {
            break;
        }
        run_wavefront(pdata_frontier);
    }

    ctx.objs.par_iter_mut().enumerate().for_each(|(oi, obj)| {
        let base = obj_offsets[oi];
        for (si, sec) in obj.sections.iter_mut().enumerate() {
            if sec.live && !visited[base + si].load(Ordering::Relaxed) {
                sec.live = false;
            }
        }
    });
}
