//! Identical COMDAT Folding (`/OPT:ICF` / `--icf=safe|all`).
//!
//! Groups live read-only COMDAT sections by content, relocations, and unwind
//! metadata using parallel `SipHash13_128` tree-digest refinement, then merges
//! verified equivalence classes into their lowest-index leader.

use mold_common::parallel::rayon::prelude::*;
use mold_common::siphash::SipHash13_128;

use crate::arch::Target;
use crate::cmdline::IcfMode;
use crate::context::Context;
use crate::input_files::RelocTarget;
use crate::pe::*;
use crate::symbol::{FileId, SymbolKind};

const HASH_KEY: [u8; 16] = [
    0x6d, 0x6f, 0x6c, 0x64, 0x2d, 0x63, 0x6f, 0x66, 0x66, 0x2d, 0x69, 0x63, 0x66, 0x2d, 0x76, 0x31,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Digest([u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CandEdge {
    rel_off: u32,
    rel_type: u16,
    target_cand: usize,
    offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixedEdgeTarget {
    Abs(u64),
    Sec(u32, u32, u64),
    GlobalSym(u32),
    None,
}

fn is_icf_candidate(sec: &crate::input_files::InputSection) -> bool {
    if !sec.live || (sec.characteristics & IMAGE_SCN_LNK_COMDAT) == 0 {
        return false;
    }
    if sec.comdat_selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
        return false;
    }
    if (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0 || sec.is_bss() {
        return false;
    }
    !matches!(
        sec.base_name,
        b".pdata" | b".xdata" | b".CRT" | b".tls" | b".ctors" | b".dtors" | b".rsrc" | b".00cfg"
    ) && !sec.base_name.starts_with(b".idata")
}

fn resolve_target<E: Target>(
    ctx: &Context<E>,
    src_obj: u32,
    target: RelocTarget,
) -> Option<(u32, u32, u64)> {
    match target {
        RelocTarget::Section { sec_idx, value } => Some((src_obj, sec_idx, value)),
        RelocTarget::Global(gid) => {
            let resolved = ctx.symbols.resolve_alias(gid);
            let sym = &ctx.symbols.syms[resolved as usize];
            if sym.kind == SymbolKind::DefinedSection
                && let Some(FileId::Obj(oi)) = sym.file
            {
                return Some((oi, sym.index, sym.value));
            }
            None
        }
        _ => None,
    }
}

fn is_direct_branch_reloc(machine: u16, rty: u16, sec_data: &[u8], off: usize) -> bool {
    if off > sec_data.len() {
        return false;
    }
    match machine {
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_I386 => {
            let expected = if machine == IMAGE_FILE_MACHINE_AMD64 {
                IMAGE_REL_AMD64_REL32
            } else {
                IMAGE_REL_I386_REL32
            };
            if rty != expected {
                return false;
            }
            (off >= 1 && matches!(sec_data[off - 1], 0xE8 | 0xE9))
                || (off >= 2 && sec_data[off - 2] == 0x0F && (0x80..=0x8F).contains(&sec_data[off - 1]))
        }
        IMAGE_FILE_MACHINE_ARM64 => matches!(
            rty,
            IMAGE_REL_ARM64_BRANCH26 | IMAGE_REL_ARM64_BRANCH19 | IMAGE_REL_ARM64_BRANCH14
        ),
        _ => false,
    }
}

fn compute_addrsig<E: Target>(ctx: &mut Context<E>) {
    let mut marks: Vec<(u32, u32)> = Vec::new();

    for exp in &ctx.exports {
        if let Some(sym_id) = exp.sym_id {
            let resolved = ctx.symbols.resolve_alias(sym_id);
            let sym = &ctx.symbols.syms[resolved as usize];
            if sym.kind == SymbolKind::DefinedSection
                && let Some(FileId::Obj(oi)) = sym.file
            {
                marks.push((oi, sym.index));
            }
        }
    }

    // Local import slots (`__imp_<X>`) always take the address of `<X>`.
    for &(_, target_id) in &ctx.local_imports {
        let resolved = ctx.symbols.resolve_alias(target_id);
        let sym = &ctx.symbols.syms[resolved as usize];
        if sym.kind == SymbolKind::DefinedSection
            && let Some(FileId::Obj(oi)) = sym.file
        {
            marks.push((oi, sym.index));
        }
    }

    for (oi, obj) in ctx.objs.iter().enumerate() {
        for &raw_idx in &obj.guard_fids {
            if let Some(&t) = obj.reloc_targets.get(raw_idx as usize)
                && let Some((toi, tsi, _)) = resolve_target(ctx, oi as u32, t)
            {
                marks.push((toi, tsi));
            }
        }
        if obj.has_addrsig {
            for &raw_idx in &obj.addrsig_syms {
                if let Some(&t) = obj.reloc_targets.get(raw_idx as usize)
                    && let Some((toi, tsi, _)) = resolve_target(ctx, oi as u32, t)
                {
                    marks.push((toi, tsi));
                }
            }
            continue;
        }
        // Fallback when compiled without `.llvm_addrsig`: skip unwind/discardable metadata,
        // and mark any non-branch reference to a COMDAT (code or read-only data) as address-significant.
        for sec in &obj.sections {
            if !sec.live
                || matches!(sec.base_name, b".pdata" | b".xdata")
                || (sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
            {
                continue;
            }
            for rel in sec.relocs {
                let sym_idx = rel.symbol_table_index.get() as usize;
                let Some(&target) = obj.reloc_targets.get(sym_idx) else {
                    continue;
                };
                if let Some((toi, tsi, _)) = resolve_target(ctx, oi as u32, target) {
                    let tsec = &ctx.objs[toi as usize].sections[tsi as usize];
                    if (tsec.characteristics & IMAGE_SCN_LNK_COMDAT) == 0 {
                        continue;
                    }
                    // Allow folding MSVC (??_7) and Itanium (_ZTV) C++ vtables (origin/main 141e15fe8).
                    let is_vtable = tsec.comdat_leader_sym.is_some_and(|raw| {
                        matches!(ctx.objs[toi as usize].reloc_targets.get(raw as usize), Some(RelocTarget::Global(gid))
                            if ctx.symbols.syms[*gid as usize].name.starts_with(b"??_7")
                                || ctx.symbols.syms[*gid as usize].name.starts_with(b"_ZTV"))
                    });
                    if is_vtable {
                        continue;
                    }
                    let is_code = (tsec.characteristics & IMAGE_SCN_CNT_CODE) != 0;
                    if !is_code
                        || !is_direct_branch_reloc(
                            E::MACHINE,
                            rel.reloc_type.get(),
                            sec.data,
                            rel.virtual_address.get() as usize,
                        )
                    {
                        marks.push((toi, tsi));
                    }
                }
            }
        }
    }

    for (oi, si) in marks {
        if let Some(sec) = ctx.objs.get_mut(oi as usize).and_then(|o| o.sections.get_mut(si as usize))
        {
            sec.addrsig = true;
        }
    }
}

fn fixed_target<E: Target>(
    ctx: &Context<E>,
    src_obj: u32,
    target: RelocTarget,
) -> FixedEdgeTarget {
    match target {
        RelocTarget::Section { sec_idx, value } => FixedEdgeTarget::Sec(src_obj, sec_idx, value),
        RelocTarget::Absolute(v) => FixedEdgeTarget::Abs(v),
        RelocTarget::Global(gid) => {
            let resolved = ctx.symbols.resolve_alias(gid);
            let sym = &ctx.symbols.syms[resolved as usize];
            match sym.kind {
                SymbolKind::DefinedSection => {
                    if let Some(FileId::Obj(oi)) = sym.file {
                        FixedEdgeTarget::Sec(oi, sym.index, sym.value)
                    } else {
                        FixedEdgeTarget::GlobalSym(resolved)
                    }
                }
                SymbolKind::DefinedAbsolute => {
                    if sym.name.starts_with(b"__guard_") || sym.name.starts_with(b"___guard_") {
                        FixedEdgeTarget::GlobalSym(resolved)
                    } else {
                        FixedEdgeTarget::Abs(sym.value)
                    }
                }
                _ => FixedEdgeTarget::GlobalSym(resolved),
            }
        }
        RelocTarget::None => FixedEdgeTarget::None,
    }
}

fn hash_fixed_target(h: &mut SipHash13_128, t: FixedEdgeTarget) {
    match t {
        FixedEdgeTarget::Abs(v) => {
            h.update_u64(1);
            h.update_u64(v);
        }
        FixedEdgeTarget::Sec(oi, si, val) => {
            h.update_u64(2);
            h.update_u64(u64::from(oi));
            h.update_u64(u64::from(si));
            h.update_u64(val);
        }
        FixedEdgeTarget::GlobalSym(gid) => {
            h.update_u64(3);
            h.update_u64(u64::from(gid));
        }
        FixedEdgeTarget::None => h.update_u64(4),
    }
}

/// Canonical unwind metadata attached to a candidate code section (associated `.pdata` & `.xdata`).
fn hash_unwind_for_section<E: Target>(
    ctx: &Context<E>,
    h: &mut SipHash13_128,
    parent_oi: u32,
    parent_si: u32,
    pdata_secs: &[(u32, u32)],
) {
    h.update_u64(pdata_secs.len() as u64);
    for &(poi, psi) in pdata_secs {
        let psec = &ctx.objs[poi as usize].sections[psi as usize];
        h.update_u64(psec.data.len() as u64);
        h.update(psec.data);
        h.update_u64(psec.relocs.len() as u64);
        for rel in psec.relocs {
            h.update_u64(u64::from(rel.virtual_address.get()));
            h.update_u64(u64::from(rel.reloc_type.get()));
            let sym_idx = rel.symbol_table_index.get() as usize;
            let t = ctx.objs[poi as usize].reloc_targets.get(sym_idx).copied().unwrap_or(RelocTarget::None);
            match resolve_target(ctx, poi, t) {
                Some((toi, tsi, val)) if toi == parent_oi && tsi == parent_si => {
                    h.update_u64(0x10);
                    h.update_u64(val);
                }
                Some((xoi, xsi, xval))
                    if ctx.objs[xoi as usize].sections[xsi as usize].base_name == b".xdata" =>
                {
                    let xsec = &ctx.objs[xoi as usize].sections[xsi as usize];
                    h.update_u64(0x20);
                    h.update_u64(xval);
                    h.update_u64(xsec.data.len() as u64);
                    h.update(xsec.data);
                    h.update_u64(xsec.relocs.len() as u64);
                    for xr in xsec.relocs {
                        h.update_u64(u64::from(xr.virtual_address.get()));
                        h.update_u64(u64::from(xr.reloc_type.get()));
                        let xs = xr.symbol_table_index.get() as usize;
                        let xt = ctx.objs[xoi as usize]
                            .reloc_targets
                            .get(xs)
                            .copied()
                            .unwrap_or(RelocTarget::None);
                        hash_fixed_target(h, fixed_target(ctx, xoi, xt));
                    }
                }
                _ => hash_fixed_target(h, fixed_target(ctx, poi, t)),
            }
        }
    }
}

fn unwind_equal<E: Target>(
    ctx: &Context<E>,
    a_pair: (u32, u32),
    a_pdata: &[(u32, u32)],
    b_pair: (u32, u32),
    b_pdata: &[(u32, u32)],
) -> bool {
    if a_pdata.len() != b_pdata.len() {
        return false;
    }
    for (&(aoi, asi), &(boi, bsi)) in a_pdata.iter().zip(b_pdata) {
        let pa = &ctx.objs[aoi as usize].sections[asi as usize];
        let pb = &ctx.objs[boi as usize].sections[bsi as usize];
        if pa.data != pb.data || pa.relocs.len() != pb.relocs.len() {
            return false;
        }
        for (ra, rb) in pa.relocs.iter().zip(pb.relocs) {
            if ra.virtual_address.get() != rb.virtual_address.get()
                || ra.reloc_type.get() != rb.reloc_type.get()
            {
                return false;
            }
            let ta = ctx.objs[aoi as usize]
                .reloc_targets
                .get(ra.symbol_table_index.get() as usize)
                .copied()
                .unwrap_or(RelocTarget::None);
            let tb = ctx.objs[boi as usize]
                .reloc_targets
                .get(rb.symbol_table_index.get() as usize)
                .copied()
                .unwrap_or(RelocTarget::None);
            match (resolve_target(ctx, aoi, ta), resolve_target(ctx, boi, tb)) {
                (Some((ta_o, ta_s, va)), Some((tb_o, tb_s, vb)))
                    if (ta_o, ta_s) == a_pair && (tb_o, tb_s) == b_pair =>
                {
                    if va != vb {
                        return false;
                    }
                }
                (Some((xao, xas, xva)), Some((xbo, xbs, xvb)))
                    if ctx.objs[xao as usize].sections[xas as usize].base_name == b".xdata"
                        && ctx.objs[xbo as usize].sections[xbs as usize].base_name == b".xdata" =>
                {
                    let xa = &ctx.objs[xao as usize].sections[xas as usize];
                    let xb = &ctx.objs[xbo as usize].sections[xbs as usize];
                    if xva != xvb || xa.data != xb.data || xa.relocs.len() != xb.relocs.len() {
                        return false;
                    }
                    for (xra, xrb) in xa.relocs.iter().zip(xb.relocs) {
                        if xra.virtual_address.get() != xrb.virtual_address.get()
                            || xra.reloc_type.get() != xrb.reloc_type.get()
                        {
                            return false;
                        }
                        let xta = ctx.objs[xao as usize]
                            .reloc_targets
                            .get(xra.symbol_table_index.get() as usize)
                            .copied()
                            .unwrap_or(RelocTarget::None);
                        let xtb = ctx.objs[xbo as usize]
                            .reloc_targets
                            .get(xrb.symbol_table_index.get() as usize)
                            .copied()
                            .unwrap_or(RelocTarget::None);
                        if fixed_target(ctx, xao, xta) != fixed_target(ctx, xbo, xtb) {
                            return false;
                        }
                    }
                }
                _ => {
                    if fixed_target(ctx, aoi, ta) != fixed_target(ctx, boi, tb) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Folds identical COMDAT sections according to `ctx.args.opt_icf`.
pub fn fold_sections<E: Target>(ctx: &mut Context<E>) {
    if ctx.args.opt_icf == IcfMode::None || ctx.objs.is_empty() {
        return;
    }
    let _t = ctx.timer("icf");

    if ctx.args.opt_icf == IcfMode::Safe {
        compute_addrsig(ctx);
    }

    // Even under /opt:icf (All), protect sections referenced via local __imp_ imports
    // and non-vtable read-only data from folding when their addresses are compared.
    let mut protected_local_imp: crate::fxhash::FxHashSet<(u32, u32)> =
        crate::fxhash::FxHashSet::default();
    for &(_, target_id) in &ctx.local_imports {
        let resolved = ctx.symbols.resolve_alias(target_id);
        let sym = &ctx.symbols.syms[resolved as usize];
        if sym.kind == SymbolKind::DefinedSection
            && let Some(FileId::Obj(oi)) = sym.file
        {
            protected_local_imp.insert((oi, sym.index));
        }
    }

    let mut cands: Vec<(u32, u32)> = Vec::new();
    let mut cand_map: Vec<Vec<usize>> =
        ctx.objs.iter().map(|o| vec![usize::MAX; o.sections.len()]).collect();
    for (oi, obj) in ctx.objs.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if is_icf_candidate(sec)
                && !protected_local_imp.contains(&(oi as u32, si as u32))
                && !(ctx.args.opt_icf == IcfMode::Safe && sec.addrsig)
            {
                let id = cands.len();
                cands.push((oi as u32, si as u32));
                cand_map[oi][si] = id;
            }
        }
    }
    if cands.len() < 2 {
        return;
    }

    // Associate live `.pdata` sections with their owning code candidate, if any.
    let mut cand_pdata: Vec<Vec<(u32, u32)>> = vec![Vec::new(); cands.len()];
    let mut assoc_children: Vec<Vec<(u32, u32)>> = vec![Vec::new(); cands.len()];
    for (oi, obj) in ctx.objs.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if !sec.live {
                continue;
            }
            if sec.comdat_selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE
                && let Some(parent) = sec.comdat_assoc_sec
            {
                let cid = *cand_map[oi].get(parent as usize).unwrap_or(&usize::MAX);
                if cid != usize::MAX {
                    assoc_children[cid].push((oi as u32, si as u32));
                    if sec.base_name == b".pdata" {
                        cand_pdata[cid].push((oi as u32, si as u32));
                    }
                    continue;
                }
            }
            if sec.base_name == b".pdata"
                && (sec.characteristics & IMAGE_SCN_LNK_COMDAT) != 0
                && let Some(rel) = sec.relocs.first()
                && let Some(&t) = obj.reloc_targets.get(rel.symbol_table_index.get() as usize)
                && let Some((toi, tsi, _)) = resolve_target(ctx, oi as u32, t)
            {
                let cid = *cand_map[toi as usize].get(tsi as usize).unwrap_or(&usize::MAX);
                if cid != usize::MAX {
                    cand_pdata[cid].push((oi as u32, si as u32));
                }
            }
        }
    }

    // Build per-candidate invariant digest and candidate-to-candidate relocation edges.
    let n = cands.len();
    let prep: Vec<(Digest, Vec<CandEdge>)> = (0..n)
        .into_par_iter()
        .map(|cid| {
            let (oi, si) = cands[cid];
            let obj = &ctx.objs[oi as usize];
            let sec = &obj.sections[si as usize];

            let mut h = SipHash13_128::new(&HASH_KEY);
            h.update_u64(sec.base_name.len() as u64);
            h.update(sec.base_name);
            h.update_u64(u64::from(sec.characteristics & !IMAGE_SCN_ALIGN_MASK));
            h.update_u64(sec.data.len() as u64);
            h.update(sec.data);
            h.update_u64(sec.relocs.len() as u64);

            let mut edges = Vec::new();
            for rel in sec.relocs {
                let r_off = rel.virtual_address.get();
                let r_type = rel.reloc_type.get();
                h.update_u64(u64::from(r_off));
                h.update_u64(u64::from(r_type));
                let sym_idx = rel.symbol_table_index.get() as usize;
                let t = obj.reloc_targets.get(sym_idx).copied().unwrap_or(RelocTarget::None);
                let ft = fixed_target(ctx, oi, t);
                if let FixedEdgeTarget::Sec(toi, tsi, val) = ft {
                    let target_cid = cand_map[toi as usize][tsi as usize];
                    if target_cid != usize::MAX {
                        h.update_u64(0xFF);
                        h.update_u64(val);
                        edges.push(CandEdge {
                            rel_off: r_off,
                            rel_type: r_type,
                            target_cand: target_cid,
                            offset: val,
                        });
                        continue;
                    }
                }
                hash_fixed_target(&mut h, ft);
            }

            hash_unwind_for_section(ctx, &mut h, oi, si, &cand_pdata[cid]);

            let mut out = [0u8; 16];
            h.finish(&mut out);
            (Digest(out), edges)
        })
        .collect();

    let inv_hashes: Vec<Digest> = prep.iter().map(|(d, _)| *d).collect();
    let cand_edges: Vec<Vec<CandEdge>> = prep.into_iter().map(|(_, e)| e).collect();
    let has_any_edges = cand_edges.iter().any(|e| !e.is_empty());

    let mut cur_hashes = inv_hashes.clone();
    if has_any_edges {
        let mut prev_unique = {
            let mut tmp = cur_hashes.clone();
            tmp.par_sort_unstable();
            tmp.dedup();
            tmp.len()
        };

        for round in 0..16 {
            let next_hashes: Vec<Digest> = (0..n)
                .into_par_iter()
                .map(|cid| {
                    if cand_edges[cid].is_empty() {
                        return inv_hashes[cid];
                    }
                    let mut h = SipHash13_128::new(&HASH_KEY);
                    h.update(&inv_hashes[cid].0);
                    for edge in &cand_edges[cid] {
                        h.update(&cur_hashes[edge.target_cand].0);
                    }
                    let mut out = [0u8; 16];
                    h.finish(&mut out);
                    Digest(out)
                })
                .collect();

            let mut tmp = next_hashes.clone();
            tmp.par_sort_unstable();
            tmp.dedup();
            let unique = tmp.len();
            cur_hashes = next_hashes;
            if round >= 1 && unique == prev_unique {
                break;
            }
            prev_unique = unique;
        }
    }

    // Group by final digest and keep lowest candidate index when equal.
    let mut order: Vec<usize> = (0..n).collect();
    order.par_sort_unstable_by(|&a, &b| cur_hashes[a].cmp(&cur_hashes[b]).then(a.cmp(&b)));

    let mut folded_leader: Vec<Option<usize>> = vec![None; n];
    let mut i = 0usize;
    while i < order.len() {
        let h = cur_hashes[order[i]];
        let mut j = i + 1;
        while j < order.len() && cur_hashes[order[j]] == h {
            j += 1;
        }
        if j - i >= 2 {
            // Collect exact structurally identical subgroups within this digest bucket.
            let mut leaders: Vec<usize> = Vec::new();
            for &cid in &order[i..j] {
                let found = leaders.iter().copied().find(|&lid| {
                    let (lo, ls) = cands[lid];
                    let (co, cs) = cands[cid];
                    let sa = &ctx.objs[lo as usize].sections[ls as usize];
                    let sc = &ctx.objs[co as usize].sections[cs as usize];
                    if sa.base_name != sc.base_name
                        || (sa.characteristics & !IMAGE_SCN_ALIGN_MASK)
                            != (sc.characteristics & !IMAGE_SCN_ALIGN_MASK)
                        || sa.data != sc.data
                        || sa.relocs.len() != sc.relocs.len()
                        || cand_edges[lid].len() != cand_edges[cid].len()
                    {
                        return false;
                    }
                    let edges_ok = cand_edges[lid].iter().zip(&cand_edges[cid]).all(|(ea, eb)| {
                        ea.rel_off == eb.rel_off
                            && ea.rel_type == eb.rel_type
                            && ea.offset == eb.offset
                            && cur_hashes[ea.target_cand] == cur_hashes[eb.target_cand]
                    });
                    if !edges_ok {
                        return false;
                    }
                    let non_cand_ok = sa.relocs.iter().zip(sc.relocs).all(|(ra, rb)| {
                        if ra.virtual_address.get() != rb.virtual_address.get()
                            || ra.reloc_type.get() != rb.reloc_type.get()
                        {
                            return false;
                        }
                        let oa = &ctx.objs[lo as usize];
                        let oc = &ctx.objs[co as usize];
                        let ta = oa
                            .reloc_targets
                            .get(ra.symbol_table_index.get() as usize)
                            .copied()
                            .unwrap_or(RelocTarget::None);
                        let tb = oc
                            .reloc_targets
                            .get(rb.symbol_table_index.get() as usize)
                            .copied()
                            .unwrap_or(RelocTarget::None);
                        let fa = fixed_target(ctx, lo, ta);
                        let fb = fixed_target(ctx, co, tb);
                        match (fa, fb) {
                            (FixedEdgeTarget::Sec(ao, as_, av), FixedEdgeTarget::Sec(bo, bs, bv))
                                if cand_map[ao as usize][as_ as usize] != usize::MAX
                                    && cand_map[bo as usize][bs as usize] != usize::MAX =>
                            {
                                av == bv
                                    && cur_hashes[cand_map[ao as usize][as_ as usize]]
                                        == cur_hashes[cand_map[bo as usize][bs as usize]]
                            }
                            _ => fa == fb,
                        }
                    });
                    non_cand_ok
                        && unwind_equal(
                            ctx,
                            (lo, ls),
                            &cand_pdata[lid],
                            (co, cs),
                            &cand_pdata[cid],
                        )
                });

                if let Some(lid) = found {
                    folded_leader[cid] = Some(lid);
                    let (lo, ls) = cands[lid];
                    let (co, cs) = cands[cid];
                    let align_c = ctx.objs[co as usize].sections[cs as usize].align;
                    let leader_sec = &mut ctx.objs[lo as usize].sections[ls as usize];
                    leader_sec.align = leader_sec.align.max(align_c);
                } else {
                    leaders.push(cid);
                }
            }
        }
        i = j;
    }

    for (cid, maybe_lid) in folded_leader.into_iter().enumerate() {
        let Some(lid) = maybe_lid else {
            continue;
        };
        let (co, cs) = cands[cid];
        let (lo, ls) = cands[lid];
        let c_align = ctx.objs[co as usize].sections[cs as usize].align;
        ctx.objs[lo as usize].sections[ls as usize].align =
            ctx.objs[lo as usize].sections[ls as usize].align.max(c_align);
        ctx.objs[co as usize].sections[cs as usize].live = false;
        ctx.objs[co as usize].sections[cs as usize].folded_into = Some((lo, ls));

        for &(aoi, asi) in &assoc_children[cid] {
            ctx.objs[aoi as usize].sections[asi as usize].live = false;
        }
        for &(poi, psi) in &cand_pdata[cid] {
            let psec = &mut ctx.objs[poi as usize].sections[psi as usize];
            psec.live = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdline::ParsedArgs;
    use crate::input_files::{InputSection, ObjectFile};
    use crate::pe::{CoffReloc, U16, U32};
    use crate::x86_64::X86_64;
    use std::path::PathBuf;

    fn mk_sec(name: &'static [u8], base_name: &'static [u8], chars: u32, data: &'static [u8], relocs: &'static [CoffReloc]) -> InputSection {
        InputSection {
            name,
            base_name,
            suffix: b"",
            characteristics: chars,
            align: 16,
            raw_size: data.len() as u32,
            data,
            relocs,
            comdat_selection: if (chars & IMAGE_SCN_LNK_COMDAT) != 0 { IMAGE_COMDAT_SELECT_ANY } else { 0 },
            comdat_assoc_sec: None,
            comdat_leader_sym: None,
            live: true,
            addrsig: false,
            folded_into: None,
            out_sec_idx: 0,
            out_offset: 0,
        }
    }

    fn mk_rel(va: u32, sym: u32, ty: u16) -> CoffReloc {
        CoffReloc {
            virtual_address: U32::new(va),
            symbol_table_index: U32::new(sym),
            reloc_type: U16::new(ty),
        }
    }

    #[test]
    fn safe_icf_fallback_bounds_checks_ignores_pdata_and_preserves_non_comdat_pdata() {
        assert!(!is_direct_branch_reloc(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_REL32, &[0xE8], 99));
        assert!(is_direct_branch_reloc(IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_REL32, &[0x0F, 0x84, 0, 0, 0, 0], 2));

        let mut args = ParsedArgs::default();
        args.opt_icf = IcfMode::Safe;
        let mut ctx = Context::<X86_64>::new(args);

        let code_chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_LNK_COMDAT;
        let ro_chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_LNK_COMDAT;
        let body: &'static [u8] = &[0xE8, 0, 0, 0, 0, 0xC3]; // call + ret
        let ro_a: &'static [u8] = &[1, 2, 3, 4];
        let ro_b: &'static [u8] = &[1, 2, 3, 4];
        // Caller directly calls sec 1 (`E8` -> not addrsig) and takes address of sec 2 (`ADDR64` -> addrsig) and sec 3 (`.rdata$a` -> addrsig).
        let caller_rels = Vec::leak(vec![
            mk_rel(1, 0, IMAGE_REL_AMD64_REL32),
            mk_rel(1, 1, IMAGE_REL_AMD64_ADDR64),
            mk_rel(1, 2, IMAGE_REL_AMD64_ADDR64),
        ]);
        let pdata_rels = Vec::leak(vec![mk_rel(0, 0, IMAGE_REL_AMD64_ADDR32NB)]);

        ctx.objs.push(ObjectFile {
            name: PathBuf::from("test.obj"),
            sections: vec![
                mk_sec(b".text", b".text", IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, body, caller_rels),
                mk_sec(b".text$f1", b".text", code_chars, body, &[]),
                mk_sec(b".text$f2", b".text", code_chars, body, &[]),
                mk_sec(b".rdata$a", b".rdata", ro_chars, ro_a, &[]),
                mk_sec(b".rdata$b", b".rdata", ro_chars, ro_b, &[]),
                mk_sec(b".pdata", b".pdata", IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, &[0; 12], pdata_rels),
            ],
            drectve: &[],
            ext_symbols: Vec::new(),
            reloc_targets: vec![
                RelocTarget::Section { sec_idx: 1, value: 0 },
                RelocTarget::Section { sec_idx: 2, value: 0 },
                RelocTarget::Section { sec_idx: 3, value: 0 },
            ],
            num_raw_syms: 0,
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
        });

        compute_addrsig(&mut ctx);
        assert!(!ctx.objs[0].sections[1].addrsig); // direct call + .pdata ref must NOT mark addrsig
        assert!(ctx.objs[0].sections[2].addrsig);  // ADDR64 on code marks addrsig
        assert!(ctx.objs[0].sections[3].addrsig);  // ADDR64 on .rdata COMDAT marks addrsig
        assert!(!ctx.objs[0].sections[4].addrsig);

        // Non-COMDAT `.pdata` (sec 5) must stay live when f1 folds with f1b, and f1/ro_a stay guarded by addrsig rules.
        ctx.objs[0].sections.push(mk_sec(b".text$f1b", b".text", code_chars, body, &[]));
        fold_sections(&mut ctx);
        assert!(ctx.objs[0].sections[5].live);
        assert!(ctx.objs[0].sections[3].live);
        assert!(!ctx.objs[0].sections[6].live); // f1b folded into f1!
    }
}
