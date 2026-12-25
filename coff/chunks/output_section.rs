//! Groups input sections by PE name. In particular, .CRT$XCA, .CRT$XCU
//! and .CRT$XCZ are three ordered contributions to a single .CRT, even
//! when a /merge option puts the entire list in .rdata.

use hashbrown::HashMap;
use mold_common::bytes::display;
use mold_common::fatal;
use mold_common::layout::{GROUP_SIZE, Group, group_offsets};
use mold_common::parallel::for_each_range_mut;
use rayon::prelude::*;

use crate::arch::{Address, Target};
use crate::chunks::headers::header_size;
use crate::chunks::{self, ChunkId, Location, debug};
use crate::cmdline::Args;
use crate::symbol::Origin;
use crate::coff::*;
use crate::context::Context;
use crate::input_sections::SectionId;

pub const CODE: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
pub const RDATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
pub const DATA: u32 = RDATA | IMAGE_SCN_MEM_WRITE;
const CONTENTS: u32 =
    IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA;
const ATTRS: u32 = IMAGE_SCN_MEM_READ
    | IMAGE_SCN_MEM_WRITE
    | IMAGE_SCN_MEM_EXECUTE
    | IMAGE_SCN_MEM_DISCARDABLE
    | IMAGE_SCN_MEM_SHARED
    | IMAGE_SCN_MEM_NOT_CACHED
    | IMAGE_SCN_MEM_NOT_PAGED;
pub(crate) const OUTPUT_FLAGS: u32 = CONTENTS | ATTRS;

#[derive(Clone, Copy, Debug)]
pub enum Piece {
    Input(SectionId),
    Synthetic(ChunkId),
    RangeIsland(u32),
}

pub struct Member {
    pub piece: Piece,
    pub offset: u32,
    pub size: u32,
    p2align: u8,
    code: bool,
    uninitialized: bool,
    pdata: bool,
}

impl Member {
    fn alignment(&self) -> u32 {
        1 << self.p2align
    }
}

pub struct OutputSection {
    pub name: Vec<u8>,
    pub hdr: SectionHeader,
    pub members: Vec<Member>,
}

#[cold]
fn too_large() -> ! {
    fatal!("PE image exceeds 4 GiB");
}

pub fn add(a: u32, b: u32) -> u32 {
    a.checked_add(b).unwrap_or_else(|| too_large())
}

fn align_to(val: u32, align: u32) -> u32 {
    val.checked_next_multiple_of(align).unwrap_or_else(|| too_large())
}

pub(crate) fn name_without_suffix(name: &[u8]) -> &[u8] {
    name.split(|&c| c == b'$').next().unwrap()
}

pub(crate) fn output_name<'a>(args: &'a Args, original: &'a [u8]) -> &'a [u8] {
    let mut name = name_without_suffix(original);
    // An acyclic chain can use each explicit /merge at most once.
    // Implicit merges may occur at several points along the chain.
    let mut remaining = args.directives.merges.len();
    loop {
        if let Some(dest) = args.directives.merges.get(name) {
            if remaining == 0 {
                fatal!("cycle in /merge directives for {}", display(original));
            }
            remaining -= 1;
            name = dest;
            continue;
        }
        name = match name {
            b".xdata" | b".CRT" | b".idata" | b".didat" | b".edata" | b".00cfg" => b".rdata",
            b".ctors" | b".dtors" if args.mingw => b".rdata",
            b".bss" => b".data",
            _ => return name,
        };
    }
}

fn order(name: &[u8]) -> u8 {
    match name {
        b".text" => 0,
        b".rdata" => 1,
        b".data" => 2,
        b".pdata" => 3,
        b".tls" => 4,
        b".rsrc" => 6,
        b".reloc" => 7,
        n if n.starts_with(b".debug_") => 8,
        _ => 5,
    }
}

impl OutputSection {
    pub fn new(name: &[u8]) -> Self {
        let mut hdr = SectionHeader::default();
        let n = name.len().min(8);
        hdr.name[..n].copy_from_slice(&name[..n]);
        Self { name: name.to_vec(), hdr, members: vec![] }
    }

    fn push(&mut self, piece: Piece, size: u32, align: u32, flags: u32) {
        let flags = flags & OUTPUT_FLAGS;
        self.hdr.characteristics.set(self.hdr.characteristics.get() | flags);
        let code = flags & IMAGE_SCN_CNT_CODE != 0;
        let uninitialized = flags & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0;
        let pdata = self.name == b".pdata";
        debug_assert!(align.is_power_of_two());
        let p2align = align.trailing_zeros() as u8;
        self.members.push(Member { piece, size, offset: 0, p2align, code, uninitialized, pdata });
    }

    fn compute_size(&mut self, args: &Args) {
        // BSS must be at the end so the loader can zero-fill it.
        if self.hdr.characteristics.get() & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            self.members.sort_by_key(|m| m.uninitialized);
        }
        let mut flags = self.hdr.characteristics.get();
        // Count a mixed section only once in the optional header.
        if flags & IMAGE_SCN_CNT_CODE != 0 {
            flags &= !(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
        } else if flags & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            flags &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
        }
        if let Some(attrs) = args.directives.section_flags.get(&self.name) {
            flags = (flags & CONTENTS) | attrs;
        }
        self.hdr.characteristics.set(flags);

        let offset = assign_offsets(&mut self.members);
        // Keep an address for symbols in an otherwise empty section.
        self.hdr.virtual_size.set(offset.max(1));
        let (members, _) = self.file_members();
        let end = members.last().map_or(0, |m| m.offset + m.size);
        self.hdr.size.set(align_to(end, args.file_align));
    }

    // Return the members with bytes in the file and the start of BSS,
    // if any. A trailing zero-length marker can be aligned past the
    // end of the file. It only needs a virtual address.
    fn file_members(&self) -> (&[Member], Option<u32>) {
        let n = self.members.partition_point(|m| !m.uninitialized);
        let (data, bss) = self.members.split_at(n);
        let len = data.iter().rposition(|m| m.size != 0).map_or(0, |i| i + 1);
        (&data[..len], bss.first().map(|m| m.offset))
    }

    pub fn write_to<E: Target>(&self, ctx: &Context<E>, buf: &mut [u8]) {
        let (members, bss) = self.file_members();
        // BSS may begin inside the file-aligned padding after code.
        // Those bytes must remain zero.
        let end = bss.map_or(buf.len(), |off| (off as usize).min(buf.len()));
        for_each_range_mut(
            members,
            &mut buf[..end],
            |m| m.offset as usize,
            |_, m, slice| {
                let (own, padding) = slice.split_at_mut(m.size as usize);
                if !own.is_empty() {
                    match m.piece {
                        Piece::Input(id) => ctx.section(id).write_to(ctx, id, own),
                        Piece::Synthetic(id) => chunks::copy_buf(ctx, id, own),
                        Piece::RangeIsland(idx) => {
                            let isl = &ctx.range_islands[idx as usize];
                            let thunk_sz = E::RANGE_THUNK_SIZE as usize;
                            let base_rva = self.hdr.virtual_address.get() + m.offset;
                            for (k, &(_, _, target_rva)) in isl.entries.iter().enumerate() {
                                let off = k * thunk_sz;
                                E::write_range_thunk(
                                    &mut own[off..off + thunk_sz],
                                    base_rva + off as u32,
                                    target_rva,
                                );
                            }
                        }
                    }
                }
                // /merge may put code and data in the same section.
                if m.code {
                    padding.fill(E::PADDING);
                }
            },
        );
    }
}

// Aligning the start of each parallel block to the largest alignment
// within it could insert padding in the middle of a table, e.g. between
// two .pdata records if .pdata is merged with .rdata. Give every member
// exactly the offset it would have in a sequential layout.
fn assign_offsets(members: &mut [Member]) -> u32 {
    fn place(members: &mut [Member], mut offset: u32) -> u32 {
        for m in members {
            m.offset = align_to(offset, m.alignment());
            offset = add(m.offset, m.size);
        }
        offset
    }

    if members.len() <= GROUP_SIZE {
        return place(members, 0);
    }

    // PE members store their offsets directly, so the placement pass
    // needs a mutable slice of each group.
    let (starts, size) = group_offsets(members, |members| {
        let mut group = Group::default();
        for m in members {
            group.append(m.size as u64, m.alignment() as u64, 0);
        }
        group
    });
    let size = u32::try_from(size).unwrap_or_else(|_| too_large());
    members.par_chunks_mut(GROUP_SIZE).zip(starts).for_each(|(block, start)| {
        place(block, start as u32);
    });
    size
}

// A large C++ link has millions of sections but few distinct names.
// Bin by full name so that only the bins need to be sorted. Iterate
// over the sections in a file sequentially so the same hash table
// can serve many small files in a single Rayon job.
fn bin_sections<E: Target>(ctx: &Context<E>) -> Vec<OutputSection> {
    let mut parts: Vec<_> = ctx
        .par_objects()
        .flat_map_iter(|(id, file)| {
            file.sections.iter().enumerate().map(move |(j, sec)| (SectionId::new(id, j), sec))
        })
        .filter(|(_, sec)| sec.is_output_or_dwarf(ctx.args.debug_dwarf))
        .fold(HashMap::new, |mut groups, (id, sec)| {
            let base = name_without_suffix(sec.name);
            let group_name = if base.starts_with(b".pdata.") {
                b".pdata"
            } else if ctx.args.mingw && base.starts_with(b".ctors.") {
                b".ctors"
            } else if ctx.args.mingw && base.starts_with(b".dtors.") {
                b".dtors"
            } else if ctx.args.mingw && (base.starts_with(b".text.") || base.starts_with(b".text$")) {
                b".text"
            } else if ctx.args.mingw && base.starts_with(b".xdata.") {
                b".xdata"
            } else {
                base
            };
            let out = groups
                .entry(sec.name)
                .or_insert_with(|| OutputSection::new(group_name));
            let flags = if sec.is_dwarf() {
                RDATA | IMAGE_SCN_MEM_DISCARDABLE
            } else {
                match out.name.as_slice() {
                    b".CRT" | b".ctors" | b".dtors" | b".xdata" | b".pdata" | b".idata"
                    | b".rsrc" => RDATA,
                    // The TLS template is a single range ending at _tls_end.
                    // Moving zero-filled fields to the BSS tail could put them
                    // outside the template. Keep their bytes in the image.
                    b".tls" => {
                        (sec.flags & !IMAGE_SCN_CNT_UNINITIALIZED_DATA)
                            | IMAGE_SCN_CNT_INITIALIZED_DATA
                    }
                    _ => sec.flags,
                }
            };
            // RUNTIME_FUNCTION records must be consecutive even if
            // an input requests stronger alignment.
            let align = if out.name == b".pdata" { 4 } else { sec.alignment() };
            out.push(Piece::Input(id), sec.size, align, flags);
            groups
        })
        .flatten_iter()
        .collect();

    // Rayon preserves input order and each map has only one bin per
    // full name. A stable sort therefore gives us the order of '$'
    // suffixes, with input order breaking ties.
    parts.par_sort_by_key(|p| p.0);
    let mut indices = HashMap::new();
    let mut sections = Vec::new();
    for (_name, part) in parts {
        let index = *indices.entry(part.name.clone()).or_insert_with(|| {
            sections.push(Vec::new());
            sections.len() - 1
        });
        sections[index].push(part);
    }
    sections
        .into_par_iter()
        .map(|parts| {
            let mut iter = parts.into_iter();
            let mut out = iter.next().unwrap();
            let mut flags = out.hdr.characteristics.get();
            out.members.reserve(iter.as_slice().iter().map(|p| p.members.len()).sum());
            for mut part in iter {
                flags |= part.hdr.characteristics.get();
                out.members.append(&mut part.members);
            }
            out.hdr.characteristics.set(flags);
            out
        })
        .collect()
}

/// Group classic GNU `dlltool` `.idata$2`..`.idata$7` members per DLL as
/// `(Head, Stubs..., Tail)` so each DLL's ILT/IAT arrays stay contiguous.
fn sort_classic_idata<E: Target>(ctx: &Context<E>, members: &mut [Member]) {
    let mut iname_to_tail: HashMap<crate::symbol::SymbolId, u32> = HashMap::new();
    let mut file_group: HashMap<u32, (u32, u8)> = HashMap::new();

    let tails: Vec<_> = (0..ctx.symbols.len())
        .into_par_iter()
        .filter_map(|id| {
            let sym_id = crate::symbol::SymbolId::new(id);
            let sym = &ctx.symbols[sym_id];
            if !sym.name.ends_with(b"_iname") {
                return None;
            }
            let crate::symbol::Origin::Section(sec_id, _) = sym.origin else { return None };
            let file = &ctx.files[sec_id.file.index()];
            if !file.alive || file.sections.iter().any(|s| s.name == b".idata$2") {
                return None;
            }
            Some((ctx.canonical(sym_id), sec_id.file.0))
        })
        .collect();
    for (canon, fid) in tails {
        iname_to_tail.insert(canon, fid);
        file_group.insert(fid, (fid, 2));
    }
    if iname_to_tail.is_empty() {
        return;
    }

    let mut head_files: HashMap<u32, u32> = HashMap::new();
    for &fid in &ctx.object_ids {
        let file = &ctx.files[fid.index()];
        for sec in &file.sections {
            if sec.name == b".idata$2" {
                for r in sec.relocs(file) {
                    if let Some(&sid) = file.symbols.get(r.symbol.get() as usize)
                        && sid.is_global()
                        && let Some(&tail) = iname_to_tail.get(&ctx.canonical(sid))
                    {
                        file_group.insert(fid.0, (tail, 0));
                        head_files.insert(fid.0, tail);
                        break;
                    }
                }
            }
        }
    }
    let head_pairs: Vec<_> = (0..ctx.symbols.len())
        .into_par_iter()
        .filter_map(|id| {
            let sym_id = crate::symbol::SymbolId::new(id);
            let sym = &ctx.symbols[sym_id];
            let crate::symbol::Origin::Section(sec_id, _) = sym.origin else { return None };
            let &tail = head_files.get(&sec_id.file.0)?;
            Some((ctx.canonical(sym_id), tail))
        })
        .collect();
    let mut head_to_tail: HashMap<crate::symbol::SymbolId, u32> =
        HashMap::with_capacity(head_pairs.len());
    head_to_tail.extend(head_pairs);

    for &fid in &ctx.object_ids {
        if file_group.contains_key(&fid.0) {
            continue;
        }
        let file = &ctx.files[fid.index()];
        'sec: for sec in &file.sections {
            if sec.name.starts_with(b".idata$") {
                for r in sec.relocs(file) {
                    if let Some(&sid) = file.symbols.get(r.symbol.get() as usize)
                        && sid.is_global()
                        && let Some(&tail) = head_to_tail.get(&ctx.canonical(sid))
                    {
                        file_group.insert(fid.0, (tail, 1));
                        break 'sec;
                    }
                }
            }
        }
    }

    members.sort_by_key(|m| match m.piece {
        Piece::Synthetic(ChunkId::ShortIdt) => (b".idata$2".as_slice(), u32::MAX, 9u8, u32::MAX),
        Piece::Input(id) => {
            let name = ctx.section(id).name;
            let &(grp, role) = file_group.get(&id.file.0).unwrap_or(&(u32::MAX, 1));
            match name {
                b".idata$2" => (b".idata$2".as_slice(), grp, 0, id.file.0),
                b".idata$3" => (b".idata$3".as_slice(), u32::MAX, 0, id.file.0),
                b".idata$4" => (b".idata$4".as_slice(), grp, role, id.file.0),
                b".idata$5" => (b".idata$5".as_slice(), grp, role, id.file.0),
                b".idata$6" => (b".idata$6".as_slice(), grp, role, id.file.0),
                b".idata$7" => (b".idata$7".as_slice(), grp, role, id.file.0),
                other => (other, grp, role, id.file.0),
            }
        }
        _ => (b".idata$9".as_slice(), u32::MAX, 3u8, u32::MAX),
    });
}

impl Location {
    fn append_pdata(&mut self, loc: Location) {
        if loc.size == 0 {
            return;
        }
        if self.size == 0 {
            *self = loc;
            return;
        }
        if add(self.addr.rva, self.size) != loc.addr.rva {
            fatal!("non-contiguous .pdata records");
        }
        self.size = add(self.size, loc.size);
    }
}

/// Give synthetic chunks and ordinary input contributions the same
/// section assignment before applying /merge.
pub fn create_output_sections<E: Target>(ctx: &mut Context<E>) {
    use ChunkId as C;

    let _t = ctx.timer("bin_sections");
    ctx.output_sections = bin_sections(ctx);
    let has_classic_idata = ctx
        .output_sections
        .iter()
        .find(|s| s.name == b".idata")
        .is_some_and(|s| {
            s.members
                .iter()
                .any(|m| matches!(m.piece, Piece::Input(id) if ctx.section(id).name == b".idata$2"))
        });
    let short_idt_sz = if has_classic_idata { ctx.imports.short_descriptors_size() } else { 0 };
    let sections = &mut ctx.output_sections;
    if let Some(tls) = sections.iter().find(|o| o.name == b".tls") {
        ctx.tls_alignment = tls.members.iter().map(Member::alignment).max().unwrap_or(1);
    }

    let ptr = E::POINTER_SIZE;
    let local_size = u32::try_from(ctx.local_imports.len() * ptr as usize)
        .unwrap_or_else(|_| fatal!("local import table too large"));
    let delay = &ctx.delay_imports;
    add_chunk(sections, C::LocalIat, b".rdata", local_size, ptr, RDATA);
    add_chunk(sections, C::Imports, b".idata", ctx.imports.size(), ptr, RDATA);
    if short_idt_sz > 0 {
        add_chunk(sections, C::ShortIdt, b".idata", short_idt_sz, 4, RDATA);
    }
    add_chunk(sections, C::Thunks, b".text", ctx.imports.thunk_size::<E>(), 16, CODE);
    add_chunk(sections, C::Delay, b".didat", delay.size(), ptr, RDATA);
    add_chunk(sections, C::DelayIat, b".data", delay.data_size(), ptr, DATA);
    add_chunk(sections, C::DelayThunks, b".text", delay.thunk_size::<E>(), 16, CODE);
    add_chunk(sections, C::DelayPdata, b".pdata", delay.pdata_size::<E>(), 4, RDATA);
    add_chunk(sections, C::Exports, b".edata", ctx.exports.size(), 4, RDATA);
    add_chunk(sections, C::Guard, b".rdata", ctx.guard.size(), 4, RDATA);
    add_chunk(sections, C::Debug, b".rdata", debug::size(&ctx.args), 4, RDATA);
    if !E::IS_64 && !ctx.safeseh_syms.is_empty() {
        add_chunk(sections, C::SafeSeh, b".rdata", ctx.safeseh_syms.len() as u32 * 4, 4, RDATA);
    }
    add_chunk(sections, C::Resources, b".rsrc", ctx.resources.size(), 8, RDATA);
    if ctx.args.mingw && !ctx.pseudo_relocs.is_empty() {
        let pseudo_size = 12 + (ctx.pseudo_relocs.len() as u32) * 12;
        add_chunk(sections, C::MinGwPseudoRelocs, b".rdata", pseudo_size, 4, RDATA);
    }
    if has_classic_idata {
        let mut idata_idx = ctx.output_sections.iter().position(|s| s.name == b".idata");
        if let Some(idx) = idata_idx.take() {
            let mut members = std::mem::take(&mut ctx.output_sections[idx].members);
            sort_classic_idata(ctx, &mut members);
            ctx.output_sections[idx].members = members;
        }
    }
}

fn add_chunk(
    sections: &mut Vec<OutputSection>,
    id: ChunkId,
    name: &[u8],
    size: u32,
    align: u32,
    flags: u32,
) {
    if size == 0 {
        return;
    }
    let i = sections.iter().position(|s| s.name == name).unwrap_or_else(|| {
        sections.push(OutputSection::new(name));
        sections.len() - 1
    });
    sections[i].push(Piece::Synthetic(id), size, align, flags);
}

// Complete each group before applying /merge. In particular the
// delay-load stub's unwind record must follow the input .pdata
// contributions directly, even if both end up inside .rdata.
fn merge_sections(sections: &mut Vec<OutputSection>, args: &Args) {
    let mut groups = std::mem::take(sections);

    let mut indices = HashMap::new();
    for group in &mut groups {
        let name = output_name(args, &group.name);
        let index = *indices.entry(name).or_insert_with(|| {
            sections.push(OutputSection::new(name));
            sections.len() - 1
        });
        let out = &mut sections[index];
        // /merge keeps the permissions of the destination. A writable
        // TLS template merged into .rdata must not make the CRT's
        // callback pointers writable. Collect the content bits from
        // every source so that we can still move BSS to the end.
        let old = out.hdr.characteristics.get();
        let new = group.hdr.characteristics.get();
        let attrs = if out.members.is_empty() || group.name == name { new } else { old };
        out.hdr.characteristics.set((attrs & ATTRS) | ((old | new) & CONTENTS));

        // TLS accesses use SECREL from the output section's start.
        // The loader copies the template from _tls_start, so prepend
        // .tls even when other groups have already joined this section.
        if out.members.is_empty() || group.name == b".tls" {
            std::mem::swap(&mut out.members, &mut group.members);
        }
        out.members.append(&mut group.members);
    }
}

fn dedup_pdata<E: Target>(ctx: &Context<E>, members: &mut Vec<Member>) {
    if E::RUNTIME_FUNCTION_SIZE == 0 {
        return;
    }
    let rf_size = E::RUNTIME_FUNCTION_SIZE as u32;
    let target_of = |id: SectionId| -> Option<(SectionId, u32, bool)> {
        let file = &ctx.files[id.file.index()];
        let sec = ctx.section(id);
        if sec.size != rf_size {
            return None;
        }
        let rel = sec.relocs(file).iter().find(|r| r.offset.get() == 0)?;
        let raw_sym = rel.symbol.get();
        let sym = *file.symbols.get(raw_sym as usize)?;
        let origin = if sym.is_global() {
            ctx.symbols[ctx.try_canonical(sym)?].origin
        } else {
            file.local_origin(id.file, raw_sym)
        };
        let Origin::Section(sec_id, off) = origin else { return None };
        let folded = ctx.section(sec_id).replacement();
        let leader = folded.unwrap_or(sec_id);
        let data = sec.data(file);
        let addend = if data.len() >= 4 { mold_common::endian::read_ul32(data) } else { 0 };
        Some((leader, off.wrapping_add(addend), folded.is_some()))
    };

    // First keep every record whose target is the surviving ICF leader.
    let mut seen: hashbrown::HashSet<(SectionId, u32)> = hashbrown::HashSet::new();
    let targets: Vec<_> = members
        .iter()
        .map(|m| match m.piece {
            Piece::Input(id) => target_of(id),
            _ => None,
        })
        .collect();
    for t in &targets {
        if let Some((leader, off, false)) = *t {
            seen.insert((leader, off));
        }
    }
    let mut kept_primary: hashbrown::HashSet<(SectionId, u32)> = hashbrown::HashSet::new();
    let mut idx = 0;
    members.retain(|_| {
        let keep = match targets[idx] {
            None => true,
            Some((leader, off, false)) => kept_primary.insert((leader, off)),
            Some((leader, off, true)) => seen.insert((leader, off)),
        };
        idx += 1;
        keep
    });
}

pub fn assign_addresses<E: Target>(ctx: &mut Context<E>) {
    let _t = ctx.timer("assign_addresses");
    if let Some(idx) = ctx.output_sections.iter().position(|s| s.name == b".pdata") {
        let mut members = std::mem::take(&mut ctx.output_sections[idx].members);
        dedup_pdata(ctx, &mut members);
        ctx.output_sections[idx].members = members;
    }
    if ctx.args.mingw {
        let ptr = E::POINTER_SIZE;
        let wrap_list = |sections: &mut Vec<OutputSection>,
                         name: &[u8],
                         head: ChunkId,
                         tail: ChunkId| {
            let idx = sections.iter().position(|s| s.name == name).unwrap_or_else(|| {
                sections.push(OutputSection::new(name));
                sections.len() - 1
            });
            sections[idx].hdr.characteristics.set(RDATA);
            sections[idx].members.insert(
                0,
                Member {
                    piece: Piece::Synthetic(head),
                    offset: 0,
                    size: ptr,
                    p2align: ptr.trailing_zeros() as u8,
                    code: false,
                    uninitialized: false,
                    pdata: false,
                },
            );
            sections[idx].push(Piece::Synthetic(tail), ptr, ptr, RDATA);
        };
        wrap_list(&mut ctx.output_sections, b".ctors", ChunkId::MinGwCtorHead, ChunkId::MinGwCtorTail);
        wrap_list(&mut ctx.output_sections, b".dtors", ChunkId::MinGwDtorHead, ChunkId::MinGwDtorTail);
    }
    merge_sections(&mut ctx.output_sections, &ctx.args);
    ctx.output_sections
        .sort_by(|a, b| order(&a.name).cmp(&order(&b.name)).then(a.name.cmp(&b.name)));
    if ctx.args.mingw
        && let Some(text) = ctx.output_sections.iter_mut().find(|s| s.name == b".text")
    {
        let files = &ctx.files;
        text.members.sort_by_key(|m| {
            let Piece::Input(id) = m.piece else { return 2u8 };
            let name = id.get(files).name;
            if name == b".text.startup" || name.starts_with(b".text.startup.") {
                0
            } else if name == b".text.exit" || name.starts_with(b".text.exit.") {
                1
            } else {
                2
            }
        });
    }
    layout_sections(ctx);
    assign_members(ctx);
    if E::RANGE_THUNK_SIZE > 0 {
        insert_range_islands(ctx);
    }
    record_classic_idata_dirs(ctx);
}

fn layout_sections<E: Target>(ctx: &mut Context<E>) {
    ctx.output_sections.par_iter_mut().for_each(|s| s.compute_size(&ctx.args));
    // Reserve a header slot for the base relocation table. Its
    // exact size depends on the RVAs we are about to assign.
    ctx.headers_size = align_to(header_size::<E>(ctx.output_sections.len() + 1), ctx.args.file_align);
    ctx.file_size = ctx.headers_size;
    ctx.image_size = align_to(ctx.headers_size, ctx.args.section_align);
    for out in &mut ctx.output_sections {
        out.hdr.virtual_address.set(ctx.image_size);
        if out.hdr.size.get() != 0 {
            out.hdr.data_offset.set(ctx.file_size);
        }
        ctx.file_size = add(ctx.file_size, out.hdr.size.get());
        ctx.image_size =
            align_to(add(ctx.image_size, out.hdr.virtual_size.get()), ctx.args.section_align);
    }
}

fn record_classic_idata_dirs<E: Target>(ctx: &mut Context<E>) {
    let mut idt_start: Option<u32> = None;
    let mut idt_end: u32 = 0;
    let mut iat_start: Option<u32> = None;
    let mut iat_end: u32 = 0;
    for out in &ctx.output_sections {
        let base_rva = out.hdr.virtual_address.get();
        for m in &out.members {
            let rva = base_rva + m.offset;
            let end = rva + m.size;
            match m.piece {
                Piece::Synthetic(ChunkId::ShortIdt) => {
                    if idt_start.is_none() {
                        idt_start = Some(rva);
                    }
                    idt_end = idt_end.max(end);
                }
                Piece::Input(id) => {
                    let name = ctx.section(id).name;
                    if matches!(name, b".idata$2" | b".idata$3") {
                        if idt_start.is_none() && name == b".idata$2" {
                            idt_start = Some(rva);
                        }
                        if idt_start.is_some() {
                            idt_end = idt_end.max(end);
                        }
                    } else if name == b".idata$5" {
                        iat_start.get_or_insert(rva);
                        iat_end = iat_end.max(end);
                    }
                }
                _ => (),
            }
        }
    }
    if let Some(s) = idt_start {
        ctx.classic_idata_dir = (s, idt_end.saturating_sub(s));
    }
    if let Some(s) = iat_start {
        ctx.classic_iat_dir = (s, iat_end.saturating_sub(s));
    }
}

/// Inserts ARM64 range-extension thunk islands into `.text` whenever a
/// `BRANCH26` relocation exceeds +/-128 MiB.
fn insert_range_islands<E: Target>(ctx: &mut Context<E>) {
    let Some(text_idx) = ctx.output_sections.iter().position(|o| o.name == b".text") else {
        return;
    };
    let orig_members: Vec<(Piece, u32, u8, bool, bool, bool)> = ctx.output_sections[text_idx]
        .members
        .iter()
        .map(|m| (m.piece, m.size, m.p2align, m.code, m.uninitialized, m.pdata))
        .collect();
    if orig_members.is_empty() {
        return;
    }

    let mut islands_by_pos: std::collections::BTreeMap<usize, Vec<(SectionId, u32, u32)>> =
        std::collections::BTreeMap::new();
    let mut assigned: HashMap<(SectionId, u32), (usize, usize)> = HashMap::new();
    let thunk_sz = E::RANGE_THUNK_SIZE;
    crate::writer::assign_symbol_addresses(ctx);

    let mut converged = false;
    for _round in 0..8 {
        let mut changed = false;
        let text_rva = ctx.output_sections[text_idx].hdr.virtual_address.get();
        let text_members: Vec<(Piece, u32)> = ctx.output_sections[text_idx]
            .members
            .iter()
            .map(|m| (m.piece, m.offset))
            .collect();

        // Map original member index to its current offset in `.text`.
        let mut orig_pos = 0usize;
        let mut orig_offsets = vec![0u32; orig_members.len()];
        for &(piece, off) in &text_members {
            if !matches!(piece, Piece::RangeIsland(_)) {
                orig_offsets[orig_pos] = off;
                orig_pos += 1;
            }
        }

        for (m_pos, &(piece, size, _, _, _, _)) in orig_members.iter().enumerate() {
            let Piece::Input(sec_id) = piece else { continue };
            let file = &ctx.files[sec_id.file.index()];
            let sec = ctx.section(sec_id);
            let p_base = text_rva + orig_offsets[m_pos];
            for rel in sec.relocs(file) {
                if !E::is_range_extensible_reloc(rel.ty.get()) {
                    continue;
                }
                let Some(target) = ctx.address(sec_id.file, rel.symbol.get()) else {
                    continue;
                };
                let s_rva = target.rva;
                let p_rva = p_base + rel.offset.get();
                let key = (sec_id, rel.offset.get());
                if let Some(&(after_pos, slot_idx)) = assigned.get(&key) {
                    let thunk_off = ctx
                        .range_islands
                        .iter()
                        .find(|isl| isl.after_member == after_pos)
                        .map_or(0, |isl| isl.offset + slot_idx as u32 * thunk_sz);
                    let disp = i64::from(text_rva + thunk_off) - i64::from(p_rva);
                    if (-134_217_728..134_217_728).contains(&disp) {
                        continue;
                    }
                } else {
                    let disp = i64::from(s_rva) - i64::from(p_rva);
                    if (-134_217_728..134_217_728).contains(&disp) {
                        continue;
                    }
                }
                let after_pos =
                    if size > 64 * 1024 * 1024 && rel.offset.get() < size / 2 {
                        m_pos
                    } else {
                        m_pos + 1
                    };
                if let Some(&(old_pos, _)) = assigned.get(&key) {
                    if old_pos == after_pos {
                        fatal!("ARM64 section is too large for BRANCH26 range extension");
                    }
                    if let Some(old_entries) = islands_by_pos.get_mut(&old_pos) {
                        old_entries.retain(|e| (e.0, e.1) != key);
                        for (new_slot, &(s_id, r_off, _)) in old_entries.iter().enumerate() {
                            assigned.insert((s_id, r_off), (old_pos, new_slot));
                        }
                        if old_entries.is_empty() {
                            islands_by_pos.remove(&old_pos);
                        }
                    }
                }
                let entries = islands_by_pos.entry(after_pos).or_default();
                let slot_idx = entries.len();
                entries.push((sec_id, rel.offset.get(), s_rva));
                assigned.insert(key, (after_pos, slot_idx));
                changed = true;
            }
        }

        if !changed {
            converged = true;
            break;
        }

        ctx.range_islands = islands_by_pos
            .iter()
            .map(|(&pos, entries)| crate::context::RangeIsland {
                after_member: pos,
                offset: 0,
                entries: entries.clone(),
            })
            .collect();

        // Refresh target RVAs in existing island entries after layout shifts.
        let mut rebuilt = Vec::with_capacity(orig_members.len() + ctx.range_islands.len());
        let mut isl_idx = 0usize;
        for (m_pos, &(piece, size, p2align, code, uninitialized, pdata)) in
            orig_members.iter().enumerate()
        {
            while isl_idx < ctx.range_islands.len()
                && ctx.range_islands[isl_idx].after_member == m_pos
            {
                let sz = ctx.range_islands[isl_idx].entries.len() as u32 * thunk_sz;
                rebuilt.push(Member {
                    piece: Piece::RangeIsland(isl_idx as u32),
                    offset: 0,
                    size: sz,
                    p2align: 2,
                    code: true,
                    uninitialized: false,
                    pdata: false,
                });
                isl_idx += 1;
            }
            rebuilt.push(Member { piece, offset: 0, size, p2align, code, uninitialized, pdata });
        }
        while isl_idx < ctx.range_islands.len() {
            let sz = ctx.range_islands[isl_idx].entries.len() as u32 * thunk_sz;
            rebuilt.push(Member {
                piece: Piece::RangeIsland(isl_idx as u32),
                offset: 0,
                size: sz,
                p2align: 2,
                code: true,
                uninitialized: false,
                pdata: false,
            });
            isl_idx += 1;
        }
        ctx.output_sections[text_idx].members = rebuilt;

        // Clear previously assigned section addresses before re-running layout.
        for &fid in &ctx.object_ids {
            for sec in &ctx.files[fid.index()].sections {
                sec.clear_addr();
            }
        }
        ctx.pdata = Location::default();
        layout_sections(ctx);
        // Record island offsets for the next check and final thunk_map.
        let out = &ctx.output_sections[text_idx];
        for m in &out.members {
            if let Piece::RangeIsland(idx) = m.piece {
                ctx.range_islands[idx as usize].offset = m.offset;
            }
        }
        assign_members(ctx);
        crate::writer::assign_symbol_addresses(ctx);
    }
    if !converged {
        fatal!("ARM64 range extension islands failed to converge");
    }

    if ctx.range_islands.is_empty() {
        return;
    }
    let text_rva = ctx.output_sections[text_idx].hdr.virtual_address.get();
    // Refresh final target RVAs after all islands settled.
    let mut islands = std::mem::take(&mut ctx.range_islands);
    for isl in &mut islands {
        for &mut (sec_id, rel_off, ref mut target_rva) in &mut isl.entries {
            let file = &ctx.files[sec_id.file.index()];
            if let Some(rel) = ctx.section(sec_id).relocs(file).iter().find(|r| r.offset.get() == rel_off)
                && let Some(addr) = ctx.address(sec_id.file, rel.symbol.get())
            {
                *target_rva = addr.rva;
            }
        }
    }
    ctx.range_islands = islands;
    ctx.range_thunk_map.clear();
    for (key, (after_pos, slot_idx)) in assigned {
        if let Some(isl) = ctx.range_islands.iter().find(|i| i.after_member == after_pos) {
            ctx.range_thunk_map.insert(key, text_rva + isl.offset + slot_idx as u32 * thunk_sz);
        }
    }
}

pub fn finalize_coff_strtab<E: Target>(ctx: &mut Context<E>) {
    let mut strtab = Vec::new();
    for out in &mut ctx.output_sections {
        if out.name.len() > 8 {
            if strtab.is_empty() {
                strtab.extend_from_slice(&0u32.to_le_bytes());
            }
            let off = strtab.len();
            let slash = format!("/{off}");
            debug_assert!(slash.len() <= 8);
            out.hdr.name = [0; 8];
            out.hdr.name[..slash.len()].copy_from_slice(slash.as_bytes());
            strtab.extend_from_slice(&out.name);
            strtab.push(0);
        }
    }
    if !strtab.is_empty() {
        let len = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&len.to_le_bytes());
        ctx.coff_strtab_offset = ctx.file_size;
        ctx.file_size = add(ctx.file_size, len);
        ctx.coff_strtab = strtab;
    }
}

fn assign_members<E: Target>(ctx: &mut Context<E>) {
    // Assign input addresses in parallel both across and within
    // output sections. Only the linker-created pieces and the
    // extent of the exception directory need a second pass.
    #[derive(Default)]
    struct Locations {
        chunks: Vec<(ChunkId, Location)>,
        pdata: Location,
    }

    let files = &ctx.files;
    let parts: Vec<_> = ctx
        .output_sections
        .par_iter()
        .enumerate()
        .flat_map(|(i, out)| {
            let base =
                Address { rva: out.hdr.virtual_address.get(), section: i as u16 + 1, offset: 0 };
            out.members.par_iter().fold(Locations::default, move |mut part, m| {
                let addr = base.plus(m.offset);
                let loc = || Location {
                    addr,
                    file_offset: add(out.hdr.data_offset.get(), m.offset),
                    size: m.size,
                };
                match m.piece {
                    Piece::Input(id) => id.get(files).set_addr(addr),
                    Piece::Synthetic(id) => part.chunks.push((id, loc())),
                    Piece::RangeIsland(_) => (),
                }
                if m.pdata {
                    part.pdata.append_pdata(loc());
                }
                part
            })
        })
        .collect();

    // Rayon preserves member order, including across a split in
    // the middle of the exception table.
    for part in parts {
        ctx.pdata.append_pdata(part.pdata);
        for (id, loc) in part.chunks {
            *ctx.chunk_location_mut(id) = loc;
        }
    }
}

pub fn add_relocs<E: Target>(ctx: &mut Context<E>) {
    let size = u32::try_from(ctx.relocs.len())
        .unwrap_or_else(|_| fatal!("base relocation table too large"));
    if size == 0 {
        return;
    }
    let mut out = OutputSection::new(b".reloc");
    out.push(Piece::Synthetic(ChunkId::Reloc), size, 4, RDATA | IMAGE_SCN_MEM_DISCARDABLE);
    out.compute_size(&ctx.args);
    out.hdr.virtual_address.set(ctx.image_size);
    out.hdr.data_offset.set(ctx.file_size);
    *ctx.chunk_location_mut(ChunkId::Reloc) = Location {
        addr: Address {
            section: ctx.output_sections.len() as u16 + 1,
            rva: ctx.image_size,
            offset: 0,
        },
        file_offset: ctx.file_size,
        size,
    };
    ctx.file_size = add(ctx.file_size, out.hdr.size.get());
    ctx.image_size = align_to(add(ctx.image_size, size), ctx.args.section_align);
    ctx.output_sections.push(out);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::Relaxed;

    use super::*;

    #[test]
    fn merge_chain_with_implicit_edges() {
        let mut args = Args::default();
        args.directives.merges.insert(".rdata".into(), ".bss".into());
        assert_eq!(output_name(&args, b".xdata"), b".data");
    }

    #[test]
    fn bin_order_and_addresses() {
        use crate::arch::X86_64;
        use crate::input_files::{FileId, Input, InputFile};

        // Equal names must stay in input order, even within a file or
        // across a worker boundary. Place .pdata in the same section.
        let names = [*b".rdata$Z", *b".pdata$A", *b".rdata$A", *b".rdata$A"];
        let header = FileHeader {
            machine: U16::new(IMAGE_FILE_MACHINE_AMD64),
            num_sections: U16::new(names.len() as u16),
            ..Default::default()
        };
        let mut buf = header.as_bytes().to_vec();
        let offset = buf.len() + names.len() * size_of::<SectionHeader>();
        for name in names {
            let hdr = SectionHeader {
                name,
                size: U32::new(12),
                data_offset: U32::new(offset as u32),
                characteristics: U32::new(RDATA | IMAGE_SCN_ALIGN_4BYTES),
                ..Default::default()
            };
            buf.extend_from_slice(hdr.as_bytes());
        }
        buf.extend_from_slice(&[0; 12]);
        let input =
            Input { name: b"test.obj", archive: None, data: mold_common::mem::leak_bytes(buf) };
        let mut args = Args { section_align: 4096, file_align: 512, icf: true, ..Args::default() };
        args.directives.merges.insert(".pdata".into(), ".rdata".into());
        let mut ctx = Context::<X86_64>::new(args);
        let n = 129;
        for i in 0..=n {
            let mut file = InputFile::parse::<X86_64>(input, false).unwrap();
            file.parse_sections().unwrap();
            for (j, sec) in file.sections.iter_mut().enumerate() {
                sec.live.store(true, Relaxed);
                // Fold the last file into the first one.
                if i == n {
                    sec.set_replacement(SectionId::new(FileId(0), j));
                }
            }
            ctx.push_object(file);
        }

        create_output_sections(&mut ctx);
        add_chunk(&mut ctx.output_sections, ChunkId::DelayPdata, b".pdata", 12, 4, RDATA);
        assign_addresses(&mut ctx);
        assert_eq!(ctx.pdata.size, 12 * (n + 1));
        for (i, sec) in ctx.files[0].sections.iter().enumerate() {
            let folded = SectionId::new(FileId(n), i);
            assert_eq!(sec.assigned_addr(), folded.addr(&ctx.files));
            assert_eq!(folded.output_section(&ctx.files), sec.assigned_addr().map(|a| a.section));
        }
        for (i, file) in (0..n).zip(&ctx.files) {
            let order = [3 * n + 1 + i, i, n + 1 + 2 * i, n + 2 + 2 * i];
            for (sec, index) in file.sections.iter().zip(order) {
                assert_eq!(sec.assigned_addr().unwrap().offset, index * 12);
            }
        }
    }

    #[test]
    fn file_padding_stops_at_bss() {
        use crate::arch::X86_64;
        use crate::chunks::imports::{Import, Imports, test_import};

        let mut ctx = Context::<X86_64>::new(Args { file_align: 512, ..Args::default() });
        let f = Import::test(&mut ctx.symbols, test_import(b"a.dll", b"f", 0), true);
        ctx.imports = Imports::new::<X86_64>(&[f], &[]);
        let piece = Piece::Synthetic(ChunkId::Thunks);
        let mut out = OutputSection::new(b".text");
        out.push(piece, 16, 16, IMAGE_SCN_CNT_UNINITIALIZED_DATA);
        out.push(piece, 6, 1, CODE);
        out.compute_size(&ctx.args);
        let mut buf = vec![0; out.hdr.size.get() as usize];
        out.write_to(&ctx, &mut buf);
        assert_eq!(&buf[..2], &[0xff, 0x25]);
        assert_eq!(&buf[6..16], &[0xcc; 10]);
        assert_eq!(&buf[16..], &[0; 496]);

        let mut out = OutputSection::new(b".text");
        out.push(piece, 6, 1, CODE);
        out.push(piece, 0, 4096, CODE);
        out.compute_size(&ctx.args);
        assert_eq!(out.hdr.size.get(), 512);
        assert_eq!(out.hdr.virtual_size.get(), 4096);
        out.write_to(&ctx, &mut buf);
        assert_eq!(&buf[6..], &[0xcc; 506]);
    }

    #[test]
    fn parallel_layout_matches_sequential() {
        let mut section = OutputSection::new(b".rdata");
        let piece = Piece::Synthetic(ChunkId::DelayPdata);
        // A table straddling a block boundary, followed by a member
        // with a stronger alignment in the second block.
        section.push(piece, 4, 4, RDATA);
        for _ in 0..GROUP_SIZE + 1 {
            section.push(piece, 12, 4, RDATA);
        }
        for i in 0..30000 {
            section.push(piece, i % 17, 1 << (i % 13), RDATA);
        }
        let size = assign_offsets(&mut section.members);
        let mut offset = 0u32;
        for m in &section.members {
            offset = offset.next_multiple_of(m.alignment());
            assert_eq!(m.offset, offset);
            offset += m.size;
        }
        assert_eq!(size, offset);
    }

    #[test]
    fn mingw_merges_ctors_dtors_into_rdata() {
        let args = Args { mingw: true, ..Args::default() };
        assert_eq!(output_name(&args, b".ctors"), b".rdata");
        assert_eq!(output_name(&args, b".dtors"), b".rdata");
        let msvc = Args { mingw: false, ..Args::default() };
        assert_eq!(output_name(&msvc, b".ctors"), b".ctors");
    }
}
