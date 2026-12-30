//! (kuna #1288) Where a function of an x86 real-mode or ARM raw image ends.
//!
//! The inventory measures a function as the clip from its entry to the next
//! entry or the end of its CODE section (`kuna-console/src/funcextent.rs`).
//! That is an honest bound where the section table says which bytes are code.
//! An MS-DOS executable and a `--raw-image` real-mode program have no section
//! table: the loader publishes the whole load module as one CODE range, its
//! DGROUP and far data segments included, so a function that data follows ran
//! on to the next entry. On the unpacked DAZZLE.EXE of issue #1288 a 28-byte
//! function in front of DGROUP measured 12,174 bytes, and `kuna disassemble`
//! listed DGROUP as its instructions.
//!
//! [`measure`] ends each entry where its flow does, over the descent the raw
//! discovery already decoded: at the end of the last instruction its flow
//! reaches between the entry and the next entry, so the span is still
//! contiguous from the entry and can only be shorter than the clip. The flow
//! is followed wherever it goes short of another entry, since a path can leave
//! the span and come back into it, and only what it reaches in the span
//! counts. A fall-through or jump into another entry ends the path, where the
//! decompiler bounds the fall-through and prints the jump as a tail call, but
//! a conditional branch into one is followed on, as the decompiler's flow
//! follows it. Calls are not entered (the callee is another function) and fall
//! through unless the callee is no-return; a DOS exit
//! ([`super::kuna_dosexit`]) has no successor. A branch through a `cs:` table
//! that lies in the span, which the descent leaves unresolved, reaches the
//! table's words that name an address in the span, decoded here when the
//! descent did not decode them; a branch through a fixed word (`jmp
//! [0x2ef2]`) leaves the function, as the decompiler's tail call does; any
//! other computed branch has targets nothing names, so its entry is left
//! unmeasured and keeps the clip. An address a path reaches that does not
//! decode counts by its first byte. Bytes between reached instructions stay
//! in the span (a switch table in the body); a table after the last
//! instruction does not.
//!
//! A raw ARM image's one CODE range holds the firmware's data as well, and a
//! function's literal pool sits after its last instruction. There the walk
//! reads the Listing's own records: an unconditional branch or fall-through
//! into another discovered entry ends the path (as in x86 real mode), while a
//! conditional branch into one is followed. Guarded inline ARM/Thumb switch
//! tables (`tbb`/`tbh`, A32 `ldr`/`add pc, [pc, rN, lsl #2]`, compact A32
//! offset tables, and `adr`/`ldr` + `ldr.w pc, [rB, rN, lsl #2]` pointer
//! tables) are followed when every case in the guarded range resolves cleanly,
//! decoding unvisited case instructions in the dispatch's mode. Any other
//! unresolved computed jump, a missing or truncated instruction, or a
//! successor outside the mapped bytes leaves the entry unmeasured, as does
//! running out of visits. A measured end is then extended, up to the clip,
//! over each nearby PC-relative load or address formed by `adr` (a `ldr`/`vldr`
//! from the pool, an `adr` ahead of `ldrd`), so the pool and the alignment
//! padding before it stay in the function. Only references within [`POOL_REACH`]
//! of the instruction count. Code nothing in the flow reaches (an exception
//! landing pad, a `bx lr` after a tail branch) is past the end. Other raw
//! languages keep the clip.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;

use kuna_base::address::Address;
use kuna_base::space::AddrSpace;
use kuna_decomp::architecture::Architecture;
use kuna_decomp::kuna_fasthash::{FxHashMap, FxHashSet};
use kuna_num::opcodes::OpCode;
use kuna_num::pcoderaw::VarnodeData;
use kuna_sleigh::kuna_mappedimage::{MappedBytes, MappedRegion};
use kuna_sleigh::loadimage::{section_flags, LoadImage, LoadImageSection};
use kuna_sleigh::translate::Translate;

use crate::listing::classify::classify;
use crate::listing::decode::decode_one;
use crate::listing::kuna_a32switch::A32Tables;
use crate::listing::kuna_armwalkmode::ModeField;
use crate::listing::kuna_dosexit::{self, DosExits, Op};
use crate::listing::kuna_poolref::PoolImage;
use crate::listing::kuna_switchtable::{
    self, Key, Val, DEFAULT_MAX_ENTRIES, MAX_TRACKED, MIN_ENTRIES,
};
use crate::listing::kuna_thumbswitch;
use crate::listing::xrefs::{decode as decode_full, FullCapture, FullOp};
use crate::listing::{FlowKind, FlowType, Listing};

/// Exclusive flow ends keyed by entry, or `None` when the language is neither
/// x86 real mode nor 32-bit ARM; an unmeasured entry keeps its clip.
///
/// `entries` is the whole inventory, ascending.
pub fn measure(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    listing: &Listing,
    entries: &[u64],
    exits: &DosExits,
) -> Option<BTreeMap<u64, u64>> {
    if !kuna_dosexit::is_real_mode(&arch.archid) {
        if !crate::loadimage_object::is_arm32_language(&arch.archid) {
            return None;
        }
        let ends = measure_arm(arch, translate, code_space, listing, entries, None);
        return (!ends.is_empty()).then_some(ends);
    }
    let walk = Walk {
        arch,
        translate,
        code_space,
        listing,
        entries,
        exits,
        noreturn: exits.noreturn.iter().map(|fact| fact.addr).collect(),
        segment: arch.userops.get_op_by_name(b"segment").map(|op| op.get_index() as u64),
        cs: translate.get_register_data("CS").ok(),
    };
    let ranges = listing.exec_ranges();
    Some(crate::loader::kuna_realmodecs::without_commits(arch, translate, || {
        let mut ends = BTreeMap::new();
        let mut seen = FxHashSet::default();
        let mut stack = Vec::new();
        for (i, &entry) in entries.iter().enumerate() {
            let Some(&(lo, hi)) = ranges.iter().find(|&&(lo, hi)| lo <= entry && entry < hi) else {
                continue;
            };
            let bound = entries.get(i + 1).copied().filter(|&next| next > entry && next < hi).unwrap_or(hi);
            if let Some(end) = walk.end(entry, bound, (lo, hi), &mut seen, &mut stack) {
                ends.insert(entry, end);
            }
        }
        ends
    }))
}

/// The most instructions one entry's walk visits before it gives up and the
/// entry keeps its clip.
const MAX_VISITS: usize = 1 << 14;

/// Allow modest shared flow between entries, but not an unbounded number of
/// repeated walks over the same suffix. One pass over disjoint bodies uses
/// at most one visit per decoded instruction.
const LISTING_VISIT_MULTIPLIER: usize = 4;

/// Total on-demand switch-case decodes allowed across one [`measure_arm`] call.
const MAX_SWITCH_DECODES: usize = 1 << 18;

/// The farthest past the instruction that reads it a fixed-address read can
/// name a word of its function's literal pool.
const POOL_REACH: u64 = 1 << 13;

/// Use the raw Listing's instruction and flow records, decoding switch case
/// instructions on demand in the dispatch's mode when a guarded ARM/Thumb
/// inline switch table resolves completely.
pub(super) fn measure_arm(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    listing: &Listing,
    entries: &[u64],
    only: Option<&BTreeSet<u64>>,
) -> BTreeMap<u64, u64> {
    let _scope = translate.decode_context_scope();
    let loader = arch.translate().loader_rc();
    let language = kuna_decomp::kuna_langfamily::language_id(&arch.archid);
    let big_endian = arch
        .language_family(language)
        .map_or_else(|| translate.is_big_endian(), |family| family.instruction_big_endian);
    let mode_field = ModeField::from_arch(arch);
    let ranges = listing.exec_ranges();
    let mut ends = BTreeMap::new();
    let mut seen = FxHashSet::default();
    let mut pending = Vec::new();
    let mut extra = FxHashMap::default();
    let mut switch_pool: Option<Option<PoolImage<'static>>> = None;
    let mut remaining = listing.num_instructions().saturating_mul(LISTING_VISIT_MULTIPLIER);
    let mut switch_remaining = MAX_SWITCH_DECODES;
    for (i, &entry) in entries.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        if only.is_some_and(|roots| !roots.contains(&entry)) {
            continue;
        }
        let Some(&(_, hi)) = ranges.iter().find(|&&(lo, hi)| (lo..hi).contains(&entry)) else {
            continue;
        };
        let bound = entries.get(i + 1).map_or(hi, |&next| hi.min(next));
        if let Some(end) = listing_end(
            arch, translate, code_space, &loader, big_endian, mode_field.as_ref(), listing,
            entries, entry, bound, &mut seen, &mut pending, &mut extra, &mut switch_pool,
            &mut remaining, &mut switch_remaining,
        ) {
            let walk = Reached {
                arch,
                translate,
                code_space,
                listing,
                extra: &extra,
                mode_field: mode_field.as_ref(),
                loader: &loader,
                reached: &seen,
                big_endian,
            };
            ends.insert(entry, walk.pool_end(entry, end, bound));
        }
    }
    ends
}

#[derive(Clone, Copy)]
struct PendingStep {
    vma: u64,
    conditional: bool,
    switch_mode: Option<u32>,
}

struct ExtraInsn {
    len: u32,
    mode: u32,
    call_count: usize,
    flow: FlowType,
    flows: Vec<u64>,
    fall_through: Option<u64>,
}

struct ArmSwitch {
    targets: Vec<u64>,
    table_span: Option<(u64, u64)>,
}

/// Return a shorter end only after all paths close in the decoded graph.
#[allow(clippy::too_many_arguments)]
fn listing_end(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    loader: &RefCell<Box<dyn LoadImage>>,
    big_endian: bool,
    mode_field: Option<&ModeField>,
    listing: &Listing,
    entries: &[u64],
    entry: u64,
    bound: u64,
    seen: &mut FxHashSet<u64>,
    pending: &mut Vec<PendingStep>,
    extra: &mut FxHashMap<u64, ExtraInsn>,
    switch_pool: &mut Option<Option<PoolImage<'static>>>,
    remaining: &mut usize,
    switch_remaining: &mut usize,
) -> Option<u64> {
    seen.clear();
    pending.clear();
    extra.clear();
    pending.push(PendingStep { vma: entry, conditional: false, switch_mode: None });
    let mut end = entry;
    while let Some(step) = pending.pop() {
        let vma = step.vma;
        if vma != entry && !step.conditional && entries.binary_search(&vma).is_ok() {
            continue;
        }
        if !seen.insert(vma) {
            continue;
        }
        if seen.len() > MAX_VISITS {
            return None;
        }

        let (len, flow, calls_len, branches, fall_through, insn_mode, next_switch_mode) =
            if let Some(insn) = listing.instruction_at(vma) {
                if *remaining == 0 {
                    return None;
                }
                *remaining -= 1;
                (
                    insn.len,
                    insn.flow,
                    insn.calls().len(),
                    insn.branches().to_vec(),
                    insn.fall_through,
                    None,
                    None,
                )
            } else {
                let mode = step.switch_mode?;
                if *switch_remaining == 0 {
                    return None;
                }
                *switch_remaining -= 1;
                let decoded = decode_switch_insn(translate, code_space, mode_field, listing.exec_ranges(), vma, mode)?;
                let len = decoded.len;
                let flow = decoded.flow;
                let calls_len = decoded.call_count;
                let branches = decoded.flows[decoded.call_count..].to_vec();
                let fall_through = decoded.fall_through;
                extra.insert(vma, decoded);
                (len, flow, calls_len, branches, fall_through, Some(mode), Some(mode))
            };

        let next = vma.checked_add(u64::from(len))?;
        if len == 0
            || !listing.exec_ranges().iter().any(|&(lo, hi)| lo <= vma && next <= hi)
        {
            return None;
        }
        if (entry..bound).contains(&vma) {
            end = end.max(next);
            if end >= bound {
                return None;
            }
        }

        if flow.is_call
            && (flow.is_terminal
                || fall_through.is_none()
                || (flow.kind == FlowKind::Call && calls_len != 1))
        {
            return None;
        }
        let literal_tail_jump = flow.kind == FlowKind::ComputedJump
            && branches.is_empty()
            && len == 4
            && is_arm_literal_tail_jump(
                arch, translate, code_space, loader, big_endian, vma, insn_mode, entry, bound,
            );
        let mut resolved_switch = false;
        if !literal_tail_jump
            && flow.kind == FlowKind::ComputedJump
            && len == 4
            && branches.iter().all(|&t| t == next)
        {
            let dispatch_mode = insn_mode.unwrap_or_else(|| arm_tmode(arch, code_space, vma));
            let pool = switch_pool
                .get_or_insert_with(|| {
                    raw_switch_pool(loader, code_space, listing.exec_ranges(), !translate.is_big_endian())
                })
                .as_ref();
            if let Some(sw) = pool.and_then(|pool| {
                resolve_arm_switch(
                    arch, translate, code_space, listing, extra, mode_field, pool, vma, dispatch_mode,
                )
            }) {
                if let Some((table_lo, table_hi)) = sw.table_span {
                    if (entry..bound).contains(&table_lo) {
                        end = end.max(table_hi.min(bound));
                        if end >= bound {
                            return None;
                        }
                    }
                }
                for target in sw.targets {
                    pending.push(PendingStep {
                        vma: target,
                        conditional: false,
                        switch_mode: Some(dispatch_mode),
                    });
                }
                resolved_switch = true;
            }
        }
        let handled_computed = literal_tail_jump || resolved_switch;
        if (!handled_computed && flow.is_computed && flow.kind != FlowKind::ComputedCall)
            || (!handled_computed
                && !flow.is_terminal
                && branches.is_empty()
                && fall_through.is_none())
            || (flow.is_conditional && fall_through.is_none() && !branches.contains(&next))
        {
            return None;
        }
        for target in branches {
            pending.push(PendingStep {
                vma: target,
                conditional: flow.is_conditional,
                switch_mode: next_switch_mode,
            });
        }
        if let Some(fall) = fall_through {
            pending.push(PendingStep {
                vma: fall,
                conditional: false,
                switch_mode: next_switch_mode,
            });
        }
    }
    Some(end)
}

fn arm_tmode(arch: &Architecture, code_space: &Rc<AddrSpace>, vma: u64) -> u32 {
    let at = Address::new(Rc::clone(code_space), vma);
    u32::from(arch.with_context_db(|db| db.get_variable_value(b"TMode", &at).ok()) == Some(1))
}

fn decode_switch_insn(
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    mode_field: Option<&ModeField>,
    exec_ranges: &[(u64, u64)],
    vma: u64,
    mode: u32,
) -> Option<ExtraInsn> {
    let align = if mode == 0 { 4 } else { 2 };
    if !vma.is_multiple_of(align) || !exec_ranges.iter().any(|&(lo, hi)| lo <= vma && vma < hi) {
        return None;
    }
    let mut reads = mode_field.map(|field| field.read_override(translate));
    if let Some(reads) = &mut reads {
        reads.set(Some(mode));
    }
    let decoded = decode_one(translate, vma, code_space, false, false).ok()?;
    if decoded.len == 0 {
        return None;
    }
    let next = vma.checked_add(u64::from(decoded.len))?;
    if !exec_ranges.iter().any(|&(lo, hi)| lo <= vma && next <= hi) {
        return None;
    }
    let c = classify(&decoded.ops, vma, decoded.len);
    Some(ExtraInsn {
        len: decoded.len,
        mode,
        call_count: c.call_count,
        flow: c.flow,
        flows: c.flows,
        fall_through: c.fall_through,
    })
}

/// Cap the fallback read-only byte copy for `RawLoadImage` (which does not
/// expose `shared_bytes`) so a huge sparse image cannot exhaust memory.
const MAX_RAW_POOL_BYTES: u64 = 64 << 20;

fn raw_switch_pool(
    loader: &RefCell<Box<dyn LoadImage>>,
    code_space: &Rc<AddrSpace>,
    exec_ranges: &[(u64, u64)],
    little_endian: bool,
) -> Option<PoolImage<'static>> {
    let mut ranges = exec_ranges.to_vec();
    let shared = {
        let loader = loader.try_borrow().ok()?;
        let shared = loader.shared_bytes();
        if shared.is_some() {
            loader.open_section_info();
            let mut rec = LoadImageSection::default();
            loop {
                let more = loader.get_next_section(&mut rec);
                if rec.size > 0
                    && rec.flags & (section_flags::NOLOAD | section_flags::UNALLOC) == 0
                    && rec.flags & (section_flags::READONLY | section_flags::CODE) != 0
                {
                    let lo = rec.address.get_offset();
                    if let Some(hi) = lo.checked_add(rec.size) {
                        ranges.push((lo, hi));
                    }
                }
                if !more {
                    break;
                }
            }
            loader.close_section_info();
        }
        shared
    };
    merge_ranges(&mut ranges);
    if let Some(image) = shared {
        return PoolImage::from_loaded(ranges, image, 4, little_endian);
    }
    let mut total = 0u64;
    let mut regions = Vec::with_capacity(ranges.len());
    let mut loader = loader.try_borrow_mut().ok()?;
    for &(lo, hi) in &ranges {
        let len = hi.saturating_sub(lo);
        if len == 0 {
            continue;
        }
        total = total.checked_add(len)?;
        if total > MAX_RAW_POOL_BYTES {
            return None;
        }
        let mut buf = vec![0u8; usize::try_from(len).ok()?];
        let at = Address::new(Rc::clone(code_space), lo);
        loader.load_fill(&mut buf, &at).ok()?;
        regions.push(MappedRegion::bytes(lo, buf));
    }
    let image = Arc::new(MappedBytes::new(regions).ok()?);
    PoolImage::from_loaded(ranges, image, 4, little_endian)
}

fn merge_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.retain(|&(lo, hi)| lo < hi);
    ranges.sort_unstable();
    let mut out = 0;
    for i in 0..ranges.len() {
        let (lo, hi) = ranges[i];
        if out != 0 && lo <= ranges[out - 1].1 {
            ranges[out - 1].1 = ranges[out - 1].1.max(hi);
        } else {
            ranges[out] = (lo, hi);
            out += 1;
        }
    }
    ranges.truncate(out);
}

#[allow(clippy::too_many_arguments)]
fn resolve_arm_switch(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    listing: &Listing,
    extra: &FxHashMap<u64, ExtraInsn>,
    mode_field: Option<&ModeField>,
    pool: &PoolImage<'_>,
    vma: u64,
    mode: u32,
) -> Option<ArmSwitch> {
    let mut reads = mode_field.map(|field| field.read_override(translate));
    if let Some(reads) = &mut reads {
        reads.set(Some(mode));
    }
    let exec = listing.exec_ranges();
    let decoded = |at: u64| listing.instruction_at(at).is_some() || extra.contains_key(&at);
    let max_entries = match arch.max_jumptable_size as usize {
        0 => DEFAULT_MAX_ENTRIES,
        n => n,
    };
    let data = arch.manage().get_default_data_space().cloned();
    if mode == 1 {
        let (targets, stated) = kuna_thumbswitch::targets_in(
            pool, data.as_ref(), max_entries, translate, code_space, exec, &decoded, vma,
        );
        if let Some(cases) = stated.filter(|&n| n >= MIN_ENTRIES && n <= max_entries && targets.len() == n) {
            let _ = cases;
            return Some(ArmSwitch { targets, table_span: None });
        }
        return resolve_indexed_word_switch(
            translate, code_space, data.as_ref(), exec, &decoded, pool, vma, true, max_entries,
        );
    }
    let a32 = A32Tables::new(arch, pool);
    let read = a32.targets(translate, code_space, exec, &decoded, vma);
    if let Some(cases) = read.stated.filter(|&n| n >= MIN_ENTRIES && n <= max_entries && read.cases.len() == n) {
        let table_lo = vma.wrapping_add(8);
        let table_span = (cases as u64)
            .checked_mul(4)
            .and_then(|bytes| table_lo.checked_add(bytes))
            .map(|table_hi| (table_lo, table_hi));
        return Some(ArmSwitch { targets: read.cases, table_span });
    }
    let compact = a32.compact_targets(translate, code_space, exec, &decoded, vma);
    if compact.stated.is_some_and(|n| n >= MIN_ENTRIES && n <= max_entries && compact.cases.len() == n) {
        return Some(ArmSwitch { targets: compact.cases, table_span: None });
    }
    resolve_indexed_word_switch(
        translate, code_space, data.as_ref(), exec, &decoded, pool, vma, false, max_entries,
    )
}

/// Resolve a guarded indexed pointer-table switch (`adr`/`ldr rB, table;
/// ldr.w pc, [rB, rI, lsl #2]` in Thumb-2, or `adr`/`ldr rB, table; ldr pc,
/// [rB, rI, lsl #2]` in A32) when every entry in the guarded range is a valid
/// code target in the dispatch's executable range.
#[allow(clippy::too_many_arguments)]
fn resolve_indexed_word_switch(
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    data: Option<&Rc<AddrSpace>>,
    exec: &[(u64, u64)],
    decoded: &dyn Fn(u64) -> bool,
    pool: &PoolImage<'_>,
    from: u64,
    thumb: bool,
    max_entries: usize,
) -> Option<ArmSwitch> {
    let &section = exec.iter().find(|&&(lo, hi)| from >= lo && from < hi)?;
    let mut dispatch_cap = FullCapture::default();
    if decode_full(translate, from, code_space, &mut dispatch_cap) != Some(4) {
        return None;
    }
    if dispatch_cap.ops().iter().any(|op| op.opcode == OpCode::CPUI_CBRANCH) {
        return None;
    }

    // Collect up to 3 decoded predecessors so `adr`/`ldr` setting the base
    // register folds whether it sits before or after `bhi`/`bcs`.
    let mut pre: Vec<(u64, Vec<FullOp>)> = Vec::new();
    let mut cur = from;
    let mut cap = FullCapture::default();
    for _ in 0..3 {
        let Some(prev) = [2u64, 4].iter().filter_map(|&d| cur.checked_sub(d)).find(|&at| decoded(at)) else {
            break;
        };
        let Some(len) = decode_full(translate, prev, code_space, &mut cap) else {
            break;
        };
        if prev + u64::from(len) != cur {
            break;
        }
        if cap.ops().iter().any(|op| {
            matches!(
                op.opcode,
                OpCode::CPUI_BRANCH
                    | OpCode::CPUI_BRANCHIND
                    | OpCode::CPUI_CALL
                    | OpCode::CPUI_CALLIND
                    | OpCode::CPUI_RETURN
            )
        }) {
            break;
        }
        pre.push((prev, cap.ops().to_vec()));
        cur = prev;
    }
    pre.reverse();

    let mut vals: Vec<(Key, Val)> = Vec::new();
    for (_, ops) in &pre {
        for op in ops {
            if op.opcode == OpCode::CPUI_CBRANCH {
                continue;
            }
            let folded = fold_with_direct_pool(op, &vals, data, pool);
            let Some(out) = &op.out else { continue };
            let key = kuna_switchtable::key_of(out, data);
            kuna_switchtable::invalidate(&mut vals, key);
            if let (Some(key), Some(val)) = (key, folded) {
                if vals.len() < MAX_TRACKED {
                    vals.push((key, val));
                }
            }
        }
    }

    let mut index: Option<Key> = None;
    let mut scaled = false;
    let mut table_addr: Option<u64> = None;
    for op in dispatch_cap.ops() {
        if op.opcode == OpCode::CPUI_BRANCHIND {
            if let Some(Val::Entry { table, width: 4, .. }) =
                op.ins.first().and_then(|vn| kuna_switchtable::value_of(vn, &vals, data))
            {
                table_addr = Some(table);
            }
            break;
        }
        if index.is_none()
            && matches!(op.opcode, OpCode::CPUI_INT_LEFT | OpCode::CPUI_INT_MULT)
        {
            index = op
                .ins
                .iter()
                .filter(|vn| kuna_switchtable::value_of(vn, &vals, data).is_none())
                .find_map(|vn| kuna_switchtable::key_of(vn, data).filter(|k| matches!(k, Key::Reg(..))));
            let by = op.ins.get(1).filter(|vn| kuna_switchtable::is_constant(vn)).map(|vn| vn.offset);
            scaled = matches!((op.opcode, by), (OpCode::CPUI_INT_LEFT, Some(2)) | (OpCode::CPUI_INT_MULT, Some(4)));
        }
        let folded = interworking_entry(op, &vals, data)
            .or_else(|| fold_with_direct_pool(op, &vals, data, pool));
        let Some(out) = &op.out else { continue };
        let key = kuna_switchtable::key_of(out, data);
        kuna_switchtable::invalidate(&mut vals, key);
        if let (Some(key), Some(val)) = (key, folded) {
            if vals.len() < MAX_TRACKED {
                vals.push((key, val));
            }
        }
    }

    let table = table_addr?;
    let index = index.filter(|_| scaled)?;
    let cases = kuna_thumbswitch::guard_cases(translate, code_space, data, decoded, from, index, None)
        .ok()
        .or_else(|| {
            // Allow one extra instruction (e.g. `cmp; extra; bhi; adr; ldr.w pc`)
            // when the immediately preceding instruction touches neither `index`
            // nor the comparison flags.
            let &(prev_addr, ref prev_ops) = pre.last()?;
            let clean = !prev_ops.iter().any(|op| {
                op.opcode == OpCode::CPUI_CBRANCH
                    || op.out.as_ref().and_then(|o| kuna_switchtable::key_of(o, data)).is_some_and(|k| {
                        kuna_switchtable::keys_overlap(k, index)
                    })
            });
            clean
                .then(|| {
                    kuna_thumbswitch::guard_cases(translate, code_space, data, decoded, prev_addr, index, None)
                        .ok()
                })
                .flatten()
        })?;
    if cases < MIN_ENTRIES || cases > max_entries {
        return None;
    }

    let table_end = (cases as u64).checked_mul(4).and_then(|bytes| table.checked_add(bytes))?;
    let mut targets = Vec::with_capacity(cases);
    for i in 0..cases as u64 {
        let word = pool.word_at(table.checked_add(4 * i)?)?;
        let target = if thumb {
            if word & 1 == 0 {
                return None;
            }
            word & !1
        } else {
            if word & 3 != 0 {
                return None;
            }
            word
        };
        if target < section.0 || target >= section.1 {
            return None;
        }
        targets.push(target);
    }
    Some(ArmSwitch { targets, table_span: Some((table, table_end)) })
}

fn fold_with_direct_pool(
    op: &FullOp,
    vals: &[(Key, Val)],
    data: Option<&Rc<AddrSpace>>,
    pool: &PoolImage<'_>,
) -> Option<Val> {
    if op.opcode == OpCode::CPUI_COPY {
        if let Some(vn) = op.ins.first() {
            if vn.size == 4
                && data.is_some_and(|d| vn.space.as_ref().is_some_and(|s| Rc::ptr_eq(s, d)))
            {
                return pool.word_at(vn.offset).map(Val::Const);
            }
        }
    }
    kuna_switchtable::fold(op, vals, data, pool)
}

fn interworking_entry(
    op: &FullOp,
    vals: &[(Key, Val)],
    data: Option<&Rc<AddrSpace>>,
) -> Option<Val> {
    if op.opcode != OpCode::CPUI_INT_AND {
        return None;
    }
    let (a, b) = (op.ins.first()?, op.ins.get(1)?);
    let value = if kuna_switchtable::is_constant(b) && matches!(b.offset, 0xffff_fffe | 0xffff_fffc) {
        a
    } else if kuna_switchtable::is_constant(a) && matches!(a.offset, 0xffff_fffe | 0xffff_fffc) {
        b
    } else {
        return None;
    };
    match kuna_switchtable::value_of(value, vals, data)? {
        v @ (Val::Entry { .. } | Val::Indexed(_)) => Some(v),
        _ => None,
    }
}

/// Whether the 4-byte instruction at `vma` is an A32 `ldr{cond} pc, [pc, #±imm12]`
/// or Thumb-2 `ldr.w pc, [pc, #±imm12]` whose literal word names a target outside
/// `[entry, bound)`: a fixed-target veneer/trampoline that leaves the function.
#[allow(clippy::too_many_arguments)]
fn is_arm_literal_tail_jump(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    loader: &RefCell<Box<dyn LoadImage>>,
    big_endian: bool,
    vma: u64,
    mode_override: Option<u32>,
    entry: u64,
    bound: u64,
) -> bool {
    let mut raw = [0u8; 4];
    let at = Address::new(Rc::clone(code_space), vma);
    if !loader.try_borrow_mut().is_ok_and(|mut loader| loader.load_fill(&mut raw, &at).is_ok()) {
        return false;
    }
    let thumb = mode_override.map_or_else(
        || arch.with_context_db(|db| db.get_variable_value(b"TMode", &at).ok()) == Some(1),
        |m| m == 1,
    );
    let pool_addr = if thumb {
        let half = |i: usize| {
            let pair = [raw[i], raw[i + 1]];
            if big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) }
        };
        let first = half(0);
        let second = half(2);
        if !matches!(first, 0xf8df | 0xf85f) || (second >> 12) != 0xf {
            return false;
        }
        let base = vma.wrapping_add(4) & !3;
        let imm = u64::from(second & 0xfff);
        if first == 0xf8df { base.wrapping_add(imm) } else { base.wrapping_sub(imm) }
    } else {
        let word = if big_endian { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) };
        if word >> 28 == 0xf || (word & 0x0f7f_f000) != 0x051f_f000 {
            return false;
        }
        let base = vma.wrapping_add(8);
        let imm = u64::from(word & 0xfff);
        if word & (1 << 23) != 0 { base.wrapping_add(imm) } else { base.wrapping_sub(imm) }
    };
    let mut target_raw = [0u8; 4];
    let pool = Address::new(Rc::clone(code_space), pool_addr);
    if !loader.try_borrow_mut().is_ok_and(|mut loader| loader.load_fill(&mut target_raw, &pool).is_ok()) {
        return false;
    }
    let target_word = if translate.is_big_endian() {
        u32::from_be_bytes(target_raw)
    } else {
        u32::from_le_bytes(target_raw)
    };
    let target = u64::from(target_word & !1);
    !(entry..bound).contains(&target)
}

/// The instructions one completed walk reached, with what reading them takes.
struct Reached<'a> {
    arch: &'a Architecture,
    translate: &'a dyn Translate,
    code_space: &'a Rc<AddrSpace>,
    listing: &'a Listing,
    extra: &'a FxHashMap<u64, ExtraInsn>,
    mode_field: Option<&'a ModeField>,
    loader: &'a RefCell<Box<dyn LoadImage>>,
    reached: &'a FxHashSet<u64>,
    big_endian: bool,
}

impl Reached<'_> {
    fn read_bytes(&self, vma: u64, bytes: &mut [u8]) -> bool {
        let at = Address::new(Rc::clone(self.code_space), vma);
        self.loader.try_borrow_mut().is_ok_and(|mut loader| loader.load_fill(bytes, &at).is_ok())
    }

    /// Extend a measured `end` over the bytes past it, up to `bound`, that the
    /// function's own reached instructions load or address relative to the PC.
    /// Only a plausible 32-bit reference is lifted again, and its fresh decode
    /// must agree with the Listing's length.
    fn pool_end(&self, entry: u64, end: u64, bound: u64) -> u64 {
        let mut scratch = [0; 4];
        let mut body = vec![0u8; (end - entry).min(MAX_BODY_BYTES) as usize];
        if !self.read_bytes(entry, &mut body) {
            body.clear();
        }
        let mut out = end;
        let mut extend = |vma: u64, at: u64, width: u32| {
            if (end..bound).contains(&at) && at - vma <= POOL_REACH {
                out = out.max(at.saturating_add(u64::from(width)).min(bound));
            }
        };
        for &vma in self.reached.iter().filter(|&&vma| (entry..end).contains(&vma)) {
            let (insn_len, override_mode) = if let Some(insn) = self.listing.instruction_at(vma) {
                (insn.len, None)
            } else if let Some(insn) = self.extra.get(&vma) {
                (insn.len, Some(insn.mode))
            } else {
                continue;
            };
            let offset = (vma - entry) as usize;
            let len = insn_len as usize;
            let bytes = match body.get(offset..offset + len) {
                Some(bytes) => bytes,
                None => {
                    let Some(bytes) = scratch.get_mut(..len) else { continue };
                    if !self.read_bytes(vma, bytes) {
                        continue;
                    }
                    bytes
                }
            };
            match pc_form(bytes, self.big_endian, vma, || {
                override_mode.map_or_else(
                    || {
                        let at = Address::new(Rc::clone(self.code_space), vma);
                        self.arch.with_context_db(|db| db.get_variable_value(b"TMode", &at).ok()) == Some(1)
                    },
                    |mode| mode == 1,
                )
            }) {
                PcForm::None => {}
                PcForm::Ref(at, width) => extend(vma, at, width),
                PcForm::Decode { adr } => {
                    let mut reads = override_mode
                        .and_then(|_| self.mode_field.map(|field| field.read_override(self.translate)));
                    if let (Some(reads), Some(mode)) = (&mut reads, override_mode) {
                        reads.set(Some(mode));
                    }
                    let Some((len, ops)) = kuna_dosexit::decode_sized(self.translate, self.code_space, vma) else {
                        continue;
                    };
                    if len == insn_len {
                        fixed_refs(&ops, self.code_space, adr, |at, width| extend(vma, at, width));
                    }
                }
            }
        }
        out
    }
}

/// The most bytes of one function [`Reached::pool_end`] reads at once; a
/// reached instruction outside this buffer is read separately.
const MAX_BODY_BYTES: u64 = 1 << 20;

/// What an ARM or Thumb instruction's bytes say about a PC-relative reference.
enum PcForm {
    /// It cannot address memory relative to the PC.
    None,
    /// A 16-bit Thumb `ldr rN,[pc,#..]` reads, or `adr` forms, this address.
    Ref(u64, u32),
    /// A 32-bit encoding with a possible PC base; p-code proves the reference.
    /// Only a recognized `adr` can contribute a constant register assignment.
    Decode { adr: bool },
}

/// Read one instruction's `bytes` at `vma` for its [`PcForm`].
fn pc_form(bytes: &[u8], big_endian: bool, vma: u64, thumb: impl FnOnce() -> bool) -> PcForm {
    let half = |i: usize| {
        let pair = [bytes[i], bytes[i + 1]];
        if big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) }
    };
    match bytes.len() {
        2 => {
            let insn = half(0);
            let at = ((vma + 4) & !3) + u64::from(insn & 0xff) * 4;
            match insn >> 11 {
                0b01001 => PcForm::Ref(at, 4),
                0b10100 => PcForm::Ref(at, FORMED_WIDTH),
                _ => PcForm::None,
            }
        }
        4 => {
            let word = [bytes[0], bytes[1], bytes[2], bytes[3]];
            let word = if big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) };
            let first = half(0);
            let thumb_pc = first & 0xf == 0xf;
            let arm_pc = (word >> 16) & 0xf == 0xf;
            if !thumb_pc && !arm_pc {
                return PcForm::None;
            }
            // Do not treat an A32 register/immediate nibble as a Thumb PC
            // base (or vice versa). Check TMode only for these candidates.
            if thumb() {
                if !thumb_pc {
                    return PcForm::None;
                }
                // ADR.W aliases ADDW/SUBW with Rn=pc. Rd=pc is a branch.
                let adr = matches!(first & 0xfbff, 0xf20f | 0xf2af)
                    && half(2) & 0x8000 == 0
                    && half(2) & 0xf00 != 0xf00;
                PcForm::Decode { adr }
            } else {
                if !arm_pc {
                    return PcForm::None;
                }
                // ADR aliases ADD/SUB (immediate, without flags) with Rn=pc.
                let adr = matches!((word >> 16) & 0xfff, 0x28f | 0x24f)
                    && word >> 28 != 0xf
                    && (word >> 12) & 0xf != 0xf;
                PcForm::Decode { adr }
            }
        }
        _ => PcForm::None,
    }
}

/// The bytes counted at an address an instruction forms without reading it
/// (`adr r3,..` ahead of `ldrd r2,r3,[r3]`): the widest literal one load reads.
const FORMED_WIDTH: u32 = 8;

/// Report fixed memory reads and the address a recognized `adr` forms. A
/// direct code-space operand is a read; a `LOAD` can also use a constant or
/// an address computed in temporaries (`vldr` aligns the PC in p-code). For
/// ARM's `ldrd`, `ldrh`, `ldrsh` and `ldrsb` literal forms, a code-space
/// operand of `LOAD` (or `INT_ADD` for `ldrd`'s second word) stands for its
/// own address. A folded integer assignment alone is never pool evidence.
fn fixed_refs(
    ops: &[Op],
    code_space: &Rc<AddrSpace>,
    adr: bool,
    mut reference: impl FnMut(u64, u32),
) {
    let mut temps: Vec<(&VarnodeData, u64)> = Vec::new();
    let value = |temps: &[(&VarnodeData, u64)], vn: &VarnodeData| {
        if kuna_dosexit::is_const(vn) {
            return Some(vn.offset);
        }
        temps.iter().rev().find(|(t, _)| kuna_dosexit::same(t, vn)).map(|&(_, v)| v)
    };
    let in_code = |vn: &VarnodeData| vn.space.as_ref().is_some_and(|space| Rc::ptr_eq(space, code_space));
    let address = |temps: &[(&VarnodeData, u64)], vn: &VarnodeData| {
        value(temps, vn).or_else(|| in_code(vn).then_some(vn.offset))
    };
    for op in ops {
        let skip = match op.opcode {
            OpCode::CPUI_STORE => op.ins.len(),
            OpCode::CPUI_LOAD | OpCode::CPUI_BRANCH | OpCode::CPUI_CBRANCH | OpCode::CPUI_CALL => 1,
            _ => 0,
        };
        for (i, vn) in op.ins.iter().enumerate().skip(skip) {
            if op.opcode == OpCode::CPUI_LOAD && i == 1 {
                if let (Some(at), Some(out)) = (address(&temps, vn), op.out.as_ref()) {
                    reference(at, out.size);
                }
            } else if in_code(vn) {
                reference(vn.offset, vn.size);
            }
        }
        let Some(out) = op.out.as_ref().filter(|out| out.size <= 8) else { continue };
        if !kuna_dosexit::is_unique(out) {
            if adr && out.size == 4 && op.opcode == OpCode::CPUI_COPY {
                if let Some(at) = op.ins.first().filter(|vn| kuna_dosexit::is_const(vn)) {
                    reference(at.offset, FORMED_WIDTH);
                }
            }
            continue;
        }
        let a = op.ins.first().and_then(|vn| value(&temps, vn));
        let b = op.ins.get(1).and_then(|vn| value(&temps, vn));
        let sum = op.ins.first().and_then(|vn| address(&temps, vn));
        let folded = match (op.opcode, a, b) {
            (OpCode::CPUI_COPY | OpCode::CPUI_INT_ZEXT, Some(a), _) => Some(a),
            (OpCode::CPUI_INT_ADD, _, Some(b)) => sum.map(|a| a.wrapping_add(b)),
            (OpCode::CPUI_INT_SUB, _, Some(b)) => sum.map(|a| a.wrapping_sub(b)),
            (OpCode::CPUI_INT_AND, Some(a), Some(b)) => Some(a & b),
            (OpCode::CPUI_INT_OR, Some(a), Some(b)) => Some(a | b),
            _ => None,
        };
        let mask = if out.size >= 8 { u64::MAX } else { (1u64 << (8 * out.size)) - 1 };
        let folded = folded.map(|v| v & mask);
        temps.retain(|(t, _)| !kuna_dosexit::same(t, out));
        if let Some(v) = folded {
            temps.push((out, v));
        }
    }
}

/// The most words read from one table, as [`super::kuna_dosexit`] reads.
const MAX_TABLE: u64 = 256;

struct Walk<'a> {
    arch: &'a Architecture,
    translate: &'a dyn Translate,
    code_space: &'a Rc<AddrSpace>,
    listing: &'a Listing,
    entries: &'a [u64],
    exits: &'a DosExits,
    noreturn: BTreeSet<u64>,
    segment: Option<u64>,
    cs: Option<VarnodeData>,
}

/// One instruction's length and successors, from the Listing or a fresh decode.
struct Step<'a> {
    len: u32,
    call_count: usize,
    is_conditional: bool,
    unresolved_jump: bool,
    flows: Cow<'a, [u64]>,
    fall_through: Option<u64>,
}

/// Where a computed branch the Listing left without targets goes.
enum Through {
    /// The words of a `cs:` table at this segment offset.
    Table(u64),
    /// A fixed word: another function.
    Word,
    /// Nowhere this pass can name.
    Unknown,
}

impl Walk<'_> {
    /// The end of the flow from `entry` inside `[entry, bound)`, or `None` when
    /// the descent never decoded the entry, a computed branch on the way cannot
    /// be followed, or the walk outgrows [`MAX_VISITS`]. `range` is the
    /// executable range holding the entry.
    fn end(
        &self,
        entry: u64,
        bound: u64,
        range: (u64, u64),
        seen: &mut FxHashSet<u64>,
        stack: &mut Vec<(u64, bool)>,
    ) -> Option<u64> {
        self.listing.instruction_at(entry)?;
        seen.clear();
        stack.clear();
        stack.push((entry, false));
        let mut end = entry;
        while let Some((vma, branched)) = stack.pop() {
            let foreign = vma != entry && !branched && self.entries.binary_search(&vma).is_ok();
            if vma < range.0 || vma >= range.1 || foreign {
                continue;
            }
            if !seen.insert(vma) {
                continue;
            }
            if seen.len() > MAX_VISITS {
                return None;
            }
            let inside = (entry..bound).contains(&vma);
            let Some(step) = self.step(vma) else {
                if inside {
                    end = end.max(vma + 1);
                }
                continue;
            };
            if inside {
                end = end.max(vma + u64::from(step.len));
            }
            if self.exits.sites.binary_search(&vma).is_ok() {
                continue;
            }
            let (calls, branches) = step.flows.split_at(step.call_count);
            stack.extend(branches.iter().map(|&target| (target, step.is_conditional)));
            if step.is_conditional || !matches!(calls, [target] if self.noreturn.contains(target)) {
                stack.extend(step.fall_through.map(|next| (next, false)));
            }
            if step.unresolved_jump {
                match self.through(vma) {
                    Through::Table(offset) => {
                        let cases = self.table(vma, offset, entry, bound, range)?;
                        stack.extend(cases.into_iter().map(|case| (case, false)));
                    }
                    Through::Word => {}
                    Through::Unknown => return None,
                }
            }
        }
        Some(end.min(bound))
    }

    fn step(&self, vma: u64) -> Option<Step<'_>> {
        if let Some(insn) = self.listing.instruction_at(vma) {
            return Some(Step {
                len: insn.len,
                call_count: insn.call_count as usize,
                is_conditional: insn.flow.is_conditional,
                unresolved_jump: insn.flow.is_computed && insn.flow.is_jump && insn.branches().is_empty()
                    && (!insn.flow.is_call || insn.flow.kind == super::FlowKind::ComputedJump),
                flows: Cow::Borrowed(&insn.flows),
                fall_through: insn.fall_through,
            });
        }
        let decoded = decode_one(self.translate, vma, self.code_space, false, false).ok()?;
        if decoded.len == 0 {
            return None;
        }
        let c = classify(&decoded.ops, vma, decoded.len);
        Some(Step {
            len: decoded.len,
            call_count: c.call_count,
            is_conditional: c.flow.is_conditional,
            unresolved_jump: c.flow.is_computed && c.flow.is_jump && c.branches().is_empty()
                && (!c.flow.is_call || c.flow.kind == super::FlowKind::ComputedJump),
            flows: Cow::Owned(c.flows),
            fall_through: c.fall_through,
        })
    }

    /// Read the computed branch at `vma`: `jmp cs:[reg+table]` names a table,
    /// `jmp [word]` a fixed word.
    fn through(&self, vma: u64) -> Through {
        let (Some(segment), Some(cs)) = (self.segment, self.cs.as_ref()) else {
            return Through::Unknown;
        };
        let Some(ops) = kuna_dosexit::decode(self.translate, self.code_space, vma) else {
            return Through::Unknown;
        };
        through(&ops, segment, cs)
    }

    /// The case targets inside `[entry, bound)` of the `cs:` table the branch
    /// at `vma` reads at `offset`: its words before `bound`, read while they
    /// name an address in `range` (at most [`MAX_TABLE`]). `None` unless the
    /// table itself lies in `[entry, bound)` and names an address there:
    /// otherwise the constant is a displacement off a pointer (`jmp
    /// cs:[bx+0eh]` after a value search), not a table.
    fn table(&self, vma: u64, offset: u64, entry: u64, bound: u64, range: (u64, u64)) -> Option<Vec<u64>> {
        let at = Address::new(Rc::clone(self.code_space), vma);
        let cs = self.arch.with_context_db(|db| db.get_variable_value(b"realCS", &at)).unwrap_or(0);
        let base = u64::from(cs) << 4;
        let offset = offset & 0xffff;
        let table = base + offset;
        if !(entry..bound).contains(&table) {
            return None;
        }
        let mut words = vec![0u8; (bound - table).min(2 * MAX_TABLE).min(0x1_0000 - offset) as usize];
        let loader = self.arch.translate().loader_rc();
        let mut loader = loader.try_borrow_mut().ok()?;
        loader.load_fill(&mut words, &Address::new(Rc::clone(self.code_space), table)).ok()?;
        let targets: Vec<u64> = words
            .chunks_exact(2)
            .map(|word| base + u64::from(u16::from_le_bytes([word[0], word[1]])))
            .take_while(|target| (range.0..range.1).contains(target))
            .filter(|target| (entry..bound).contains(target))
            .collect();
        (!targets.is_empty()).then_some(targets)
    }
}

/// Classify a computed branch's p-code `ops`: the address its target is
/// loaded from is `segment(seg, offset)`, a constant offset is a fixed word,
/// and a constant added to a register under `cs` is a table.
fn through(ops: &[Op], segment: u64, cs: &VarnodeData) -> Through {
    let Some(branch) = ops.iter().rev().find(|op| op.opcode == OpCode::CPUI_BRANCHIND) else {
        return Through::Unknown;
    };
    let Some(mut target) = branch.ins.first() else {
        return Through::Unknown;
    };
    if let Some(seg) = defining(ops, target).filter(|op| is_segment(op, segment)) {
        target = &seg.ins[2];
    }
    let Some(load) = defining(ops, target).filter(|op| op.opcode == OpCode::CPUI_LOAD && op.ins.len() == 2) else {
        return Through::Unknown;
    };
    let Some(seg) = defining(ops, &load.ins[1]).filter(|op| is_segment(op, segment)) else {
        return Through::Unknown;
    };
    let offset = &seg.ins[2];
    if kuna_dosexit::is_const(offset) {
        return Through::Word;
    }
    if !kuna_dosexit::same(&seg.ins[1], cs) {
        return Through::Unknown;
    }
    match defining(ops, offset) {
        Some(add) if add.opcode == OpCode::CPUI_INT_ADD && add.ins.len() == 2 => {
            match add.ins.iter().find(|v| kuna_dosexit::is_const(v)) {
                Some(table) => Through::Table(table.offset),
                None => Through::Unknown,
            }
        }
        _ => Through::Unknown,
    }
}

/// The last op of `ops` that writes the temporary `v`.
fn defining<'o>(ops: &'o [Op], v: &VarnodeData) -> Option<&'o Op> {
    if !kuna_dosexit::is_unique(v) {
        return None;
    }
    ops.iter().rev().find(|op| op.out.as_ref().is_some_and(|out| kuna_dosexit::same(out, v)))
}

fn is_segment(op: &Op, segment: u64) -> bool {
    op.opcode == OpCode::CPUI_CALLOTHER
        && op.ins.len() == 3
        && kuna_dosexit::is_const(&op.ins[0])
        && op.ins[0].offset == segment
}
