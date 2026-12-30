//! (kuna `armindirect`) Indirect and table-only function discovery for raw
//! 32-bit ARM/Thumb firmware images.
//!
//! [`super::kuna_armsweep`] recovers functions reached through direct `BL`/`BLX`
//! calls. Firmware images also contain real functions reached only through
//! function-pointer tables, driver op-structs, RTOS task tables, literal-pool
//! callback loads, or `adr`/`movw+movt` address materialization.
//!
//! Discovery runs in three conservative passes over bytes not yet covered by the
//! direct-call sweep and recursive descent, with each pass's accepted entries
//! walked before the next pass runs:
//!
//!  1. **Pointer-corroborated prologue entries** (`PointerPrologue`): 4-byte
//!     aligned code pointers in initialized byte-backed memory (not overlapping
//!     already-decoded instructions) whose uncovered target opens with a
//!     stack-frame prologue (`push`/`push.w`/`stmdb sp!`/`vpush`/`sub sp`/`str rN,[sp,#-4]!`)
//!     and decodes cleanly into a valid subroutine.
//!  2. **Conservative LR-saving prologue entries** (`LrPrologue`): uncovered
//!     mode-aligned LR-saving prologues (`push {..,lr}`, `push.w {..,lr}`,
//!     `stmdb sp!, {..,lr}`, `str lr, [sp, #-4]!`, or APCS `mov ip, sp; stmdb`)
//!     that decode cleanly and reach a matching-register-mask epilogue (or, for
//!     19-bit-fixed 32-bit prologues, tail-branch to an already-known entry).
//!  3. **Pointer-corroborated frameless leaves** (`PointerLeaf`): remaining
//!     uncovered code-pointer targets that return directly via `bx lr` /
//!     `mov pc, lr` or tail-branch to an already-known function entry (never
//!     `pop {..,pc}` and never branching into a non-entry instruction interior).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use kuna_base::space::AddrSpace;
use kuna_decomp::architecture::Architecture;
use kuna_sleigh::loadimage::LoadImage;
use kuna_sleigh::translate::Translate;

use super::classify::classify;
use super::decode::decode_ops;
use super::kuna_armsweep::{
    a32_clobbers_or_ends_flags, a32_sets_flags, is_plausible_insn, mode_alignment, read_bytes,
    read_u16, read_u32, span_in_ranges,
};
use super::kuna_armwalkmode::ModeField;
use super::kuna_rawdiscover::in_ranges;
use super::model::{FlowKind, RawOp};

/// Chunk size for scanning initialized regions without large allocations.
const SCAN_CHUNK: usize = 64 * 1024;

/// Maximum instructions walked when validating a prologue-backed candidate.
const MAX_PROLOGUE_INSNS: usize = 1024;

/// Maximum instructions walked when validating a frameless leaf callback.
const MAX_LEAF_INSNS: usize = 32;

/// Distance in bytes within which a sibling code pointer corroborates a table.
const TABLE_CORROBORATION_RADIUS: u64 = 64;

/// Shared inputs for raw ARM/Thumb indirect discovery.
pub(super) struct IndirectContext<'a> {
    pub arch: &'a Architecture,
    pub translate: &'a dyn Translate,
    pub code_space: &'a Rc<AddrSpace>,
    pub exec_ranges: &'a [(u64, u64)],
    pub scan_ranges: &'a [(u64, u64)],
    pub field: Option<&'a ModeField>,
    pub hint: u32,
}

/// Which indirect discovery pass to run.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum IndirectPass {
    PointerPrologue,
    LrPrologue,
    PointerLeaf,
}

/// 4-byte-aligned code pointers collected from initialized byte-backed memory.
pub(super) struct CodePointers {
    /// `(site, target)` sorted ascending by `site` for table-corroboration checks.
    sites: Vec<(u64, u64)>,
    /// `target -> site` VMAs for targets not covered when collected.
    by_target: BTreeMap<u64, Vec<u64>>,
}

/// Scan `ctx.scan_ranges` (or `ctx.exec_ranges` when empty) at 4-byte alignment
/// for code pointers into `ctx.exec_ranges` matching `ctx.hint` mode. Sites
/// overlapping already-decoded instructions in `covered` are skipped.
pub(super) fn collect_code_pointers(
    ctx: &IndirectContext<'_>,
    covered: &BTreeMap<u64, u32>,
) -> CodePointers {
    let data_be = ctx.translate.is_big_endian();
    let loader = ctx.arch.translate().loader_rc();
    let align = mode_alignment(ctx.hint);
    let ranges = if ctx.scan_ranges.is_empty() { ctx.exec_ranges } else { ctx.scan_ranges };

    let mut sites: Vec<(u64, u64)> = Vec::new();
    let mut by_target: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut buf = Vec::new();

    for &(lo, hi) in ranges {
        let Some(mut vma) = lo.checked_add((4 - (lo & 3)) & 3) else { continue };
        while vma.checked_add(4).is_some_and(|end| end <= hi) {
            let chunk_bytes = ((hi - vma) as usize).min(SCAN_CHUNK) & !3;
            if chunk_bytes < 4 {
                break;
            }
            buf.resize(chunk_bytes, 0);
            if !read_bytes(&loader, ctx.code_space, vma, &mut buf) {
                vma = vma.saturating_add(chunk_bytes as u64);
                continue;
            }
            let (chunks, _) = buf.as_chunks::<4>();
            for (i, word_bytes) in chunks.iter().enumerate() {
                let site = vma + (i as u64) * 4;
                if is_covered(covered, site, 4) {
                    continue;
                }
                let word = u64::from(read_u32(word_bytes, data_be));
                let target = if ctx.hint == 1 {
                    if (word & 1) == 0 {
                        continue;
                    }
                    word & !1
                } else {
                    if word == 0 || (word & 3) != 0 {
                        continue;
                    }
                    word
                };
                if !in_ranges(ctx.exec_ranges, target) {
                    continue;
                }
                sites.push((site, target));
                if !is_covered(covered, target, align) {
                    by_target.entry(target).or_default().push(site);
                }
            }
            vma = vma.saturating_add(chunk_bytes as u64);
        }
    }

    sites.sort_unstable();
    CodePointers { sites, by_target }
}

/// Run one indirect/prologue discovery pass, returning accepted function entries
/// in ascending address order.
pub(super) fn discover_pass(
    ctx: &IndirectContext<'_>,
    pass: IndirectPass,
    pointers: &CodePointers,
    covered: &BTreeMap<u64, u32>,
    known_entries: &BTreeSet<u64>,
) -> Vec<u64> {
    let language = kuna_decomp::kuna_langfamily::language_id(&ctx.arch.archid);
    let insn_be = ctx
        .arch
        .language_family(language)
        .map_or_else(|| ctx.translate.is_big_endian(), |family| family.instruction_big_endian);
    let loader = ctx.arch.translate().loader_rc();
    let mut ops = Vec::new();

    match pass {
        IndirectPass::PointerPrologue => {
            pointer_prologue_seeds(ctx, pointers, covered, known_entries, &loader, insn_be, &mut ops)
        }
        IndirectPass::LrPrologue => {
            lr_prologue_seeds(ctx, covered, known_entries, &loader, insn_be, &mut ops)
        }
        IndirectPass::PointerLeaf => {
            pointer_leaf_seeds(ctx, pointers, covered, known_entries, &loader, insn_be, &mut ops)
        }
    }
}

/// Pass 1: code-pointer targets opening with a stack-frame prologue.
fn pointer_prologue_seeds(
    ctx: &IndirectContext<'_>,
    pointers: &CodePointers,
    covered: &BTreeMap<u64, u32>,
    known_entries: &BTreeSet<u64>,
    loader: &RefCell<Box<dyn LoadImage>>,
    insn_be: bool,
    ops: &mut Vec<RawOp>,
) -> Vec<u64> {
    let align = mode_alignment(ctx.hint);
    let mut accepted = Vec::new();
    let mut claimed: BTreeMap<u64, u32> = BTreeMap::new();
    let mut head = [0u8; 8];

    for (&target, sites) in &pointers.by_target {
        if is_covered(covered, target, align) || is_covered(&claimed, target, align) {
            continue;
        }
        if !sites
            .iter()
            .any(|&site| !is_covered(covered, site, 4) && !is_covered(&claimed, site, 4))
        {
            continue;
        }
        let read_len = avail_bytes(ctx.exec_ranges, target, 8);
        if read_len < align as usize || !read_bytes(loader, ctx.code_space, target, &mut head[..read_len]) {
            continue;
        }
        let has_prologue = if ctx.hint == 1 {
            is_thumb_function_prologue(&head[..read_len], insn_be)
        } else {
            is_arm_function_prologue(&head[..read_len], insn_be)
        };
        if !has_prologue {
            continue;
        }
        if let Some(body) = validate_arm_subroutine(
            ctx,
            covered,
            &claimed,
            known_entries,
            loader,
            insn_be,
            target,
            ValidationPolicy::PointerPrologue,
            ops,
        ) {
            accepted.push(target);
            claimed.extend(body);
        }
    }
    accepted
}

/// Pass 2: uncovered LR-saving prologues verified by matching epilogues.
fn lr_prologue_seeds(
    ctx: &IndirectContext<'_>,
    covered: &BTreeMap<u64, u32>,
    known_entries: &BTreeSet<u64>,
    loader: &RefCell<Box<dyn LoadImage>>,
    insn_be: bool,
    ops: &mut Vec<RawOp>,
) -> Vec<u64> {
    let align = mode_alignment(ctx.hint);
    let step = align as usize;
    let mut accepted = Vec::new();
    let mut claimed: BTreeMap<u64, u32> = BTreeMap::new();
    let mut buf = Vec::new();

    for &(lo, hi) in ctx.exec_ranges {
        let Some(mut vma) = lo.checked_add((align - (lo % align)) % align) else { continue };
        while vma < hi {
            let chunk_core = ((hi - vma) as usize).min(SCAN_CHUNK);
            if chunk_core < step {
                break;
            }
            // Read up to 4 extra lookahead bytes so 8-byte A32 APCS or 4-byte
            // Thumb-2 prologues straddling a chunk boundary match cleanly.
            let lookahead = ((hi - vma) as usize).min(chunk_core + 4);
            buf.resize(lookahead, 0);
            if !read_bytes(loader, ctx.code_space, vma, &mut buf) {
                vma = vma.saturating_add(chunk_core as u64);
                continue;
            }
            let mut off = 0usize;
            while off + step <= chunk_core {
                let candidate = vma + off as u64;
                if !is_covered(covered, candidate, align) && !is_covered(&claimed, candidate, align) {
                    if let Some(prologue) = match_lr_prologue(ctx.hint, &buf[off..], insn_be) {
                        if let Some(body) = validate_arm_subroutine(
                            ctx,
                            covered,
                            &claimed,
                            known_entries,
                            loader,
                            insn_be,
                            candidate,
                            ValidationPolicy::LrPrologue(prologue),
                            ops,
                        ) {
                            accepted.push(candidate);
                            claimed.extend(body);
                        }
                    }
                }
                off += step;
            }
            vma = vma.saturating_add(chunk_core as u64);
        }
    }
    accepted
}

/// Pass 3: remaining code-pointer targets that validate as frameless leaves.
fn pointer_leaf_seeds(
    ctx: &IndirectContext<'_>,
    pointers: &CodePointers,
    covered: &BTreeMap<u64, u32>,
    known_entries: &BTreeSet<u64>,
    loader: &RefCell<Box<dyn LoadImage>>,
    insn_be: bool,
    ops: &mut Vec<RawOp>,
) -> Vec<u64> {
    let align = mode_alignment(ctx.hint);
    let mut accepted = Vec::new();
    let mut local_known = BTreeSet::new();
    let mut claimed: BTreeMap<u64, u32> = BTreeMap::new();

    for (&target, sites) in &pointers.by_target {
        if is_covered(covered, target, align) || is_covered(&claimed, target, align) {
            continue;
        }
        let Some(&(exec_lo, exec_hi)) = ctx
            .exec_ranges
            .iter()
            .find(|&&(lo, hi)| target >= lo && target < hi)
        else {
            continue;
        };

        // Keep only referencing sites that do not overlap decoded instructions
        // and do not point into an enclosing function's interior (switch table).
        let target_owner = known_entries
            .range(exec_lo..=target)
            .next_back()
            .copied();
        let owner_covered_end = target_owner.and_then(|owner| {
            let next_entry = known_entries
                .range(owner + 1..exec_hi)
                .next()
                .copied()
                .unwrap_or(exec_hi);
            covered
                .range(owner..next_entry)
                .next_back()
                .map(|(&addr, &len)| addr.saturating_add(u64::from(len)))
        });

        let mut valid_sites = Vec::new();
        let mut inside_owner_switch = false;
        for &site in sites {
            if is_covered(covered, site, 4) || is_covered(&claimed, site, 4) {
                continue;
            }
            if let (Some(owner), Some(end)) = (target_owner, owner_covered_end) {
                if target < end
                    && site >= exec_lo
                    && site < exec_hi
                    && known_entries.range(exec_lo..=site).next_back().copied() == Some(owner)
                {
                    inside_owner_switch = true;
                    break;
                }
            }
            valid_sites.push(site);
        }
        if inside_owner_switch || valid_sites.is_empty() {
            continue;
        }

        let corroborated = valid_sites.iter().any(|&site| {
            has_table_corroboration(
                pointers,
                site,
                target,
                known_entries,
                &local_known,
                covered,
                &claimed,
            )
        });
        if ctx.hint == 1 {
            if exec_lo == 0 && target < 0x20 && !corroborated {
                continue;
            }
        } else if !corroborated && exec_lo == 0 && target < 0x40 {
            continue;
        }

        let Some(body) = validate_arm_subroutine(
            ctx,
            covered,
            &claimed,
            known_entries,
            loader,
            insn_be,
            target,
            ValidationPolicy::PointerLeaf,
            ops,
        ) else {
            continue;
        };

        if ctx.hint == 0 && !corroborated {
            // An uncorroborated single A32 word on a base-0 image may be a small
            // integer; require at least 2 instructions and a clean boundary before it.
            if body.len() < 2
                || !preceded_by_boundary(ctx, covered, &claimed, loader, insn_be, target, exec_lo)
            {
                continue;
            }
        }

        accepted.push(target);
        local_known.insert(target);
        claimed.extend(body);
    }
    accepted
}

fn has_table_corroboration(
    pointers: &CodePointers,
    site: u64,
    target: u64,
    known_entries: &BTreeSet<u64>,
    local_known: &BTreeSet<u64>,
    covered: &BTreeMap<u64, u32>,
    claimed: &BTreeMap<u64, u32>,
) -> bool {
    let lo = site.saturating_sub(TABLE_CORROBORATION_RADIUS);
    let hi = site.saturating_add(TABLE_CORROBORATION_RADIUS);
    let start = pointers.sites.partition_point(|&(s, _)| s < lo);
    pointers.sites[start..]
        .iter()
        .take_while(|&&(s, _)| s <= hi)
        .any(|&(s, t)| {
            s != site
                && t != target
                && (known_entries.contains(&t) || local_known.contains(&t))
                && !is_covered(covered, s, 4)
                && !is_covered(claimed, s, 4)
        })
}

/// Whether the word immediately before `target` looks like padding, the end of
/// covered code, a range start, or a return/branch rather than straight-line
/// code inside an undiscovered leaf.
fn preceded_by_boundary(
    ctx: &IndirectContext<'_>,
    covered: &BTreeMap<u64, u32>,
    claimed: &BTreeMap<u64, u32>,
    loader: &RefCell<Box<dyn LoadImage>>,
    insn_be: bool,
    target: u64,
    exec_lo: u64,
) -> bool {
    let align = mode_alignment(ctx.hint);
    if target <= exec_lo {
        return true;
    }
    let Some(prev) = target.checked_sub(align) else {
        return true;
    };
    if is_covered(covered, prev, align) || is_covered(claimed, prev, align) {
        return true;
    }
    let mut raw = [0u8; 4];
    let len = align as usize;
    if !read_bytes(loader, ctx.code_space, prev, &mut raw[..len]) {
        return true;
    }
    if raw[..len].iter().all(|&b| b == 0x00) || raw[..len].iter().all(|&b| b == 0xff) {
        return true;
    }
    if ctx.hint == 0 {
        let word = read_u32(&raw[..4], insn_be);
        // NOP (`mov r0, r0` / `nop`), `bx lr`, `mov pc, lr`, `ldm sp!, {..,pc}`,
        // `ldr pc, ...`, or unconditional `b`.
        word == 0xe1a0_0000
            || word == 0xe320_f000
            || (word & 0x0fff_ffff) == 0x012f_ff1e
            || (word & 0x0fff_ffff) == 0x01a0_f00e
            || (word & 0x0e10_8000) == 0x0810_8000
            || (word & 0x0c50_f000) == 0x0410_f000
            || (word >> 24) == 0xea
    } else {
        let half = read_u16(&raw[..2], insn_be);
        half == 0xbf00 || half == 0x46c0 || half == 0x4770 || (half & 0xff00) == 0xbd00
    }
}

#[derive(Clone, Copy)]
enum ValidationPolicy {
    PointerPrologue,
    LrPrologue(LrPrologue),
    PointerLeaf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LrPrologue {
    /// 16-bit Thumb `push {mask, lr}` (`0xb500 | mask`).
    Thumb16(u16),
    /// 32-bit Thumb-2 `push.w {mask13, lr}` or `str.w lr, [sp, #-4]!`.
    Thumb32(u16),
    /// A32 `stmdb sp!, {mask13, lr}` or `str lr, [sp, #-4]!`.
    Arm32(u16),
    /// Classic A32 APCS `mov ip, sp; stmdb sp!, {mask11, fp, ip, lr, pc}`.
    ArmApcs(u16),
}

impl LrPrologue {
    fn is_wide(self) -> bool {
        !matches!(self, Self::Thumb16(_))
    }
}

#[derive(Default)]
struct EpilogueTracker {
    matched: bool,
    thumb1_saved_pop: bool,
    thumb1_return_pop: bool,
}

impl EpilogueTracker {
    fn observe(&mut self, prologue: LrPrologue, bytes: &[u8], insn_be: bool) {
        if self.matched {
            return;
        }
        match prologue {
            LrPrologue::Thumb16(mask) => {
                if bytes.len() == 2 {
                    let half = read_u16(bytes, insn_be);
                    if (half & 0xff00) == 0xbd00 && thumb16_masks_match(mask, half & 0x00ff) {
                        self.matched = true;
                        return;
                    }
                    // ARMv4T Thumb-1 interworking return: `pop {mask, rN}; bx rN`
                    // or `pop {mask}; pop {rN}; bx rN`.
                    if (half & 0xff00) == 0xbc00 {
                        let popped = half & 0x00ff;
                        let extra_low = (popped & !mask) & 0x000f;
                        if (popped & 0x00f0) == (mask & 0x00f0)
                            && (popped & 0x000f) != 0
                            && extra_low.count_ones() <= 1
                        {
                            self.thumb1_return_pop = true;
                        }
                        if mask != 0 && popped == mask {
                            self.thumb1_saved_pop = true;
                        } else if self.thumb1_saved_pop
                            && popped.count_ones() == 1
                            && (popped & 0x000f) != 0
                        {
                            self.thumb1_return_pop = true;
                        }
                    } else if self.thumb1_return_pop && (half & 0xff87) == 0x4700 {
                        self.matched = true;
                    }
                } else if bytes.len() == 4 {
                    let h0 = read_u16(&bytes[..2], insn_be);
                    let h1 = read_u16(&bytes[2..4], insn_be);
                    if is_thumb32_matching_pop(mask, h0, h1) {
                        self.matched = true;
                    }
                }
            }
            LrPrologue::Thumb32(mask) => {
                if bytes.len() == 4 {
                    let h0 = read_u16(&bytes[..2], insn_be);
                    let h1 = read_u16(&bytes[2..4], insn_be);
                    if is_thumb32_matching_pop(mask, h0, h1) {
                        self.matched = true;
                    }
                }
            }
            LrPrologue::Arm32(mask) => {
                if bytes.len() == 4 {
                    let word = read_u32(bytes, insn_be);
                    if (word >> 28) != 0xf {
                        // `ldm{cond}ia sp!, {pop_mask, pc|lr}`
                        if (word & 0x0fff_2000) == 0x08bd_0000
                            && (word & 0xc000).count_ones() == 1
                        {
                            let pop_mask = (word & 0x1fff) as u16;
                            if arm_masks_match(mask, pop_mask) {
                                self.matched = true;
                            }
                        } else if mask == 0 && (word & 0x0fff_efff) == 0x049d_e004 {
                            // `ldr{cond} pc|lr, [sp], #4`
                            self.matched = true;
                        }
                    }
                }
            }
            LrPrologue::ArmApcs(mask) => {
                if bytes.len() == 4 {
                    let word = read_u32(bytes, insn_be);
                    // `ldm{cond}db fp, {..., fp, sp, pc}`
                    if (word >> 28) != 0xf
                        && (word & 0x0fff_e800) == 0x091b_a800
                        && ((word & 0x07f0) as u16) == (mask & 0x07f0)
                    {
                        self.matched = true;
                    }
                }
            }
        }
    }
}

/// Speculatively decode `entry` in `ctx.hint` mode and validate it as a clean
/// ARM/Thumb subroutine under `policy`. Returns the decoded `(addr, len)` spans
/// on success.
#[allow(clippy::too_many_arguments)]
fn validate_arm_subroutine(
    ctx: &IndirectContext<'_>,
    covered: &BTreeMap<u64, u32>,
    claimed: &BTreeMap<u64, u32>,
    known_entries: &BTreeSet<u64>,
    loader: &RefCell<Box<dyn LoadImage>>,
    insn_be: bool,
    entry: u64,
    policy: ValidationPolicy,
    ops: &mut Vec<RawOp>,
) -> Option<Vec<(u64, u32)>> {
    let align = mode_alignment(ctx.hint);
    if !entry.is_multiple_of(align)
        || !in_ranges(ctx.exec_ranges, entry)
        || is_covered(covered, entry, align)
        || is_covered(claimed, entry, align)
    {
        return None;
    }

    let scope = ctx.translate.context_scope();
    if let Some(scope) = scope.as_ref() {
        if ctx.field.is_some() {
            let _ = scope.protect_variable(b"TMode");
        }
    }
    let mut mode_override = ctx.field.map(|f| f.read_override(ctx.translate));
    if let Some(reads) = mode_override.as_mut() {
        reads.set(Some(ctx.hint));
    }

    let max_insns = match policy {
        ValidationPolicy::PointerLeaf => MAX_LEAF_INSNS,
        ValidationPolicy::PointerPrologue | ValidationPolicy::LrPrologue(_) => MAX_PROLOGUE_INSNS,
    };

    let mut body: BTreeMap<u64, u32> = BTreeMap::new();
    let mut worklist: Vec<(u64, bool)> = vec![(entry, false)];
    let mut did_terminate = false;
    let mut tail_calls_known = false;
    let mut leaf_returned = false;
    let mut leaf_tail_called = false;
    let mut hit_limit = false;
    let mut epilogue = EpilogueTracker::default();
    let mut first_raw: Option<([u8; 4], u32)> = None;
    let mut all_identical = true;

    while let Some((vma, seen_flag_setter)) = worklist.pop() {
        if body.contains_key(&vma) {
            continue;
        }
        if body.len() >= max_insns {
            if matches!(policy, ValidationPolicy::PointerLeaf) {
                return None;
            }
            hit_limit = true;
            break;
        }
        if !vma.is_multiple_of(align) || !in_ranges(ctx.exec_ranges, vma) {
            return None;
        }
        let Ok(len @ 1..=4) = decode_ops(ctx.translate, vma, ctx.code_space, ops) else {
            return None;
        };
        if !span_in_ranges(ctx.exec_ranges, vma, u64::from(len)) {
            return None;
        }
        if is_covered(covered, vma, u64::from(len)) || is_covered(claimed, vma, u64::from(len)) {
            return None;
        }
        let mut raw = [0u8; 4];
        if !read_bytes(loader, ctx.code_space, vma, &mut raw[..len as usize]) {
            return None;
        }
        let bytes = &raw[..len as usize];
        if !is_plausible_insn(ctx.hint, bytes, insn_be) {
            return None;
        }

        let mut next_flag_setter = seen_flag_setter;
        if ctx.hint == 0 && len == 4 {
            let word = read_u32(bytes, insn_be);
            if (word >> 28) < 0xe {
                if !seen_flag_setter {
                    return None;
                }
            } else if a32_sets_flags(word) {
                next_flag_setter = true;
            } else if a32_clobbers_or_ends_flags(word) {
                next_flag_setter = false;
            }
        }

        match first_raw {
            None => first_raw = Some((raw, len)),
            Some((prev, prev_len)) => {
                if prev_len != len || prev[..len as usize] != raw[..len as usize] {
                    all_identical = false;
                }
            }
        }

        body.insert(vma, len);

        match policy {
            ValidationPolicy::LrPrologue(prologue) if vma != entry => {
                epilogue.observe(prologue, bytes, insn_be);
            }
            ValidationPolicy::PointerLeaf => {
                if is_stack_pop_pc(ctx.hint, bytes, insn_be) {
                    return None;
                }
                if is_direct_lr_return(ctx.hint, bytes, insn_be) {
                    leaf_returned = true;
                }
            }
            _ => {}
        }

        let flow = classify(ops, vma, len);
        if flow.flow.is_terminal || matches!(flow.flow.kind, FlowKind::ComputedJump) {
            did_terminate = true;
        }

        if !flow.calls().is_empty() {
            let commits = ctx.translate.last_context_commits();
            for &ct in flow.calls() {
                let ct_mode = ctx.field.map_or(0, |f| f.successor(ct, ctx.hint, &commits));
                let ct_align = mode_alignment(ct_mode);
                if !ct.is_multiple_of(ct_align) || !in_ranges(ctx.exec_ranges, ct) {
                    return None;
                }
            }
        }

        // Push branches before fall-through so DFS visits straight-line runs
        // (including Thumb-2 IT blocks) in decode order.
        for &bt in flow.branches() {
            if !bt.is_multiple_of(align) || !in_ranges(ctx.exec_ranges, bt) {
                return None;
            }
            if body.contains_key(&bt) {
                continue;
            }
            if is_covered(covered, bt, align) || is_covered(claimed, bt, align) {
                if !covered.contains_key(&bt) && !claimed.contains_key(&bt) {
                    return None;
                }
                if matches!(policy, ValidationPolicy::PointerLeaf) {
                    if !known_entries.contains(&bt) {
                        return None;
                    }
                    leaf_tail_called = true;
                } else if known_entries.contains(&bt) {
                    tail_calls_known = true;
                }
                continue;
            }
            worklist.push((bt, next_flag_setter));
        }

        if let Some(next) = flow.fall_through {
            if !body.contains_key(&next) {
                if is_covered(covered, next, align) || is_covered(claimed, next, align) {
                    // A direct call immediately before another function's entry
                    // is a noreturn call boundary; any other fall-through into
                    // covered code is a literal pool or mid-body phantom.
                    if flow.flow.is_call && known_entries.contains(&next) {
                        tail_calls_known = true;
                        continue;
                    }
                    return None;
                }
                worklist.push((next, next_flag_setter));
            }
        }
    }

    if body.len() >= 4 && all_identical {
        return None;
    }

    let ok = match policy {
        ValidationPolicy::PointerPrologue => body.len() >= 2 && (did_terminate || tail_calls_known),
        ValidationPolicy::LrPrologue(prologue) => {
            body.len() >= 3
                && (epilogue.matched || (prologue.is_wide() && tail_calls_known))
        }
        ValidationPolicy::PointerLeaf => {
            !hit_limit && !body.is_empty() && (leaf_returned || leaf_tail_called)
        }
    };
    ok.then(|| body.into_iter().collect())
}

/// Whether `[addr, addr + len)` overlaps any instruction span in `covered`.
pub(super) fn is_covered(covered: &BTreeMap<u64, u32>, addr: u64, len: u64) -> bool {
    let Some(end) = addr.checked_add(len) else { return true };
    if let Some((&lo, &prev_len)) = covered.range(..=addr).next_back() {
        if lo.saturating_add(u64::from(prev_len)) > addr {
            return true;
        }
    }
    if let Some((&hi, _)) = covered.range(addr..end).next() {
        if hi < end {
            return true;
        }
    }
    false
}

/// Available contiguous bytes starting at `addr` inside `ranges`, capped at `max`.
pub(super) fn avail_bytes(ranges: &[(u64, u64)], addr: u64, max: usize) -> usize {
    ranges
        .iter()
        .find_map(|&(lo, hi)| (addr >= lo && addr < hi).then(|| ((hi - addr) as usize).min(max)))
        .unwrap_or(0)
}

/// Whether `bytes` begin with a canonical Thumb stack-frame prologue
/// (`push`, `push.w`/`stmdb sp!`, `str.w rN,[sp,#-4]!`, `vpush`, `sub sp`, `sub.w sp`).
pub(super) fn is_thumb_function_prologue(bytes: &[u8], insn_be: bool) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let h0 = read_u16(&bytes[..2], insn_be);
    // 16-bit PUSH {..,lr} (0xb5xx) or PUSH {regs} with non-empty reglist (0xb401..0xb4ff).
    if (h0 & 0xff00) == 0xb500 || ((h0 & 0xff00) == 0xb400 && (h0 & 0x00ff) != 0) {
        return true;
    }
    // 16-bit SUB SP, SP, #imm7 (non-zero imm7).
    if (h0 & 0xff80) == 0xb080 && (h0 & 0x007f) != 0 {
        return true;
    }
    if bytes.len() < 4 {
        return false;
    }
    let h1 = read_u16(&bytes[2..4], insn_be);
    // 32-bit PUSH.W / STMDB SP! (no SP/PC, at least one register).
    if h0 == 0xe92d && (h1 & 0xa000) == 0 && (h1 & 0x5fff) != 0 {
        return true;
    }
    // 32-bit STR.W rN, [sp, #-4]! (T4).
    if h0 == 0xf84d && (h1 & 0x0fff) == 0x0d04 && (h1 >> 12) < 15 {
        return true;
    }
    // 32-bit VPUSH {..}.
    if h0 == 0xed2d && (h1 & 0x0e00) == 0x0a00 && (h1 & 0x00ff) != 0 {
        return true;
    }
    // 32-bit SUB.W SP, SP, #imm (T2/T3).
    if ((h0 & 0xfbff) == 0xf1ad || (h0 & 0xfbff) == 0xf2ad) && (h1 & 0x8f00) == 0x0d00 {
        return true;
    }
    false
}

/// Whether `bytes` begin with a canonical unconditional A32 stack-frame prologue
/// (`stmdb sp!`, `str rN,[sp,#-4]!`, `sub sp`, `vpush`, or APCS `mov ip, sp; stmdb`).
pub(super) fn is_arm_function_prologue(bytes: &[u8], insn_be: bool) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let word = read_u32(&bytes[..4], insn_be);
    // Unconditional STMDB SP!, {regs} (no SP/PC, at least one register).
    if (word & 0xffff_0000) == 0xe92d_0000 && (word & 0xa000) == 0 && (word & 0x5fff) != 0 {
        return true;
    }
    // Unconditional STR rN, [sp, #-4]! (e.g. `str lr, [sp, #-4]!`).
    if (word & 0xffff_0fff) == 0xe52d_0004 && ((word >> 12) & 0xf) < 15 {
        return true;
    }
    // Unconditional SUB SP, SP, #imm (non-zero imm).
    if (word & 0xffff_f000) == 0xe24d_d000 && (word & 0x0fff) != 0 {
        return true;
    }
    // Unconditional VPUSH {..}.
    if (word & 0xffbf_0e00) == 0xed2d_0a00 && (word & 0x00ff) != 0 {
        return true;
    }
    // Classic APCS `mov ip, sp; stmdb sp!, {..., fp, ip, lr, pc}`.
    if word == 0xe1a0_c00d && bytes.len() >= 8 {
        let next = read_u32(&bytes[4..8], insn_be);
        if (next & 0xffff_d800) == 0xe92d_d800 {
            return true;
        }
    }
    false
}

/// Match an LR-saving prologue in `mode` (0 = A32, 1 = Thumb) for uncorroborated
/// gap discovery.
fn match_lr_prologue(mode: u32, bytes: &[u8], insn_be: bool) -> Option<LrPrologue> {
    if mode == 1 {
        if bytes.len() < 2 {
            return None;
        }
        let h0 = read_u16(&bytes[..2], insn_be);
        if (h0 & 0xff00) == 0xb500 {
            return Some(LrPrologue::Thumb16(h0 & 0x00ff));
        }
        if bytes.len() >= 4 {
            let h1 = read_u16(&bytes[2..4], insn_be);
            if h0 == 0xe92d && (h1 & 0xe000) == 0x4000 {
                return Some(LrPrologue::Thumb32(h1 & 0x1fff));
            }
            if h0 == 0xf84d && h1 == 0xed04 {
                return Some(LrPrologue::Thumb32(0));
            }
        }
        None
    } else {
        if bytes.len() < 4 {
            return None;
        }
        let word = read_u32(&bytes[..4], insn_be);
        if (word & 0xffff_e000) == 0xe92d_4000 {
            return Some(LrPrologue::Arm32((word & 0x1fff) as u16));
        }
        if word == 0xe52d_e004 {
            return Some(LrPrologue::Arm32(0));
        }
        if word == 0xe1a0_c00d && bytes.len() >= 8 {
            let next = read_u32(&bytes[4..8], insn_be);
            if (next & 0xffff_d800) == 0xe92d_d800 {
                return Some(LrPrologue::ArmApcs((next & 0x07ff) as u16));
            }
        }
        None
    }
}

fn thumb16_masks_match(push_mask: u16, pop_mask: u16) -> bool {
    pop_mask == push_mask
        || ((pop_mask & 0x00f0) == (push_mask & 0x00f0)
            && (pop_mask & 0x000f) == 0
            && (push_mask & 0x000f) != 0)
}

fn arm_masks_match(push_mask: u16, pop_mask: u16) -> bool {
    pop_mask == push_mask
        || ((pop_mask & 0x1ff0) == (push_mask & 0x1ff0)
            && (pop_mask & 0x000f) == 0
            && (push_mask & 0x000f) != 0)
}

fn is_thumb32_matching_pop(push_mask: u16, h0: u16, h1: u16) -> bool {
    if h0 == 0xe8bd && (h1 & 0x2000) == 0 && (h1 & 0xc000) != 0 {
        return arm_masks_match(push_mask, h1 & 0x1fff);
    }
    push_mask == 0 && h0 == 0xf85d && (h1 == 0xfb04 || h1 == 0xeb04)
}

/// Whether `bytes` pop `pc` from the stack (`pop {..,pc}`, `ldm sp!, {..,pc}`,
/// `ldr pc, [sp], ...`), which cannot occur in a frameless leaf function.
fn is_stack_pop_pc(mode: u32, bytes: &[u8], insn_be: bool) -> bool {
    if mode == 1 {
        match bytes.len() {
            2 => (read_u16(bytes, insn_be) & 0xff00) == 0xbd00,
            4 => {
                let h0 = read_u16(&bytes[..2], insn_be);
                let h1 = read_u16(&bytes[2..4], insn_be);
                (h0 == 0xe8bd && (h1 & 0x8000) != 0)
                    || (h0 == 0xf85d && (h1 >> 12) == 0xf)
            }
            _ => false,
        }
    } else if bytes.len() == 4 {
        let word = read_u32(bytes, insn_be);
        (word >> 28) != 0xf
            && ((word & 0x0e1f_8000) == 0x081d_8000 || (word & 0x0c5f_f000) == 0x041d_f000)
    } else {
        false
    }
}

/// Whether `bytes` directly return via `lr` (`bx lr` or `mov pc, lr`).
fn is_direct_lr_return(mode: u32, bytes: &[u8], insn_be: bool) -> bool {
    if mode == 1 {
        if bytes.len() == 2 {
            let half = read_u16(bytes, insn_be);
            half == 0x4770 || half == 0x46f7
        } else {
            false
        }
    } else if bytes.len() == 4 {
        let word = read_u32(bytes, insn_be);
        (word >> 28) != 0xf
            && ((word & 0x0fff_ffff) == 0x012f_ff1e || (word & 0x0fff_ffff) == 0x01a0_f00e)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_thumb_and_arm_prologues() {
        // Betaflight STM32F405 Thumb prologue: `push {r4-r7, lr}` (0xb5f0).
        assert!(is_thumb_function_prologue(&[0xf0, 0xb5, 0x41, 0x4c], false));
        assert_eq!(
            match_lr_prologue(1, &[0xf0, 0xb5, 0x41, 0x4c], false),
            Some(LrPrologue::Thumb16(0x00f0))
        );
        // Thumb `push {r4}` (no LR): pointer prologue yes, uncorroborated LR prologue no.
        assert!(is_thumb_function_prologue(&[0x10, 0xb4], false));
        assert_eq!(match_lr_prologue(1, &[0x10, 0xb4], false), None);
        // Empty `push {}` (0xb400) is invalid.
        assert!(!is_thumb_function_prologue(&[0x00, 0xb4], false));
        // Thumb `sub sp, #16` (0xb084) vs `add sp, #16` (0xb004).
        assert!(is_thumb_function_prologue(&[0x84, 0xb0], false));
        assert!(!is_thumb_function_prologue(&[0x04, 0xb0], false));
        // Thumb-2 `push.w {r4-r8, lr}` (0xe92d 0x41f0).
        assert!(is_thumb_function_prologue(&[0x2d, 0xe9, 0xf0, 0x41], false));
        assert_eq!(
            match_lr_prologue(1, &[0x2d, 0xe9, 0xf0, 0x41], false),
            Some(LrPrologue::Thumb32(0x01f0))
        );

        // Rockbox ipodvideo A32 prologue: `push {r4-r8, lr}` (0xe92d41f0).
        assert!(is_arm_function_prologue(&[0xf0, 0x41, 0x2d, 0xe9], false));
        assert_eq!(
            match_lr_prologue(0, &[0xf0, 0x41, 0x2d, 0xe9], false),
            Some(LrPrologue::Arm32(0x01f0))
        );
        // A32 `str lr, [sp, #-4]!` (0xe52de004).
        assert!(is_arm_function_prologue(&0xe52d_e004u32.to_le_bytes(), false));
        assert_eq!(
            match_lr_prologue(0, &0xe52d_e004u32.to_le_bytes(), false),
            Some(LrPrologue::Arm32(0))
        );
        // A32 `sub sp, sp, #40` (0xe24dd028): pointer prologue yes, LR prologue no.
        assert!(is_arm_function_prologue(&[0x28, 0xd0, 0x4d, 0xe2], false));
        assert_eq!(match_lr_prologue(0, &[0x28, 0xd0, 0x4d, 0xe2], false), None);
    }

    #[test]
    fn matches_lr_epilogues_conservatively() {
        // Thumb-1 `push {r4-r7, lr}` matched by `pop {r4-r7, pc}`, rejected by mismatched `pop {r4, pc}`.
        let mut tracker = EpilogueTracker::default();
        tracker.observe(LrPrologue::Thumb16(0x00f0), &[0x10, 0xbd], false);
        assert!(!tracker.matched);
        tracker.observe(LrPrologue::Thumb16(0x00f0), &[0xf0, 0xbd], false);
        assert!(tracker.matched);

        // ARMv4T Thumb-1 `push {r4-r7, lr}` -> `pop {r4-r7, r3}; bx r3`.
        let mut thumb1 = EpilogueTracker::default();
        thumb1.observe(LrPrologue::Thumb16(0x00f0), &[0xf8, 0xbc], false);
        assert!(!thumb1.matched);
        thumb1.observe(LrPrologue::Thumb16(0x00f0), &[0x18, 0x47], false);
        assert!(thumb1.matched);

        // A32 `push {r4-r8, lr}` matched by `ldmia sp!, {r4-r8, pc}` or `ldmia sp!, {r4-r8, lr}`.
        let mut arm_pc = EpilogueTracker::default();
        arm_pc.observe(LrPrologue::Arm32(0x01f0), &0xe8bd_81f0u32.to_le_bytes(), false);
        assert!(arm_pc.matched);
        let mut arm_lr = EpilogueTracker::default();
        arm_lr.observe(LrPrologue::Arm32(0x01f0), &0xe8bd_41f0u32.to_le_bytes(), false);
        assert!(arm_lr.matched);
        let mut arm_wrong = EpilogueTracker::default();
        arm_wrong.observe(LrPrologue::Arm32(0x01f0), &0xe8bd_8010u32.to_le_bytes(), false);
        assert!(!arm_wrong.matched);
    }

    #[test]
    fn covered_span_checks_interior_and_straddling_ranges() {
        let mut covered = BTreeMap::new();
        covered.insert(0x1000, 4);
        covered.insert(0x1010, 2);
        assert!(is_covered(&covered, 0x1000, 2));
        assert!(is_covered(&covered, 0x1002, 2));
        assert!(is_covered(&covered, 0x0ffe, 4));
        assert!(!is_covered(&covered, 0x1004, 4));
        assert!(is_covered(&covered, 0x100e, 4));
        assert!(!is_covered(&covered, 0x1012, 2));
    }

    #[test]
    fn distinguishes_direct_lr_returns_from_stack_pops() {
        assert!(is_direct_lr_return(1, &[0x70, 0x47], false)); // Thumb `bx lr`
        assert!(!is_direct_lr_return(1, &[0xf0, 0xbd], false));
        assert!(is_stack_pop_pc(1, &[0xf0, 0xbd], false)); // Thumb `pop {r4-r7, pc}`
        assert!(!is_stack_pop_pc(1, &[0x70, 0x47], false));

        assert!(is_direct_lr_return(0, &0xe12f_ff1eu32.to_le_bytes(), false)); // A32 `bx lr`
        assert!(is_direct_lr_return(0, &0xe1a0_f00eu32.to_le_bytes(), false)); // A32 `mov pc, lr`
        assert!(is_stack_pop_pc(0, &0xe8bd_81f0u32.to_le_bytes(), false)); // A32 `pop {r4-r8, pc}`
        assert!(!is_stack_pop_pc(0, &0xe12f_ff1eu32.to_le_bytes(), false));
    }
}
