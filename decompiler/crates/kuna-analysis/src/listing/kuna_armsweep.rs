//! (kuna `armsweep`) The raw-image call sweep over a 32-bit ARM/Thumb image
//! keeps only the calls that come from plausible code and target plausible code.
//!
//! [`super::kuna_rawdiscover`] decodes executable ranges straight through and
//! takes direct call targets as candidate roots. A raw ARM/Thumb firmware
//! image often maps `.text` and embedded rodata/fonts/bitmaps in a single
//! executable region:
//!
//!  1. On a Thumb-capable ARM32 spec, `get_alignment()` is 2, so an A32
//!     resynchronization step of 2 after an undecodable word drifts to
//!     halfword-aligned addresses (`vma % 4 == 2`) and fabricates 2-byte-aligned
//!     A32 `BL` targets in data. The sweep must keep A32 on 4-byte boundaries
//!     and Thumb on 2-byte boundaries, without letting speculative `BLX`
//!     decodes in data flip `TMode` across the rest of the image.
//!  2. Conditional A32 `BL<cond>` encodings (`cond != AL`) cover 14/256 of all
//!     32-bit words (and every ASCII character matching `0x_b` at byte 3 mod 4).
//!     A swept call site must sit in plausible surrounding code: a conditional
//!     A32 `BL<cond>` requires a recent unconditional flag-setting instruction
//!     and a valid fall-through instruction; an unconditional `BL`/`BLX` or
//!     Thumb `BL`/`BLX` requires at least one valid adjacent instruction (or
//!     the range start).
//!  3. A swept target must open as plausible code in its target mode: aligned,
//!     in-range, no undecodable instruction, no zero/all-ones fill, no
//!     `udf`/`bkpt`, no orphaned 16-bit Thumb `BL`/`BLX` half, no A32
//!     conditional instruction before any flag-setting instruction, and static
//!     targets of the opening transfer must stay in `exec_ranges` and aligned.
//!
//! The rules act on the linear sweep only. Explicit seeds and the recursive
//! descent from them are never filtered.

use std::cell::RefCell;
use std::rc::Rc;

use kuna_base::address::Address;
use kuna_base::space::AddrSpace;
use kuna_decomp::architecture::Architecture;
use kuna_decomp::kuna_fasthash::FxHashMap;
use kuna_num::{opcodes::OpCode, pcoderaw::VarnodeData};
use kuna_sleigh::loadimage::LoadImage;
use kuna_sleigh::translate::{PcodeEmit, Translate};

use super::classify::classify;
use super::decode::decode_ops;
use super::kuna_armwalkmode::ModeField;
use super::kuna_rawdiscover::{in_ranges, next_aligned};

/// The instructions [`arm_opens_as_code`] decodes before accepting a target
/// whose opening run has not reached a control transfer.
const OPENING_INSNS: usize = 32;

/// How many clean A32 instructions back a conditional `BL<cond>` may look for
/// an unconditional flag-setting instruction.
const FLAG_SETTER_WINDOW: u8 = 8;

/// What [`sweep_arm_call_targets`] accepts from a raw 32-bit ARM/Thumb image.
pub(super) struct ArmSweepResult {
    /// Accepted `(target, target_mode)` pairs, sorted and deduplicated.
    pub targets: Vec<(u64, u32)>,
    /// Targets where an accepted call committed an opposite `TMode`.
    pub switched: Vec<(u64, u32)>,
    /// Whether any accepted call committed context.
    pub changed_context: bool,
}

/// Sweep `exec_ranges` starting in `hint` mode (0 = A32, 1 = Thumb), keeping
/// only mode-aligned direct calls from plausible call sites whose targets open
/// as plausible code in their target mode. Only validated mode-switching calls
/// (`BLX`) advance the sweep's private `TMode`.
pub(super) fn sweep_arm_call_targets(
    arch: &Architecture,
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    exec_ranges: &[(u64, u64)],
    seeds: &[u64],
    field: Option<&ModeField>,
    hint: u32,
) -> ArmSweepResult {
    let language = kuna_decomp::kuna_langfamily::language_id(&arch.archid);
    let big_endian = arch
        .language_family(language)
        .map_or_else(|| translate.is_big_endian(), |family| family.instruction_big_endian);
    let loader = arch.translate().loader_rc();

    let mut sorted_seeds = seeds.to_vec();
    sorted_seeds.sort_unstable();

    let mut targets: Vec<(u64, u32)> = Vec::new();
    let mut switched: Vec<(u64, u32)> = Vec::new();
    let mut changed_context = false;
    let mut target_cache: FxHashMap<(u64, u32), bool> = FxHashMap::default();
    let mut probe_ops = Vec::new();

    {
        let scope = translate.context_scope();
        if let Some(scope) = scope.as_ref() {
            if field.is_some() {
                let _ = scope.protect_variable(b"TMode");
            }
        }
        let mut mode_override = field.map(|f| f.read_override(translate));
        let mut call_targets = Vec::new();

        for &(lo, hi) in exec_ranges {
            let mut vma = lo;
            let mut prev_ok = false;
            let mut prev_mode = hint;
            let mut flag_setter_age: Option<u8> = None;

            while vma < hi {
                let mode = field.map_or(0, |f| f.get(arch, code_space, vma));
                let align = mode_alignment(mode);
                if mode != prev_mode {
                    prev_ok = false;
                    flag_setter_age = None;
                    prev_mode = mode;
                }
                if !vma.is_multiple_of(align) {
                    prev_ok = false;
                    flag_setter_age = None;
                    vma = next_aligned(vma, align);
                    continue;
                }
                if let Some(reads) = mode_override.as_mut() {
                    reads.set(Some(mode));
                }
                call_targets.clear();
                let decoded = translate
                    .one_instruction(
                        &mut DirectCalls { targets: &mut call_targets, ranges: exec_ranges },
                        &Address::new(Rc::clone(code_space), vma),
                    )
                    .map(|len| len.max(0) as u32);
                let Ok(len @ 1..) = decoded else {
                    prev_ok = false;
                    flag_setter_age = None;
                    vma = next_aligned(vma, align);
                    continue;
                };
                let Some(next_vma) = vma.checked_add(u64::from(len)) else {
                    break;
                };
                if next_vma > hi || len > 4 {
                    prev_ok = false;
                    flag_setter_age = None;
                    vma = next_aligned(vma, align);
                    continue;
                }
                let mut raw = [0u8; 4];
                if !read_bytes(&loader, code_space, vma, &mut raw[..len as usize]) {
                    prev_ok = false;
                    flag_setter_age = None;
                    vma = next_aligned(vma, align);
                    continue;
                }
                let bytes = &raw[..len as usize];
                if !is_plausible_insn(mode, bytes, big_endian) {
                    prev_ok = false;
                    flag_setter_age = None;
                    vma = next_vma;
                    continue;
                }

                if !call_targets.is_empty() {
                    let commits = translate.last_context_commits();
                    let site_ok = if mode == 0 && len == 4 {
                        let word = read_u32(bytes, big_endian);
                        if (word >> 28) < 0xe {
                            flag_setter_age.is_some()
                                && peek_plausible_insn(
                                    translate, code_space, &loader, big_endian, next_vma, hi, 0, false,
                                )
                        } else {
                            vma == lo
                                || prev_ok
                                || peek_plausible_insn(
                                    translate, code_space, &loader, big_endian, next_vma, hi, 0, true,
                                )
                        }
                    } else {
                        vma == lo
                            || prev_ok
                            || peek_plausible_insn(
                                translate, code_space, &loader, big_endian, next_vma, hi, 1, false,
                            )
                    };
                    if site_ok {
                        for &target in &call_targets {
                            let target_mode = field.map_or(0, |f| f.successor(target, mode, &commits));
                            let target_align = mode_alignment(target_mode);
                            if !target.is_multiple_of(target_align) || !in_ranges(exec_ranges, target) {
                                continue;
                            }
                            let is_hint_seed =
                                target_mode == hint && sorted_seeds.binary_search(&target).is_ok();
                            let accepted = is_hint_seed
                                || *target_cache.entry((target, target_mode)).or_insert_with(|| {
                                    arm_opens_as_code(
                                        translate,
                                        code_space,
                                        exec_ranges,
                                        &loader,
                                        big_endian,
                                        field,
                                        target,
                                        target_mode,
                                        &mut probe_ops,
                                    )
                                });
                            if accepted {
                                targets.push((target, target_mode));
                                if let Some(committed) = field.and_then(|f| f.committed(target, &commits)) {
                                    let _ = arch.with_context_db_mut(|db| {
                                        db.set_variable(
                                            b"TMode",
                                            &Address::new(Rc::clone(code_space), target),
                                            committed,
                                        )
                                    });
                                    if committed != hint {
                                        switched.push((target, committed));
                                        changed_context = true;
                                    }
                                }
                            }
                        }
                    }
                }

                if mode == 0 && len == 4 {
                    let word = read_u32(bytes, big_endian);
                    if (word >> 28) >= 0xe {
                        prev_ok = true;
                        if a32_sets_flags(word) {
                            flag_setter_age = Some(0);
                        } else if a32_clobbers_or_ends_flags(word) {
                            flag_setter_age = None;
                        } else {
                            flag_setter_age = age_step(flag_setter_age);
                        }
                    } else {
                        prev_ok = flag_setter_age.is_some();
                        flag_setter_age = age_step(flag_setter_age);
                    }
                } else {
                    prev_ok = true;
                }
                vma = next_vma;
            }
        }
    }

    targets.sort_unstable();
    targets.dedup();
    switched.sort_unstable();
    switched.dedup();

    ArmSweepResult { targets, switched, changed_context }
}

/// Whether the straight-line run from `target` in `target_mode` (0 = A32,
/// 1 = Thumb) up to its first control transfer decodes as plausible code.
#[allow(clippy::too_many_arguments)]
fn arm_opens_as_code(
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    exec_ranges: &[(u64, u64)],
    loader: &RefCell<Box<dyn LoadImage>>,
    big_endian: bool,
    field: Option<&ModeField>,
    target: u64,
    target_mode: u32,
    ops: &mut Vec<super::model::RawOp>,
) -> bool {
    let align = mode_alignment(target_mode);
    if !target.is_multiple_of(align) || !in_ranges(exec_ranges, target) {
        return false;
    }

    let scope = translate.context_scope();
    if let Some(scope) = scope.as_ref() {
        if field.is_some() {
            let _ = scope.protect_variable(b"TMode");
        }
    }
    let mut mode_override = field.map(|f| f.read_override(translate));
    if let Some(reads) = mode_override.as_mut() {
        reads.set(Some(target_mode));
    }

    let mut vma = target;
    let mut seen_flag_setter = false;
    let mut first_raw: Option<([u8; 4], u32)> = None;
    let mut all_identical = true;

    for _ in 0..OPENING_INSNS {
        if !vma.is_multiple_of(align) || !in_ranges(exec_ranges, vma) {
            return false;
        }
        let Ok(len @ 1..) = decode_ops(translate, vma, code_space, ops) else {
            return false;
        };
        if len > 4 || !span_in_ranges(exec_ranges, vma, u64::from(len)) {
            return false;
        }
        let mut raw = [0u8; 4];
        if !read_bytes(loader, code_space, vma, &mut raw[..len as usize]) {
            return false;
        }
        let bytes = &raw[..len as usize];
        if !is_plausible_insn(target_mode, bytes, big_endian) {
            return false;
        }
        match first_raw {
            None => first_raw = Some((raw, len)),
            Some((prev, prev_len)) => {
                if prev_len != len || prev[..len as usize] != raw[..len as usize] {
                    all_identical = false;
                }
            }
        }

        if target_mode == 0 && len == 4 {
            let word = read_u32(bytes, big_endian);
            if (word >> 28) < 0xe {
                if !seen_flag_setter {
                    return false;
                }
            } else if a32_sets_flags(word) {
                seen_flag_setter = true;
            }
        }

        let flow = classify(ops, vma, len);
        if flow.flow.is_call || flow.flow.is_jump || flow.flow.is_terminal {
            for &bt in flow.branches() {
                if !bt.is_multiple_of(align) || !in_ranges(exec_ranges, bt) {
                    return false;
                }
            }
            if !flow.calls().is_empty() {
                let commits = translate.last_context_commits();
                for &ct in flow.calls() {
                    let ct_mode = field.map_or(0, |f| f.successor(ct, target_mode, &commits));
                    let ct_align = mode_alignment(ct_mode);
                    if !ct.is_multiple_of(ct_align) || !in_ranges(exec_ranges, ct) {
                        return false;
                    }
                }
            }
            return true;
        }

        vma = vma.saturating_add(u64::from(len));
    }
    !all_identical
}

/// Peek one instruction at `vma` inside `[.., hi)` in `mode` without recording
/// calls; when `require_uncond` is set on A32, also require `cond >= 0xe`.
#[allow(clippy::too_many_arguments)]
fn peek_plausible_insn(
    translate: &dyn Translate,
    code_space: &Rc<AddrSpace>,
    loader: &RefCell<Box<dyn LoadImage>>,
    big_endian: bool,
    vma: u64,
    hi: u64,
    mode: u32,
    require_uncond: bool,
) -> bool {
    let align = mode_alignment(mode);
    if vma >= hi || !vma.is_multiple_of(align) {
        return false;
    }
    let Ok(len @ 1..) = translate
        .one_instruction(&mut SinkEmit, &Address::new(Rc::clone(code_space), vma))
        .map(|len| len.max(0) as u32)
    else {
        return false;
    };
    if len > 4 || vma.checked_add(u64::from(len)).is_none_or(|end| end > hi) {
        return false;
    }
    let mut raw = [0u8; 4];
    if !read_bytes(loader, code_space, vma, &mut raw[..len as usize]) {
        return false;
    }
    let bytes = &raw[..len as usize];
    is_plausible_insn(mode, bytes, big_endian)
        && !(require_uncond && mode == 0 && len == 4 && (read_u32(bytes, big_endian) >> 28) < 0xe)
}

/// Whether raw instruction `bytes` in `mode` (0 = A32, 1 = Thumb) are not
/// zero-fill, erased flash (`0xff`), `udf`/`bkpt`, or an orphaned 16-bit Thumb
/// `BL`/`BLX` halfword (`0xe800..=0xffff`).
pub(super) fn is_plausible_insn(mode: u32, bytes: &[u8], big_endian: bool) -> bool {
    if bytes.is_empty()
        || bytes.iter().all(|&b| b == 0x00)
        || bytes.iter().all(|&b| b == 0xff)
    {
        return false;
    }
    if mode == 0 {
        if bytes.len() != 4 {
            return false;
        }
        let word = read_u32(bytes, big_endian);
        // Reject A32 UDF (x7fxxxxfx) and BKPT (x12xxxx7x).
        (word & 0x0ff0_00f0) != 0x07f0_00f0 && (word & 0x0ff0_00f0) != 0x0120_0070
    } else {
        match bytes.len() {
            2 => {
                let half = read_u16(bytes, big_endian);
                // Reject Thumb UDF (0xde..), BKPT (0xbe..), and orphaned 16-bit split
                // BL/BLX halves (op11 in 0x1d..=0x1f, i.e. 0xe800..=0xffff).
                (half & 0xff00) != 0xde00 && (half & 0xff00) != 0xbe00 && half < 0xe800
            }
            4 => {
                let first = read_u16(&bytes[..2], big_endian);
                let second = read_u16(&bytes[2..4], big_endian);
                // Reject Thumb-2 UDF.W (0xf7f. 0xa...).
                !((first & 0xfff0) == 0xf7f0 && (second & 0xf000) == 0xa000)
            }
            _ => false,
        }
    }
}

/// Whether an A32 instruction word can write CPSR condition flags (N/Z/C/V).
pub(super) fn a32_sets_flags(word: u32) -> bool {
    // VFP `vmrs APSR_nzcv, FPSCR` (`fmstat`), or `MSR CPSR_..., ...` (R=0).
    let status_write = (word & 0x0fff_ffff) == 0x0ef1_fa10
        || (word & 0x0fb0_fff0) == 0x0120_f000
        || (word & 0x0fb0_f000) == 0x0320_f000;
    // Data-processing (immediate/register/shifted) and multiply with S=1,
    // excluding extra load/store (`ldrh`/`ldrsb`/`ldrsh`/`ldrd` where
    // bits[27:25]=000, bits[7:4]=1xx1 with bits[6:5]!=00).
    let extra_load_store = (word & 0x0e00_0090) == 0x0000_0090 && (word & 0x0000_0060) != 0;
    let alu_with_s = ((word >> 26) & 0b11) == 0b00 && (word & (1 << 20)) != 0 && !extra_load_store;
    status_write || alu_with_s
}

/// Whether an unconditional A32 instruction ends straight-line flag liveness
/// (branch, return, or call clobbering CPSR).
pub(super) fn a32_clobbers_or_ends_flags(word: u32) -> bool {
    let op = (word >> 24) & 0x0f;
    // B, BL, ARMv5+ BLX, BX/BLX rm, LDM {..., pc}, or LDR pc, ...
    op == 0x0a
        || op == 0x0b
        || (word & 0x0fff_ffd0) == 0x012f_ff10
        || (word & 0x0e10_8000) == 0x0810_8000
        || (word & 0x0c50_f000) == 0x0410_f000
}

fn age_step(age: Option<u8>) -> Option<u8> {
    age.and_then(|n| (n < FLAG_SETTER_WINDOW).then_some(n + 1))
}

pub(super) fn mode_alignment(mode: u32) -> u64 {
    if mode == 0 { 4 } else { 2 }
}

pub(super) fn span_in_ranges(ranges: &[(u64, u64)], vma: u64, len: u64) -> bool {
    let Some(end) = vma.checked_add(len) else { return false };
    ranges.iter().any(|&(lo, hi)| lo <= vma && end <= hi)
}

pub(super) fn read_bytes(
    loader: &RefCell<Box<dyn LoadImage>>,
    code_space: &Rc<AddrSpace>,
    vma: u64,
    out: &mut [u8],
) -> bool {
    let at = Address::new(Rc::clone(code_space), vma);
    loader.try_borrow_mut().is_ok_and(|mut loader| loader.load_fill(out, &at).is_ok())
}

pub(super) fn read_u16(bytes: &[u8], big_endian: bool) -> u16 {
    let pair = [bytes[0], bytes[1]];
    if big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) }
}

pub(super) fn read_u32(bytes: &[u8], big_endian: bool) -> u32 {
    let word = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) }
}

struct DirectCalls<'a> {
    targets: &'a mut Vec<u64>,
    ranges: &'a [(u64, u64)],
}

impl PcodeEmit for DirectCalls<'_> {
    fn dump(&mut self, _addr: &Address, op: OpCode, _out: Option<&VarnodeData>, inputs: &[VarnodeData]) {
        if op != OpCode::CPUI_CALL {
            return;
        }
        if let Some(addr) = inputs.first().map(VarnodeData::get_addr) {
            let target = addr.get_offset();
            if !addr.is_constant() && in_ranges(self.ranges, target) {
                self.targets.push(target);
            }
        }
    }
}

struct SinkEmit;

impl PcodeEmit for SinkEmit {
    fn dump(&mut self, _addr: &Address, _op: OpCode, _out: Option<&VarnodeData>, _inputs: &[VarnodeData]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_fill_erased_udf_bkpt_and_orphaned_thumb_bl_halves() {
        // A32 zero fill, 0xff fill, UDF, BKPT.
        assert!(!is_plausible_insn(0, &[0, 0, 0, 0], false));
        assert!(!is_plausible_insn(0, &[0xff, 0xff, 0xff, 0xff], false));
        assert!(!is_plausible_insn(0, &0xe7f0_00f0u32.to_le_bytes(), false));
        assert!(!is_plausible_insn(0, &0xe120_0070u32.to_le_bytes(), false));
        // Real A32 `push {r4, lr}` and `bx lr`.
        assert!(is_plausible_insn(0, &0xe92d_4010u32.to_le_bytes(), false));
        assert!(is_plausible_insn(0, &0xe12f_ff1eu32.to_le_bytes(), false));

        // Thumb zero fill, 0xff fill, UDF, BKPT, and orphaned 0xfe00 (`00 fe`).
        assert!(!is_plausible_insn(1, &[0x00, 0x00], false));
        assert!(!is_plausible_insn(1, &[0xff, 0xff], false));
        assert!(!is_plausible_insn(1, &[0x00, 0xde], false));
        assert!(!is_plausible_insn(1, &[0x00, 0xbe], false));
        assert!(!is_plausible_insn(1, &[0x00, 0xfe], false));
        assert!(!is_plausible_insn(1, &[0x00, 0xf0], false));
        assert!(!is_plausible_insn(1, &[0x00, 0xe8], false));
        // Real Thumb `b .` (0xe7fe), `push {r4, lr}` (0xb510), `bx lr` (0x4770), 32-bit BL.
        assert!(is_plausible_insn(1, &[0xfe, 0xe7], false));
        assert!(is_plausible_insn(1, &[0x10, 0xb5], false));
        assert!(is_plausible_insn(1, &[0x70, 0x47], false));
        assert!(is_plausible_insn(1, &[0x00, 0xf0, 0x04, 0xf8], false));
        // Thumb-2 UDF.W.
        assert!(!is_plausible_insn(1, &[0xf0, 0xf7, 0x00, 0xa0], false));
    }

    #[test]
    fn recognizes_a32_flag_setters_and_excludes_halfword_loads() {
        assert!(a32_sets_flags(0xe350_0000)); // cmp r0, #0
        assert!(a32_sets_flags(0xe310_0001)); // tst r0, #1
        assert!(a32_sets_flags(0xe250_0001)); // subs r0, r0, #1
        assert!(a32_sets_flags(0xe010_0091)); // muls r0, r1, r0
        assert!(a32_sets_flags(0xeef1_fa10)); // vmrs apsr_nzcv, fpscr
        assert!(!a32_sets_flags(0xe280_0001)); // add r0, r0, #1
        assert!(!a32_sets_flags(0xe1df_00b4)); // ldrh r0, [pc, #4]
        assert!(!a32_sets_flags(0xe1cf_00d8)); // ldrd r0, r1, [pc, #8]
        assert!(!a32_sets_flags(0xe59f_0008)); // ldr r0, [pc, #8]
    }
}
