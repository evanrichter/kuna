//! Resolve provable MIPS32 PIC/GOT calls (`lw $t9, disp($gp); [addiu]; jalr/jr $t9`)
//! and immediate-loaded `jalr`/`jr $t9` calls during recursive Listing discovery.

use std::collections::BTreeSet;

use object::read::Object;

use super::Listing;
use crate::loader::kuna_mipsgot::{is_plain_mips, PrimaryGot};

/// Maximum fixpoint resume rounds for MIPS GOT-call closure.
pub(crate) const MAX_ROUNDS: usize = 32;

/// Maximum straight-line instructions scanned backwards from a `jalr`/`jr $t9`.
const MAX_BACKTRACK: usize = 24;

/// Maximum prologue words inspected for a function's PIC `$gp` setup.
const MAX_PROLOGUE_WORDS: usize = 8;

/// Resolved MIPS32 GOT/immediate indirect-call scanner.
pub(crate) struct MipsGotCalls<'a> {
    execs: Vec<(u64, u64, Vec<u8>)>,
    got: Option<PrimaryGot<'a>>,
    little: bool,
}

impl<'a> MipsGotCalls<'a> {
    /// `None` off plain 32-bit MIPS ELF or when no executable range exists.
    pub(crate) fn new(file: &'a object::File<'a>) -> Option<Self> {
        if file.format() != object::BinaryFormat::Elf
            || file.architecture() != object::Architecture::Mips
            || file.is_64()
            || !is_plain_mips(file)
        {
            return None;
        }
        let execs = crate::entry::executable_sections(file);
        if execs.is_empty() {
            return None;
        }
        let got = PrimaryGot::read_any(file);
        Some(Self {
            execs,
            got,
            little: file.is_little_endian(),
        })
    }

    /// Function entries reached through provable MIPS GOT or immediate calls
    /// that `listing` has not yet recorded as functions, sorted.
    pub(crate) fn entries(&self, listing: &Listing) -> Vec<u64> {
        let global_gp = self.got.as_ref().and_then(PrimaryGot::global_gp);
        let func_entries: Vec<u64> = listing.functions().map(|(&entry, _)| entry).collect();
        let mut out = BTreeSet::new();
        for (&at, insn) in listing.instructions() {
            if !insn.flow.is_indirect || !(insn.flow.is_call || insn.flow.is_jump) {
                continue;
            }
            let Some(word) = self.exec_word(at) else {
                continue;
            };
            if word >> 26 != 0 {
                continue;
            }
            let rs = (word >> 21) & 31;
            let funct = word & 0x3f;
            let target_reg = match funct {
                // jalr $rd, $rs
                0x09 if rs != 0 => rs,
                // MIPS PIC tail call: jr $t9 only (never jr $ra or switch-table jr $v0)
                0x08 if rs == 25 => rs,
                _ => continue,
            };
            let fn_entry = func_entries
                .partition_point(|&entry| entry <= at)
                .checked_sub(1)
                .map(|idx| func_entries[idx]);
            let gp = fn_entry
                .and_then(|entry| self.prologue_gp(entry))
                .or(global_gp);
            if let Some(target) = self.resolve_backwards(listing, at, fn_entry, target_reg, gp) {
                if self.is_valid_target(listing, target) {
                    out.insert(target);
                }
            }
        }
        out.into_iter().collect()
    }

    fn exec_word(&self, vma: u64) -> Option<u32> {
        for (lo, hi, data) in &self.execs {
            if vma >= *lo && vma < *hi {
                let off = usize::try_from(vma - *lo).ok()?;
                let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
                return Some(if self.little {
                    u32::from_le_bytes(bytes)
                } else {
                    u32::from_be_bytes(bytes)
                });
            }
        }
        None
    }

    fn is_valid_target(&self, listing: &Listing, target: u64) -> bool {
        if target == 0
            || target & 3 != 0
            || listing.function_at(target).is_some()
            || !crate::entry::in_executable_section(&self.execs, target)
        {
            return false;
        }
        // Reject the ELF header at the start of a segment (`\x7fELF`).
        if let Some(word) = self.exec_word(target) {
            let magic = if self.little {
                u32::from_le_bytes(*b"\x7fELF")
            } else {
                u32::from_be_bytes(*b"\x7fELF")
            };
            if word == magic {
                return false;
            }
        }
        true
    }

    /// Compute `$gp` from a standard MIPS PIC function prologue (`lui $gp, hi;
    /// addiu $gp, $gp, lo; addu $gp, $gp, $t9` in either order) given `$t9 = entry`.
    fn prologue_gp(&self, entry: u64) -> Option<u64> {
        let mut gp: Option<u32> = None;
        let mut added_t9 = false;
        for i in 0..MAX_PROLOGUE_WORDS {
            let word = self.exec_word(entry.wrapping_add((i as u64) * 4))?;
            let op = word >> 26;
            let rs = (word >> 21) & 31;
            let rt = (word >> 16) & 31;
            let rd = (word >> 11) & 31;
            if op == 0x0f && rt == 28 {
                // lui $gp, hi
                gp = Some((word & 0xffff) << 16);
                added_t9 = false;
            } else if op == 0x09 && rs == 28 && rt == 28 {
                // addiu $gp, $gp, lo
                gp = gp.map(|v| v.wrapping_add(word as u16 as i16 as i32 as u32));
                if added_t9 {
                    return gp.map(u64::from);
                }
            } else if op == 0x00
                && matches!(word & 0x3f, 0x20 | 0x21)
                && rd == 28
                && ((rs == 28 && rt == 25) || (rs == 25 && rt == 28))
            {
                // addu $gp, $gp, $t9
                gp = gp.map(|v| v.wrapping_add(entry as u32));
                added_t9 = true;
                if let Some(next) = self.exec_word(entry.wrapping_add(((i + 1) as u64) * 4)) {
                    if next >> 26 == 0x09 && ((next >> 21) & 31) == 28 && ((next >> 16) & 31) == 28 {
                        continue;
                    }
                }
                return gp.map(u64::from);
            }
        }
        None
    }

    /// Walk straight-line decoded instructions backwards from `call_at` to find
    /// the constant or primary-GOT address loaded into `target_reg`.
    fn resolve_backwards(
        &self,
        listing: &Listing,
        call_at: u64,
        fn_entry: Option<u64>,
        mut reg: u32,
        gp: Option<u64>,
    ) -> Option<u64> {
        let mut cur = call_at;
        let mut addend: u32 = 0;
        let mut seen_addend = false;
        let mut ori_lo: Option<u32> = None;

        for _ in 0..MAX_BACKTRACK {
            if fn_entry == Some(cur) || cur < 4 {
                break;
            }
            let (inspect_at, next_cur) = if let Some(prev) = listing.instruction_at(cur - 4) {
                if prev.len != 4 {
                    break;
                }
                (cur - 4, cur - 4)
            } else if cur >= 8 {
                let Some(branch) = listing.instruction_at(cur - 8) else {
                    break;
                };
                if branch.len != 8 || branch.flow.is_call || branch.fall_through != Some(cur) {
                    break;
                }
                // Conditional branch fell through: its delay slot at `cur - 4` ran before `cur`.
                (cur - 4, cur - 8)
            } else {
                break;
            };
            cur = next_cur;

            let word = self.exec_word(inspect_at)?;
            let op = word >> 26;
            let rs = (word >> 21) & 31;
            let rt = (word >> 16) & 31;
            let rd = (word >> 11) & 31;

            match op {
                // lui reg, hi
                0x0f if rt == reg => {
                    let hi = (word & 0xffff) << 16;
                    let target = match ori_lo {
                        Some(lo) => hi | lo,
                        None => hi.wrapping_add(addend),
                    };
                    return Some(u64::from(target));
                }
                // addi / addiu reg, rs, simm
                0x08 | 0x09 if rt == reg => {
                    if ori_lo.is_some() {
                        return None;
                    }
                    addend = addend.wrapping_add(word as u16 as i16 as i32 as u32);
                    seen_addend = true;
                    reg = rs;
                    if reg == 0 {
                        return Some(u64::from(addend));
                    }
                }
                // ori reg, rs, imm
                0x0d if rt == reg => {
                    if seen_addend || ori_lo.is_some() {
                        return None;
                    }
                    let lo = word & 0xffff;
                    if rs == 0 {
                        return Some(u64::from(lo));
                    }
                    ori_lo = Some(lo);
                    reg = rs;
                }
                // lw reg, simm($gp)
                0x23 if rt == reg && rs == 28 => {
                    if ori_lo.is_some() {
                        return None;
                    }
                    let gp = gp?;
                    let got = self.got.as_ref()?;
                    let disp = word as u16 as i16 as i32 as u32;
                    let slot_vma = u64::from((gp as u32).wrapping_add(disp));
                    let (index, slot_word) = got.slot_at(slot_vma)?;
                    let base = slot_word as u32;
                    if base == 0 && !seen_addend {
                        return None;
                    }
                    // A local GOT slot whose value is a 64 KiB page base without a
                    // matching `%lo` addiu is not a standalone function target.
                    if !seen_addend && index < got.local && (base & 0xffff) == 0 {
                        return None;
                    }
                    return Some(u64::from(base.wrapping_add(addend)));
                }
                // SPECIAL
                0x00 => {
                    let funct = word & 0x3f;
                    // move reg, src (`addu`/`or` with $zero)
                    if rd == reg && matches!(funct, 0x21 | 0x25) && (rs == 0 || rt == 0) {
                        reg = if rs == 0 { rt } else { rs };
                        if reg == 0 {
                            let target = ori_lo.unwrap_or(addend);
                            return Some(u64::from(target));
                        }
                    } else if matches!(funct, 0x08 | 0x09 | 0x0c | 0x0d | 0x0f | 0x11 | 0x13 | 0x18..=0x1f | 0x30..=0x36) {
                        // Does not write a GPR.
                    } else if rd == reg {
                        return None;
                    }
                }
                // Other instructions that write `rt`
                0x0a..=0x0c | 0x0e | 0x20..=0x27 | 0x30 | 0x31 | 0x35 | 0x37 if rt == reg => {
                    return None;
                }
                _ => {}
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::listing::model::{DiscoveredFunction, FlowKind, FlowType, Insn, Mnemonic};

    fn insn(addr: u64, len: u32, flow: FlowType, fall_through: Option<u64>) -> Insn {
        Insn {
            addr,
            len,
            flow,
            flows: Vec::new(),
            call_count: 0,
            fall_through,
            mnemonic: Mnemonic::default(),
            operands: String::new(),
            pcode: None,
        }
    }

    #[test]
    fn resolves_sectionless_mips_pic_global_local_and_tail_got_calls() {
        const TEXT_VMA: u32 = 0x1000;
        const DATA_VMA: u32 = 0x2000;
        const DYN_VMA: u32 = DATA_VMA;
        const GOT_VMA: u32 = DATA_VMA + 0x100;
        const GP_VAL: u32 = GOT_VMA + 0x7ff0;
        const CALLER: u32 = TEXT_VMA;
        const CALLEE_GLOBAL: u32 = TEXT_VMA + 0x100;
        const CALLEE_LOCAL: u32 = TEXT_VMA + 0x140;
        const CALLEE_TAIL: u32 = TEXT_VMA + 0x180;

        let mut buf = vec![0u8; 0x3000];
        let put16 = |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_be_bytes());
        let put32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_be_bytes());

        // Section-header-less MIPS32r2 BE ET_DYN
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1;
        buf[5] = 2;
        buf[6] = 1;
        put16(&mut buf, 16, 3); // ET_DYN
        put16(&mut buf, 18, 8); // EM_MIPS
        put32(&mut buf, 20, 1);
        put32(&mut buf, 24, CALLER);
        put32(&mut buf, 28, 52);
        put32(&mut buf, 36, 0x7000_1007);
        put16(&mut buf, 40, 52);
        put16(&mut buf, 42, 32);
        put16(&mut buf, 44, 3);

        // PT_LOAD R E [0x0..0x2000)
        put32(&mut buf, 52, 1);
        put32(&mut buf, 56, 0);
        put32(&mut buf, 60, 0);
        put32(&mut buf, 64, 0);
        put32(&mut buf, 68, 0x2000);
        put32(&mut buf, 72, 0x2000);
        put32(&mut buf, 76, 5);
        put32(&mut buf, 80, 0x1000);

        // PT_LOAD R W [0x2000..0x3000)
        put32(&mut buf, 84, 1);
        put32(&mut buf, 88, 0x2000);
        put32(&mut buf, 92, DATA_VMA);
        put32(&mut buf, 96, DATA_VMA);
        put32(&mut buf, 100, 0x1000);
        put32(&mut buf, 104, 0x1000);
        put32(&mut buf, 108, 6);
        put32(&mut buf, 112, 0x1000);

        // PT_DYNAMIC at 0x2000
        let dyns: [(u32, u32); 5] = [
            (3, GOT_VMA),
            (0x7000_000a, 3), // LOCAL_GOTNO = 3 (0=res, 1=mod, 2=page 0)
            (0x7000_0011, 3), // SYMTABNO = 3
            (0x7000_0013, 1), // GOTSYM = 1 -> 2 global slots: [3], [4]
            (0, 0),
        ];
        put32(&mut buf, 116, 2);
        put32(&mut buf, 120, 0x2000);
        put32(&mut buf, 124, DYN_VMA);
        put32(&mut buf, 128, DYN_VMA);
        put32(&mut buf, 132, (dyns.len() * 8) as u32);
        put32(&mut buf, 136, (dyns.len() * 8) as u32);
        put32(&mut buf, 140, 6);
        put32(&mut buf, 144, 4);
        for (i, &(tag, val)) in dyns.iter().enumerate() {
            put32(&mut buf, 0x2000 + i * 8, tag);
            put32(&mut buf, 0x2000 + i * 8 + 4, val);
        }

        // GOT at 0x2100: [0]=0, [1]=0x80000000, [2]=0x0 (page 0), [3]=CALLEE_GLOBAL, [4]=CALLEE_TAIL
        put32(&mut buf, 0x2104, 0x8000_0000);
        put32(&mut buf, 0x2108, 0x0000_0000);
        put32(&mut buf, 0x210c, CALLEE_GLOBAL);
        put32(&mut buf, 0x2110, CALLEE_TAIL);

        // CALLER at 0x1000:
        //   0x1000: lui $gp, hi; addiu $gp, $gp, lo; addu $gp, $gp, $t9
        //   0x100c: lw $t9, -0x7fe4($gp)   (GOT[3] = CALLEE_GLOBAL)
        //   0x1010: jalr $t9 ; nop
        //   0x1018: lw $t9, -0x7fe8($gp)   (GOT[2] = page 0)
        //   0x101c: addiu $t9, $t9, 0x1140 (CALLEE_LOCAL)
        //   0x1020: jalr $t9 ; nop
        //   0x1028: lw $t9, -0x7fe0($gp)   (GOT[4] = CALLEE_TAIL)
        //   0x102c: jr $t9 ; nop
        let gp_disp = GP_VAL.wrapping_sub(CALLER);
        let lo = gp_disp as i16;
        let hi = gp_disp.wrapping_sub(lo as i32 as u32) >> 16;
        let code: [u32; 13] = [
            0x3c1c_0000 | (hi & 0xffff),
            0x279c_0000 | (lo as u16 as u32),
            0x0399_e021,
            0x8f99_801c,
            0x0320_f809,
            0x0000_0000,
            0x8f99_8018,
            0x2739_0000 | (CALLEE_LOCAL & 0xffff),
            0x0320_f809,
            0x0000_0000,
            0x8f99_8020,
            0x0320_0008,
            0x0000_0000,
        ];
        for (i, w) in code.iter().enumerate() {
            put32(&mut buf, 0x1000 + i * 4, *w);
        }

        let fall = FlowType { kind: FlowKind::Fallthrough, has_fallthrough: true, ..Default::default() };
        let callind = FlowType {
            kind: FlowKind::ComputedCall,
            is_call: true,
            is_computed: true,
            is_indirect: true,
            has_fallthrough: true,
            ..Default::default()
        };
        let jumpind = FlowType {
            kind: FlowKind::ComputedJump,
            is_jump: true,
            is_computed: true,
            is_indirect: true,
            ..Default::default()
        };
        let mut insns = BTreeMap::new();
        for (at, len, fl, ft) in [
            (0x1000, 4, fall, Some(0x1004)),
            (0x1004, 4, fall, Some(0x1008)),
            (0x1008, 4, fall, Some(0x100c)),
            (0x100c, 4, fall, Some(0x1010)),
            (0x1010, 8, callind, Some(0x1018)),
            (0x1018, 4, fall, Some(0x101c)),
            (0x101c, 4, fall, Some(0x1020)),
            (0x1020, 8, callind, Some(0x1028)),
            (0x1028, 4, fall, Some(0x102c)),
            (0x102c, 8, jumpind, None),
        ] {
            insns.insert(at, insn(at, len, fl, ft));
        }
        let mut funcs = BTreeMap::new();
        funcs.insert(
            u64::from(CALLER),
            DiscoveredFunction {
                entry: u64::from(CALLER),
                name: None,
                from_symbol: false,
                has_no_return: false,
                call_fixup: None,
            },
        );
        let listing = Listing::from_partition(insns, funcs, vec![(0, 0x2000)]);

        let file = object::File::parse(buf.as_slice()).expect("parse synthetic MIPS32 BE PIE");
        let got_calls = MipsGotCalls::new(&file).expect("MipsGotCalls active");
        assert_eq!(
            got_calls.entries(&listing),
            vec![
                u64::from(CALLEE_GLOBAL),
                u64::from(CALLEE_LOCAL),
                u64::from(CALLEE_TAIL),
            ]
        );
    }
}
