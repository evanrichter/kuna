//! Raw ARM inventory counts code reached by flow and the literal pools it
//! loads, not adjacent data; other raw languages keep the clip.

use crate::common;
use std::path::Path;

fn inventory(image: &Path, target: &str, base: &str, extra: &[&str]) -> Vec<(u64, u64)> {
    let specs = common::repo_root().join("specs");
    let mut args = vec![
        "functions", image.to_str().unwrap(), "--json", "--raw-image", "--target", target,
        "--base", base, "--sleighpath", specs.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let (stdout, stderr, status) = common::run_kuna(&args);
    assert_eq!(status, 0, "{stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("functions --json");
    doc["functions"]
        .as_array()
        .expect("function inventory")
        .iter()
        .map(|row| (row["address"].as_u64().unwrap(), row["size"].as_u64().unwrap()))
        .collect()
}

fn thumb_inventory(image: &Path, declarations: &[&str]) -> Vec<(u64, u64)> {
    let mut args = vec![
        "--isa", "thumb", "--entry", "0x6101", "--entry", "0x6141", "--entry", "0x6181",
    ];
    args.extend_from_slice(declarations);
    inventory(image, "ARM:LE:32:Cortex:default", "0x6000", &args)
}

#[test]
fn raw_thumb_sizes_require_complete_decoded_flow() {
    let mut bytes = [0xa5; 0x200];
    let code: &[(usize, &[u16])] = &[
        // movs; adds; lsls; adds; bx lr; then data up to the next entry.
        (0x000, &[0x2005, 0x3001, 0x0040, 0x3002, 0x4770]),
        // push {lr}; cmp; beq 0x6114; bl 0x61c0; movs; pop {pc}.
        (0x100, &[0xb500, 0x2800, 0xd006, 0xf000, 0xf85b, 0x2003, 0xbd00]),
        // The taken arm leaves its clip at 0x6190 then jumps back to 0x611c.
        (0x114, &[0x2009, 0xe03b]),
        (0x11c, &[0xbd00]),
        // it eq; bxeq r3; bx lr. The known skip does not resolve the jump.
        (0x140, &[0xbf08, 0x4718, 0x4770]),
        // b 0x6200, exactly one byte address past the mapped bytes.
        (0x180, &[0xe03e]),
        (0x190, &[0xe7c4]),
        // Discovered by the BL. Its unresolved jump cannot affect its caller.
        (0x1c0, &[0x4718]),
    ];
    for &(start, halfwords) in code {
        for (i, halfword) in halfwords.iter().enumerate() {
            let at = start + i * 2;
            bytes[at..at + 2].copy_from_slice(&halfword.to_le_bytes());
        }
    }
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();

    let natural_flag = ["--define-function", "0x6001=short_leaf"];
    let natural_alias = ["--assert", "function 0x6001=short_leaf"];
    let bounded_flag = ["--define-function", "0x6000-0x6020=short_leaf"];
    let bounded_alias = ["--assert", "function 0x6000-0x6020=short_leaf"];
    let mut expected = [(0x6000, 10), (0x6100, 0x1e), (0x6140, 0x40), (0x6180, 0x40), (0x61c0, 0x40)];
    assert_eq!(thumb_inventory(image.path(), &natural_flag), expected);
    assert_eq!(thumb_inventory(image.path(), &natural_alias), expected);
    // A later entry-only assertion still clears the earlier flag's bound,
    // including when the two start values differ only by the Thumb state bit.
    assert_eq!(thumb_inventory(image.path(), &[bounded_flag, natural_alias].concat()), expected);
    expected[0].1 = 0x20;
    assert_eq!(thumb_inventory(image.path(), &bounded_flag), expected);
    assert_eq!(thumb_inventory(image.path(), &bounded_alias), expected);
    assert_eq!(thumb_inventory(image.path(), &[natural_flag, bounded_alias].concat()), expected);

    // Previewing a declaration must not publish its symbol before an earlier
    // assertion. A callee the ordinary sweep found is still visible.
    let specs = common::repo_root().join("specs");
    let (stdout, stderr, status) = common::run_kuna(&[
        "decompile", image.path().to_str().unwrap(), "0x6101", "--addr", "--json",
        "--raw-image", "--target", "ARM:LE:32:Cortex:default", "--isa", "thumb",
        "--base", "0x6000", "--sleighpath", specs.to_str().unwrap(),
        "--assert", "prototype 0x6000 int leaf(void)",
        "--assert", "prototype 0x61c1 void callee(void)",
        "--assert", "function 0x6001=short_leaf",
        "--assert", "function 0x61c0=known_callee",
    ]);
    assert_eq!(status, 0, "{stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let outcomes = doc["assertions"].as_array().unwrap();
    assert_eq!(outcomes[0]["status"], "rejected");
    for outcome in &outcomes[1..] {
        assert_eq!(outcome["status"], "applied", "{outcome}");
    }
}

#[test]
fn raw_thumb_sizes_keep_the_literal_pools_their_code_loads() {
    let mut bytes = [0xa5; 0x140];
    let code: &[(usize, &[u16])] = &[
        // ldr r0,[pc,#4]; bx lr; two data halfwords; the word it loads.
        (0x00, &[0x4801, 0x4770]),
        (0x08, &[0x5678, 0x1234]),
        // vldr s0,[pc,#8]; bx lr; the single it loads at 0x604c.
        (0x40, &[0xed9f, 0x0a02, 0x4770]),
        (0x4c, &[0x0000, 0x3f80]),
        // adr r3,0x6090; ldrd r2,r3,[r3]; bx lr; the doubleword it addresses.
        (0x80, &[0xa303, 0xe9d3, 0x2300, 0x4770]),
        (0x90, &[0x0000, 0x0000, 0x0000, 0x3ff0]),
        // movs r0,#1; bx lr; then data nothing reads.
        (0xc0, &[0x2001, 0x4770]),
        // adr.w r3,0x6110; ldrd r2,r3,[r3]; bx lr.
        (0x100, &[0xf20f, 0x030c, 0xe9d3, 0x2300, 0x4770]),
        (0x110, &[0x0000, 0x0000, 0x0000, 0x3ff0]),
    ];
    for &(start, halfwords) in code {
        for (i, halfword) in halfwords.iter().enumerate() {
            let at = start + i * 2;
            bytes[at..at + 2].copy_from_slice(&halfword.to_le_bytes());
        }
    }
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(
        image.path(),
        "ARM:LE:32:Cortex:default",
        "0x6000",
        &[
            "--isa", "thumb", "--entry", "0x6001", "--entry", "0x6041", "--entry", "0x6081",
            "--entry", "0x60c1", "--entry", "0x6101",
        ],
    );
    assert_eq!(rows, [(0x6000, 0xc), (0x6040, 0x10), (0x6080, 0x18), (0x60c0, 4), (0x6100, 0x18)]);
}

#[test]
fn raw_thumb_inventory_keeps_unmeasured_shared_tail_clips() {
    const TAIL_INSNS: usize = 12;
    const ENTRIES: usize = 8;
    const CLIP: usize = 8;
    const BASE: u64 = 0x7000;
    const FIRST_ENTRY: usize = 0x20;
    let mut bytes = [0xcc; FIRST_ENTRY + ENTRIES * CLIP];
    // Shared non-entry tail at 0x7000: 11 nops followed by bx lr.
    for i in 0..TAIL_INSNS {
        let halfword: u16 = if i + 1 == TAIL_INSNS { 0x4770 } else { 0xbf00 };
        bytes[i * 2..i * 2 + 2].copy_from_slice(&halfword.to_le_bytes());
    }
    let entries: Vec<_> = (0..ENTRIES)
        .map(|i| format!("{:#x}", BASE + (FIRST_ENTRY + i * CLIP) as u64 + 1))
        .collect();
    let mut args = vec!["--isa", "thumb"];
    for (i, entry) in entries.iter().enumerate() {
        let offset = FIRST_ENTRY + i * CLIP;
        // 16-bit unconditional branch `b 0x7000` (signed 11-bit halfword delta).
        let delta = -((offset as i32 + 4) / 2);
        let halfword: u16 = 0xe000 | ((delta as u16) & 0x7ff);
        bytes[offset..offset + 2].copy_from_slice(&halfword.to_le_bytes());
        args.extend(["--entry", entry.as_str()]);
    }
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(image.path(), "ARM:LE:32:Cortex:default", "0x7000", &args);
    // 8 entries + 12 shared non-entry tail instructions = 20 listing
    // instructions -> 4 * 20 = 80 aggregate visits. Each walk takes 13 visits:
    // the first six consume 78, leaving 2 visits so entries 6 and 7 keep the clip.
    let expected: Vec<_> = (0..ENTRIES)
        .map(|i| (BASE + (FIRST_ENTRY + i * CLIP) as u64, if i < 6 { 2 } else { CLIP as u64 }))
        .collect();
    assert_eq!(rows, expected);
}

fn thumb_bw(from: u64, to: u64) -> [u16; 2] {
    let delta = (to as i64) - (from as i64 + 4);
    assert!(delta % 2 == 0);
    let s = ((delta < 0) as u16) & 1;
    let i1 = ((delta >> 23) & 1) as u16;
    let i2 = ((delta >> 22) & 1) as u16;
    let j1 = i1 ^ s ^ 1;
    let j2 = i2 ^ s ^ 1;
    let imm10 = ((delta >> 12) & 0x3ff) as u16;
    let imm11 = ((delta >> 1) & 0x7ff) as u16;
    [0xf000 | (s << 10) | imm10, 0x9000 | (j1 << 13) | (j2 << 11) | imm11]
}

#[test]
fn raw_thumb_tail_branches_stop_at_foreign_entries() {
    let mut bytes = [0xa5; 0x140];
    let write_halves = |buf: &mut [u8], at: usize, halves: &[u16]| {
        for (i, &h) in halves.iter().enumerate() {
            let off = at + i * 2;
            buf[off..off + 2].copy_from_slice(&h.to_le_bytes());
        }
    };

    // 0x6000 (callee A): has an unresolved `bx r3` that would abort any caller
    // that walks through an unconditional tail-branch into it.
    write_halves(&mut bytes, 0x00, &[0x4718]);

    // 0x6020 (callee B): branches into undiscovered 0x60a0 inside 0x6080's clip.
    write_halves(&mut bytes, 0x20, &thumb_bw(0x6020, 0x60a0));

    // 0x6040 (caller 1): movs r0, #1; b.w 0x6000 -> must stop at 0x6046 (size 6),
    // not abort on 0x6000's `bx r3` and fall back to its 0x40 clip.
    let [bw1_a, bw1_b] = thumb_bw(0x6042, 0x6000);
    write_halves(&mut bytes, 0x40, &[0x2001, bw1_a, bw1_b]);

    // 0x6080 (caller 2): ldr r0, [pc, #8]; b.w 0x6020; padding; literal at 0x608c.
    // Undiscovered code at 0x60a0 (reached only from 0x6020) must NOT be absorbed.
    let [bw2_a, bw2_b] = thumb_bw(0x6082, 0x6020);
    write_halves(&mut bytes, 0x80, &[0x4802, bw2_a, bw2_b]);
    bytes[0x8c..0x90].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    // Undiscovered helper at 0x60a0: movs r0, #9; bx lr.
    write_halves(&mut bytes, 0xa0, &[0x2009, 0x4770]);

    // 0x6100 (shared loop head): cmp r0, #0; bne 0x6126; bx lr.
    write_halves(&mut bytes, 0x100, &[0x2800, 0xd110, 0x4770]);
    // 0x6120 (entry with conditional branch into 0x6100 that returns to 0x6126):
    // cmp r0, #1; beq 0x6100; bx lr; 0x6126: movs r0, #2; bx lr -> size 10.
    write_halves(&mut bytes, 0x120, &[0x2801, 0xd0ee, 0x4770, 0x2002, 0x4770]);

    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(
        image.path(),
        "ARM:LE:32:Cortex:default",
        "0x6000",
        &[
            "--isa", "thumb", "--entry", "0x6001", "--entry", "0x6021", "--entry", "0x6041",
            "--entry", "0x6081", "--entry", "0x6101", "--entry", "0x6121",
        ],
    );
    assert_eq!(
        rows,
        [
            (0x6000, 0x20),
            (0x6020, 4),
            (0x6040, 6),
            (0x6080, 0x10),
            (0x6100, 6),
            (0x6120, 0xa),
        ]
    );
}

#[test]
fn raw_thumb_inline_switches_bound_function_extents() {
    let mut bytes = [0xa5; 0x180];
    let write_halves = |buf: &mut [u8], at: usize, halves: &[u16]| {
        for (i, &h) in halves.iter().enumerate() {
            let off = at + i * 2;
            buf[off..off + 2].copy_from_slice(&h.to_le_bytes());
        }
    };

    // 0x6000: Thumb-2 `tbb [pc, r0]` with 3 cases, case 2 loads trailing pool at 0x601c.
    // 0x6000: cmp r0, #2 (0x2802)
    // 0x6002: bhi 0x6018 (delta = (0x18 - 0x06)/2 = 9 -> 0xd809)
    // 0x6004: tbb [pc, r0] (0xe8df, 0xf000) -> table at 0x6008 (3 bytes + 1 pad = 4 bytes)
    // 0x6008: .byte 2 (0x600c), 4 (0x6010), 6 (0x6014), 0
    // 0x600c: movs r0, #1; bx lr
    // 0x6010: movs r0, #2; bx lr
    // 0x6014: ldr r0, [pc, #4] (pc_aligned=0x6018, +4=0x601c -> 0x4801); bx lr
    // 0x6018: movs r0, #0; bx lr
    // 0x601c: .word 0xdeadbeef -> total extent 0x20.
    write_halves(&mut bytes, 0x00, &[0x2802, 0xd809, 0xe8df, 0xf000]);
    bytes[0x08..0x0c].copy_from_slice(&[2, 4, 6, 0]);
    write_halves(&mut bytes, 0x0c, &[0x2001, 0x4770, 0x2002, 0x4770, 0x4801, 0x4770, 0x2000, 0x4770]);
    bytes[0x1c..0x20].copy_from_slice(&0xdead_beefu32.to_le_bytes());

    // 0x6060: Thumb-2 `tbh [pc, r0, lsl #1]` with 2 cases.
    // 0x6060: cmp r0, #1; bhi 0x6074 (delta = (0x74 - 0x66)/2 = 7 -> 0xd807)
    // 0x6064: tbh [pc, r0, lsl #1] (0xe8df, 0xf010) -> table at 0x6068 (2 halfwords)
    // 0x6068: .hword 2 (0x606c), 4 (0x6070)
    // 0x606c: movs r0, #3; bx lr
    // 0x6070: movs r0, #4; bx lr
    // 0x6074: movs r0, #0; bx lr -> total extent 0x18.
    write_halves(&mut bytes, 0x60, &[0x2801, 0xd807, 0xe8df, 0xf010, 2, 4, 0x2003, 0x4770, 0x2004, 0x4770, 0x2000, 0x4770]);

    // 0x60c0: Thumb-2 `adr r2, table; ldr.w pc, [r2, r0, lsl #2]` with 3 cases + pool at 0x60e8.
    // 0x60c0: cmp r0, #2 (0x2802)
    // 0x60c2: bhi 0x60e4 (delta = (0xe4 - 0xc6)/2 = 15 -> 0xd80f)
    // 0x60c4: adr r2, 0x60cc (pc_aligned=0x60c8, +4=0x60cc -> 0xa201)
    // 0x60c6: ldr.w pc, [r2, r0, lsl #2] (0xf852, 0xf020)
    // 0x60ca: nop (0xbf00)
    // 0x60cc: .word 0x60d9, 0x60dd, 0x60e1
    // 0x60d8: movs r0, #5; bx lr
    // 0x60dc: movs r0, #6; bx lr
    // 0x60e0: ldr r0, [pc, #4] (pc_aligned=0x60e4, +4=0x60e8 -> 0x4801); bx lr
    // 0x60e4: movs r0, #0; bx lr
    // 0x60e8: .word 0xcafe_babe -> total extent 0x2c.
    write_halves(&mut bytes, 0xc0, &[0x2802, 0xd80f, 0xa201, 0xf852, 0xf020, 0xbf00]);
    for (i, w) in [0x60d9u32, 0x60dd, 0x60e1].into_iter().enumerate() {
        bytes[0xcc + i * 4..0xd0 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    write_halves(&mut bytes, 0xd8, &[0x2005, 0x4770, 0x2006, 0x4770, 0x4801, 0x4770, 0x2000, 0x4770]);
    bytes[0xe8..0xec].copy_from_slice(&0xcafe_babeu32.to_le_bytes());

    // 0x6120: unguarded `tbb [pc, r0]` -> cannot bound, keeps full 0x60 clip.
    write_halves(&mut bytes, 0x120, &[0xe8df, 0xf000, 0x0402, 0x2001, 0x4770]);

    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(
        image.path(),
        "ARM:LE:32:Cortex:default",
        "0x6000",
        &[
            "--isa", "thumb", "--entry", "0x6001", "--entry", "0x6061", "--entry", "0x60c1",
            "--entry", "0x6121",
        ],
    );
    assert_eq!(rows, [(0x6000, 0x20), (0x6060, 0x18), (0x60c0, 0x2c), (0x6120, 0x60)]);
}

#[test]
fn raw_arm_inline_switches_bound_function_extents() {
    let mut bytes = [0xa5; 0x180];
    let write_words = |buf: &mut [u8], at: usize, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            let off = at + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    };
    let arm_b = |from: u64, to: u64| -> u32 {
        let delta = ((to as i64) - (from as i64 + 8)) >> 2;
        0xea00_0000 | ((delta as u32) & 0x00ff_ffff)
    };

    // 0x8000: A32 `cmp r3, #3; ldrls pc, [pc, r3, lsl #2]; b default; .word case0..3`.
    // 0x8000: cmp r3, #3
    // 0x8004: ldrls pc, [pc, r3, lsl #2] -> table at 0x800c (4 words)
    // 0x8008: b 0x803c (default)
    // 0x800c..0x801c: case0=0x801c, case1=0x8024, case2=0x802c, case3=0x8034
    // 0x801c: mov r0, #1; bx lr
    // 0x8024: mov r0, #2; bx lr
    // 0x802c: mov r0, #3; bx lr
    // 0x8034: ldr r0, [pc, #8] (0x8044); bx lr
    // 0x803c: mov r0, #0; bx lr
    // 0x8044: .word 0x12345678 -> total extent 0x48.
    write_words(
        &mut bytes,
        0x00,
        &[
            0xe353_0003,
            0x979f_f103,
            arm_b(0x8008, 0x803c),
            0x801c,
            0x8024,
            0x802c,
            0x8034,
            0xe3a0_0001,
            0xe12f_ff1e,
            0xe3a0_0002,
            0xe12f_ff1e,
            0xe3a0_0003,
            0xe12f_ff1e,
            0xe59f_0008,
            0xe12f_ff1e,
            0xe3a0_0000,
            0xe12f_ff1e,
            0x1234_5678,
        ],
    );

    // 0x8080: A32 `cmp r3, #2; addls pc, pc, r3, lsl #2; b default; b case0; b case1; b case2`.
    // 0x8080: cmp r3, #2
    // 0x8084: addls pc, pc, r3, lsl #2
    // 0x8088: b 0x80b0
    // 0x808c: b 0x8098
    // 0x8090: b 0x80a0
    // 0x8094: b 0x80a8
    // 0x8098..0x80b8: cases + default -> total extent 0x38.
    write_words(
        &mut bytes,
        0x80,
        &[
            0xe353_0002,
            0x908f_f103,
            arm_b(0x8088, 0x80b0),
            arm_b(0x808c, 0x8098),
            arm_b(0x8090, 0x80a0),
            arm_b(0x8094, 0x80a8),
            0xe3a0_0001,
            0xe12f_ff1e,
            0xe3a0_0002,
            0xe12f_ff1e,
            0xe3a0_0003,
            0xe12f_ff1e,
            0xe3a0_0000,
            0xe12f_ff1e,
        ],
    );

    // 0x8100: A32 `ldrls pc` with an out-of-range table entry -> incomplete, keeps 0x80 clip.
    write_words(
        &mut bytes,
        0x100,
        &[
            0xe353_0002,
            0x979f_f103,
            arm_b(0x8108, 0x8120),
            0x8118,
            0x8120,
            0xdead_0000, // out of mapped range
            0xe3a0_0001,
            0xe12f_ff1e,
            0xe3a0_0000,
            0xe12f_ff1e,
        ],
    );

    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(
        image.path(),
        "ARM:LE:32:v4t:default",
        "0x8000",
        &["--isa", "arm", "--entry", "0x8000", "--entry", "0x8080", "--entry", "0x8100"],
    );
    assert_eq!(rows, [(0x8000, 0x48), (0x8080, 0x38), (0x8100, 0x80)]);
}

#[test]
fn raw_x86_inventory_keeps_its_clips() {
    const ENTRIES: usize = 4;
    const CLIP: usize = 8;
    const BASE: u64 = 0x7000;
    let mut bytes = [0xcc; ENTRIES * CLIP];
    let entries: Vec<_> = (0..ENTRIES)
        .map(|i| format!("{:#x}", BASE + (i * CLIP) as u64))
        .collect();
    let mut args = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let offset = i * CLIP;
        if i + 1 == ENTRIES {
            bytes[offset] = 0xc3; // ret
        } else {
            bytes[offset..offset + 2].copy_from_slice(&[0xeb, 6]); // jmp next entry
        }
        args.extend(["--entry", entry.as_str()]);
    }
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(image.path(), "x86:LE:32:default", "0x7000", &args);
    let expected: Vec<_> = (0..ENTRIES).map(|i| (BASE + (i * CLIP) as u64, CLIP as u64)).collect();
    assert_eq!(rows, expected);
}

#[test]
fn raw_arm_sizes_keep_ldrd_ldrh_ldrsb_and_ldrsh_literals() {
    let mut bytes = [0xa5u8; 0x100];
    let code: &[(usize, &[u32])] = &[
        // ldrd r0,r1,[pc,#8]; bx lr; padding; the doubleword at 0x8010.
        (0x00, &[0xe1cf00d8, 0xe12fff1e, 0, 0, 0x1111_1111, 0x2222_2222]),
        // ldrh r0,[pc,#4]; bx lr; padding; the halfword at 0x804c.
        (0x40, &[0xe1df00b4, 0xe12fff1e, 0, 0x3333]),
        // ldrsb r0,[pc,#4]; bx lr; padding; the byte at 0x808c.
        (0x80, &[0xe1df00d4, 0xe12fff1e, 0, 0x44]),
        // ldrsh r0,[pc,#4]; bx lr; padding; the halfword at 0x80cc.
        (0xc0, &[0xe1df00f4, 0xe12fff1e, 0, 0x5555]),
    ];
    for &(start, words) in code {
        for (i, word) in words.iter().enumerate() {
            let at = start + i * 4;
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = inventory(
        image.path(),
        "ARM:LE:32:v7:default",
        "0x8000",
        &["--isa", "arm", "--entry", "0x8000", "--entry", "0x8040", "--entry", "0x8080", "--entry", "0x80c0"],
    );
    assert_eq!(rows, [(0x8000, 0x18), (0x8040, 0xe), (0x8080, 0xd), (0x80c0, 0xe)]);
}

#[test]
fn raw_arm_distinguishes_immediates_from_literal_addresses() {
    let code = [
        // mov r0,#15; bx lr. 15 is mapped padding, not an address.
        (0x00, [0xe3a0_000fu32, 0xe12f_ff1e]),
        // adr r0,0x30; bx lr. Retain up to a doubleword at 0x30.
        (0x20, [0xe28f_0008, 0xe12f_ff1e]),
        // ldr r0,[pc,#8]; bx lr. Retain the word at 0x50.
        (0x40, [0xe59f_0008, 0xe12f_ff1e]),
    ];
    let image = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
    for (target, big_endian) in [
        ("ARM:LE:32:v8:default", false),
        ("ARM:BE:32:v8:default", true),
        ("ARM:LEBE:32:v8LEInstruction:default", false),
    ] {
        let mut bytes = [0xa5; 0x60];
        for (start, words) in code {
            for (i, word) in words.into_iter().enumerate() {
                let at = start + i * 4;
                let word = if big_endian { word.to_be_bytes() } else { word.to_le_bytes() };
                bytes[at..at + 4].copy_from_slice(&word);
            }
        }
        std::fs::write(image.path(), bytes).unwrap();
        let rows = inventory(
            image.path(),
            target,
            "0x0",
            &["--isa", "arm", "--entry", "0x0", "--entry", "0x20", "--entry", "0x40"],
        );
        assert_eq!(rows, [(0, 8), (0x20, 0x18), (0x40, 0x14)], "{target}");
    }
}
