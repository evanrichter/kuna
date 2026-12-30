//! Function entries and decode modes for interworking raw ARM32 images.

use std::path::Path;

use object::{Object, ObjectSection};
use serde_json::Value;

use crate::common;

fn functions(image: &Path, command: &str, base: &str, isa: &str, seeds: &[&str]) -> Vec<Value> {
    let args: Vec<&str> = seeds.iter().flat_map(|seed| ["--entry", *seed]).collect();
    run(image, command, base, isa, &args)
}

fn run(image: &Path, command: &str, base: &str, isa: &str, extra: &[&str]) -> Vec<Value> {
    let specs = common::repo_root().join("specs");
    let mut args = vec![
        command, image.to_str().unwrap(), "--json", "--raw-image", "--target",
        "ARM:LE:32:v7:default", "--base", base, "--isa", isa, "--sleighpath", specs.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let (stdout, stderr, status) = common::run_kuna(&args);
    assert_eq!(status, 0, "{stderr}");
    let mut output: Value = serde_json::from_str(&stdout).expect("function JSON");
    std::mem::take(output["functions"].as_array_mut().expect("function rows"))
}

fn code(rows: &[Value], address: u64) -> &str {
    let row = rows.iter().find(|row| row["address"].as_u64() == Some(address))
        .unwrap_or_else(|| panic!("missing {address:#x}: {rows:?}"));
    let code = row["code"].as_str().expect("decompiled code");
    assert!(row["error"].is_null() && !code.contains("baddata"), "{row}");
    code
}

#[test]
fn arm_bl_after_blx_keeps_arm_for_a_callee_also_seeded() {
    let elf = object::File::parse(&include_bytes!("../../kuna-analysis/tests/fixtures/arm_interwork_le32")[..]).unwrap();
    let text = elf.section_by_name(".text").unwrap();
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), text.data().unwrap()).unwrap();

    // The caller first BLXes to a Thumb leaf at +0x40, then uses ordinary BL
    // to the A32 leaf at +0x80. Treating the BLX's Thumb write as global mode
    // used to decode the later leaf as Thumb, even when it was a named seed.
    for seeds in [&["0x2000000"][..], &["0x2000000", "0x2000080"], &["0x2000080", "0x2000000"]] {
        let rows = functions(image.path(), "decompile-all", "0x2000000", "arm", seeds);
        assert!(code(&rows, 0x2000040).contains("return 7;"), "{rows:?}");
        assert!(code(&rows, 0x2000080).contains("return a0 + 1;"), "{rows:?}");
    }
}

#[test]
fn halfword_thumb_seed_cannot_supply_an_arm_call_edge() {
    // A32 BLX to 0x8012, BL to 0x801c, BX LR. Thumb 0x8012 begins
    // 0000 fb00 f000 (LSLS and MUL); its first four bytes, falsely read
    // as misaligned A32, would BLX to the same A32 leaf at 0x801c.
    let words = [
        0xfb000002_u32, 0xeb000004, 0xe12fff1e, 0, 0, 0xf000fb00, 0x00004770,
        0xe3a00007, 0xe12fff1e, 0,
    ];
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), words.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>()).unwrap();
    let rows = functions(image.path(), "decompile-all", "0x8000", "arm", &["0x8000", "0x8012", "0x801c"]);
    assert!(code(&rows, 0x8012).contains("a0 * a0"), "{rows:?}");
    assert!(code(&rows, 0x801c).contains("return 7;"), "{rows:?}");
}

#[test]
fn nonreturning_thumb_call_cannot_paint_the_following_arm_leaf() {
    let mut bytes = [0u8; 0x34];
    // A32 push, BLX to Thumb 0x8020, pop.
    for (dst, word) in bytes.chunks_exact_mut(4).zip([0xe92d4000_u32, 0xfa000005, 0xe8bd8000]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    // Thumb BL 0x8030, then a distinct A32 leaf at the syntactic continuation.
    bytes[0x20..0x2c].copy_from_slice(&[0x00, 0xf0, 0x06, 0xf8, 0x07, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]);
    bytes[0x30..0x32].copy_from_slice(&[0xfe, 0xe7]); // Thumb b .
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = functions(image.path(), "decompile-all", "0x8000", "arm", &["0x8000", "0x8024"]);
    assert!(rows.iter().any(|row| row["address"].as_u64() == Some(0x8030)), "{rows:?}");
    assert!(code(&rows, 0x8024).contains("return 7;"), "{rows:?}");
}

#[test]
fn arm_blx_rewalks_a_higher_seed_in_thumb_and_follows_its_bl() {
    let mut bytes = [0u8; 0x24];
    // 0x8000: push {lr}; blx 0x8012; pop {pc}.
    bytes[..12].copy_from_slice(&[
        0x00, 0x40, 0x2d, 0xe9, 0x01, 0x00, 0x00, 0xfb, 0x00, 0x80, 0xbd, 0xe8,
    ]);
    // 0x8012: push {lr}; bl 0x8020; pop {pc}. 0x8020: movs r0,#7; bx lr.
    bytes[0x12..0x1a].copy_from_slice(&[0x00, 0xb5, 0x00, 0xf0, 0x04, 0xf8, 0x00, 0xbd]);
    bytes[0x20..].copy_from_slice(&[0x07, 0x20, 0x70, 0x47]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();

    for seeds in [&["0x8000"][..], &["0x8000", "0x8012"], &["0x8012", "0x8000"]] {
        let rows = functions(image.path(), "decompile-all", "0x8000", "arm", seeds);
        assert!(code(&rows, 0x8020).contains("return 7;"), "{rows:?}");
    }
}

#[test]
fn thumb_blx_rewalks_a_lower_seed_in_arm_and_follows_its_bl() {
    let mut bytes = [0u8; 0x28];
    // 0x8000: push {lr}; bl 0x8010; add r0,r0,#1; pop {pc}.
    // 0x8010: mov r0,#7; bx lr.
    let arm = [0xe52de004, 0xeb000001, 0xe2800001, 0xe49df004, 0xe3a00007, 0xe12fff1e_u32];
    for (dst, word) in bytes.chunks_exact_mut(4).zip(arm) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    // 0x8020: push {lr}; blx 0x8000; pop {pc}.
    bytes[0x20..].copy_from_slice(&[0x00, 0xb5, 0xff, 0xf7, 0xee, 0xef, 0x00, 0xbd]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();

    for seeds in [&["0x8021"][..], &["0x8021", "0x8000"], &["0x8000", "0x8021"]] {
        let rows = functions(image.path(), "decompile-all", "0x8000", "thumb", seeds);
        assert!(code(&rows, 0x8010).contains("return 7;"), "{rows:?}");
    }
}

#[test]
fn wrong_arm_hint_keeps_stateful_sweep_candidates() {
    let mut bytes = [0u8; 0x44];
    // The supplied seed is a Thumb leaf at 0x8040, but the user chose A32.
    // Only the stateful sweep sees the earlier A32 veneer `blx 0x8022`.
    bytes[..4].copy_from_slice(&0xfb000006_u32.to_le_bytes());
    // Thumb at 0x8022: push {lr}; bl 0x8030; pop {pc}.
    bytes[0x22..0x2a].copy_from_slice(&[0x00, 0xb5, 0x00, 0xf0, 0x04, 0xf8, 0x00, 0xbd]);
    bytes[0x30..0x34].copy_from_slice(&[0x07, 0x20, 0x70, 0x47]);
    bytes[0x40..].copy_from_slice(&[0x03, 0x20, 0x70, 0x47]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();

    let rows = functions(image.path(), "functions", "0x8000", "arm", &["0x8041"]);
    let entries: Vec<_> = rows.iter().map(|row| row["address"].as_u64().unwrap()).collect();
    assert_eq!(entries, [0x8022, 0x8030, 0x8040]);
}

#[test]
fn thumb_callee_tail_after_an_operation_or_indirect_call_keeps_thumb() {
    // 0x8000: A32 push {r4,lr}; blx 0x8020; pop {r4,pc}.
    // 0x8020: Thumb push {r4,lr}; <op>; movs r0,#7; adds r0,#1; pop {r4,pc}.
    for op in [0x4798_u16 /* blx r3 */, 0xb672 /* cpsid i */] {
        let mut bytes = vec![0u8; 0x30];
        for (dst, word) in bytes.chunks_exact_mut(4).zip([0xe92d4010_u32, 0xfa000005, 0xe8bd8010]) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        for (dst, half) in bytes[0x20..].chunks_exact_mut(2).zip([0xb510_u16, op, 0x2007, 0x3001, 0xbd10]) {
            dst.copy_from_slice(&half.to_le_bytes());
        }
        let image = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(image.path(), bytes).unwrap();
        let rows = functions(image.path(), "decompile-all", "0x8000", "arm", &["0x8000"]);
        assert!(code(&rows, 0x8020).contains("return 8;"), "{op:#x}: {rows:?}");
    }
}

#[test]
fn a_decompiled_blx_does_not_carry_its_mode_past_the_next_entry() {
    let mut bytes = [0u8; 0x40];
    // 0x8000: Thumb push {r4,lr}; bl 0x8010; pop {r4,pc}, which nothing calls.
    bytes[..8].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x05, 0xf8, 0x10, 0xbd]);
    // 0x8010: Thumb push {r4,lr}; blx 0x8020; pop {r4,pc}, found by the sweep.
    bytes[0x10..0x18].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x06, 0xe8, 0x10, 0xbd]);
    // 0x8020: A32 add r0,r0,#1; bx lr. 0x8030: the Thumb seed, movs r0,#7; bx lr.
    for (dst, word) in bytes[0x20..0x28].chunks_exact_mut(4).zip([0xe2800001_u32, 0xe12fff1e]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes[0x30..0x34].copy_from_slice(&[0x07, 0x20, 0x70, 0x47]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();

    // The seeds never reach the BLX, so only decompiling 0x8010 commits A32
    // at 0x8020; that mode must stop before the seed at 0x8030.
    let rows = functions(image.path(), "decompile-all", "0x8000", "thumb", &["0x8031"]);
    assert!(code(&rows, 0x8020).contains("return a0 + 1;"), "{rows:?}");
    assert!(code(&rows, 0x8030).contains("return 7;"), "{rows:?}");
}

#[test]
fn a32_switch_cases_reached_only_through_the_table_keep_a32() {
    let mut bytes = vec![0u8; 0x40];
    // 0x8000: the Thumb seed, push {r4,lr}; blx 0x8010; pop {r4,pc}.
    bytes[..8].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x06, 0xe8, 0x10, 0xbd]);
    // 0x8010: A32 cmp r0,#1; addls pc,pc,r0,lsl #2; b 0x8034; b 0x8024;
    // b 0x802c; then mov r0,#5 / #9 / #0, each followed by bx lr. Only the
    // computed branch reaches the table and the first two cases.
    let words = [
        0xe3500001_u32, 0x908ff100, 0xea000005, 0xea000000, 0xea000001, 0xe3a00005, 0xe12fff1e,
        0xe3a00009, 0xe12fff1e, 0xe3a00000, 0xe12fff1e,
    ];
    for (dst, word) in bytes[0x10..].chunks_exact_mut(4).zip(words) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = functions(image.path(), "decompile-all", "0x8000", "thumb", &["0x8001"]);
    let code = code(&rows, 0x8010);
    assert!(code.contains("return 5;") && code.contains("return 9;"), "{rows:?}");
}

#[test]
fn an_entry_only_an_unreached_blx_switches_is_measured_in_that_mode() {
    let mut bytes = [0u8; 0x40];
    // 0x8000: Thumb push {r4,lr}; bl 0x8010; pop {r4,pc}, which nothing calls.
    bytes[..8].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x05, 0xf8, 0x10, 0xbd]);
    // 0x8010: Thumb push {r4,lr}; blx 0x8020; pop {r4,pc}, found by the sweep.
    bytes[0x10..0x18].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x06, 0xe8, 0x10, 0xbd]);
    // 0x8020: A32 mov r4,#0x1c00000; add r0,r0,r4; bx lr, whose first
    // halfword reads as a Thumb bx lr. 0x8030: the Thumb seed.
    for (dst, word) in bytes[0x20..0x2c].chunks_exact_mut(4).zip([0xe3a04770_u32, 0xe0800004, 0xe12fff1e]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes[0x30..0x34].copy_from_slice(&[0x07, 0x20, 0x70, 0x47]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), bytes).unwrap();
    let rows = functions(image.path(), "functions", "0x8000", "thumb", &["0x8031"]);
    let size = |address: u64| rows.iter().find(|row| row["address"].as_u64() == Some(address)).map(|row| row["size"].clone());
    assert_eq!(size(0x8020), Some(12.into()), "{rows:?}");
    assert_eq!(size(0x8030), Some(4.into()), "{rows:?}");
}

#[test]
fn a_declared_function_between_two_opposite_mode_callees_keeps_its_mode() {
    let mut bytes = vec![0u8; 0x340];
    // 0x8000: the A32 seed, push {r4,lr}; blx 0x8100; blx 0x8300; pop {r4,pc}.
    // The Thumb leaves movs r0,#1 / #2; bx lr sit at 0x8100 and 0x8300, and a
    // declared A32 add r0,r0,#3; bx lr that nothing calls at 0x8200.
    for (dst, word) in bytes.chunks_exact_mut(4).zip([0xe92d4010_u32, 0xfa00003d, 0xfa0000bc, 0xe8bd8010]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes[0x100..0x104].copy_from_slice(&[0x01, 0x20, 0x70, 0x47]);
    for (dst, word) in bytes[0x200..0x208].chunks_exact_mut(4).zip([0xe2800003_u32, 0xe12fff1e]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes[0x300..0x304].copy_from_slice(&[0x02, 0x20, 0x70, 0x47]);
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    for declared in ["0x8200", "0x8200-0x8208"] {
        let args = ["--entry", "0x8000", "--define-function", declared];
        let rows = run(image.path(), "decompile-all", "0x8000", "arm", &args);
        assert!(code(&rows, 0x8200).contains("return a0 + 3;"), "{declared}: {rows:?}");
    }

    // The mirror image: a Thumb seed BLXes two A32 leaves around a declared
    // Thumb adds r0,#3; bx lr.
    bytes.fill(0);
    bytes[..12].copy_from_slice(&[0x10, 0xb5, 0x00, 0xf0, 0x7e, 0xe8, 0x00, 0xf0, 0x7c, 0xe9, 0x10, 0xbd]);
    for (at, value) in [(0x100, 0xe3a00001_u32), (0x300, 0xe3a00002)] {
        for (dst, word) in bytes[at..at + 8].chunks_exact_mut(4).zip([value, 0xe12fff1e]) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
    }
    bytes[0x200..0x204].copy_from_slice(&[0x03, 0x30, 0x70, 0x47]);
    std::fs::write(image.path(), &bytes).unwrap();
    let args = ["--entry", "0x8001", "--define-function", "0x8201"];
    let rows = run(image.path(), "decompile-all", "0x8000", "thumb", &args);
    assert!(code(&rows, 0x8200).contains("return a0 + 3;"), "{rows:?}");
}

#[test]
fn raw_arm_sweep_filters_phantom_data_calls_and_measures_literal_trampoline() {
    let mut bytes = vec![0u8; 0x200];
    let write_words = |buf: &mut [u8], at: usize, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            let off = at + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    };

    // 0x0000: push {lr}; bl 0x0014; bl 0x0060; pop {pc}.
    write_words(&mut bytes, 0x0000, &[0xe92d_4000, 0xeb00_0002, 0xeb00_0014, 0xe8bd_8000]);
    // 0x0014: mov r0, #7; bx lr.
    write_words(&mut bytes, 0x0014, &[0xe3a0_0007, 0xe12f_ff1e]);
    // 0x0020 (uncalled): push {lr}; bl 0x0030; pop {pc} -> 0x0030 found by sweep.
    write_words(&mut bytes, 0x0020, &[0xe92d_4000, 0xeb00_0001, 0xe8bd_8000]);
    // 0x0030: mov r0, #42; bx lr.
    write_words(&mut bytes, 0x0030, &[0xe3a0_002a, 0xe12f_ff1e]);
    // 0x0040 (uncalled): cmp r0, #0; blne 0x0050; bx lr -> 0x0050 found via real conditional BL.
    write_words(&mut bytes, 0x0040, &[0xe350_0000, 0x1b00_0001, 0xe12f_ff1e]);
    // 0x0050: mov r0, #9; bx lr.
    write_words(&mut bytes, 0x0050, &[0xe3a0_0009, 0xe12f_ff1e]);
    // 0x0060 (trailing trampoline): ldr pc, [pc, #-4]; .word 0x40007e10.
    write_words(&mut bytes, 0x0060, &[0xe51f_f004, 0x4000_7e10]);

    // 0x00d0..0x00e8: bitmap data covering both 0x00d4 (4-byte) and 0x00d6 (2-byte aligned).
    bytes[0x00d0..0x00e8].copy_from_slice(&[
        0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00,
        0xfe, 0x20, 0xfe, 0x20, 0xfe, 0xc0, 0xcc, 0xc0, 0xa3,
    ]);
    // 0x0104: 4-byte-aligned BL in bitmap targeting 0x00d4.
    write_words(&mut bytes, 0x0100, &[0xfe00_fe00, 0xebff_fff2, 0xfe00_fe00]);
    // 0x0120: ASCII string targeted by a 4-byte-aligned BL at 0x0140.
    bytes[0x0120..0x013a].copy_from_slice(b"Hello, world! Font bitmap\0");
    write_words(&mut bytes, 0x0140, &[0xebff_fff6]);
    // 0x0154: conditional BL (`blvs`) inside ASCII targeting mid-function 0x0018.
    bytes[0x0150..0x0154].copy_from_slice(b"abcd");
    write_words(&mut bytes, 0x0154, &[0x6bff_ffaf]);
    bytes[0x0158..0x015c].copy_from_slice(b"efgh");
    // 0x0160: 4-byte-aligned BL targeting zero fill at 0x01a0.
    write_words(&mut bytes, 0x0160, &[0xeb00_000e]);
    // 0x0180: undecodable 0xffd3_fe00 followed at +2 (0x0182) by misaligned `bl 0x00d6`.
    bytes[0x0180..0x0186].copy_from_slice(&[0x00, 0xfe, 0xd3, 0xff, 0xff, 0xeb]);

    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    let specs = common::repo_root().join("specs");
    let (stdout, stderr, status) = common::run_kuna(&[
        "functions", image.path().to_str().unwrap(), "--json", "--raw-image", "--target",
        "ARM:LE:32:v4t:default", "--base", "0x0", "--isa", "arm", "--entry", "0x0",
        "--sleighpath", specs.to_str().unwrap(),
    ]);
    assert_eq!(status, 0, "{stderr}");
    let doc: Value = serde_json::from_str(&stdout).expect("functions JSON");
    let rows = doc["functions"].as_array().expect("functions array");
    let entries: Vec<(u64, u64)> = rows
        .iter()
        .map(|row| (row["address"].as_u64().unwrap(), row["size"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        entries,
        vec![(0x0000, 16), (0x0014, 8), (0x0020, 12), (0x0030, 8), (0x0050, 8), (0x0060, 8)],
        "{rows:?}"
    );
}

#[test]
fn raw_thumb_sweep_filters_phantom_data_calls() {
    let mut bytes = vec![0u8; 0x100];
    let write_halves = |buf: &mut [u8], at: usize, halves: &[u16]| {
        for (i, &h) in halves.iter().enumerate() {
            let off = at + i * 2;
            buf[off..off + 2].copy_from_slice(&h.to_le_bytes());
        }
    };

    // 0x0000 (seed): push {lr}; bl 0x0010; pop {pc}.
    write_halves(&mut bytes, 0x0000, &[0xb500, 0xf000, 0xf805, 0xbd00]);
    // 0x0010: movs r0, #1; bx lr.
    write_halves(&mut bytes, 0x0010, &[0x2001, 0x4770]);
    // 0x0020 (uncalled): push {lr}; bl 0x0030; pop {pc} -> 0x0020 found by prologue, 0x0030 by call/sweep.
    write_halves(&mut bytes, 0x0020, &[0xb500, 0xf000, 0xf805, 0xbd00]);
    // 0x0030: movs r0, #7; bx lr.
    write_halves(&mut bytes, 0x0030, &[0x2007, 0x4770]);

    // Phantom Thumb BLs in data flanked by benign halfwords so target validation is exercised:
    // 0x0050 -> 0x0080 (00 fe 00 fe bitmap / orphaned Thumb-1 BL suffix)
    write_halves(&mut bytes, 0x004e, &[0x46c0, 0xf000, 0xf816, 0x46c0]);
    // 0x0058 -> 0x0090 (zero fill)
    write_halves(&mut bytes, 0x0056, &[0x46c0, 0xf000, 0xf81a, 0x46c0]);
    // 0x0060 -> 0x00a0 (Thumb UDF)
    write_halves(&mut bytes, 0x005e, &[0x46c0, 0xf000, 0xf81e, 0x46c0]);
    // 0x0068 -> 0x0012 (mid-function `bx lr`) flanked by zero fill on both sides.
    write_halves(&mut bytes, 0x0068, &[0xf7ff, 0xffd3]);

    // Target regions in data:
    bytes[0x0080..0x0088].copy_from_slice(&[0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe]);
    write_halves(&mut bytes, 0x00a0, &[0xde00, 0xde00]);

    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    let specs = common::repo_root().join("specs");
    for target in ["ARM:LE:32:v4t:default", "ARM:LE:32:Cortex:default"] {
        let (stdout, stderr, status) = common::run_kuna(&[
            "functions", image.path().to_str().unwrap(), "--json", "--raw-image", "--target",
            target, "--base", "0x0", "--isa", "thumb", "--entry", "0x1",
            "--sleighpath", specs.to_str().unwrap(),
        ]);
        assert_eq!(status, 0, "{target}: {stderr}");
        let doc: Value = serde_json::from_str(&stdout).expect("functions JSON");
        let rows = doc["functions"].as_array().expect("functions array");
        let entries: Vec<u64> = rows.iter().map(|row| row["address"].as_u64().unwrap()).collect();
        assert_eq!(entries, vec![0x0000, 0x0010, 0x0020, 0x0030], "{target}: {rows:?}");
    }
}

#[test]
fn raw_thumb_discovers_indirect_pointer_table_and_prologue_functions() {
    const BASE: u32 = 0x0800_0000;
    let mut bytes = vec![0u8; 0x260];
    let write_halves = |buf: &mut [u8], at: usize, halves: &[u16]| {
        for (i, &h) in halves.iter().enumerate() {
            let off = at + i * 2;
            buf[off..off + 2].copy_from_slice(&h.to_le_bytes());
        }
    };
    let write_words = |buf: &mut [u8], at: usize, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            let off = at + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    };

    // 0x0800_0040 (seed): push {lr}; bl 0x0800_0050; pop {pc}.
    write_halves(&mut bytes, 0x0040, &[0xb500, 0xf000, 0xf805, 0xbd00]);
    // 0x0800_0050 (direct callee): movs r0, #1; bx lr.
    write_halves(&mut bytes, 0x0050, &[0x2001, 0x4770]);

    // 0x0800_0100 (table-only Cortex-M callback):
    // push {r4-r7, lr}; ldr r4, [pc, #260]; add.w r3, r4, r0, lsl #5;
    // ldrb.w r3, [r3, #0x454]; cbnz r3, +0x10; pop {r4-r7, pc}; movs r0, #1; pop {r4-r7, pc}.
    bytes[0x0100..0x0110].copy_from_slice(&[
        0xf0, 0xb5, 0x41, 0x4c, 0x04, 0xeb, 0x40, 0x13, 0x93, 0xf8, 0x54, 0x34, 0x03, 0xb9, 0xf0,
        0xbd,
    ]);
    write_halves(&mut bytes, 0x0110, &[0x2001, 0xbdf0]);
    write_words(&mut bytes, 0x0208, &[0x2000_0000]);

    // 0x0800_0120 (non-LR frame-prologue callback, table-only):
    // push {r4}; adds r4, r0, #3; mov r0, r4; pop {r4}; bx lr.
    write_halves(&mut bytes, 0x0120, &[0xb410, 0x1cc4, 0x4620, 0xbc10, 0x4770]);
    // 0x0800_0140 (frameless leaf callback, table-only): movs r0, #7; bx lr.
    write_halves(&mut bytes, 0x0140, &[0x2007, 0x4770]);
    // 0x0800_0160 (unreferenced LR-prologue function, no pointer word):
    // push {r4-r7, lr}; movs r0, #5; bl 0x0800_0180; pop {r4-r7, pc}.
    write_halves(&mut bytes, 0x0160, &[0xb5f0, 0x2005, 0xf000, 0xf80c, 0xbdf0]);
    // 0x0800_0180 (helper called by 0x0800_0160): adds r0, #2; bx lr.
    write_halves(&mut bytes, 0x0180, &[0x3002, 0x4770]);

    // Negative traps: mismatched unreferenced prologue and ASCII containing 0xb5.
    write_halves(&mut bytes, 0x01a0, &[0xb5f0, 0x2000, 0xbd10]);
    bytes[0x01c0..0x01d0].copy_from_slice(b"\x10\xb5Hello, world!\0");

    // Embedded function-pointer table at 0x0800_0220 (+ interior and ASCII pointers).
    write_words(
        &mut bytes,
        0x0220,
        &[BASE + 0x0101, BASE + 0x0121, BASE + 0x0141, BASE + 0x0103, BASE + 0x01c1],
    );

    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    let specs = common::repo_root().join("specs");
    let (stdout, stderr, status) = common::run_kuna(&[
        "functions", image.path().to_str().unwrap(), "--json", "--raw-image", "--target",
        "ARM:LE:32:Cortex:default", "--base", "0x08000000", "--isa", "thumb", "--entry",
        "0x08000041", "--sleighpath", specs.to_str().unwrap(),
    ]);
    assert_eq!(status, 0, "{stderr}");
    let doc: Value = serde_json::from_str(&stdout).expect("functions JSON");
    let rows = doc["functions"].as_array().expect("functions array");
    let entries: Vec<u64> = rows.iter().map(|row| row["address"].as_u64().unwrap()).collect();
    assert_eq!(
        entries,
        vec![
            0x0800_0040,
            0x0800_0050,
            0x0800_0100,
            0x0800_0120,
            0x0800_0140,
            0x0800_0160,
            0x0800_0180,
        ],
        "{rows:?}"
    );
}

#[test]
fn raw_arm_discovers_indirect_pointer_table_and_prologue_functions() {
    let mut bytes = vec![0u8; 0x200];
    let write_words = |buf: &mut [u8], at: usize, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            let off = at + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    };

    // 0x0000 (seed): push {lr}; bl 0x0010; pop {pc}.
    write_words(&mut bytes, 0x0000, &[0xe92d_4000, 0xeb00_0001, 0xe8bd_8000]);
    // 0x0010 (direct callee): mov r0, #1; bx lr.
    write_words(&mut bytes, 0x0010, &[0xe3a0_0001, 0xe12f_ff1e]);

    // 0x0040 (table-only A32 callback):
    // push {r4-r8, lr}; sub sp, sp, #40; mov r6, r0; mov r7, r2;
    // add r0, r6, r7; add sp, sp, #40; pop {r4-r8, pc}.
    bytes[0x0040..0x0050].copy_from_slice(&[
        0xf0, 0x41, 0x2d, 0xe9, 0x28, 0xd0, 0x4d, 0xe2, 0x00, 0x60, 0xa0, 0xe1, 0x02, 0x70, 0xa0,
        0xe1,
    ]);
    write_words(&mut bytes, 0x0050, &[0xe086_0007, 0xe28d_d028, 0xe8bd_81f0]);

    // 0x0080 (unreferenced A32 LR-prologue with interworking `ldmia {..,lr}; bx lr`):
    write_words(
        &mut bytes,
        0x0080,
        &[0xe92d_41f0, 0xe24d_d028, 0xe3a0_000b, 0xe28d_d028, 0xe8bd_41f0, 0xe12f_ff1e],
    );
    // 0x00c0 (frameless leaf callback, table-only): mov r0, #99; bx lr.
    write_words(&mut bytes, 0x00c0, &[0xe3a0_0063, 0xe12f_ff1e]);
    // 0x00e0 (non-LR frame-prologue callback, table-only):
    write_words(&mut bytes, 0x00e0, &[0xe24d_d010, 0xe3a0_0005, 0xe28d_d010, 0xe12f_ff1e]);

    // 0x0140: function-pointer table + small integers, interior pointers, and data pointers.
    write_words(
        &mut bytes,
        0x0140,
        &[0x0040, 0x00c0, 0x00e0, 0x0004, 0x0008, 0x0044, 0x0180, 0x01a0],
    );
    bytes[0x0180..0x01a0].copy_from_slice(b"ARM firmware rodata string!\0\0\0\0\0");
    bytes[0x01a0..0x01b8].copy_from_slice(&[
        0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x00, 0xfe, 0x20, 0xfe, 0x20,
        0xfe, 0xc0, 0xcc, 0xc0, 0xa3, 0x00, 0x00, 0x00, 0x00,
    ]);

    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    let specs = common::repo_root().join("specs");
    let (stdout, stderr, status) = common::run_kuna(&[
        "functions", image.path().to_str().unwrap(), "--json", "--raw-image", "--target",
        "ARM:LE:32:v4t:default", "--base", "0x0", "--isa", "arm", "--entry", "0x0",
        "--sleighpath", specs.to_str().unwrap(),
    ]);
    assert_eq!(status, 0, "{stderr}");
    let doc: Value = serde_json::from_str(&stdout).expect("functions JSON");
    let rows = doc["functions"].as_array().expect("functions array");
    let entries: Vec<(u64, u64)> = rows
        .iter()
        .map(|row| (row["address"].as_u64().unwrap(), row["size"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        entries,
        vec![(0x0000, 12), (0x0010, 8), (0x0040, 28), (0x0080, 24), (0x00c0, 8), (0x00e0, 16)],
        "{rows:?}"
    );
}

#[test]
fn raw_arm_preserves_arm_mode_against_spurious_candidate_blx() {
    let mut bytes = vec![0u8; 0x240];
    let write_words = |buf: &mut [u8], at: usize, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            let off = at + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    };
    let arm_bl = |site: usize, target: usize| -> u32 {
        let diff = (target as i64) - ((site as i64) + 8);
        0xeb00_0000 | (((diff >> 2) as u32) & 0x00ff_ffff)
    };
    let arm_blx = |site: usize, target: usize| -> u32 {
        let diff = (target as i64) - ((site as i64) + 8);
        let h = (((diff >> 1) & 1) as u32) << 24;
        0xfa00_0000 | h | (((diff >> 2) as u32) & 0x00ff_ffff)
    };

    // 0x0000 (seed): A32 push {lr}; bl 0x0010; blx 0x0020; pop {pc}.
    // Calling a real Thumb helper early must not flip the linear sweep to Thumb
    // across subsequent A32 code.
    write_words(
        &mut bytes,
        0x0000,
        &[0xe92d_4000, arm_bl(0x0004, 0x0010), arm_blx(0x0008, 0x0020), 0xe8bd_8000],
    );
    // 0x0010: A32 mov r0, #1; bx lr.
    write_words(&mut bytes, 0x0010, &[0xe3a0_0001, 0xe12f_ff1e]);
    // 0x0020: real Thumb helper: push {r4, lr}; movs r0, #7; pop {r4, pc}.
    bytes[0x0020..0x0026].copy_from_slice(&[0x10, 0xb5, 0x07, 0x20, 0x10, 0xbd]);

    // 0x0040 (132-byte A32 function, table-only, no direct BL caller):
    // push {r4-r8, lr}; sub sp, sp, #0x2b0; mov r6, r0; mov r8, r1; ...; add sp, sp, #0x2b0; pop {r4-r8, pc}.
    bytes[0x0040..0x0050].copy_from_slice(&[
        0xf0, 0x41, 0x2d, 0xe9, 0x2b, 0xde, 0x4d, 0xe2, 0x00, 0x60, 0xa0, 0xe1, 0x01, 0x80, 0xa0,
        0xe1,
    ]);
    for i in 0..27usize {
        let word = if i % 2 == 0 { 0xe086_0008 } else { 0xe280_0001 };
        write_words(&mut bytes, 0x0050 + i * 4, &[word]);
    }
    write_words(&mut bytes, 0x00bc, &[0xe28d_de2b, 0xe8bd_81f0]);

    // 0x0100 (16-byte A32 function whose Thumb misdecode accidentally terminates
    // cleanly at 14 bytes: `ands r0, r2; push.w {r0}; push.w {r0}; pop.w {r4, pc}`).
    write_words(&mut bytes, 0x0100, &[0xe92d_4010, 0xe92d_0001, 0xe8bd_0001, 0xe8bd_8010]);

    // 0x0120 (unreached A32 caller): push {lr}; bl 0x0140; pop {pc}.
    write_words(&mut bytes, 0x0120, &[0xe92d_4000, arm_bl(0x0124, 0x0140), 0xe8bd_8000]);
    // 0x0140 (frameless A32 leaf called by both BL 0x0140 and spurious BLX 0x0140):
    // mov r0, #9; bx lr.
    write_words(&mut bytes, 0x0140, &[0xe3a0_0009, 0xe12f_ff1e]);

    // 0x0150 (unreached A32 caller): push {lr}; blx 0x0160; pop {pc}.
    write_words(&mut bytes, 0x0150, &[0xe92d_4000, arm_blx(0x0154, 0x0160), 0xe8bd_8000]);
    // 0x0160 (real unreached Thumb function): push {r4, lr}; movs r0, #5; pop {r4, pc}.
    bytes[0x0160..0x0166].copy_from_slice(&[0x10, 0xb5, 0x05, 0x20, 0x10, 0xbd]);

    // 0x0180: pointer table referencing 0x0040 and 0x0100.
    write_words(&mut bytes, 0x0180, &[0x0040, 0x0100]);
    // 0x01a0: spurious A32 BLX words in data targeting 0x0040, 0x0100, and 0x0140.
    write_words(
        &mut bytes,
        0x01a0,
        &[
            0xe1a0_0000,
            arm_blx(0x01a4, 0x0040),
            arm_blx(0x01a8, 0x0100),
            arm_blx(0x01ac, 0x0140),
            0xe1a0_0000,
        ],
    );

    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), &bytes).unwrap();
    let specs = common::repo_root().join("specs");
    for target in ["ARM:LE:32:v7:default", "ARM:LE:32:v4t:default"] {
        let (stdout, stderr, status) = common::run_kuna(&[
            "functions", image.path().to_str().unwrap(), "--json", "--raw-image", "--target",
            target, "--base", "0x0", "--isa", "arm", "--entry", "0x0",
            "--sleighpath", specs.to_str().unwrap(),
        ]);
        assert_eq!(status, 0, "{target}: {stderr}");
        let doc: Value = serde_json::from_str(&stdout).expect("functions JSON");
        let rows = doc["functions"].as_array().expect("functions array");
        let size = |address: u64| {
            rows.iter()
                .find(|row| row["address"].as_u64() == Some(address))
                .and_then(|row| row["size"].as_u64())
        };
        assert_eq!(size(0x0040), Some(132), "{target}: {rows:?}");
        assert_eq!(size(0x0100), Some(16), "{target}: {rows:?}");
        assert_eq!(size(0x0140), Some(8), "{target}: {rows:?}");
        if target == "ARM:LE:32:v7:default" {
            assert_eq!(size(0x0160), Some(6), "{target}: {rows:?}");
        }
    }

    let rows = functions(image.path(), "decompile-all", "0x0", "arm", &["0x0"]);
    assert!(!code(&rows, 0x0040).is_empty(), "{rows:?}");
    assert!(code(&rows, 0x0140).contains("return 9;"), "{rows:?}");
}
