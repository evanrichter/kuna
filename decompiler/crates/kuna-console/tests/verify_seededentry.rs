//! A function entry seeded before the analysis commit starts discovery, in the
//! mode it states, on an ELF and on a headerless image; `remove_function`
//! takes a function back out.
//!
//! Fixture: `seededentry_le32`, a stripped ARM32 ELF whose `_start` returns at
//! once, followed by a Thumb caller and callee and an A32 caller and callee that
//! nothing names or reaches.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use kuna_base::address::Address;
use kuna_console::engine::{ArmIsa, Bootstrap, ConsoleProgram, LoadEntry, LoadMap, LoadRegion};
use kuna_console::project::{decompile_entry, DecompileOptions};
use kuna_decomp::kuna_loadoptions::LoadOptions;
use kuna_decomp::kuna_memoryspecs::SpecRoot;

const START: u64 = 0x10100;
const THUMB_CALLER: u64 = 0x10110;
const THUMB_CALLEE: u64 = 0x10120;
const ARM_CALLER: u64 = 0x10130;
const ARM_CALLEE: u64 = 0x10140;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
}

fn specs() -> [SpecRoot; 1] {
    [repo_root().join("specs").into()]
}

fn fixture() -> PathBuf {
    repo_root().join("decompiler/crates/kuna-analysis/tests/fixtures/seededentry_le32")
}

fn commit(mut prog: ConsoleProgram) -> ConsoleProgram {
    prog.arch_mut().set_kuna_option("fast_funcdisc", "on").unwrap();
    prog.commit_pending_analysis().unwrap();
    prog
}

/// The fixture, with `seeds` seeded before the commit.
fn elf(seeds: &[(u64, Option<ArmIsa>)]) -> ConsoleProgram {
    let mut prog = Bootstrap::new(&specs())
        .options(&LoadOptions::default())
        .object(fixture().to_str().unwrap())
        .unwrap();
    for &(vma, isa) in seeds {
        let at = code(&prog, vma);
        prog.seed_function(at, isa).unwrap();
    }
    commit(prog)
}

/// `image` at 0 as one executable region in `isa`, with the load map's
/// `entries`, and `seeds` seeded before the commit.
fn raw(image: &[u8], isa: ArmIsa, entries: &[u64], seeds: &[(u64, Option<ArmIsa>)]) -> ConsoleProgram {
    let bytes: Arc<[u8]> = image.into();
    let mut map = LoadMap::new().region(LoadRegion::bytes(0, bytes).executable(true));
    for &entry in entries {
        map = map.entry(LoadEntry::new(entry));
    }
    let mut prog = Bootstrap::new(&specs())
        .target("ARM:LE:32:v8")
        .arm_isa(Some(isa))
        .options(&LoadOptions::default())
        .memory_map("image.bin", &map)
        .unwrap();
    for &(vma, isa) in seeds {
        let at = code(&prog, vma);
        prog.seed_function(at, isa).unwrap();
    }
    commit(prog)
}

fn code(prog: &ConsoleProgram, vma: u64) -> Address {
    Address::new(Rc::clone(prog.arch().manage().get_default_code_space().unwrap()), vma)
}

fn functions(prog: &ConsoleProgram) -> Vec<(u64, u64)> {
    prog.function_entries_executable().into_iter().map(|e| (e.addr.get_offset(), e.size)).collect()
}

fn listed(prog: &ConsoleProgram, vma: u64) -> bool {
    functions(prog).iter().any(|&(at, _)| at == vma)
}

fn extent(prog: &ConsoleProgram, vma: u64) -> u64 {
    functions(prog).into_iter().find(|&(at, _)| at == vma).unwrap().1
}

fn thumb_at(prog: &ConsoleProgram, vma: u64) -> bool {
    let at = code(prog, vma);
    prog.arch().with_context_db_mut(|db| db.get_variable_value(b"TMode", &at)).unwrap() == 1
}

fn decompile(prog: &mut ConsoleProgram, vma: u64) -> String {
    let entry = prog
        .function_entries_canonical()
        .into_iter()
        .find(|e| e.addr.get_offset() == vma)
        .unwrap_or_else(|| panic!("no function at {vma:#x}"));
    let result = decompile_entry(prog, entry, &DecompileOptions::default());
    result.code.unwrap_or_else(|| panic!("{vma:#x}: {:?}", result.error))
}

fn decodes(c: &str) -> bool {
    !c.contains("halt_") && !c.contains("Bad instruction")
}

#[test]
fn an_elf_walk_starts_from_a_seeded_entry() {
    let plain = elf(&[]);
    for vma in [THUMB_CALLER, THUMB_CALLEE, ARM_CALLER, ARM_CALLEE] {
        assert!(!listed(&plain, vma), "{vma:#x} is reached by nothing");
    }
    let mut seeded = elf(&[(ARM_CALLER, None)]);
    assert!(listed(&seeded, ARM_CALLER));
    assert!(listed(&seeded, ARM_CALLEE), "the walk follows the seed's call");
    assert_eq!(extent(&seeded, ARM_CALLER), ARM_CALLEE - ARM_CALLER);
    assert!(decompile(&mut seeded, ARM_CALLER).contains("sub_10140();"));
    assert!(decompile(&mut seeded, ARM_CALLEE).contains("return 0x2a;"));
}

#[test]
fn a_thumb_seed_decodes_as_thumb_with_its_callee() {
    let mut prog = elf(&[(THUMB_CALLER, Some(ArmIsa::Thumb))]);
    assert!(listed(&prog, THUMB_CALLEE), "the walk follows the Thumb bl");
    for vma in [THUMB_CALLER, THUMB_CALLER + 2, THUMB_CALLER + 6, THUMB_CALLEE, THUMB_CALLEE + 2] {
        assert!(thumb_at(&prog, vma), "{vma:#x}");
    }
    assert!(!thumb_at(&prog, START));
    assert!(!thumb_at(&prog, ARM_CALLER));
    let caller = decompile(&mut prog, THUMB_CALLER);
    assert!(caller.contains("sub_10120();") && decodes(&caller), "{caller}");
    assert!(decompile(&mut prog, THUMB_CALLEE).contains("return 7;"));
    assert!(decodes(&decompile(&mut prog, START)));
}

/// A32 at 0 (`bx lr`); Thumb at 0x100 (`push {lr}; bl 0x110; pop {pc}`) and
/// 0x110 (`bx lr`); A32 at 0x120 (`mov r0,#1; bx lr`).
fn arm_image_with_thumb() -> Vec<u8> {
    let mut image = vec![0u8; 0x130];
    image[0..4].copy_from_slice(&0xe12f_ff1eu32.to_le_bytes());
    for (i, h) in [0xb500u16, 0xf000, 0xf805, 0xbd00].iter().enumerate() {
        image[0x100 + 2 * i..0x102 + 2 * i].copy_from_slice(&h.to_le_bytes());
    }
    image[0x110..0x112].copy_from_slice(&0x4770u16.to_le_bytes());
    image[0x120..0x124].copy_from_slice(&0xe3a0_0001u32.to_le_bytes());
    image[0x124..0x128].copy_from_slice(&0xe12f_ff1eu32.to_le_bytes());
    image
}

/// Thumb at 0 (`bx lr`); A32 at 0x100 (`push {lr}; bl 0x110; pop {pc}`) and
/// 0x110 (`bx lr`); Thumb at 0x120 (`movs r0,#1; bx lr`).
fn thumb_image_with_arm() -> Vec<u8> {
    let mut image = vec![0u8; 0x130];
    image[0..2].copy_from_slice(&0x4770u16.to_le_bytes());
    for (i, w) in [0xe52d_e004u32, 0xeb00_0001, 0xe49d_f004].iter().enumerate() {
        image[0x100 + 4 * i..0x104 + 4 * i].copy_from_slice(&w.to_le_bytes());
    }
    image[0x110..0x114].copy_from_slice(&0xe12f_ff1eu32.to_le_bytes());
    image[0x120..0x122].copy_from_slice(&0x2001u16.to_le_bytes());
    image[0x122..0x124].copy_from_slice(&0x4770u16.to_le_bytes());
    image
}

#[test]
fn a_headerless_seed_keeps_its_mode_past_the_images_own() {
    let cases = [
        (ArmIsa::Arm, ArmIsa::Thumb, arm_image_with_thumb(), vec![0, 0x120]),
        (ArmIsa::Thumb, ArmIsa::Arm, thumb_image_with_arm(), vec![0, 0x120]),
    ];
    for (isa, mode, image, entries) in cases {
        let plain = raw(&image, isa, &entries, &[]);
        assert!(!listed(&plain, 0x110), "{isa:?}");
        let mut prog = raw(&image, isa, &entries, &[(0x100, Some(mode))]);
        assert!(listed(&prog, 0x100) && listed(&prog, 0x110), "{isa:?}: {:?}", functions(&prog));
        let thumb = mode == ArmIsa::Thumb;
        assert_eq!(thumb_at(&prog, 0x100), thumb, "{isa:?}");
        assert_eq!(thumb_at(&prog, 0x110), thumb, "{isa:?}");
        assert_eq!(thumb_at(&prog, 0x120), !thumb, "{isa:?}");
        let caller = decompile(&mut prog, 0x100);
        assert!(caller.contains("sub_110();") && decodes(&caller), "{isa:?}: {caller}");
        assert!(decompile(&mut prog, 0x110).contains("return;"), "{isa:?}");
        assert!(decompile(&mut prog, 0x120).contains("return 1;"), "{isa:?}");
    }
}

#[test]
fn removing_a_seeded_function_restores_the_inventory_and_the_mode() {
    let plain = elf(&[]);
    let mut prog = elf(&[]);
    let at = code(&prog, THUMB_CALLER);
    prog.seed_function(at, Some(ArmIsa::Thumb)).unwrap();
    assert!(thumb_at(&prog, THUMB_CALLER));
    assert_eq!(extent(&prog, START), THUMB_CALLER - START);
    assert!(prog.remove_function(THUMB_CALLER).unwrap());
    assert_eq!(functions(&prog), functions(&plain));
    assert!(!thumb_at(&prog, THUMB_CALLER));
    assert!(!prog.is_declared_entry(THUMB_CALLER));
    assert!(!prog.remove_function(THUMB_CALLER).unwrap());
}

#[test]
fn removing_a_discovered_function_lets_the_one_before_it_run_on() {
    let mut prog = elf(&[(ARM_CALLER, None)]);
    assert!(prog.remove_function(ARM_CALLEE).unwrap());
    assert!(!listed(&prog, ARM_CALLEE));
    assert!(prog.function_entries_canonical().iter().all(|e| e.addr.get_offset() != ARM_CALLEE));
    assert!(extent(&prog, ARM_CALLER) > ARM_CALLEE - ARM_CALLER);
}

/// [`arm_image_with_thumb`] with the Thumb caller's `bl` made a `blx` to an A32
/// callee (`bx lr`) at 0x110.
fn arm_image_with_thumb_blx() -> Vec<u8> {
    let mut image = arm_image_with_thumb();
    image[0x102..0x106].copy_from_slice(&[0x00, 0xf0, 0x06, 0xe8]);
    image[0x110..0x114].copy_from_slice(&0xe12f_ff1eu32.to_le_bytes());
    image
}

/// [`thumb_image_with_arm`] with the A32 caller's `bl` made a `blx` to a Thumb
/// callee (`bx lr`) at 0x110.
fn thumb_image_with_arm_blx() -> Vec<u8> {
    let mut image = thumb_image_with_arm();
    image[0x104..0x108].copy_from_slice(&0xfa00_0001u32.to_le_bytes());
    image[0x110..0x114].copy_from_slice(&[0x70, 0x47, 0, 0]);
    image
}

#[test]
fn a_seeds_mode_stops_at_a_blx() {
    let cases = [
        (ArmIsa::Arm, ArmIsa::Thumb, arm_image_with_thumb_blx()),
        (ArmIsa::Thumb, ArmIsa::Arm, thumb_image_with_arm_blx()),
    ];
    for (isa, mode, image) in cases {
        let mut prog = raw(&image, isa, &[0, 0x120], &[(0x100, Some(mode))]);
        let thumb = mode == ArmIsa::Thumb;
        assert_eq!(thumb_at(&prog, 0x100), thumb, "{isa:?}");
        assert_eq!(thumb_at(&prog, 0x110), !thumb, "{isa:?}: the blx callee keeps the image's mode");
        let caller = decompile(&mut prog, 0x100);
        assert!(caller.contains("sub_110();") && decodes(&caller), "{isa:?}: {caller}");
        assert!(decompile(&mut prog, 0x110).contains("return;"), "{isa:?}");
    }
}

#[test]
fn removing_a_seed_after_the_commit_restores_the_images_mode() {
    for (isa, mode, image) in [
        (ArmIsa::Arm, ArmIsa::Thumb, arm_image_with_thumb()),
        (ArmIsa::Thumb, ArmIsa::Arm, thumb_image_with_arm()),
    ] {
        let mut prog = raw(&image, isa, &[0, 0x120], &[(0x100, Some(mode))]);
        assert!(prog.remove_function(0x100).unwrap());
        for at in [0x100, 0x110, 0x120] {
            assert_eq!(thumb_at(&prog, at), isa == ArmIsa::Thumb, "{isa:?} {at:#x}");
        }
    }
}
