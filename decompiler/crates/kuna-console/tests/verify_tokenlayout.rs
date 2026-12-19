//! Captured tokens carry `PrintC`'s line-local formatting groups
//! (`groups_opened` / `groups_closed`) and soft line-break hints
//! (`break_before`: [`TokenBreak`]), leaving the plain C output unchanged.
//!
//! The fixture `libwire_x86_64.so` is a `-O1` shared library: `checksum`,
//! `transmit`, and `send_request` exercise assignments, nested expressions,
//! and calls.

use std::collections::BTreeMap;
use std::path::PathBuf;

use kuna_console::engine::{bootstrap_from_object, EntrySelector};
use kuna_decomp::decompile_drive::{decompile_func_full, print_c, print_c_with_srcmap};
use kuna_decomp::prettyprint::{EmitToken, TokenBreak};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
}

fn check(function: &str) -> (String, Vec<EmitToken>) {
    let root = repo_root();
    let specs = root.join("specs").to_str().unwrap().to_string();
    let path = root.join("decompiler/crates/kuna-analysis/tests/fixtures/libwire_x86_64.so");
    let mut prog = bootstrap_from_object(path.to_str().unwrap(), "", &[specs])
        .expect("bootstrap fixture with built processor specs");
    let entry = prog.resolve_body_entry(&EntrySelector::parse(function)).expect("entry");
    let fd = decompile_func_full(prog.arch_mut(), &entry.name, entry.addr, 0, &[], None)
        .expect("decompile");
    let plain = print_c(prog.arch_mut(), &fd);
    let (code, _, tokens) = print_c_with_srcmap(prog.arch_mut(), &fd);
    assert_eq!(code, plain, "{function}: capturing tokens changed the C text");
    assert!(!tokens.is_empty(), "{function}: captured no tokens");

    let mut by_line: BTreeMap<usize, Vec<&EmitToken>> = BTreeMap::new();
    for tok in &tokens {
        by_line.entry(tok.line).or_default().push(tok);
    }

    let mut max_depth: i32 = 0;
    for (line, line_tokens) in by_line {
        let mut depth: i32 = 0;
        for (i, tok) in line_tokens.iter().enumerate() {
            if i == 0 {
                assert_eq!(
                    tok.break_before, None,
                    "{function}: line {line} first token {:?} carried a break in:\n{code}",
                    tok.text
                );
            }
            depth += i32::from(tok.groups_opened);
            if depth > max_depth {
                max_depth = depth;
            }
            depth -= i32::from(tok.groups_closed);
            assert!(
                depth >= 0,
                "{function}: line {line} negative group depth after {:?} in:\n{code}",
                tok.text
            );
        }
        assert_eq!(
            depth, 0,
            "{function}: line {line} unbalanced group depth {depth} in:\n{code}"
        );
    }

    assert!(
        max_depth >= 2,
        "{function}: expected nested expression groups (max_depth >= 2), got {max_depth} in:\n{code}"
    );
    (code, tokens)
}

#[test]
fn token_layout_groups_and_breaks_match_printc() {
    let mut seen_bumps: Vec<TokenBreak> = Vec::new();
    for name in ["checksum", "transmit", "send_request"] {
        let (code, tokens) = check(name);
        let bumps: Vec<TokenBreak> = tokens
            .iter()
            .filter_map(|t| t.break_before)
            .filter(|b| b.bump > 0)
            .collect();
        assert!(
            !bumps.is_empty(),
            "{name}: expected non-zero TokenBreak bump hints in:\n{code}"
        );
        seen_bumps.extend(bumps);
    }
    assert!(
        seen_bumps.iter().any(|b| b.bump == 5),
        "expected assignment bump == 5 among {seen_bumps:?}"
    );
    assert!(
        seen_bumps.iter().any(|b| b.bump == 10),
        "expected call argument bump == 10 among {seen_bumps:?}"
    );
}
