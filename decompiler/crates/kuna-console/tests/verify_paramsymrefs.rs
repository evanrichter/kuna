//! A token that prints a parameter, in the prototype or the body, carries the
//! id of the parameter's `function_parameter` Symbol ([`EmitToken::symref`]);
//! no other token carries a parameter's id, and capturing it leaves the C text
//! unchanged.
//!
//! The fixture `libwire_x86_64.so` is a `-O1` shared library: `checksum` reads
//! both of its parameters in a loop, and `transmit` and `send_request` read
//! their one parameter's fields.

use std::collections::BTreeMap;
use std::path::PathBuf;

use kuna_console::engine::{bootstrap_from_object, EntrySelector};
use kuna_decomp::database::symbol_category;
use kuna_decomp::decompile_drive::{decompile_func_full, print_c, print_c_with_srcmap};
use kuna_decomp::prettyprint::TokenKind;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
}

fn check(function: &str) {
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
    assert_eq!(code, plain, "capturing tokens changed the C text");

    let scope = fd.get_scope_local().expect("local scope");
    let parameters: BTreeMap<String, u64> = scope
        .named_symbol_storage()
        .into_iter()
        .filter_map(|(symbol, _, _, name)| {
            let (id, category) = scope.symbol_id_and_category(symbol);
            (category == symbol_category::FUNCTION_PARAMETER).then_some((name, id))
        })
        .collect();
    assert!(!parameters.is_empty(), "{function} has no parameter in:\n{code}");
    let mut in_body = 0;
    for token in tokens.iter().filter(|t| t.kind == TokenKind::Variable) {
        match parameters.get(&token.text) {
            Some(id) => {
                assert_eq!(token.symref, Some(*id), "{function}: {:?} in:\n{code}", token.text);
                if !token.in_proto {
                    in_body += 1;
                }
            }
            None => assert!(
                token.symref.is_none_or(|id| !parameters.values().any(|p| *p == id)),
                "{function}: {:?} carries a parameter's id in:\n{code}",
                token.text
            ),
        }
    }
    assert!(in_body > 0, "{function} reads no parameter in:\n{code}");
}

#[test]
fn parameter_tokens_name_their_symbol() {
    check("checksum");
    check("transmit");
    check("send_request");
}
