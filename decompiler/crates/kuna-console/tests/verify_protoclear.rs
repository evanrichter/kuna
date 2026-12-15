//! `Architecture::clear_function_prototype_pieces_at` withdraws a prototype
//! parked on a function symbol: both the callee and its callers decompile as
//! they did before the park, memoized callee-prototype snapshots invalidate,
//! and parking a prototype again applies again.
//!
//! Reuses existing `kuna-analysis/tests/fixtures/` binaries (`fauxware` and
//! `cppproto_x86_64`).

use std::path::PathBuf;
use std::rc::Rc;

use kuna_base::address::Address;
use kuna_console::engine::{bootstrap_from_object, ConsoleProgram, EntrySelector};
use kuna_console::project::decompile_targets;
use kuna_decomp::dtype::type_metatype;
use kuna_decomp::fspec::PrototypePieces;

fn load_fixture(name: &str) -> ConsoleProgram {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();
    let specs = root.join("specs").to_str().unwrap().to_string();
    let path = root
        .join("decompiler/crates/kuna-analysis/tests/fixtures")
        .join(name);
    let mut prog = bootstrap_from_object(path.to_str().unwrap(), "", &[specs])
        .unwrap_or_else(|e| panic!("bootstrap {name} fixture with built processor specs: {e}"));
    prog.commit_pending_analysis().expect("analysis commit succeeds");
    prog
}

fn decompile(prog: &mut ConsoleProgram, func: &str) -> String {
    let entry = prog
        .resolve_entry(&EntrySelector::Name(func.to_string()))
        .expect("function in fixture");
    let funcs = decompile_targets(prog, vec![entry], false, false, false);
    funcs[0].code.clone().expect("decompiled C")
}

/// `authenticate` declared as taking three `uint8` and returning `uint1`:
/// distinct from the recovered two-pointer `int` signature in both caller and callee.
fn odd_authenticate(prog: &ConsoleProgram) -> PrototypePieces {
    let types = prog.arch().types();
    let wide = types.get_base(8, type_metatype::TYPE_UINT).unwrap();
    PrototypePieces {
        name: "authenticate".into(),
        outtype: Some(types.get_base(1, type_metatype::TYPE_UINT).unwrap()),
        intypes: vec![wide.clone(), wide.clone(), wide],
        first_var_arg_slot: -1,
        ..Default::default()
    }
}

#[test]
fn a_cleared_callee_prototype_leaves_its_callers_as_they_were() {
    let mut prog = load_fixture("fauxware");
    prog.arch_mut().set_symbol_snapshot_cache(true);
    let authenticate = prog.lookup_symbol("authenticate").expect("authenticate in fixture");
    assert!(prog
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&authenticate)
        .is_none());

    let before_caller = decompile(&mut prog, "main");
    let before_callee = decompile(&mut prog, "authenticate");

    let pieces = odd_authenticate(&prog);
    prog.arch_mut()
        .set_function_prototype_pieces_at(&authenticate, pieces.clone());
    assert!(prog
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&authenticate)
        .is_some());

    // Snapshot cache reuses the parked handle across reads until cleared.
    let h1 = prog.arch().build_arch_handle();
    let h2 = prog.arch().build_arch_handle();
    assert!(Rc::ptr_eq(&h1.callee_protos, &h2.callee_protos));
    assert!(h1.callee_proto_pieces(&authenticate).is_some());

    let parked_caller = decompile(&mut prog, "main");
    let parked_callee = decompile(&mut prog, "authenticate");
    assert_ne!(
        parked_caller, before_caller,
        "parked prototype did not affect caller:\n{parked_caller}"
    );
    assert_ne!(
        parked_callee, before_callee,
        "parked prototype did not affect callee:\n{parked_callee}"
    );

    prog.arch_mut()
        .clear_function_prototype_pieces_at(&authenticate);
    assert!(prog
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&authenticate)
        .is_none());
    let h3 = prog.arch().build_arch_handle();
    assert!(!Rc::ptr_eq(&h2.callee_protos, &h3.callee_protos));
    assert!(h3.callee_proto_pieces(&authenticate).is_none());
    assert_eq!(decompile(&mut prog, "main"), before_caller);
    assert_eq!(decompile(&mut prog, "authenticate"), before_callee);

    // Clearing again when nothing is parked is an idempotent no-op.
    prog.arch_mut()
        .clear_function_prototype_pieces_at(&authenticate);
    assert!(prog
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&authenticate)
        .is_none());
    assert_eq!(decompile(&mut prog, "main"), before_caller);
    assert_eq!(decompile(&mut prog, "authenticate"), before_callee);

    // Re-parking (by name or by address) applies again cleanly, and clearing undoes by-name too.
    prog.arch_mut()
        .set_function_prototype_pieces("authenticate", pieces.clone());
    assert_eq!(decompile(&mut prog, "main"), parked_caller);
    assert_eq!(decompile(&mut prog, "authenticate"), parked_callee);

    prog.arch_mut()
        .clear_function_prototype_pieces_at(&authenticate);
    assert_eq!(decompile(&mut prog, "main"), before_caller);
    assert_eq!(decompile(&mut prog, "authenticate"), before_callee);

    prog.arch_mut()
        .set_function_prototype_pieces_at(&authenticate, pieces);
    assert_eq!(decompile(&mut prog, "main"), parked_caller);
    assert_eq!(decompile(&mut prog, "authenticate"), parked_callee);
}

#[test]
fn clearing_where_no_function_starts_changes_nothing() {
    let mut prog = load_fixture("fauxware");
    prog.arch_mut().set_symbol_snapshot_cache(true);
    let before = decompile(&mut prog, "main");
    let gen_before = prog.arch().symboltab.kuna_generation();
    let h_before = prog.arch().build_arch_handle();

    let inside = &prog.lookup_symbol("main").expect("main in fixture") + 1;
    prog.arch_mut().clear_function_prototype_pieces_at(&inside);
    prog.arch_mut()
        .clear_function_prototype_pieces_at(&Address::new_invalid());

    assert_eq!(prog.arch().symboltab.kuna_generation(), gen_before);
    let h_after = prog.arch().build_arch_handle();
    assert!(Rc::ptr_eq(&h_before.callee_protos, &h_after.callee_protos));
    assert_eq!(decompile(&mut prog, "main"), before);
}

#[test]
fn clearing_withdraws_analysis_installed_library_and_nested_dwarf_prototypes() {
    // 1. Library-table prototype on an import (`open` in `fauxware`).
    let mut prog = load_fixture("fauxware");
    let open = prog.lookup_symbol("open").expect("open import in fixture");
    assert!(
        prog.arch()
            .symboltab
            .function_proto_pieces_across_scopes(&open)
            .is_some(),
        "expected analysis to park a library prototype on `open`"
    );
    let before = decompile(&mut prog, "authenticate");
    prog.arch_mut().clear_function_prototype_pieces_at(&open);
    assert!(prog
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&open)
        .is_none());
    let after = decompile(&mut prog, "authenticate");
    assert_ne!(
        after, before,
        "clearing library prototype on `open` did not affect `authenticate`:\n{after}"
    );

    // 2. Nested-scope C++ DWARF prototype (`Account::deposit` in `cppproto_x86_64`).
    let mut cpp = load_fixture("cppproto_x86_64");
    let deposit_entry = cpp
        .resolve_entry(&EntrySelector::Name("Account::deposit".to_string()))
        .expect("Account::deposit in cppproto_x86_64");
    let deposit_addr = deposit_entry.addr.clone();
    assert!(
        cpp.arch()
            .symboltab
            .function_proto_pieces_across_scopes(&deposit_addr)
            .is_some(),
        "expected DWARF prototype parked on nested-scope Account::deposit"
    );
    let with_dwarf = decompile(&mut cpp, "Account::deposit");
    assert!(
        with_dwarf.contains("Account::deposit(Account *this,int4 amount)"),
        "expected DWARF signature before clear:\n{with_dwarf}"
    );

    cpp.arch_mut()
        .clear_function_prototype_pieces_at(&deposit_addr);
    assert!(cpp
        .arch()
        .symboltab
        .function_proto_pieces_across_scopes(&deposit_addr)
        .is_none());
    let without_dwarf = decompile(&mut cpp, "Account::deposit");
    assert!(
        !without_dwarf.contains("Account::deposit(Account *this,int4 amount)"),
        "expected cleared nested-scope DWARF prototype to fall back:\n{without_dwarf}"
    );
}

#[test]
fn clearing_prunes_deferred_arm_float_library_prototypes_for_target_only() {
    let mut prog = load_fixture("fauxware");
    let authenticate = prog.lookup_symbol("authenticate").expect("authenticate in fixture");
    let accepted = prog.lookup_symbol("accepted").expect("accepted in fixture");
    let auth_pieces = odd_authenticate(&prog);
    let mut accepted_pieces = auth_pieces.clone();
    accepted_pieces.name = "accepted".into();

    prog.arch_mut().arm_float_library_prototypes = vec![
        (Some(authenticate.clone()), auth_pieces.clone()),
        (None, auth_pieces),
        (Some(accepted), accepted_pieces.clone()),
        (None, accepted_pieces),
    ];

    prog.arch_mut()
        .clear_function_prototype_pieces_at(&authenticate);

    let remaining = &prog.arch().arm_float_library_prototypes;
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().all(|(_, p)| p.name == "accepted"));
}
