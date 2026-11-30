//! `ConsoleProgram::decompile_with_input_types` retypes a parameter found by its
//! storage at entry, keeps the other parameters, reports one outcome per input,
//! and leaves nothing behind for the next decompile.
//! `decompile_with_input_and_local_types` also retypes locals by the names a
//! pass with the parameter types printed, widens a scalar stack local into
//! free frame bytes, and rejects a scalar retype the returned C does not
//! declare.
//!
//! The fixture `libwire_x86_64.so` is a `-O1` shared library whose functions
//! take a `struct Request *` in `RDI` (see its `.c`); `libwire_i386.so` is its
//! 32-bit build, which passes every parameter on the stack.
//! `stackwiden_x86_64.so` reads halfwords and a float back from records a callee
//! fills.

use std::path::PathBuf;
use std::rc::Rc;

use kuna_base::address::Address;
use kuna_console::engine::{bootstrap_from_object, ConsoleProgram};
use kuna_console::grammar::{parse_c, parse_type, DataOrg};
use kuna_console::kuna_inputtypes::InputTypeOutcome;
use kuna_decomp::decompile_drive::print_c;
use kuna_decomp::dtype::Datatype;

fn libwire() -> ConsoleProgram {
    fixture("libwire_x86_64.so")
}

fn fixture(name: &str) -> ConsoleProgram {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap();
    let specs = root.join("specs").to_str().unwrap().to_string();
    let path = root.join("decompiler/crates/kuna-analysis/tests/fixtures").join(name);
    let mut prog = bootstrap_from_object(path.to_str().unwrap(), "", &[specs])
        .expect("bootstrap fixture with built processor specs");
    prog.commit_pending_analysis().expect("analysis commit succeeds");
    prog
}

fn ctype(prog: &ConsoleProgram, decl: &str) -> Rc<Datatype> {
    let (addr_size, word_size) = prog.arch().data_org();
    let org = DataOrg { addr_size, word_size };
    let types = prog.arch().types();
    if decl.starts_with("Request") && parse_type("Request", types, org).is_err() {
        parse_c(
            "struct Request { uint4 kind; void *payload; uint4 length; uint2 flags; uint2 attempts; int4 status; };",
            types,
            org,
            &[],
            |_, _| Ok(()),
        )
        .expect("struct Request parses");
    }
    parse_type(decl, types, org).expect("type parses").0
}

fn register(prog: &ConsoleProgram, name: &str) -> Address {
    let storage = prog.arch().translate().get_register(name).expect("x86-64 register");
    Address::new(storage.space.expect("register space"), storage.offset)
}

/// Decompile `func` with `inputs` (register name, C type) and return its C and
/// the outcomes.
fn decompile(prog: &mut ConsoleProgram, func: &str, inputs: &[(&str, &str)]) -> (String, Vec<InputTypeOutcome>) {
    let entry = prog.find_entry_by_name(func).expect("function in fixture");
    let inputs: Vec<(Address, Rc<Datatype>)> =
        inputs.iter().map(|(reg, decl)| (register(prog, reg), ctype(prog, decl))).collect();
    let (fd, outcomes) = prog.decompile_with_input_types(&entry, &inputs).expect("decompile succeeds");
    (print_c(prog.arch_mut(), &fd), outcomes)
}

fn signature<'a>(code: &'a str, func: &str) -> &'a str {
    code.lines().find(|line| line.contains(&format!("{func}("))).unwrap_or_else(|| panic!("no {func} signature in:\n{code}"))
}

#[test]
fn send_request_reads_payload_through_a_retyped_parameter() {
    let mut prog = libwire();
    let (code, outcomes) = decompile(&mut prog, "send_request", &[("RDI", "Request *")]);
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    assert!(code.contains("a0->payload"), "no a0->payload in:\n{code}");
    assert!(signature(&code, "send_request").contains("(Request *a0)"), "in:\n{code}");
}

#[test]
fn init_request_keeps_every_other_parameter() {
    let mut prog = libwire();
    let (untyped, _) = decompile(&mut prog, "init_request", &[]);
    let (code, outcomes) = decompile(&mut prog, "init_request", &[("RDI", "Request *")]);
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    let before = signature(&untyped, "init_request");
    let after = signature(&code, "init_request");
    assert_eq!(after.matches(',').count(), 3, "four parameters in:\n{code}");
    assert!(after.contains("(Request *a0,"), "in:\n{code}");
    assert_eq!(after.split_once(',').unwrap().1, before.split_once(',').unwrap().1, "the other parameters changed");
    for field in ["kind", "payload", "length", "flags", "attempts", "status"] {
        assert!(code.contains(&format!("a0->{field} = ")), "no a0->{field} store in:\n{code}");
    }
}

#[test]
fn a_type_where_no_parameter_lives_is_rejected_with_a_reason() {
    let mut prog = libwire();
    let (untyped, _) = decompile(&mut prog, "kind_weight", &[]);
    let (code, outcomes) = decompile(&mut prog, "kind_weight", &[("R9", "uint8")]);
    match outcomes.as_slice() {
        [InputTypeOutcome::Rejected(reason)] => assert!(reason.contains("R9"), "reason names no storage: {reason}"),
        other => panic!("expected one rejection, got {other:?}"),
    }
    assert_eq!(code, untyped, "a rejected input changed the C");
}

#[test]
fn a_type_of_another_width_is_rejected_with_a_reason() {
    let mut prog = libwire();
    let (code, outcomes) = decompile(&mut prog, "kind_weight", &[("RDI", "Request *")]);
    match outcomes.as_slice() {
        [InputTypeOutcome::Rejected(reason)] => assert!(reason.contains("4 bytes"), "reason: {reason}"),
        other => panic!("expected one rejection, got {other:?} in:\n{code}"),
    }
}

#[test]
fn a_second_input_at_the_same_storage_is_rejected() {
    let mut prog = libwire();
    let (code, outcomes) = decompile(&mut prog, "send_request", &[("RDI", "Request *"), ("RDI", "char *")]);
    assert_eq!(outcomes[0], InputTypeOutcome::Applied, "in:\n{code}");
    assert!(matches!(&outcomes[1], InputTypeOutcome::Rejected(reason) if reason.contains("RDI")), "{outcomes:?}");
    assert!(code.contains("a0->payload"), "the first input lost in:\n{code}");
}

#[test]
fn a_retype_leaves_nothing_behind() {
    let mut prog = libwire();
    let (before, _) = decompile(&mut prog, "send_request", &[]);
    assert!(signature(&before, "send_request").contains("struct_0 *a0"), "in:\n{before}");
    decompile(&mut prog, "send_request", &[("RDI", "Request *")]);
    let (after, outcomes) = decompile(&mut prog, "send_request", &[]);
    assert!(outcomes.is_empty());
    assert_eq!(after, before, "the retype changed the next untyped decompile");
}

#[test]
fn a_retype_leaves_nothing_behind_for_other_functions() {
    let mut prog = libwire();
    let funcs = ["transmit", "send_request", "init_request"];
    let before: Vec<String> = funcs.iter().map(|func| decompile(&mut prog, func, &[]).0).collect();
    for func in funcs {
        let (code, outcomes) = decompile(&mut prog, func, &[("RDI", "Request *")]);
        assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    }
    let after: Vec<String> = funcs.iter().map(|func| decompile(&mut prog, func, &[]).0).collect();
    for ((func, before), after) in funcs.iter().zip(&before).zip(&after) {
        assert_eq!(after, before, "retyping changed the next untyped decompile of {func}");
    }
}

/// A stack slot as its offset from the stack pointer at entry.
fn stack(prog: &ConsoleProgram, offset: i64) -> Address {
    let space = prog.arch().manage().get_stack_space().expect("stack space");
    Address::new(Rc::clone(space), space.wrap_offset(offset as u64))
}

#[test]
fn a_stack_parameter_is_found_by_its_offset_at_entry() {
    let mut prog = fixture("libwire_i386.so");
    let entry = prog.find_entry_by_name("init_request").expect("function in fixture");
    let inputs = [
        (stack(&prog, 4), ctype(&prog, "Request *")),
        (stack(&prog, 12), ctype(&prog, "char *")),
        (stack(&prog, -8), ctype(&prog, "uint4")),
    ];
    let (fd, outcomes) = prog.decompile_with_input_types(&entry, &inputs).expect("decompile succeeds");
    let code = print_c(prog.arch_mut(), &fd);
    assert_eq!(outcomes[..2], [InputTypeOutcome::Applied, InputTypeOutcome::Applied], "in:\n{code}");
    assert!(matches!(&outcomes[2], InputTypeOutcome::Rejected(reason) if reason.contains("stack-0x8")), "{outcomes:?}");
    assert!(signature(&code, "init_request").contains("(Request *a0,unsigned int a1,char *a2,"), "in:\n{code}");
    assert!(code.contains("a0->payload = a2"), "in:\n{code}");
}

/// Decompile `func` retyping the locals the first pass printed as each name,
/// and return its C, the first pass's C, and the local outcomes.
fn decompile_locals(prog: &mut ConsoleProgram, func: &str, locals: &[(&str, &str)]) -> (String, String, Vec<InputTypeOutcome>) {
    let entry = prog.find_entry_by_name(func).expect("function in fixture");
    let locals: Vec<(String, Rc<Datatype>)> =
        locals.iter().map(|(name, decl)| (name.to_string(), ctype(prog, decl))).collect();
    let mut first = String::new();
    let mut name_locals = |arch: &mut kuna_decomp::architecture::Architecture, fd: &kuna_decomp::funcdata::Funcdata| {
        first = print_c(arch, fd);
        locals.clone()
    };
    let (fd, outcomes, local_outcomes) =
        prog.decompile_with_input_and_local_types(&entry, &[], &mut name_locals).expect("decompile succeeds");
    assert!(outcomes.is_empty());
    (print_c(prog.arch_mut(), &fd), first, local_outcomes)
}

#[test]
fn a_local_named_as_the_first_pass_printed_it_is_retyped() {
    let mut prog = libwire();
    let (untyped, _) = decompile(&mut prog, "checksum", &[]);
    assert!(untyped.contains("uint1 *v2;"), "in:\n{untyped}");
    let (code, first, outcomes) = decompile_locals(&mut prog, "checksum", &[("v2", "char *")]);
    assert_eq!(first, untyped, "the first pass is the untyped decompile");
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    assert!(code.contains("char *v2;"), "in:\n{code}");
}

#[test]
fn a_local_of_another_width_a_missing_name_and_a_repeat_are_rejected() {
    let mut prog = libwire();
    let (untyped, _) = decompile(&mut prog, "checksum", &[]);
    let (code, _, outcomes) =
        decompile_locals(&mut prog, "checksum", &[("v2", "uint2"), ("v99", "uint4"), ("v1", "int4"), ("v1", "uint4")]);
    assert!(matches!(&outcomes[0], InputTypeOutcome::Rejected(reason) if reason.contains("8 bytes")), "{outcomes:?}");
    assert!(matches!(&outcomes[1], InputTypeOutcome::Rejected(reason) if reason.contains("v99")), "{outcomes:?}");
    assert_eq!(outcomes[2], InputTypeOutcome::Applied, "in:\n{code}");
    assert!(matches!(&outcomes[3], InputTypeOutcome::Rejected(reason) if reason.contains("v1")), "{outcomes:?}");
    let (after, _) = decompile(&mut prog, "checksum", &[]);
    assert_eq!(after, untyped, "the retype changed the next untyped decompile");
}

#[test]
fn locals_are_named_in_a_pass_that_has_the_parameter_types() {
    let mut prog = libwire();
    let (typed, _) = decompile(&mut prog, "transmit", &[("RDI", "Request *")]);
    assert!(signature(&typed, "transmit").contains("Request *a0"), "in:\n{typed}");
    let entry = prog.find_entry_by_name("transmit").expect("function in fixture");
    let inputs = [(register(&prog, "RDI"), ctype(&prog, "Request *"))];
    let (uint4, int4) = (ctype(&prog, "uint4"), ctype(&prog, "int4"));

    // A local whose type is refused leaves the C the parameter alone gives.
    let mut seen = String::new();
    let mut name_locals = |arch: &mut kuna_decomp::architecture::Architecture, fd: &kuna_decomp::funcdata::Funcdata| {
        seen = print_c(arch, fd);
        vec![("v99".to_string(), Rc::clone(&uint4))]
    };
    let (fd, outcomes, locals) =
        prog.decompile_with_input_and_local_types(&entry, &inputs, &mut name_locals).expect("decompile succeeds");
    let code = print_c(prog.arch_mut(), &fd);
    assert_eq!(outcomes, [InputTypeOutcome::Applied]);
    assert!(matches!(&locals[..], [InputTypeOutcome::Rejected(_)]), "{locals:?}");
    assert_eq!(seen, typed, "the locals were named in C without the parameter's type");
    assert_eq!(code, typed);

    // A local retyped beside the parameter keeps both.
    let local = typed
        .lines()
        .find_map(|line| line.trim().strip_prefix("uint4 ").and_then(|rest| rest.split(';').next()))
        .unwrap_or_else(|| panic!("no uint4 local in:\n{typed}"))
        .to_string();
    let mut name_locals = |arch: &mut kuna_decomp::architecture::Architecture, fd: &kuna_decomp::funcdata::Funcdata| {
        seen = print_c(arch, fd);
        vec![(local.clone(), Rc::clone(&int4))]
    };
    let (fd, outcomes, locals) =
        prog.decompile_with_input_and_local_types(&entry, &inputs, &mut name_locals).expect("decompile succeeds");
    let code = print_c(prog.arch_mut(), &fd);
    assert_eq!(seen, typed);
    assert_eq!((outcomes, locals), (vec![InputTypeOutcome::Applied], vec![InputTypeOutcome::Applied]), "in:\n{code}");
    assert!(signature(&code, "transmit").contains("Request *a0"), "in:\n{code}");
    assert!(code.contains(&format!("int4 {local};")), "in:\n{code}");
}

/// Decompile `func` with `inputs` and `output` as its return type, and return
/// its C, the input outcomes and the output's.
fn decompile_returning(
    prog: &mut ConsoleProgram,
    func: &str,
    inputs: &[(&str, &str)],
    output: &str,
) -> (String, Vec<InputTypeOutcome>, Option<InputTypeOutcome>) {
    let entry = prog.find_entry_by_name(func).expect("function in fixture");
    let inputs: Vec<(Address, Rc<Datatype>)> =
        inputs.iter().map(|(reg, decl)| (register(prog, reg), ctype(prog, decl))).collect();
    let output = ctype(prog, output);
    let (fd, outcomes, locals, output) =
        prog.decompile_with_types(&entry, &inputs, Some(&output), None).expect("decompile succeeds");
    assert!(locals.is_empty());
    (print_c(prog.arch_mut(), &fd), outcomes, output)
}

#[test]
fn a_return_type_keeps_the_recovered_parameters() {
    let mut prog = libwire();
    let (untyped, _) = decompile(&mut prog, "init_request", &[]);
    let (code, outcomes, output) = decompile_returning(&mut prog, "init_request", &[], "char *");
    assert!(outcomes.is_empty());
    assert_eq!(output, Some(InputTypeOutcome::Applied), "in:\n{code}");
    let before = signature(&untyped, "init_request");
    let after = signature(&code, "init_request");
    assert!(after.starts_with("char * init_request("), "in:\n{code}");
    assert_eq!(after.split_once('(').unwrap().1, before.split_once('(').unwrap().1, "the parameters changed");
}

#[test]
fn a_return_type_and_a_parameter_type_apply_together() {
    let mut prog = libwire();
    let (code, outcomes, output) = decompile_returning(&mut prog, "transmit", &[("RDI", "Request *")], "uint4");
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    assert_eq!(output, Some(InputTypeOutcome::Applied), "in:\n{code}");
    assert!(signature(&code, "transmit").contains("uint4 transmit(Request *a0)"), "in:\n{code}");
}

#[test]
fn a_return_type_leaves_nothing_behind() {
    let mut prog = libwire();
    let funcs = ["transmit", "send_request"];
    let before: Vec<String> = funcs.iter().map(|func| decompile(&mut prog, func, &[]).0).collect();
    let (code, _, output) = decompile_returning(&mut prog, "transmit", &[], "char *");
    assert_eq!(output, Some(InputTypeOutcome::Applied), "in:\n{code}");
    let after: Vec<String> = funcs.iter().map(|func| decompile(&mut prog, func, &[]).0).collect();
    assert_eq!(after, before, "the return type changed a later decompile");
}

/// The local the C declares with the stack slot at `offset` from the stack
/// pointer at entry among its storage (`// dx | stack - 0x12`).
fn local_at(code: &str, offset: &str) -> String {
    let slot = format!("stack - {offset}");
    code.lines()
        .find(|line| line.split_once(" // ").is_some_and(|(_, storage)| storage.split(" | ").any(|s| s == slot)))
        .and_then(|line| line.split(';').next())
        .and_then(|decl| decl.rsplit([' ', '*']).next())
        .unwrap_or_else(|| panic!("no local at stack - {offset} in:\n{code}"))
        .to_string()
}

/// Decompile `func` retyping the local the first pass declares at each stack
/// offset, and return its C, the first pass's C, and the local outcomes.
fn decompile_stack_locals(
    prog: &mut ConsoleProgram,
    func: &str,
    locals: &[(&str, &str)],
) -> (String, String, Vec<InputTypeOutcome>) {
    let entry = prog.find_entry_by_name(func).expect("function in fixture");
    let locals: Vec<(String, Rc<Datatype>)> =
        locals.iter().map(|(offset, decl)| (offset.to_string(), ctype(prog, decl))).collect();
    let mut first = String::new();
    let mut name_locals = |arch: &mut kuna_decomp::architecture::Architecture, fd: &kuna_decomp::funcdata::Funcdata| {
        first = print_c(arch, fd);
        locals.iter().map(|(offset, ct)| (local_at(&first, offset), Rc::clone(ct))).collect()
    };
    let (fd, outcomes, local_outcomes) =
        prog.decompile_with_input_and_local_types(&entry, &[], &mut name_locals).expect("decompile succeeds");
    assert!(outcomes.is_empty());
    (print_c(prog.arch_mut(), &fd), first, local_outcomes)
}

#[test]
fn a_scalar_widens_a_stack_local_into_free_frame_bytes() {
    let mut prog = fixture("stackwiden_x86_64.so");
    let (code, first, outcomes) = decompile_stack_locals(&mut prog, "sum", &[("0x12", "uint8")]);
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    let count = local_at(&first, "0x12");
    assert_eq!(local_at(&code, "0x12"), count, "in:\n{code}");
    assert!(code.contains(&format!("uint8 {count};")), "not declared at its new type in:\n{code}");
    let tag = local_at(&first, "0x14");
    assert_eq!(local_at(&code, "0x14"), tag, "the neighbour went in:\n{code}");
}

#[test]
fn a_scalar_that_would_cover_another_variable_is_rejected() {
    let mut prog = fixture("stackwiden_x86_64.so");
    let (code, first, outcomes) = decompile_stack_locals(&mut prog, "sum", &[("0x14", "uint8")]);
    assert!(
        matches!(&outcomes[..], [InputTypeOutcome::Rejected(reason)]
            if reason == "Storage is 2 bytes, the stated type is 8 and would cover another variable at stack-0x12"),
        "{outcomes:?}"
    );
    assert_eq!(code, first, "a rejected retype changed the C");
}

#[test]
fn a_scalar_retype_the_c_does_not_declare_is_rejected() {
    // `sub_7110` merges the eight-byte local at stack-0xa0 with `esi`; the
    // retype goes through, and C still declares it at eight bytes.
    let mut prog = fixture("../../../../../tests/bug-repro/grep");
    let (code, _, outcomes) = decompile_stack_locals(&mut prog, "sub_7110", &[("0xa0", "int4")]);
    assert!(
        matches!(&outcomes[..], [InputTypeOutcome::Rejected(reason)]
            if reason == "The decompile declares the local at stack-0xa0 at 8 bytes"),
        "{outcomes:?} in:\n{code}"
    );
}

#[test]
fn a_float_read_widens_only_to_a_floating_type() {
    // `level` reads the 4-byte float at stack-0x14 back from a record; the
    // 8 bytes after it are free. C reads the old bytes of a widened local
    // through a cast, which would convert an integer to float.
    let mut prog = fixture("stackwiden_x86_64.so");
    let (code, first, outcomes) = decompile_stack_locals(&mut prog, "level", &[("0x14", "uint8")]);
    assert!(
        matches!(&outcomes[..], [InputTypeOutcome::Rejected(reason)]
            if reason == "Storage is 4 bytes, the stated type is 8 and the code reads the storage as a floating-point value"),
        "{outcomes:?}"
    );
    assert_eq!(code, first, "a rejected retype changed the C");
    let (code, first, outcomes) = decompile_stack_locals(&mut prog, "level", &[("0x14", "float8")]);
    assert_eq!(outcomes, [InputTypeOutcome::Applied], "in:\n{code}");
    let reading = local_at(&first, "0x14");
    assert!(code.contains(&format!("float8 {reading};")), "not declared at its new type in:\n{code}");
    assert!(code.contains(&format!("*(float4 *)&{reading}")), "the float is not read from its bytes in:\n{code}");
}
