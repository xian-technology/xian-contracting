//! What a statement costs follows from what it does, not only from its node:
//! a source line can hold thousands of targets, a function thousands of
//! locals, and a literal or a name tens of thousands of bytes.
use std::time::{Duration, Instant};
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{parse_module_ir, ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

#[derive(Default)]
struct ChiHost(u64);
impl VmHost for ChiHost {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.0 += cost;
        Ok(())
    }
}

fn parse(source: &str) -> Result<ModuleIr, String> {
    let ir = lower_source_to_ir("con_source", source, &CompileOptions::default()).unwrap();
    parse_module_ir(&ir.to_string()).map_err(|error| error.to_string())
}

fn load(source: &str) -> Result<VmInstance, String> {
    VmInstance::new(parse(source)?, Default::default()).map_err(|error| error.to_string())
}

/// Raw chi and time of `body`, run `n` times after `locals` assignments.
fn cost(locals: usize, body: &str, n: i64) -> (u64, Duration) {
    let locals: String = (0..locals).map(|i| format!("    a{i} = {i}\n")).collect();
    let mut vm = load(&format!(
        "@export\ndef go(n: int):\n{locals}    for i in range(n):\n        {body}\n    return a0\n"
    ))
    .unwrap();
    let mut host = ChiHost::default();
    let started = Instant::now();
    let result = vm.call_function(&mut host, "go", vec![VmValue::Int(n.into())], vec![]);
    let elapsed = started.elapsed();
    assert_eq!(result.unwrap(), VmValue::Int(0.into()));
    (host.0, elapsed)
}

#[test]
fn a_comprehension_does_not_copy_the_locals_of_its_function() {
    let body = "x = [[a0 for a0 in []] for a1 in [1]]";
    let (_, few) = cost(2, body, 500);
    let (_, many) = cost(2_500, body, 500);
    assert!(
        many < 10 * few + Duration::from_millis(100),
        "{few:?} {many:?}"
    );
}

#[test]
fn a_module_statement_does_not_copy_the_globals() {
    // Every transaction runs the module body of each contract it loads.
    let loading = |globals: usize, statements: usize| {
        let globals: String = (0..globals).map(|i| format!("g{i} = {i}\n")).collect();
        let source = format!(
            "{globals}{}@export\ndef go():\n    return 0\n",
            "pass\n".repeat(statements)
        );
        let module = parse(&source).unwrap();
        let started = Instant::now();
        VmInstance::new(module, Default::default()).unwrap();
        started.elapsed()
    };
    let (apart, together) = (loading(2_000, 0) + loading(0, 3_000), loading(2_000, 3_000));
    assert!(
        together < 4 * apart + Duration::from_millis(100),
        "{apart:?} {together:?}"
    );
}

#[test]
fn every_target_of_an_assignment_and_a_comprehension_is_charged() {
    let names = |separator: &str| {
        (0..1_000)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>()
            .join(separator)
    };
    let one = |body: &str| cost(1, body, 2).0 - cost(1, body, 1).0;
    assert!(one(&format!("{} = 1", names(" = "))) > 1_000 * 64);
    assert!(one(&format!("x = [1 for ({}) in []]", names(", "))) > 1_000 * 24);
}

#[test]
fn a_literal_is_charged_by_its_size() {
    let one = |text: &str| {
        let body = format!("x = '{text}'");
        cost(1, &body, 2).0 - cost(1, &body, 1).0
    };
    let short = one("a");
    assert_eq!(one(&"a".repeat(63)), short);
    assert_eq!(one(&"a".repeat(64_000)), short + 1_000 * 24);
}

#[test]
fn a_name_has_a_bounded_length() {
    let source = |length: usize| {
        let name = "q".repeat(length);
        format!("@export\ndef go():\n    {name} = 1\n    return {name}\n")
    };
    assert!(load(&source(511)).is_ok());
    let error = load(&source(512)).err().unwrap();
    assert!(error.contains("exceeds 511 bytes"), "{error}");
}
