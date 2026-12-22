//! One large container can be an operand any number of times. Copying it for
//! each of them must stop at the element work limit, and looking at its type
//! must not copy it at all.
use std::time::{Duration, Instant};
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

struct UnmeteredHost;
impl VmHost for UnmeteredHost {}

#[derive(Default)]
struct ChiHost(u64);
impl VmHost for ChiHost {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.0 += cost;
        Ok(())
    }
}

fn run(body: &str) -> Result<VmValue, String> {
    run_on(&mut UnmeteredHost, body)
}

fn run_on(host: &mut impl VmHost, body: &str) -> Result<VmValue, String> {
    let fields: String = (0..500)
        .map(|i| format!("'a{i}': {{'type': str}}, "))
        .collect();
    let source = format!(
        "E = LogEvent('E', {{{fields}}})\n\n\
         @export\ndef go(n: int):\n    a = [1] * n\n    {body}\n"
    );
    let ir = lower_source_to_ir("con_copies", &source, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(host, "go", vec![VmValue::Int(100_000.into())], vec![])
        .map_err(|error| error.to_string())
}

#[test]
fn a_call_stops_copying_its_arguments_at_the_work_limit() {
    for body in [
        "return len(*[a] * 100)",
        "return dict(**{str(i): a for i in range(100)})",
        "E(*[a] * 100)",
    ] {
        let error = run(body).unwrap_err();
        assert!(error.contains("element work limit"), "{body}: {error}");
    }
    assert_eq!(run("return len(a)"), Ok(VmValue::Int(100_000.into())));
}

#[test]
fn a_type_check_does_not_copy_the_value_for_every_type() {
    let started = Instant::now();
    assert_eq!(
        run("return isinstance(a, (int,) * 5_000)"),
        Ok(VmValue::Bool(false))
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn reading_an_object_costs_its_size() {
    let cost = |body: &str| {
        let mut host = ChiHost::default();
        run_on(&mut host, body).unwrap();
        host.0
    };
    // Raw chi of one `read` of the object that `make` binds to `x`.
    let one = |make: &str, read: &str| {
        cost(&format!("{make}; {read}; {read}")) - cost(&format!("{make}; {read}"))
    };
    let exception = |args: usize| one(&format!("x = Exception(*[1] * {args})"), "y = not x");
    assert!(exception(10_001) >= exception(1) + 10_000 * 24);
    let descriptor = |attributes: usize| {
        let set: String = (0..attributes).map(|i| format!("; x.a{i} = 1")).collect();
        let make = format!("x = importlib.Func('go', args=()){set}");
        (one(&make, "y = x.a0"), one(&make, "x.a0 = 2"))
    };
    let (few, many) = (descriptor(1), descriptor(501));
    assert!(many.0 >= few.0 + 500 * 24, "{few:?} {many:?}");
    assert!(many.1 >= few.1 + 500 * 24, "{few:?} {many:?}");
}

#[test]
fn a_large_definition_or_iterator_is_not_copied_for_every_use() {
    for body in [
        "x = zip(*[[]] * n)\n    for i in range(2_000):\n        all(x)",
        "for i in range(100_000):\n        x = not E",
    ] {
        let started = Instant::now();
        run(body).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "{body}");
    }
}
