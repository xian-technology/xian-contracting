//! One large container can be an operand any number of times. Copying it for
//! each of them must stop at the element work limit, and looking at its type
//! must not copy it at all.
use std::time::{Duration, Instant};
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmHost, VmInstance, VmValue};

struct UnmeteredHost;
impl VmHost for UnmeteredHost {}

fn run(body: &str) -> Result<VmValue, String> {
    let source = format!(
        "E = LogEvent('E', {{'a': {{'type': str}}}})\n\n\
         @export\ndef go(n: int):\n    a = [1] * n\n    {body}\n"
    );
    let ir = lower_source_to_ir("con_copies", &source, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(
            &mut UnmeteredHost,
            "go",
            vec![VmValue::Int(100_000.into())],
            vec![],
        )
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
