//! The price of an event follows its work: every field is looked up among the
//! others, so the work grows with the square of the field count, not faster.
use std::time::Instant;
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

#[derive(Default)]
struct MeteredHost(u64);
impl VmHost for MeteredHost {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.0 += cost;
        Ok(())
    }
}

const EMITS: usize = 50;

fn module(fields: usize, value: &str) -> ModuleIr {
    let schema: String = (0..fields)
        .map(|n| {
            format!(
                "'field{n}': {{'type': (str, int, decimal), 'idx': {}}}, ",
                if n < 3 { "True" } else { "False" }
            )
        })
        .collect();
    let data: String = (0..fields)
        .map(|n| format!("'field{n}': value, "))
        .collect();
    let source = format!(
        "Sent = LogEvent(event='Sent', params={{{schema}}})\n\n@export\ndef emit(times: int):\n    value = {value}\n    for n in range(times):\n        Sent({{{data}}})\n\n@export\ndef base(times: int):\n    total = 0\n    for n in range(times * 200):\n        total += n * 3 % 7\n    return total\n"
    );
    let ir = lower_source_to_ir("con_events", &source, &CompileOptions::default()).unwrap();
    serde_json::from_value(ir).unwrap()
}

/// Raw cost of loading the contract, of `EMITS` calls, and seconds per unit.
fn measure(module: &ModuleIr, function: &str) -> (u64, u64, f64) {
    (0..3)
        .map(|_| {
            let mut loading = MeteredHost::default();
            let mut instance =
                VmInstance::new_with_host(module.clone(), Default::default(), &mut loading)
                    .unwrap();
            let mut host = MeteredHost::default();
            let started = Instant::now();
            instance
                .call_function(
                    &mut host,
                    function,
                    vec![VmValue::Int(EMITS.into())],
                    vec![],
                )
                .unwrap();
            (
                loading.0,
                host.0,
                started.elapsed().as_secs_f64() / host.0 as f64,
            )
        })
        .min_by(|left, right| left.2.total_cmp(&right.2))
        .unwrap()
}

#[test]
fn twice_the_fields_cost_at_most_about_four_times_as_much() {
    let (load, emit, _) = measure(&module(16, "'0123456789abcdef'"), "emit");
    let (load_twice, emit_twice, _) = measure(&module(32, "'0123456789abcdef'"), "emit");
    assert!(
        emit_twice > emit * 2 && emit_twice < emit * 5,
        "{emit} {emit_twice}"
    );
    assert!(
        load_twice > load * 2 && load_twice < load * 5,
        "{load} {load_twice}"
    );
}

#[test]
fn an_event_costs_what_it_takes_to_run() {
    let mut failures = vec![];
    for fields in [1, 8, 64, 200] {
        for value in [
            "1",
            "'0123456789abcdef'",
            "'x' * 1000",
            "10 ** 60",
            "decimal('1.123456789012345678')",
        ] {
            let module = module(fields, value);
            let relative = measure(&module, "emit").2 / measure(&module, "base").2;
            println!("{fields:4} {value:22} {relative:6.2}x");
            if relative > 5.0 {
                failures.push(format!("{fields} fields of {value}: {relative:.1}x"));
            }
        }
    }
    assert!(failures.is_empty(), "under-metered events: {failures:?}");
}
