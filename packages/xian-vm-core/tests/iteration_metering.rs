//! Every item an iterator yields is charged, whatever consumes it.
//!
//! A builtin consumer (`all`, `extend`, `bytes(reversed(b))`) charges
//! nothing of its own per item. Yielding was free for ranges, so
//! `all(range(1, 10**30))` never ended and never ran out of chi, and for
//! views and sequences, which a loop can read again and again. Each yielded
//! item costs one unit, as each item of a list or string copy does.
//! Comparing a source `EXTRA` items longer cancels every per-call cost
//! except the per-item work.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

/// Raw chi per element-work unit.
const ELEMENT_WORK: u64 = 24;
const BASE: i64 = 64;
const EXTRA: i64 = 6_400;

const SOURCE: &str = r#"
@export
def construct(n: int):
    return len(bytearray(b'a' * n))

@export
def reverse(n: int):
    return len(bytes(reversed(b'a' * n)))

@export
def mapped(n: int):
    return len(bytes(map(abs, b'a' * n)))

@export
def filtered(n: int):
    return len(bytes(filter(None, bytearray(n))))

@export
def listed(n: int):
    return len(list(b'a' * n))

@export
def all_range(n: int):
    return all(range(1, n))

@export
def all_filtered(n: int):
    return all(filter(None, range(1, n)))

@export
def all_zipped(n: int):
    return all(zip(range(n), range(n)))

@export
def in_reversed(n: int):
    return 0 in reversed(range(1, n))

@export
def extended(n: int):
    items = []
    items.extend(reversed(range(n)))
    return len(items)

@export
def added(n: int):
    items = []
    items += reversed(range(n))
    return len(items)

@export
def all_list(n: int):
    return all([1] * n) and all(reversed([1] * n))

@export
def all_view(n: int):
    return all({str(i): 1 for i in range(n)}.values())
"#;

#[derive(Default)]
struct MeteredHost {
    raw_cost: u64,
}

impl VmHost for MeteredHost {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.raw_cost += cost;
        Ok(())
    }
}

fn module() -> ModuleIr {
    let ir = lower_source_to_ir("con_bytes", SOURCE, &CompileOptions::default()).unwrap();
    serde_json::from_value(ir).unwrap()
}

fn cost(module: &ModuleIr, function: &str, items: i64) -> u64 {
    let mut host = MeteredHost::default();
    let mut instance = VmInstance::new(module.clone(), Default::default()).unwrap();
    instance
        .call_function(
            &mut host,
            function,
            vec![VmValue::Int(items.into())],
            vec![],
        )
        .unwrap();
    host.raw_cost
}

#[test]
fn each_item_an_iterator_yields_is_one_unit_of_work() {
    let module = module();
    for function in [
        "construct",
        "reverse",
        "mapped",
        "filtered",
        "listed",
        "all_range",
        "all_filtered",
        "all_zipped",
        "in_reversed",
        "extended",
        "added",
        "all_list",
        "all_view",
    ] {
        let extra = cost(&module, function, BASE + EXTRA) - cost(&module, function, BASE);
        assert!(
            extra >= EXTRA as u64 * ELEMENT_WORK,
            "{function}: {EXTRA} more items cost only {extra} raw chi"
        );
    }
}

#[test]
fn an_endless_range_ends_at_the_work_limit() {
    let module = module();
    for function in ["all_range", "all_filtered", "in_reversed"] {
        let error = VmInstance::new(module.clone(), Default::default())
            .unwrap()
            .call_function(
                &mut MeteredHost::default(),
                function,
                vec![VmValue::Int(
                    "1000000000000000000000000000000".parse().unwrap(),
                )],
                vec![],
            )
            .unwrap_err();
        let expected = "operation exceeds the element work limit";
        assert_eq!(error.to_string(), expected, "{function}");
    }
}
