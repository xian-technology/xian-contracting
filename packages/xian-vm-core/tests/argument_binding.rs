//! Binding a call's arguments gives the same result and the same charge every
//! time, also when the heap refuses one of them.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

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

fn module(source: &str) -> ModuleIr {
    let ir = lower_source_to_ir("con_binding", source, &CompileOptions::default()).unwrap();
    serde_json::from_value(ir).unwrap()
}

fn run(module: &ModuleIr, n: i64) -> (Result<VmValue, String>, u64) {
    let mut host = MeteredHost::default();
    let result = VmInstance::new(module.clone(), Default::default())
        .unwrap()
        .call_function(&mut host, "go", vec![VmValue::Int(n.into())], vec![])
        .map_err(|error| error.to_string());
    (result, host.raw_cost)
}

#[test]
fn a_nearly_full_heap_refuses_the_same_argument_every_time() {
    // `*a` still fits when it is captured first, `**k` never does.
    let module = module(
        "def take(*a, **k):\n    return 1\n\n\
         @export\ndef go(n: int):\n    a = list(range(200))\n    k = {}\n    \
         for i in range(2000):\n        k[str(i)] = i\n    \
         keep = []\n    for i in range(n):\n        keep.append('x' * 131000)\n    \
         return take(*a, **k)\n",
    );
    // The first fill level whose call no longer succeeds fails in the call.
    let full = (900..1024)
        .find(|n| run(&module, *n).0.is_err())
        .expect("the heap must fill up");
    let expected = run(&module, full);
    assert_eq!(expected.0, Err("VM heap allocation limit exceeded".into()));
    for _ in 0..32 {
        assert_eq!(run(&module, full), expected);
    }
}

#[test]
fn many_keywords_bind_in_linear_time() {
    let module = module(
        "def take(**k):\n    return len(k)\n\n\
         @export\ndef go(n: int):\n    k = {str(i): i for i in range(n)}\n    \
         return take(**k)\n",
    );
    let started = std::time::Instant::now();
    assert_eq!(run(&module, 50_000).0, Ok(VmValue::Int(50_000.into())));
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn arguments_reach_their_parameters() {
    let bind = |call: &str| {
        let source = format!(
            "def f(a, b=2, *c, d, e=5, **g):\n    return [a, b, c, d, e, g]\n\n\
             def h(a, b=2):\n    return [a, b]\n\n\
             @export\ndef go(n: int):\n    return str({call})\n"
        );
        run(&module(&source), 0).0
    };
    for (call, expected) in [
        ("f(1, d=4)", "[1, 2, (), 4, 5, {}]"),
        (
            "f(1, 3, 6, 7, d=4, z=1, y=2)",
            "[1, 3, (6, 7), 4, 5, {'z': 1, 'y': 2}]",
        ),
        ("f(b=1, a=3, e=0, d=4)", "[3, 1, (), 4, 0, {}]"),
        ("h(b=1, a=3)", "[3, 1]"),
    ] {
        assert_eq!(bind(call), Ok(VmValue::String(expected.into())), "{call}");
    }
    for (call, expected) in [
        (
            "f(1, a=2, d=4)",
            "__f() got multiple values for keyword argument 'a'",
        ),
        ("f(d=4)", "missing required argument 'a'"),
        ("f(1)", "missing required keyword-only argument 'd'"),
        ("h(1, 2, 3)", "too many positional arguments for 'h'"),
        ("h(1, z=3)", "unexpected keyword argument 'z'"),
    ] {
        assert_eq!(
            bind(call),
            Err(format!("TypeError({expected:?})")),
            "{call}"
        );
    }
}
