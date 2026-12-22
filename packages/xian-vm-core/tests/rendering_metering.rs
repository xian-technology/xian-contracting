//! Rendering visits a shared container once for every path to it, and a
//! rendering that fails has visited it as well. Both charge the visited nodes.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

/// Raw chi per visited node.
const ELEMENT: u64 = 24;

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

/// Render `[a, a]` nested `depth` times with `operation`.
fn rendered(operation: &str, depth: i64) -> (Result<VmValue, VmExecutionError>, u64) {
    let source = format!(
        "@export\ndef go(n: int):\n    a = []\n    for i in range(n):\n        a = [a, a]\n    \
         {operation}\n    return 1\n"
    );
    let ir = lower_source_to_ir("con_rendered", &source, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    let mut host = MeteredHost::default();
    let result = VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut host, "go", vec![VmValue::Int(depth.into())], vec![]);
    (result, host.raw_cost)
}

#[test]
fn every_rendered_node_is_charged_also_when_rendering_fails() {
    for operation in [
        "x = str(a)",
        "x = f'{a}'",
        "x = '{}'.format(a)",
        "x = format(a, '')",
    ] {
        let small = rendered(operation, 5);
        let large = rendered(operation, 10);
        small.0.unwrap();
        large.0.unwrap();
        // 2^(depth+1) - 1 nodes.
        let nodes = 2047 - 63;
        assert!(large.1 - small.1 >= nodes * ELEMENT, "{operation}");

        let (result, cost) = rendered(operation, 19);
        assert!(result.is_err(), "{operation}");
        assert!(cost >= 40_000 * ELEMENT, "{operation}: {cost}");
    }
}
