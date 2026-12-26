//! Loading a module pays for its own work only.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{parse_module_ir, VmExecutionError, VmHost, VmInstance};

#[derive(Default)]
struct Meter(u64);

impl VmHost for Meter {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.0 += cost;
        Ok(())
    }
}

fn load(body: &str) -> (bool, u64) {
    let source = format!("{body}\n@export\ndef ping():\n    return 1\n");
    let ir = lower_source_to_ir("con_module", &source, &CompileOptions::default()).unwrap();
    let module = parse_module_ir(&ir.to_string()).unwrap();
    let mut meter = Meter::default();
    let loaded = VmInstance::new_with_host(module, Default::default(), &mut meter).is_ok();
    (loaded, meter.0)
}

#[test]
fn a_failed_load_leaves_no_work_to_the_next_one() {
    let alone = load("rate = 1");
    // The failing operation's element work is never charged to its own host.
    assert!(!load("rate = sorted([0] * 5000 + ['a'])").0);
    assert_eq!(load("rate = 1"), alone);
}
