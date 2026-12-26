//! A module statement binds the names of the module, where the contract's
//! functions read them, from the moment it assigns them.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{parse_module_ir, VmHost, VmInstance, VmValue};

struct Host;
impl VmHost for Host {}

const SOURCE: &str = r#"
rate = 0
log = []

def current():
    return rate

if True:
    rate = 1
    in_branch = current()

for rate in [10, 20]:
    log.append(current())
    rate += 1
    log.append(current())

for (rate, [*rest]) in [(30, [31, 32])]:
    log.append(current())
    log.append(rest)

while rate < 32:
    rate += 1
    log.append(current())

if True:
    hidden = [rate for rate in [7, 8]]
    log.append(current())

@export
def seen():
    return [in_branch, log, hidden, rate, current()]
"#;

#[test]
fn functions_see_the_names_a_running_module_statement_binds() {
    let ir = lower_source_to_ir("con_module", SOURCE, &CompileOptions::default()).unwrap();
    let module = parse_module_ir(&ir.to_string()).unwrap();
    let result = VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut Host, "seen", vec![], vec![])
        .unwrap();
    let list = VmValue::List;
    let ints = |values: &[i64]| values.iter().map(|n| VmValue::Int((*n).into())).collect();
    let mut log: Vec<VmValue> = ints(&[10, 11, 20, 21, 30, 31, 32, 32]);
    log.insert(5, list(ints(&[31, 32])));
    // What CPython 3.14 gives for the same source.
    let mut expected: Vec<VmValue> = ints(&[1, 32, 32]);
    expected.splice(1..1, [list(log), list(ints(&[7, 8]))]);
    assert_eq!(result, list(expected));
}
