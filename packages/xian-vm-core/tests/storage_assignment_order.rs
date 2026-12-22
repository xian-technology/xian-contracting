//! An assignment to a storage hash evaluates its parts in Python's order, as
//! an assignment to a dict does: the value, then the key. An augmented one
//! reads the entry first.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmHost, VmInstance, VmValue};

struct Host;
impl VmHost for Host {}

const SOURCE: &str = r#"
stored = Hash(default_value=0)

def step(log: list, name: str, result: Any):
    log.append(name)
    return result

def move(slot: list):
    slot[0] = 2
    return 7

@export
def order(form: str, stored_target: bool):
    log = []
    kept = {'a': 0, ('a', 'b'): 0}
    if form == 'single' and stored_target:
        stored[step(log, 'key', 'a')] = step(log, 'value', 1)
    elif form == 'single':
        kept[step(log, 'key', 'a')] = step(log, 'value', 1)
    elif form == 'tuple' and stored_target:
        stored[step(log, 'k1', 'a'), step(log, 'k2', 'b')] = step(log, 'value', 1)
    elif form == 'tuple':
        kept[step(log, 'k1', 'a'), step(log, 'k2', 'b')] = step(log, 'value', 1)
    elif stored_target:
        stored[step(log, 'key', 'a')] += step(log, 'value', 1)
    else:
        kept[step(log, 'key', 'a')] += step(log, 'value', 1)
    return ' '.join(log)

@export
def moved_key():
    slot = [1]
    stored[slot[0]] = move(slot)
    return [stored[1], stored[2]]
"#;

fn call(function: &str, args: Vec<VmValue>) -> VmValue {
    let ir = lower_source_to_ir("con_order", SOURCE, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut Host, function, args, vec![])
        .unwrap()
}

#[test]
fn a_hash_and_a_dict_assignment_evaluate_in_the_same_order() {
    for (form, order) in [
        ("single", "value key"),
        ("tuple", "value k1 k2"),
        ("augmented", "key value"),
    ] {
        for stored in [true, false] {
            let args = vec![VmValue::String(form.into()), VmValue::Bool(stored)];
            assert_eq!(
                call("order", args),
                VmValue::String(order.into()),
                "{form}, stored {stored}"
            );
        }
    }
}

#[test]
fn a_value_that_moves_the_key_is_written_where_the_key_points_then() {
    let entries = vec![VmValue::Int(0.into()), VmValue::Int(7.into())];
    assert_eq!(call("moved_key", vec![]), VmValue::List(entries));
}
