//! A storage hash entry is an assignment target wherever a dict entry is one:
//! in swaps, chained assignments, loops, and through a local name.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

#[derive(Default)]
struct Host {
    recorded: Vec<String>,
    charged: Vec<String>,
    execution: Vec<u64>,
}
impl VmHost for Host {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.execution.push(cost);
        Ok(())
    }
    fn record_storage_write(&mut self, key: &str, _: &VmValue) -> Result<(), VmExecutionError> {
        self.recorded.push(key.into());
        Ok(())
    }
    fn charge_storage_write(&mut self, key: &str, _: &VmValue) -> Result<(), VmExecutionError> {
        self.charged.push(key.into());
        Ok(())
    }
}

/// The fixed prices of `h[k] = v` and `h[k]`.
const WRITE: u64 = 5_120;
const READ: u64 = 1_280;

impl Host {
    /// How often the call paid `price`.
    fn paid(&self, price: u64) -> usize {
        self.execution.iter().filter(|cost| **cost == price).count()
    }
}

const SOURCE: &str = r#"
h = Hash(default_value=0)
total = Variable(default_value=0)
theirs = ForeignHash(foreign_contract='currency', foreign_name='balances')

def note(log: list, name: str):
    log.append(name)
    return name

def fill(target: Any, form: str, log: list):
    target['a'] = 1
    target['b'] = 2
    if form == 'swap':
        target['a'], target['b'] = target['b'], target['a']
    elif form == 'chain':
        target[note(log, 'a')] = target[note(log, 'b')] = 7
    elif form == 'loop':
        for target['a'] in [3, 4]:
            target['b'] += target['a']
    elif form == 'nested targets':
        (target['a'], [target['b'], target['c', 'd']]) = (4, [5, 6])
    elif form == 'star':
        target['a'], *target['b'] = [1, 2, 3]
    elif form == 'augmented':
        target['a'] += 5
    return [target['a'], target['b'], log]

@export
def forms(form: str, stored: bool):
    kept = {}
    return fill(h if stored else kept, form, [])

@export
def direct():
    h['a'], h['b'] = 1, 2
    h['a'], h['b'] = h['b'], h['a']
    for h['c'] in [5, 6]:
        pass
    h['d'] = h['e'] = 9
    return [h['a'], h['b'], h['c'], h['d'], h['e']]

def entries(source: Any):
    return [source['a'], source['b']]

@export
def reads(through_a_name: bool):
    if through_a_name:
        return entries(h) + entries(theirs)
    return [h['a'], h['b'], theirs['a'], theirs['b']]

@export
def scanned():
    h['x', 'a'], h['x', 'b'], h['y', 'a'] = 1, 2, 3
    return h.all('x')

@export
def loaded_copy():
    h['d'] = {'x': 1}
    h['d']['x'] = 2
    h['d']['x'], h['d']['y'] = 3, 4
    return h['d']

@export
def foreign():
    h['a'], theirs['a'] = 1, 2

@export
def variable():
    h['a'], total['a'] = 1, 2
"#;

fn call(function: &str, args: Vec<VmValue>) -> (Result<VmValue, String>, Host) {
    let ir = lower_source_to_ir("con_targets", SOURCE, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    let mut host = Host::default();
    let result = VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut host, function, args, vec![]);
    (result.map_err(|error| error.to_string()), host)
}

fn ints(values: &[i64]) -> VmValue {
    VmValue::List(values.iter().map(|n| VmValue::Int((*n).into())).collect())
}

#[test]
fn a_hash_takes_every_assignment_form_a_dict_takes() {
    for form in [
        "swap",
        "chain",
        "loop",
        "nested targets",
        "star",
        "augmented",
    ] {
        let run = |stored| {
            let args = vec![VmValue::String(form.into()), VmValue::Bool(stored)];
            call("forms", args).0
        };
        let expected = run(false);
        assert!(expected.is_ok(), "{form}: {expected:?}");
        assert_eq!(run(true), expected, "{form}");
    }
}

#[test]
fn every_entry_is_recorded_and_charged_in_target_order() {
    let (result, host) = call("direct", vec![]);
    assert_eq!(result, Ok(ints(&[2, 1, 6, 9, 9])));
    let keys = ["a", "b", "a", "b", "c", "c", "d", "e"].map(|key| format!("con_targets.h:{key}"));
    assert_eq!(host.recorded, keys);
    assert_eq!(host.charged, keys);
    assert_eq!(host.paid(WRITE), keys.len());
}

#[test]
fn an_entry_reads_the_same_through_a_name() {
    for through_a_name in [false, true] {
        let (result, host) = call("reads", vec![VmValue::Bool(through_a_name)]);
        let (zero, none) = (VmValue::Int(0.into()), VmValue::None);
        let expected = vec![zero.clone(), zero, none.clone(), none];
        assert_eq!(result, Ok(VmValue::List(expected)));
        assert_eq!(host.paid(READ), 4, "through a name: {through_a_name}");
    }
}

#[test]
fn a_scan_finds_the_writes_of_a_host_that_keeps_none() {
    let expected = vec![VmValue::Int(1.into()), VmValue::Int(2.into())];
    assert_eq!(call("scanned", vec![]).0, Ok(VmValue::List(expected)));
}

#[test]
fn an_entry_costs_the_same_whatever_form_writes_it() {
    for (form, writes) in [
        ("plain", 2),
        ("swap", 4),
        ("chain", 4),
        ("loop", 6),
        ("nested targets", 5),
        ("star", 4),
        ("augmented", 3),
    ] {
        let paid = |stored| {
            let args = vec![VmValue::String(form.into()), VmValue::Bool(stored)];
            call("forms", args).1.paid(WRITE)
        };
        assert_eq!(paid(true), writes, "{form}");
        assert_eq!(paid(false), 0, "{form}");
    }
}

#[test]
fn a_loaded_value_stays_a_copy() {
    let (result, host) = call("loaded_copy", vec![]);
    let entry = (VmValue::String("x".into()), VmValue::Int(1.into()));
    assert_eq!(result, Ok(VmValue::Dict(vec![entry])));
    assert_eq!(host.recorded, ["con_targets.h:d"]);
}

#[test]
fn foreign_hashes_and_variables_take_no_entries() {
    for (function, message) in [
        (
            "foreign",
            "cannot set foreign hash 'theirs': foreign hashes are read-only",
        ),
        (
            "variable",
            "subscript assignment is not supported for storage_ref",
        ),
    ] {
        assert_eq!(call(function, vec![]).0, Err(message.into()), "{function}");
    }
}
