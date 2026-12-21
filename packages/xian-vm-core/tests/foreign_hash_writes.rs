//! A ForeignHash reads another contract's hash; it cannot be written. Every
//! write (`fh[k] = v` and augmented assignments such as `fh[k] += 1`) is
//! refused with the same message that says so.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmHost, VmInstance};

struct Host;
impl VmHost for Host {}

const SOURCE: &str = r#"
balances = ForeignHash(foreign_contract='currency', foreign_name='balances')

@export
def assign():
    balances['a'] = 1

@export
def add():
    balances['a'] += 1

@export
def nested():
    balances['a', 'b'] -= 1
"#;

fn refusal(function: &str) -> String {
    let ir = lower_source_to_ir("con_reader", SOURCE, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut Host, function, vec![], vec![])
        .expect_err("a foreign hash write must fail")
        .to_string()
}

#[test]
fn every_write_to_a_foreign_hash_says_it_is_read_only() {
    for function in ["assign", "add", "nested"] {
        assert_eq!(
            refusal(function),
            "cannot set foreign hash 'balances': foreign hashes are read-only",
            "{function}"
        );
    }
}
