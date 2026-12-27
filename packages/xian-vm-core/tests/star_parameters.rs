//! An exported `*args: T` or `**kwargs: T` annotates each element, as in
//! Python typing: every positional extra must be a `T`, every keyword extra's
//! value must be a `T`. The ABI boundary promotes and checks each element (an
//! int becomes a decimal for `decimal`), not the whole tuple or dict.
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmDecimal, VmExecutionError, VmHost, VmInstance, VmValue};

struct Host;
impl VmHost for Host {}

const SOURCE: &str = r#"
@export
def total(*amounts: int):
    return sum(amounts)

@export
def prices(*amounts: decimal):
    return amounts

@export
def named(**prices: decimal):
    return prices

@export
def rows(*rows: list[int], **columns: dict[str, decimal]):
    return [rows, columns]

@export(typecheck=True)
def labels(*names: str, **tags: str):
    return [names, tags]

@export
def optional(*values: int, limit: int = None):
    return [values, limit]
"#;

fn module() -> ModuleIr {
    let ir = lower_source_to_ir("con_star", SOURCE, &CompileOptions::default()).unwrap();
    serde_json::from_value(ir).unwrap()
}

fn call(
    function: &str,
    args: Vec<VmValue>,
    kwargs: Vec<(&str, VmValue)>,
) -> Result<VmValue, VmExecutionError> {
    let kwargs = kwargs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    VmInstance::new(module(), Default::default())
        .unwrap()
        .call_function(&mut Host, function, args, kwargs)
}

fn int(v: i64) -> VmValue {
    VmValue::Int(v.into())
}
fn dec(v: &str) -> VmValue {
    VmValue::Decimal(VmDecimal::from_str_literal(v).unwrap())
}
fn text(v: &str) -> VmValue {
    VmValue::String(v.to_owned())
}
fn dict(entries: Vec<(&str, VmValue)>) -> VmValue {
    VmValue::Dict(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}
fn refused(result: Result<VmValue, VmExecutionError>) -> String {
    result.expect_err("the call must be refused").to_string()
}

#[test]
fn each_positional_extra_is_checked_against_the_annotation() {
    assert_eq!(
        call("total", vec![int(1), int(2), int(3)], vec![]).unwrap(),
        int(6)
    );
    assert_eq!(call("total", vec![], vec![]).unwrap(), int(0));
    let error = refused(call("total", vec![int(1), text("2")], vec![]));
    assert!(error.contains("must be <class 'int'>, got str"), "{error}");
    let error = refused(call("total", vec![VmValue::Bool(true)], vec![]));
    assert!(error.contains("got bool"), "{error}");
}

#[test]
fn each_extra_is_promoted_to_a_decimal_annotation() {
    assert_eq!(
        call("prices", vec![int(1), dec("2.5")], vec![]).unwrap(),
        VmValue::Tuple(vec![dec("1"), dec("2.5")])
    );
    assert_eq!(
        call("named", vec![], vec![("a", int(1)), ("b", dec("0.5"))]).unwrap(),
        dict(vec![("a", dec("1")), ("b", dec("0.5"))])
    );
    assert_eq!(call("named", vec![], vec![]).unwrap(), dict(vec![]));
    let error = refused(call("named", vec![], vec![("a", text("1"))]));
    assert!(error.contains("got str"), "{error}");
}

#[test]
fn nested_annotations_apply_to_each_element() {
    let result = call(
        "rows",
        vec![VmValue::List(vec![int(1), int(2)]), VmValue::List(vec![])],
        vec![("x", dict(vec![("p", int(3))]))],
    )
    .unwrap();
    assert_eq!(
        result,
        VmValue::List(vec![
            VmValue::Tuple(vec![
                VmValue::List(vec![int(1), int(2)]),
                VmValue::List(vec![])
            ]),
            dict(vec![("x", dict(vec![("p", dec("3"))]))]),
        ])
    );
    refused(call("rows", vec![VmValue::List(vec![text("1")])], vec![]));
    refused(call("rows", vec![int(1)], vec![]));
    refused(call(
        "rows",
        vec![],
        vec![("x", dict(vec![("p", text("3"))]))],
    ));
}

#[test]
fn typechecked_exports_check_each_element() {
    assert_eq!(
        call("labels", vec![text("a")], vec![("k", text("v"))]).unwrap(),
        VmValue::List(vec![
            VmValue::Tuple(vec![text("a")]),
            dict(vec![("k", text("v"))])
        ])
    );
    let error = refused(call("labels", vec![text("a"), int(1)], vec![]));
    assert!(error.contains("'names'[1]"), "{error}");
    let error = refused(call("labels", vec![], vec![("k", int(1))]));
    assert!(error.contains("'tags'"), "{error}");
}

#[test]
fn star_parameters_keep_optional_keyword_defaults() {
    assert_eq!(
        call("optional", vec![int(1)], vec![]).unwrap(),
        VmValue::List(vec![VmValue::Tuple(vec![int(1)]), VmValue::None])
    );
}
