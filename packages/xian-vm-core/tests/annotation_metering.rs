//! Binding an annotated argument or return value visits every nested member,
//! and a shared container once for every path to it. That work is element work
//! of the transaction: it is charged, and it stops at the operation limit.
use std::time::{Duration, Instant};
use xian_compiler_core::{lower_source_to_ir, CompileOptions};
use xian_vm_core::{ModuleIr, VmExecutionError, VmHost, VmInstance, VmValue};

/// Raw chi per visited member.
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

fn call(source: &str, n: i64) -> (Result<VmValue, VmExecutionError>, u64) {
    let ir = lower_source_to_ir("con_annotated", source, &CompileOptions::default()).unwrap();
    let module: ModuleIr = serde_json::from_value(ir).unwrap();
    let mut host = MeteredHost::default();
    let result = VmInstance::new(module, Default::default())
        .unwrap()
        .call_function(&mut host, "go", vec![VmValue::Int(n.into())], vec![]);
    (result, host.raw_cost)
}

fn nested(depth: usize, item: &str) -> String {
    format!("{}{item}{}", "list[".repeat(depth), "]".repeat(depth))
}

/// `go(n)` binds a container of depth `n` whose levels hold it twice.
fn aliased(decorator: &str, annotation: &str, position: &str) -> String {
    let (parameter, returns) = match position {
        "argument" => (format!("x: {annotation}"), String::new()),
        _ => ("x: Any".to_owned(), format!(" -> {annotation}")),
    };
    format!(
        "{decorator}\ndef take({parameter}){returns}:\n    return x\n\n\
         @export\ndef go(n: int):\n    a = [1]\n    for i in range(n - 1):\n        a = [a, a]\n    \
         take(a)\n    return 1\n"
    )
}

#[test]
fn a_shared_container_cannot_be_walked_without_limit() {
    for (decorator, item) in [
        ("@export", "int"),
        ("@export", "decimal"),
        ("@export(typecheck=True)", "int"),
        ("@export(typecheck=True)", "Any"),
    ] {
        for position in ["argument", "return"] {
            let started = Instant::now();
            let (result, _) = call(&aliased(decorator, &nested(26, item), position), 26);
            let elapsed = started.elapsed();
            let case = format!("{decorator} {item} {position}");
            let error = result.expect_err(&case).to_string();
            assert!(error.contains("element work limit"), "{case}: {error}");
            assert!(elapsed < Duration::from_secs(5), "{case}: {elapsed:?}");
        }
    }
}

#[test]
fn every_visited_member_is_charged() {
    // Raw chi of 1,000 more members of `items` passed to an annotated export.
    let extra = |decorator: &str, annotation: &str, items: &str| {
        let source = format!(
            "{decorator}\ndef take(x: {annotation}):\n    return 1\n\n\
             @export\ndef go(n: int):\n    return take({items})\n"
        );
        call(&source, 2_000).1 - call(&source, 1_000).1
    };
    let (checked, bound) = ("@export(typecheck=True)", "@export");
    for (decorator, annotation, items) in [
        (checked, "list[str]", "['x'] * n"),
        (checked, "dict[Any, str]", "{i: 'x' for i in range(n)}"),
        (bound, "list[int]", "[1] * n"),
        (bound, "dict[Any, int]", "{i: 1 for i in range(n)}"),
    ] {
        let visited = extra(decorator, annotation, items);
        let ignored = extra("@export", "Any", items);
        assert!(
            visited - ignored >= 1_000 * ELEMENT,
            "{decorator} {annotation}: {visited} {ignored}"
        );
    }
}

/// `take` and `give` are bound to `annotation`; `value` is a tuple or holds one.
fn bound(decorator: &str, annotation: &str, value: &str) -> [Result<(), String>; 2] {
    ["take", "give"].map(|function| {
        let source = format!(
            "{decorator}\ndef take(x: {annotation}):\n    return 1\n\n\
             {decorator}\ndef give(x: Any) -> {annotation}:\n    return x\n\n\
             @export\ndef go(n: int):\n    {function}({value})\n    return 1\n"
        );
        call(&source, 0).0.map(drop).map_err(|e| e.to_string())
    })
}

#[test]
fn a_tuple_annotation_gives_each_position_its_type() {
    for decorator in ["@export", "@export(typecheck=True)"] {
        for (annotation, value) in [
            ("list[tuple[str, int]]", "[('a', 1), ('b', 2)]"),
            ("list[tuple[int, str]]", "[(1, 'a')]"),
            ("list[tuple[str, bool]]", "[('a', True)]"),
            ("dict[str, tuple[decimal, str, int]]", "{'a': (1, 'b', 2)}"),
            // One type stands for every item, as for `*args: T`.
            ("list[tuple[int]]", "[(1, 2, 3)]"),
        ] {
            let case = format!("{decorator} {annotation}");
            assert_eq!(
                bound(decorator, annotation, value),
                [Ok(()), Ok(())],
                "{case}"
            );
        }
        for (annotation, value) in [
            ("list[tuple[str, int]]", "[(1, 'a')]"),
            ("list[tuple[str, int]]", "[('a',)]"),
            ("list[tuple[str, int]]", "[('a', 1, 1)]"),
            ("list[tuple[int]]", "[(1, 'a')]"),
        ] {
            let results = bound(decorator, annotation, value);
            let case = format!("{decorator} {annotation} {value} {results:?}");
            assert!(results.iter().all(Result::is_err), "{case}");
        }
    }
}

#[test]
fn a_refused_member_is_named_by_its_path() {
    let source = "@export(typecheck=True)\ndef take(x: dict[str, list[str]]):\n    return 1\n\n\
                  @export\ndef go(n: int):\n    return take({'a': ['b', n]})\n";
    let error = call(source, 7).0.unwrap_err().to_string();
    assert_eq!(
        error,
        "TypeError(\"Argument 'x'['a'][1] must be <class 'str'>, got int!\")"
    );
}
