//! The contracts a contract imports, directly or through others. Every call
//! prepares this graph first, so a cycle in it stops all of its contracts. A
//! deployment and a governed source patch therefore may not create one.
use crate::block_host::{HostCharges, Ir, ModuleLoads};
use crate::execution_stack::MAX_EXECUTION_DEPTH;
use crate::{ValidatedModuleIr, VmBudget, VmValue};
use std::collections::{BTreeSet, HashSet};

/// Why `name`, imported below the modules on `path` (the entry first),
/// ends the walk: an import cycle, or a level deeper than a call may go.
fn path_error(name: &str, path: &[String]) -> Option<String> {
    if path.iter().any(|entry| entry == name) {
        let path = [path, &[name.to_owned()]].concat().join(" -> ");
        return Some(format!("xian_vm_v2 import graph contains a cycle: {path}"));
    }
    (path.len() >= MAX_EXECUTION_DEPTH).then(|| {
        format!(
            "xian_vm_v2 import graph is deeper than {MAX_EXECUTION_DEPTH} contracts: {}",
            path[0]
        )
    })
}

fn imports(module: &ValidatedModuleIr) -> BTreeSet<String> {
    let names = module.imports.iter().map(|import| &import.module);
    names.filter(|name| !name.is_empty()).cloned().collect()
}

/// Why no call can prepare the import graph of `entry`, or `None`. Reads each
/// contract once with `load`, the entry first and imports in name order. A
/// contract `load` does not know has no imports.
pub(crate) fn refusal<E>(
    entry: &str,
    mut load: impl FnMut(&str) -> Result<Option<ValidatedModuleIr>, E>,
) -> Result<Option<String>, E> {
    let mut done = HashSet::new();
    let mut path = Vec::new();
    let mut pending = vec![BTreeSet::from([entry.to_owned()]).into_iter()];
    while let Some(siblings) = pending.last_mut() {
        let Some(name) = siblings.next() else {
            pending.pop();
            done.extend(path.pop());
            continue;
        };
        let refused = path_error(&name, &path);
        if refused.is_some() {
            return Ok(refused);
        }
        if done.contains(&name) {
            continue;
        }
        let imported = load(&name)?.as_ref().map(imports).unwrap_or_default();
        path.push(name);
        pending.push(imported.into_iter());
    }
    Ok(None)
}

/// Why no call of `contract` could prepare its imports, or `None`. `ir` gives
/// the stored IR text of a contract; missing ones are allowed, as they are
/// when a contract is deployed. The graph has the limits of a transaction.
pub fn import_failure<E>(
    contract: &str,
    mut ir: impl FnMut(&str) -> Result<Option<String>, E>,
) -> Result<Option<String>, E> {
    let mut loads = ModuleLoads::default();
    let budget = VmBudget::new(0, &crate::protocols::P1.rules);
    let mut unmetered = HostCharges::new(budget, false, contract);
    let refused = refusal(contract, |name| {
        let ir = Ir::of(ir(name).map_err(Ok)?.map(VmValue::String));
        let observed = loads.observe(name, &ir, &mut unmetered);
        observed.map_err(|error| Err(error.to_string()))?;
        Ok(ir.runnable(name))
    });
    match refused {
        Ok(refused) => Ok(refused),
        Err(Ok(error)) => Err(error),
        Err(Err(limit)) => Ok(Some(limit)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Why no call of `entry` could prepare `graph`, a list of contracts with
    /// their imports, and how often a contract was read.
    fn walk(entry: &str, graph: &[(&str, &str)]) -> (Option<String>, usize) {
        let irs: HashMap<_, _> = graph
            .iter()
            .map(|(name, imports)| {
                let imports = imports.split_whitespace();
                let imports: String = imports.map(|name| format!("import {name}\n")).collect();
                let source = format!("{imports}@export\ndef f():\n    return 1\n");
                let (_, ir) = crate::block_host::compile(name, &source).unwrap();
                (*name, ir)
            })
            .collect();
        let mut reads = 0;
        let failure = import_failure(entry, |name| {
            reads += 1;
            Ok::<_, ()>(irs.get(name).cloned())
        });
        (failure.unwrap(), reads)
    }

    #[test]
    fn a_shared_import_is_read_once_and_a_missing_one_is_allowed() {
        let diamond = [
            ("con_a", "con_b con_c"),
            ("con_b", "con_d con_gone"),
            ("con_c", "con_b con_d"),
            ("con_d", ""),
        ];
        assert_eq!(walk("con_a", &diamond), (None, 5));
        assert_eq!(walk("con_gone", &diamond), (None, 1));
    }

    #[test]
    fn a_cycle_is_found_behind_other_contracts() {
        let graph = [
            ("con_a", "con_b"),
            ("con_b", "con_c"),
            ("con_c", "con_b con_d"),
        ];
        let (failure, _) = walk("con_a", &graph);
        assert_eq!(
            failure.unwrap(),
            "xian_vm_v2 import graph contains a cycle: con_a -> con_b -> con_c -> con_b"
        );
    }
}
