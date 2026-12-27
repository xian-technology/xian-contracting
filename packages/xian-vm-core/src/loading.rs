//! Load a contract as its deployment does, without a chain. A network refuses a
//! contract whose code outside its functions fails, and no call of it can work.
use crate::{
    ModuleIr, VmContractCall, VmDateTime, VmExecutionContext, VmExecutionError, VmHost, VmInstance,
    VmValue,
};
use serde_json::Value;
use std::collections::BTreeSet;

/// Names whose values differ from one transaction to the next.
const TRANSACTION_VALUES: [&str; 5] = ["ctx", "now", "block_num", "block_hash", "chain_id"];

/// Raw chi of the largest transaction.
const CEILING: u64 = crate::XIAN_VM_MAX_TRANSACTION_CHI * 1_000;

/// A chain of which nothing is known.
struct UnknownChain {
    spent: u64,
    /// Raw chi the load may use.
    budget: u64,
    /// The contract needs something only a real chain or a larger budget
    /// can answer, so a failure proves nothing.
    undecided: bool,
}

impl UnknownChain {
    fn ask<T>(&mut self) -> Result<T, VmExecutionError> {
        self.undecided = true;
        Err(VmExecutionError::new("only a chain can answer this"))
    }
}

impl VmHost for UnknownChain {
    fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.spent = self.spent.saturating_add(cost);
        if self.spent <= self.budget {
            return Ok(());
        }
        // No transaction of any network has more than the ceiling.
        self.undecided |= self.budget < CEILING;
        Err(VmExecutionError::new("Out of chi."))
    }

    fn read_variable(
        &mut self,
        _contract: &str,
        _binding: &str,
    ) -> Result<Option<VmValue>, VmExecutionError> {
        self.ask()
    }

    fn read_hash(
        &mut self,
        _contract: &str,
        _binding: &str,
        _key: &VmValue,
    ) -> Result<Option<VmValue>, VmExecutionError> {
        self.ask()
    }

    fn scan_hash_entries(
        &mut self,
        _contract: &str,
        _binding: &str,
        _prefix: &str,
    ) -> Result<Vec<(String, VmValue)>, VmExecutionError> {
        self.ask()
    }

    fn call_contract(&mut self, _call: VmContractCall) -> Result<VmValue, VmExecutionError> {
        self.ask()
    }

    fn interface_member(
        &mut self,
        _contract: &str,
        _name: &str,
        _context: VmExecutionContext,
    ) -> Result<crate::VmInterfaceMember, VmExecutionError> {
        self.ask()
    }

    fn handle_syscall(
        &mut self,
        _syscall_id: &str,
        _args: Vec<VmValue>,
        _kwargs: Vec<(String, VmValue)>,
    ) -> Result<VmValue, VmExecutionError> {
        self.ask()
    }
}

/// Plausible values for what every deployment has.
fn deployment_context(module: &ModuleIr) -> VmExecutionContext {
    let account = Some("0".repeat(64));
    let name = module.module_name.clone();
    VmExecutionContext {
        this: Some(name.clone()),
        caller: account.clone(),
        signer: account,
        entry: Some(("submission".to_owned(), "submit_contract".to_owned())),
        submission_name: Some(name),
        now: VmDateTime::new(2026, 1, 1, 0, 0, 0, 0).map_or(VmValue::None, VmValue::DateTime),
        block_num: VmValue::Int(1.into()),
        block_hash: VmValue::String("0".repeat(64)),
        chain_id: VmValue::String("xian-local".to_owned()),
        ..VmExecutionContext::default()
    }
}

/// Add the names that `node` mentions.
fn collect_names(node: &Value, names: &mut BTreeSet<String>) {
    match node {
        Value::Array(items) => items.iter().for_each(|item| collect_names(item, names)),
        Value::Object(fields) => {
            if let Some(Value::String(id)) = fields.get("id") {
                names.insert(id.clone());
            }
            fields
                .values()
                .for_each(|field| collect_names(field, names));
        }
        _ => {}
    }
}

/// Whether the code that a load runs mentions a value of the transaction. A
/// load evaluates declarations, statements and the defaults of every function.
fn uses_transaction_values(module: &ModuleIr) -> bool {
    let mut names = BTreeSet::new();
    let parameters = module.functions.iter().flat_map(|item| &item.parameters);
    let defaults = parameters.filter_map(|parameter| parameter.default.as_ref());
    let statements = module.global_declarations.iter().chain(&module.module_body);
    for node in statements.chain(defaults) {
        collect_names(node, &mut names);
    }
    let mut unread: Vec<_> = module.functions.iter().collect();
    while let Some(called) = unread.iter().position(|item| names.contains(&item.name)) {
        for node in &unread.swap_remove(called).body {
            collect_names(node, &mut names);
        }
    }
    TRANSACTION_VALUES.iter().any(|name| names.contains(*name))
}

/// Why no transaction of any network can load `module`, if that is certain
/// after at most `max_chi` of work. The answer holds for a deployment and for
/// calls of a contract whose code is replaced: a load that depends on stored
/// values, other contracts or the transaction is never judged.
pub fn load_failure(module: ModuleIr, max_chi: u64) -> Option<String> {
    let context = deployment_context(&module);
    let mut chain = UnknownChain {
        spent: 0,
        budget: max_chi.saturating_mul(1_000).min(CEILING),
        undecided: uses_transaction_values(&module),
    };
    let error = VmInstance::new_with_host(module, context, &mut chain).err()?;
    (!chain.undecided).then(|| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: u64 = crate::XIAN_VM_MAX_TRANSACTION_CHI;

    fn failure(code: &str, max_chi: u64) -> Option<String> {
        let source = format!("{code}\n@export\ndef ping():\n    return 1\n");
        let options = xian_compiler_core::CompileOptions {
            vm_profile: crate::XIAN_VM_V2_PROFILE.to_owned(),
        };
        let artifact = xian_compiler_core::compile_contract_artifact("con_x", &source, &options)
            .unwrap_or_else(|errors| panic!("{code}: {errors:?}"));
        load_failure(
            crate::parse_module_ir(&artifact.vm_ir_json).unwrap(),
            max_chi,
        )
    }

    #[test]
    fn a_load_that_fails_on_every_network_is_reported() {
        for (code, reason) in [
            ("rate = 1 // 0", "division by zero"),
            ("def f(a: int = 1 // 0):\n    return a", "division by zero"),
            // Not reached by the load.
            (
                "def since():\n    return now\n\nrate = 1 // 0",
                "division by zero",
            ),
        ] {
            let error = failure(code, ALL).unwrap_or_else(|| panic!("{code}"));
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn a_load_that_depends_on_the_chain_is_not_judged() {
        for code in [
            "price = Variable()\nassert price.get() == 5",
            "prices = Hash()\nassert prices['a'] == 5",
            "import con_other\nassert con_other.ready() == 5",
            "assert ctx.caller == 'founder'",
            "assert ctx.submission_name is None",
            "assert now > datetime.datetime(2100, 1, 1)",
            "assert chain_id == 'xian-1'",
            "def height():\n    return block_num\n\nrate = 100 // (height() - 1)",
            "def f(a: int = 100 // (block_num - 1)):\n    return a",
            "def height():\n    return block_num\n\ndef left():\n    return 100 // (height() - 1)\n\nrate = left()",
            "def g():\n    return block_num\n\ndef f(a: int = 100 // (g() - 1)):\n    return a",
        ] {
            assert_eq!(failure(code, ALL), None, "{code}");
        }
    }

    #[test]
    fn a_load_dearer_than_any_transaction_is_reported() {
        let endless = "big = [0] * 10000\nwhile True:\n    big = sorted(big)";
        assert_eq!(failure(endless, 10_000), None);
        assert_eq!(failure(endless, ALL - 1), None);
        assert_eq!(failure(endless, ALL).as_deref(), Some("Out of chi."));
        assert_eq!(failure(endless, u64::MAX).as_deref(), Some("Out of chi."));
        let long = "big = [0] * 10000\nfor i in range(20):\n    big = sorted(big)\nassert big == [], 'rate'";
        assert_eq!(failure(long, 10_000), None);
        assert!(failure(long, ALL).unwrap().contains("rate"));
    }
}
