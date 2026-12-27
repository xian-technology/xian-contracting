//! Contract deployment (`contract.deploy`, which only submission may call): the
//! deployment is charged by its source size, then the source is
//! compiled with the linked compiler's `compile_contract_source`, the module
//! checked, then loaded and its constructor run in a nested execution over
//! this host and the transaction's budget, and the contract's metadata and
//! the constructor's effects staged. A module that cannot load is refused,
//! with or without a constructor: no call could ever run it. So is one whose
//! imports no call could prepare (`import_graph`). Every failure
//! reads as the Python host's; revision 14 defines the rest: any contract name that is not a
//! string is refused as an empty one, constructor arguments reach the
//! constructor as the VM values they are (a dict with string keys), the
//! deployment's actors must be strings, and a constructor exception whose
//! arguments are not plain values fails with the host failure alone.
use super::charges::host_runtime_error;
use super::modules::{uses_zk, Ir, ModuleLoads};
use super::{
    BlockHost, DEPLOYER_KEY, DEVELOPER_KEY, INITIATOR_KEY, IR_KEY, OWNER_KEY, SOURCE_KEY, TIME_KEY,
};
use crate::bundle_executor::{validate_bundle_module, BundleExecutor, ExecutionOutcome};
use crate::import_graph;
use crate::module_cache::shared_module;
use crate::{
    ValidatedModuleIr, VmEvent, VmException, VmExecutionContext, VmExecutionError, VmMeterConfig,
    VmValue, XIAN_VM_V2_PROFILE,
};
use std::collections::{BTreeMap, HashMap};
use xian_compiler_core::constants::{is_safe_contract_name, MAX_CONTRACT_NAME_BYTES};
use xian_compiler_core::{
    compile_contract_source, compiler_error_message, CompileOptions, CompilerDiagnostic,
};

/// `contracting.constants.DEPLOYMENT_BASE_COST` and
/// `DEPLOYMENT_COST_PER_SOURCE_BYTE`: the raw cost of a deployment, charged
/// for the submitted source before it is compiled, so a source that fails
/// to compile (or whose module fails afterwards) pays for that work too.
/// Revision 14 calibration at the VM's ~4 us per chi: compiling and
/// checking a module costs at most ~60 ms for its IR (bounded by the 1 MiB
/// IR limit, whatever the source size) plus ~350 ns per source byte.
pub(super) const DEPLOYMENT_BASE_COST: u64 = 15_000_000;
pub(super) const DEPLOYMENT_COST_PER_SOURCE_BYTE: u64 = 100;
/// `contract.deploy`'s arguments.
struct Deployment {
    name: VmValue,
    code: VmValue,
    owner: VmValue,
    constructor_args: VmValue,
    developer: VmValue,
    deployer: VmValue,
    initiator: VmValue,
    artifacts: VmValue,
}

impl Deployment {
    fn of(args: &[VmValue], kwargs: &[(String, VmValue)]) -> Self {
        let keyword = |name: &str| kwargs.iter().find(|(key, _)| key == name).map(|(_, v)| v);
        let positional = |index: usize| args.get(index).cloned().unwrap_or(VmValue::None);
        // kwargs.get(name, args[i]) for the name and code; the keyword, or
        // the argument when it is None, for the owner and constructor args.
        let either = |name: &str, index: usize| keyword(name).cloned().unwrap_or(positional(index));
        let or_argument = |name: &str, index: usize| match keyword(name) {
            Some(value) if !matches!(value, VmValue::None) => value.clone(),
            _ => positional(index),
        };
        let only_keyword = |name: &str| keyword(name).cloned().unwrap_or(VmValue::None);
        Self {
            name: either("name", 0),
            code: either("code", 1),
            owner: or_argument("owner", 2),
            constructor_args: or_argument("constructor_args", 3),
            developer: only_keyword("developer"),
            deployer: only_keyword("deployer"),
            initiator: only_keyword("initiator"),
            artifacts: only_keyword("deployment_artifacts"),
        }
    }
}

/// The compiled contract (`_deployment_artifacts`).
struct Artifacts {
    name: String,
    source: String,
    ir: String,
    module: ValidatedModuleIr,
    construct: Option<String>,
}

/// The deployment's actors and time (`_stage_contract_deploy`): the given
/// ones, else the transaction's caller and signer.
struct Actors {
    developer: VmValue,
    deployer: VmValue,
    initiator: VmValue,
    now: VmValue,
}

/// `contract.deploy`, or `None` for another syscall.
pub(super) fn deploy(
    host: &mut BlockHost<'_>,
    storage: &mut BTreeMap<String, VmValue>,
    syscall_id: &str,
    args: &[VmValue],
    kwargs: &[(String, VmValue)],
) -> Option<Result<VmValue, VmExecutionError>> {
    (syscall_id == "contract.deploy").then(|| host.deploy(Deployment::of(args, kwargs), storage))
}

impl BlockHost<'_> {
    fn deploy(
        &mut self,
        deployment: Deployment,
        storage: &mut BTreeMap<String, VmValue>,
    ) -> Result<VmValue, VmExecutionError> {
        if !matches!(deployment.artifacts, VmValue::None) {
            return Err(host_runtime_error(
                "native contract deployment accepts source code only",
            ));
        }
        let artifacts = self.deployment_artifacts(&deployment.name, &deployment.code)?;
        let actors = self.actors(&deployment)?;
        let events = self.initialize(&artifacts, &deployment, &actors, storage)?;
        self.stage_deployment(&artifacts, &deployment.owner, actors, events)?;
        Ok(VmValue::None)
    }

    /// `_deployment_artifacts`: a safe and unused name, then the deployment
    /// charge, then the compiled and checked module.
    fn deployment_artifacts(
        &mut self,
        name: &VmValue,
        code: &VmValue,
    ) -> Result<Artifacts, VmExecutionError> {
        let name = self.contract_name(name)?;
        // A constructor reserves its name until its metadata has been staged.
        if self.constructing.contains_key(&name) || self.contract_exists(&name)? {
            return Err(host_runtime_error("Contract already exists."));
        }
        let code = source_code(code)?;
        self.charges
            .record(DEPLOYMENT_BASE_COST + code.len() as u64 * DEPLOYMENT_COST_PER_SOURCE_BYTE)?;
        let (source, ir) = compile(&name, code)?;
        let module = self.checked_module(&name, &ir)?;
        self.require_preparable_imports(&name, &module)?;
        let construct = module
            .functions
            .iter()
            .find(|function| function.visibility == "construct")
            .map(|function| function.name.clone());
        Ok(Artifacts {
            name,
            source,
            ir,
            module,
            construct,
        })
    }

    /// The compiled module, validated (`validate_module_ir`) and allowed by
    /// the chain's runtime features.
    fn checked_module(
        &mut self,
        name: &str,
        ir: &str,
    ) -> Result<ValidatedModuleIr, VmExecutionError> {
        let module = shared_module(name, ir)
            .map_err(|error| VmExecutionError::new(format!("VmIrValidationError: {error}")))?;
        if uses_zk(&module) {
            self.require_zk(name)?;
        }
        Ok(module)
    }

    /// Refuse imports that no call of the new contract could prepare, such as
    /// a cycle this deployment closes. Imports may still be missing. Each
    /// deployment pays for every contract it reads here.
    fn require_preparable_imports(
        &mut self,
        name: &str,
        module: &ValidatedModuleIr,
    ) -> Result<(), VmExecutionError> {
        let mut loads = ModuleLoads::default();
        let refused = import_graph::refusal(name, |import| {
            if import == name {
                return Ok(Some(module.clone()));
            }
            let ir = self.loadable_ir(import)?;
            loads.observe(import, &ir, &mut self.charges)?;
            Ok(ir.runnable(import))
        })?;
        refused.map_or(Ok(()), |refused| Err(host_runtime_error(refused)))
    }

    /// `assert_safe_contract_name`.
    fn contract_name(&mut self, name: &VmValue) -> Result<String, VmExecutionError> {
        let VmValue::String(name) = name.detached()? else {
            return Err(assertion("Contract name must be a non-empty string."));
        };
        if name.is_empty() {
            return Err(assertion("Contract name must be a non-empty string."));
        }
        // Characters, not bytes: a longer non-ASCII name fails the name rule.
        if name.chars().count() > MAX_CONTRACT_NAME_BYTES {
            return Err(assertion(&format!(
                "Contract name length exceeds {MAX_CONTRACT_NAME_BYTES} characters!"
            )));
        }
        if !is_safe_contract_name(&name) {
            return Err(assertion(
                "Contract name must start with a lowercase ASCII letter and contain only \
                 lowercase ASCII letters, digits, and underscores.",
            ));
        }
        Ok(name)
    }

    /// The developer, deployer and initiator (the transaction's caller and
    /// signer when not given) and the deployment time.
    fn actors(&self, deployment: &Deployment) -> Result<Actors, VmExecutionError> {
        let context = &self.tx.context;
        let given_or = |value: &VmValue, fallback: &Option<String>| match value {
            VmValue::None => fallback.clone().map_or(VmValue::None, VmValue::String),
            value => value.clone(),
        };
        if matches!(context.now, VmValue::None) {
            return Err(host_runtime_error(
                "native contract deployment requires deterministic now context",
            ));
        }
        Ok(Actors {
            developer: given_or(&deployment.developer, &context.caller),
            deployer: given_or(&deployment.deployer, &context.caller),
            initiator: given_or(&deployment.initiator, &context.signer),
            now: context.now.clone(),
        })
    }

    /// Load the module and run its constructor, if it has one: their writes
    /// and events. Meanwhile the new module is the contract's IR for every
    /// module load (not for `contract.exists` or `code_hash`); a failure
    /// takes it back.
    fn initialize(
        &mut self,
        artifacts: &Artifacts,
        deployment: &Deployment,
        actors: &Actors,
        storage: &mut BTreeMap<String, VmValue>,
    ) -> Result<Vec<VmEvent>, VmExecutionError> {
        let constructor = match &artifacts.construct {
            Some(name) => Some((
                name.as_str(),
                self.constructor_kwargs(&deployment.constructor_args)?,
            )),
            None => None,
        };
        let context = self.constructor_context(artifacts, deployment, actors)?;
        validate_bundle_module(&artifacts.module, &artifacts.name).map_err(host_runtime_error)?;
        self.constructing.insert(
            artifacts.name.clone(),
            Ir::of(Some(VmValue::String(artifacts.ir.clone()))),
        );
        let outcome = self.execute_module(artifacts, constructor, context, std::mem::take(storage));
        self.constructing.remove(&artifacts.name);
        let step = match &artifacts.construct {
            Some(_) => "contract constructor failed",
            None => "contract module failed to load",
        };
        let (writes, events) = self.module_outcome(step, outcome)?;
        *storage = writes;
        Ok(events)
    }

    /// A nested execution over this host that charges the transaction's
    /// budget: the constructor's call, or the load alone without one.
    fn execute_module(
        &mut self,
        artifacts: &Artifacts,
        constructor: Option<(&str, Vec<(String, VmValue)>)>,
        context: VmExecutionContext,
        storage: BTreeMap<String, VmValue>,
    ) -> ExecutionOutcome {
        let config = VmMeterConfig {
            enabled: self.charges.metered(),
            transaction_size_bytes: 0,
        };
        let budget = self.charges.budget();
        let bundle = HashMap::from([(artifacts.name.clone(), artifacts.module.clone())]);
        let mut executor = BundleExecutor::with_modules(&mut *self, bundle, config, budget);
        // Transfer one overlay down the call stack and back. A separate
        // host-staged copy would overwrite the caller's later updates.
        executor.storage_overlay = storage;
        match constructor {
            Some((name, kwargs)) => {
                executor.execute_entry(&artifacts.name, name, Vec::new(), kwargs, context)
            }
            None => executor.load_entry(&artifacts.name, context),
        }
    }

    /// The execution's cost counts for the transaction whatever its outcome;
    /// a failure of `step` fails the deployment with its exception.
    fn module_outcome(
        &mut self,
        step: &str,
        mut outcome: ExecutionOutcome,
    ) -> Result<(BTreeMap<String, VmValue>, Vec<VmEvent>), VmExecutionError> {
        self.charges.add_raw(outcome.stats.raw_cost);
        self.charges.add_costs(&outcome.stats.contract_costs);
        if outcome.status_code == 0 {
            let writes = outcome.take_writes();
            return Ok((writes, outcome.events));
        }
        let text = match &outcome.result {
            VmValue::String(text) => text.clone(),
            other => other.python_repr(),
        };
        let error = host_runtime_error(format!("{step}: {text}"));
        let Some(exception) = outcome.exception else {
            return Err(error);
        };
        // The exception crosses with plain arguments; one with others
        // fails the deployment with the host failure alone (revision 14).
        Err(match plain_arguments(&exception.args) {
            Some(args) => error.with_exception(VmException {
                name: exception.name,
                args,
            }),
            None => error,
        })
    }

    /// The constructor's keyword arguments: a dict with string keys (or
    /// `None`), passed as the VM values they are (revision 14: no wire
    /// round trip).
    fn constructor_kwargs(
        &mut self,
        arguments: &VmValue,
    ) -> Result<Vec<(String, VmValue)>, VmExecutionError> {
        let entries = match arguments {
            VmValue::None => return Ok(Vec::new()),
            VmValue::Dict(entries) => entries,
            _ => return Err(host_runtime_error("constructor_args must be a dict")),
        };
        entries
            .iter()
            .map(|(key, value)| match key {
                VmValue::String(key) => Ok((key.clone(), value.clone())),
                _ => Err(host_runtime_error("constructor_args keys must be strings")),
            })
            .collect()
    }

    /// The constructor's context: signed by the initiator, called by the
    /// deployer, owned by the owner, as the new contract.
    fn constructor_context(
        &mut self,
        artifacts: &Artifacts,
        deployment: &Deployment,
        actors: &Actors,
    ) -> Result<VmExecutionContext, VmExecutionError> {
        let context = &self.tx.context;
        let (entry, block_num, block_hash, chain_id) = (
            context.entry.clone(),
            context.block_num.clone(),
            context.block_hash.clone(),
            context.chain_id.clone(),
        );
        Ok(VmExecutionContext {
            this: Some(artifacts.name.clone()),
            caller: optional_text("deployer", &actors.deployer)?,
            signer: optional_text("initiator", &actors.initiator)?,
            owner: optional_text("owner", &deployment.owner)?,
            entry,
            submission_name: Some(artifacts.name.clone()),
            now: actors.now.clone(),
            block_num,
            block_hash,
            chain_id,
            // `_stage_contract_deploy`'s context has no `__input_hash`.
            input_hash: VmValue::None,
        })
    }

    /// Stage only metadata and events. Storage stays in the VM overlay.
    fn stage_deployment(
        &mut self,
        artifacts: &Artifacts,
        owner: &VmValue,
        actors: Actors,
        events: Vec<VmEvent>,
    ) -> Result<(), VmExecutionError> {
        let metadata = [
            (SOURCE_KEY, VmValue::String(artifacts.source.clone())),
            (IR_KEY, VmValue::String(artifacts.ir.clone())),
            (OWNER_KEY, owner.clone()),
            (TIME_KEY, actors.now),
            (DEVELOPER_KEY, actors.developer),
            (DEPLOYER_KEY, actors.deployer),
            (INITIATOR_KEY, actors.initiator),
        ];
        for (variable, value) in metadata {
            let key = format!("{}.{variable}", artifacts.name);
            self.writes.stage(&key, value.clone());
            if !matches!(value, VmValue::None) {
                self.charge_host_write(&key, &value)?;
            }
        }
        for event in events {
            self.writes.emit(event);
        }
        Ok(())
    }
}

/// The source code a deployment needs: a non-empty string.
fn source_code(code: &VmValue) -> Result<&str, VmExecutionError> {
    match code {
        VmValue::String(code) if !code.is_empty() => Ok(code),
        _ => Err(host_runtime_error(
            "native contract deployment requires non-empty source code",
        )),
    }
}

/// The compiler's `compile_contract_source`: the normalized source and the
/// canonical IR lowered from it.
pub(crate) fn compile(name: &str, code: &str) -> Result<(String, String), VmExecutionError> {
    let options = CompileOptions {
        vm_profile: XIAN_VM_V2_PROFILE.to_owned(),
    };
    let compiled = compile_contract_source(name, code, &options).map_err(compiler_failure)?;
    Ok((compiled.source, compiled.vm_ir_json))
}

/// The compiler's `CompilerError` as the VM reports a host failure.
fn compiler_failure(diagnostics: Vec<CompilerDiagnostic>) -> VmExecutionError {
    VmExecutionError::new(format!(
        "CompilerError: {}",
        compiler_error_message(&diagnostics)
    ))
}

fn assertion(message: &str) -> VmExecutionError {
    VmExecutionError::described(
        "AssertionError",
        format!("AssertionError: {message}"),
        message,
    )
}

/// A deployment actor of the constructor's context: a string or `None`
/// (revision 14: anything else fails the deployment).
fn optional_text(field: &str, value: &VmValue) -> Result<Option<String>, VmExecutionError> {
    match value {
        VmValue::None => Ok(None),
        VmValue::String(text) => Ok(Some(text.clone())),
        _ => Err(host_runtime_error(format!(
            "deployment {field} must be a string"
        ))),
    }
}

/// Exception arguments detached from the heap, when they are plain values
/// (what a constructor failure carries out).
fn plain_arguments(args: &[VmValue]) -> Option<Vec<VmValue>> {
    args.iter()
        .map(|arg| {
            let value = arg.detached().ok()?;
            matches!(
                value,
                VmValue::None | VmValue::Bool(_) | VmValue::Int(_) | VmValue::String(_)
            )
            .then_some(value)
        })
        .collect()
}
