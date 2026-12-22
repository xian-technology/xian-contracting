use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedStr;
use pyo3::types::{PyModule, PyTuple};
use serde_json::json;

use crate::artifact::{validate_contract_artifact, ContractArtifact};
use crate::compiler::{compiler_version, diagnose_contract, CompileOptions};
use crate::constants::{
    CONTRACT_ARTIFACT_FORMAT_V1, DEFAULT_VM_PROFILE, MAX_CONTRACT_NAME_BYTES,
    SUPPORTED_VM_PROFILES, VM_BUILTIN_CALLABLES, XIAN_VM_V1_PROFILE, XIAN_VM_V2_PROFILE,
};
use crate::diagnostic::CompilerDiagnostic;
use crate::ir::{
    compile_contract_artifact, compile_contract_source, describe_vm_host_surface,
    lower_source_to_ir_json,
};
use crate::normalize::normalize_source;

create_exception!(xian_compiler_core, CompilerError, PyValueError);

#[pyfunction(signature=(module_name, source, *, options_json=None))]
fn diagnose_contract_json(
    module_name: &str,
    source: &str,
    options_json: Option<&str>,
) -> PyResult<String> {
    let options = parse_options(options_json)?;
    serde_json::to_string(&diagnose_contract(module_name, source, &options))
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction(name = "normalize_source", signature=(module_name, source, *, options_json=None))]
fn normalize_source_text(
    module_name: &str,
    source: &str,
    options_json: Option<&str>,
) -> PyResult<String> {
    let options = parse_options(options_json)?;
    normalize_source(module_name, source, &options).map_err(compiler_error)
}

#[pyfunction(name = "lower_source_to_ir_json", signature=(module_name, source, *, options_json=None))]
fn lower_source_to_ir_json_py(
    module_name: &str,
    source: &str,
    options_json: Option<&str>,
) -> PyResult<String> {
    let options = parse_options(options_json)?;
    lower_source_to_ir_json(module_name, source, &options).map_err(compiler_error)
}

/// One function per compile entrypoint whose result is returned as JSON.
macro_rules! compile_json_functions {
    ($($name:ident($compile:path);)+) => {$(
        #[pyfunction(signature=(module_name, source, *, options_json=None))]
        fn $name(module_name: &str, source: &str, options_json: Option<&str>) -> PyResult<String> {
            compiled_json(module_name, source, options_json, $compile)
        }
    )+};
}

compile_json_functions! {
    compile_contract_artifact_json(compile_contract_artifact);
    compile_contract_source_json(compile_contract_source);
}

#[pyfunction(signature=(expected_module_name, artifact_json, *, input_source=None, vm_profile=None))]
fn validate_contract_artifact_json(
    expected_module_name: &str,
    artifact_json: &str,
    input_source: Option<&str>,
    vm_profile: Option<&str>,
) -> PyResult<String> {
    let artifact: ContractArtifact = serde_json::from_str(artifact_json)
        .map_err(|error| CompilerError::new_err(error.to_string()))?;
    validate_contract_artifact(&artifact, expected_module_name, input_source, vm_profile)
        .map_err(|error| CompilerError::new_err(error.to_string()))?;
    serde_json::to_string(&json!({
        "source": artifact.source,
        "vm_ir_json": artifact.vm_ir_json,
    }))
    .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction]
fn compiler_version_json() -> PyResult<String> {
    serde_json::to_string(&compiler_version())
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction]
fn host_surface_json() -> PyResult<String> {
    serde_json::to_string(&describe_vm_host_surface())
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction(signature=(vm_profile=DEFAULT_VM_PROFILE))]
fn allowed_annotation_types(py: Python<'_>, vm_profile: &str) -> PyResult<Py<PyTuple>> {
    let allowed = crate::lint::allowed_annotation_types(vm_profile)
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(PyTuple::new(py, allowed)?.unbind())
}

/// Whether `name` is a string a contract can be deployed under.
#[pyfunction]
fn is_safe_contract_name(name: &Bound<'_, PyAny>) -> bool {
    // A lone surrogate has no UTF-8 form, so it does not extract either.
    name.extract::<PyBackedStr>()
        .is_ok_and(|name| crate::constants::is_safe_contract_name(&name))
}

#[pymodule]
fn _native(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("CompilerError", py.get_type::<CompilerError>())?;
    module.add("CONTRACT_ARTIFACT_FORMAT_V1", CONTRACT_ARTIFACT_FORMAT_V1)?;
    module.add("DEFAULT_VM_PROFILE", DEFAULT_VM_PROFILE)?;
    module.add(
        "SUPPORTED_VM_PROFILES",
        PyTuple::new(py, SUPPORTED_VM_PROFILES)?,
    )?;
    module.add("XIAN_VM_V1_PROFILE", XIAN_VM_V1_PROFILE)?;
    module.add("XIAN_VM_V2_PROFILE", XIAN_VM_V2_PROFILE)?;
    module.add(
        "VM_BUILTIN_CALLABLES",
        PyTuple::new(py, VM_BUILTIN_CALLABLES)?,
    )?;
    module.add("MAX_CONTRACT_NAME_BYTES", MAX_CONTRACT_NAME_BYTES)?;
    module.add_function(wrap_pyfunction!(allowed_annotation_types, module)?)?;
    module.add_function(wrap_pyfunction!(is_safe_contract_name, module)?)?;
    module.add_function(wrap_pyfunction!(diagnose_contract_json, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_source_text, module)?)?;
    module.add_function(wrap_pyfunction!(lower_source_to_ir_json_py, module)?)?;
    module.add_function(wrap_pyfunction!(compile_contract_artifact_json, module)?)?;
    module.add_function(wrap_pyfunction!(compile_contract_source_json, module)?)?;
    module.add_function(wrap_pyfunction!(validate_contract_artifact_json, module)?)?;
    module.add_function(wrap_pyfunction!(compiler_version_json, module)?)?;
    module.add_function(wrap_pyfunction!(host_surface_json, module)?)?;
    Ok(())
}

/// Run one compile entrypoint and return its result as JSON.
fn compiled_json<T: serde::Serialize>(
    module_name: &str,
    source: &str,
    options_json: Option<&str>,
    compile: fn(&str, &str, &CompileOptions) -> Result<T, Vec<CompilerDiagnostic>>,
) -> PyResult<String> {
    let options = parse_options(options_json)?;
    let value = compile(module_name, source, &options).map_err(compiler_error)?;
    serde_json::to_string(&value).map_err(|error| PyValueError::new_err(error.to_string()))
}

fn parse_options(options_json: Option<&str>) -> PyResult<CompileOptions> {
    match options_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
            .map_err(|error| PyValueError::new_err(format!("invalid options_json: {error}"))),
        _ => Ok(CompileOptions::default()),
    }
}

fn compiler_error(diagnostics: Vec<CompilerDiagnostic>) -> PyErr {
    CompilerError::new_err(crate::diagnostic::compiler_error_message(&diagnostics))
}
