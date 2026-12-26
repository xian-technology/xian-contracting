//! Parameter and return annotations of public functions: parsed once per
//! module, checked and applied at every call.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TypeAnnotation {
    pub(super) base: String,
    pub(super) args: Vec<TypeAnnotation>,
    /// Whether an `int` or `decimal` occurs anywhere in it.
    pub(super) numeric: bool,
}

impl TypeAnnotation {
    fn new(base: &str, args: Vec<TypeAnnotation>) -> Self {
        Self {
            base: base.to_owned(),
            numeric: matches!(base, "int" | "decimal") || args.iter().any(|arg| arg.numeric),
            args,
        }
    }

    /// The type of each of `count` items: the only type, or the one at the
    /// position of the item in `tuple[A, B]`. `None` when they do not fit.
    pub(super) fn item_types(&self, count: usize) -> Option<impl Iterator<Item = &Self>> {
        let fits = self.args.len() == 1 || (self.base == "tuple" && self.args.len() == count);
        fits.then(|| self.args.iter().cycle().take(count))
    }

    fn source(&self) -> String {
        if self.args.is_empty() {
            return self.base.clone();
        }
        format!(
            "{}[{}]",
            self.base,
            self.args
                .iter()
                .map(TypeAnnotation::source)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// The annotations of one public function.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Annotations {
    /// What each parameter's bound value must satisfy, in parameter order.
    parameters: Box<[Option<TypeAnnotation>]>,
    returns: Option<TypeAnnotation>,
    /// `@export(typecheck=True)`.
    typecheck: bool,
}

impl Annotations {
    /// `None` when an annotation does not parse.
    pub(super) fn of(function: &FunctionIr) -> Option<Self> {
        Some(Self {
            parameters: function
                .parameters
                .iter()
                .map(bound_annotation)
                .collect::<Option<_>>()?,
            returns: match &function.returns {
                Some(text) => Some(parse_type_annotation(text)?),
                None => None,
            },
            typecheck: export_typecheck_enabled(function),
        })
    }

    pub(super) fn bind_arguments(
        &self,
        function: &FunctionIr,
        scope: &mut HashMap<String, VmValue>,
        heap: &crate::heap::VmHeap,
    ) -> Result<(), VmExecutionError> {
        self.each_argument(function, scope, |_, annotation, value| {
            numeric_v2::bind_numeric_annotation(value, annotation, heap)
        })?;
        if !self.typecheck {
            return Ok(());
        }
        self.each_argument(function, scope, |name, annotation, value| {
            check_typed_value(value, annotation, &|| format!("Argument '{name}'"))
        })
    }

    fn each_argument(
        &self,
        function: &FunctionIr,
        scope: &mut HashMap<String, VmValue>,
        mut visit: impl FnMut(&str, &TypeAnnotation, &mut VmValue) -> Result<(), VmExecutionError>,
    ) -> Result<(), VmExecutionError> {
        for (parameter, annotation) in function.parameters.iter().zip(&self.parameters) {
            let (Some(annotation), Some(value)) = (annotation, scope.get_mut(&parameter.name))
            else {
                continue;
            };
            if !optional_none(parameter, value) {
                visit(&parameter.name, annotation, value)?;
            }
        }
        Ok(())
    }

    pub(super) fn bind_return(
        &self,
        value: &mut VmValue,
        heap: &crate::heap::VmHeap,
    ) -> Result<(), VmExecutionError> {
        let Some(annotation) = &self.returns else {
            return Ok(());
        };
        numeric_v2::bind_numeric_annotation(value, annotation, heap)?;
        if self.typecheck {
            check_typed_value(value, annotation, &|| "Return value".to_owned())?;
        }
        Ok(())
    }
}

/// The annotation a parameter's bound value must satisfy. As in Python typing,
/// `*args: T` annotates each element, so the bound tuple is `tuple[T]`, and
/// `**kwargs: T` each value, so the bound dict is `dict[str, T]`.
/// `None` when the annotation does not parse.
fn bound_annotation(parameter: &crate::ParameterIr) -> Option<Option<TypeAnnotation>> {
    let Some(annotation) = &parameter.annotation else {
        return Some(None);
    };
    let element = parse_type_annotation(annotation)?;
    Some(Some(match parameter.kind.as_str() {
        "vararg" => TypeAnnotation::new("tuple", vec![element]),
        "kwarg" => TypeAnnotation::new("dict", vec![TypeAnnotation::new("str", vec![]), element]),
        _ => element,
    }))
}

/// A parameter whose default is `None` accepts `None` whatever its annotation.
fn optional_none(parameter: &crate::ParameterIr, value: &VmValue) -> bool {
    matches!(value, VmValue::None)
        && parameter
            .default
            .as_ref()
            .is_some_and(|default| default["value_type"] == "none")
}

fn parse_type_annotation(annotation: &str) -> Option<TypeAnnotation> {
    let trimmed = annotation.trim();
    if trimmed.is_empty() {
        return None;
    }

    let Some(open_index) = trimmed.find('[') else {
        if trimmed.contains([']', ',']) {
            return None;
        }
        return Some(TypeAnnotation::new(trimmed, Vec::new()));
    };

    let base = trimmed[..open_index].trim();
    if base.is_empty() {
        return None;
    }

    let mut depth = 0i32;
    let mut close_index = None;
    for (index, ch) in trimmed
        .char_indices()
        .skip_while(|(index, _)| *index < open_index)
    {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
                if depth == 0 {
                    close_index = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }

    let close_index = close_index?;
    if close_index != trimmed.len() - 1 {
        return None;
    }

    let args = split_type_annotation_args(&trimmed[open_index + 1..close_index])?;
    Some(TypeAnnotation::new(base, args))
}

fn split_type_annotation_args(input: &str) -> Option<Vec<TypeAnnotation>> {
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;

    for (index, ch) in input.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                args.push(parse_type_annotation(input[start..index].trim())?);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }

    if depth != 0 {
        return None;
    }

    let tail = input[start..].trim();
    if tail.is_empty() {
        return None;
    }
    args.push(parse_type_annotation(tail)?);
    Some(args)
}

fn export_typecheck_enabled(function: &FunctionIr) -> bool {
    let Some(decorator) = &function.decorator else {
        return false;
    };
    if decorator.name != "export" {
        return false;
    }

    decorator.keywords.iter().any(|keyword| {
        let Some(object) = keyword.as_object() else {
            return false;
        };
        if object.get("arg").and_then(Value::as_str) != Some("typecheck") {
            return false;
        }
        let Some(value) = object.get("value").and_then(Value::as_object) else {
            return false;
        };
        value.get("node").and_then(Value::as_str) == Some("constant")
            && value.get("value_type").and_then(Value::as_str) == Some("bool")
            && value.get("value").and_then(Value::as_bool) == Some(true)
    })
}

pub(super) fn typecheck_error(
    label: &str,
    annotation: &TypeAnnotation,
    value: &VmValue,
) -> VmExecutionError {
    let message = format!(
        "{label} must be {}, got {}!",
        annotation_label(annotation),
        value_typecheck_name(value)
    );
    VmExecutionError::described("TypeError", format!("TypeError({message:?})"), message)
}

fn annotation_label(annotation: &TypeAnnotation) -> String {
    if !annotation.args.is_empty() {
        return annotation.source();
    }
    match annotation.base.as_str() {
        "Any" => "Any".to_owned(),
        "datetime.datetime" => "datetime.datetime".to_owned(),
        "datetime.timedelta" => "datetime.timedelta".to_owned(),
        "set" => "set".to_owned(),
        "frozenset" => "frozenset".to_owned(),
        "int" => "<class 'int'>".to_owned(),
        "bytes" => "<class 'bytes'>".to_owned(),
        "bytearray" => "<class 'bytearray'>".to_owned(),
        base => format!("<class '{base}'>"),
    }
}

fn value_typecheck_name(value: &VmValue) -> &'static str {
    match value {
        VmValue::None => "NoneType",
        VmValue::Decimal(_) => "ContractingDecimal",
        VmValue::DateTime(_) => "Datetime",
        VmValue::TimeDelta(_) => "Timedelta",
        other => other.type_name(),
    }
}

/// Longest dictionary key shown in the path of a refused member.
const LABEL_KEY_CHARS: usize = 128;

fn typecheck_dict_key_repr(key: &VmValue) -> String {
    key.with_resolved(|key| match key {
        VmValue::String(text) => {
            ascii_string_repr(&text.chars().take(LABEL_KEY_CHARS).collect::<String>())
        }
        other => crate::rendering::render_prefix(other, LABEL_KEY_CHARS).0,
    })
}

/// `label` names the value by its path. Only a refusal builds the text.
fn check_typed_value(
    value: &VmValue,
    annotation: &TypeAnnotation,
    label: &dyn Fn() -> String,
) -> Result<(), VmExecutionError> {
    value.with_resolved(|value| check_resolved(value, annotation, label))
}

fn check_resolved(
    value: &VmValue,
    annotation: &TypeAnnotation,
    label: &dyn Fn() -> String,
) -> Result<(), VmExecutionError> {
    match (annotation.base.as_str(), value) {
        ("Any", _)
        | ("bool", VmValue::Bool(_))
        | ("int", VmValue::Int(_))
        | ("decimal", VmValue::Decimal(_))
        | ("float", VmValue::Int(_) | VmValue::Decimal(_))
        | ("str", VmValue::String(_))
        | ("bytes", VmValue::Bytes(_))
        | ("bytearray", VmValue::ByteArray(_))
        | ("datetime.datetime", VmValue::DateTime(_))
        | ("datetime.timedelta", VmValue::TimeDelta(_)) => Ok(()),
        ("list", VmValue::List(items))
        | ("tuple", VmValue::Tuple(items))
        | ("set", VmValue::Set(items))
        | ("frozenset", VmValue::FrozenSet(items)) => check_items(value, items, annotation, label),
        ("dict", VmValue::Dict(entries)) => check_entries(entries, annotation, label),
        (
            "bool" | "int" | "decimal" | "float" | "str" | "bytes" | "bytearray"
            | "datetime.datetime" | "datetime.timedelta" | "list" | "tuple" | "set" | "frozenset"
            | "dict",
            _,
        ) => Err(typecheck_error(&label(), annotation, value)),
        _ => Err(VmExecutionError::new(format!(
            "unsupported type annotation '{}'",
            annotation.source()
        ))),
    }
}

fn check_items(
    value: &VmValue,
    items: &[VmValue],
    annotation: &TypeAnnotation,
    label: &dyn Fn() -> String,
) -> Result<(), VmExecutionError> {
    if annotation.args.is_empty() {
        return Ok(());
    }
    let Some(types) = annotation.item_types(items.len()) else {
        return Err(typecheck_error(&label(), annotation, value));
    };
    crate::work_meter::count(items.len() as u64)?;
    for (index, (item, member)) in items.iter().zip(types).enumerate() {
        check_typed_value(item, member, &|| format!("{}[{index}]", label()))?;
    }
    Ok(())
}

fn check_entries(
    entries: &[(VmValue, VmValue)],
    annotation: &TypeAnnotation,
    label: &dyn Fn() -> String,
) -> Result<(), VmExecutionError> {
    let [key_annotation, value_annotation, ..] = annotation.args.as_slice() else {
        return Ok(());
    };
    crate::work_meter::count(entries.len() as u64)?;
    for (key, item) in entries {
        check_typed_value(key, key_annotation, &|| format!("{} key", label()))?;
        check_typed_value(item, value_annotation, &|| {
            format!("{}[{}]", label(), typecheck_dict_key_repr(key))
        })?;
    }
    Ok(())
}
