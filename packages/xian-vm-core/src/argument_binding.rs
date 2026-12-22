//! Bind a call's arguments to a function's parameters.
use super::*;

/// Raw arguments sorted by where they can go.
struct Arguments<'a> {
    positional: std::vec::IntoIter<VmValue>,
    /// One slot per parameter that a keyword can fill.
    named: HashMap<&'a str, Option<VmValue>>,
    /// Keywords no parameter names, in call order.
    extra: Vec<(String, VmValue)>,
}

impl<'a> Arguments<'a> {
    fn new(
        function: &'a FunctionIr,
        args: Vec<VmValue>,
        kwargs: Vec<(String, VmValue)>,
    ) -> Result<Self, VmExecutionError> {
        let mut seen = HashSet::with_capacity(kwargs.len());
        if let Some((key, _)) = kwargs.iter().find(|(key, _)| !seen.insert(key.as_str())) {
            return Err(unpacking::duplicate_keyword(Some(&function.name), key));
        }
        let mut arguments = Self {
            positional: args.into_iter(),
            named: function
                .parameters
                .iter()
                .filter(|parameter| !matches!(parameter.kind.as_str(), "vararg" | "kwarg"))
                .map(|parameter| (parameter.name.as_str(), None))
                .collect(),
            extra: Vec::new(),
        };
        for (key, value) in kwargs {
            match arguments.named.get_mut(key.as_str()) {
                Some(slot) => *slot = Some(value),
                None => arguments.extra.push((key, value)),
            }
        }
        Ok(arguments)
    }

    fn keyword(&mut self, name: &str) -> Option<VmValue> {
        self.named.get_mut(name).and_then(Option::take)
    }

    /// A positional argument, else a keyword one; both at once is an error.
    fn positional_or_keyword(
        &mut self,
        function: &FunctionIr,
        name: &str,
    ) -> Result<Option<VmValue>, VmExecutionError> {
        let keyword = self.keyword(name);
        match self.positional.next() {
            Some(_) if keyword.is_some() => {
                Err(unpacking::duplicate_keyword(Some(&function.name), name))
            }
            Some(value) => Ok(Some(value)),
            None => Ok(keyword),
        }
    }

    /// The argument for `parameter`; `None` leaves it to its default. The
    /// star parameters take what is left, once all others are bound.
    fn take(
        &mut self,
        function: &FunctionIr,
        parameter: &crate::ParameterIr,
    ) -> Result<Option<VmValue>, VmExecutionError> {
        match parameter.kind.as_str() {
            "positional_or_keyword" => self.positional_or_keyword(function, &parameter.name),
            "keyword_only" => Ok(self.keyword(&parameter.name)),
            "vararg" => Ok(Some(VmValue::Tuple(self.positional.by_ref().collect()))),
            "kwarg" => {
                let entries = std::mem::take(&mut self.extra)
                    .into_iter()
                    .map(|(key, value)| (VmValue::String(key), value));
                Ok(Some(VmValue::Dict(entries.collect())))
            }
            other => Err(VmExecutionError::new(format!(
                "unsupported parameter kind '{other}'"
            ))),
        }
    }

    /// Refuse the arguments no parameter took.
    fn finish(mut self, function: &FunctionIr) -> Result<(), VmExecutionError> {
        if self.positional.next().is_some() {
            return Err(unpacking::argument_error(format!(
                "too many positional arguments for '{}'",
                function.name
            )));
        }
        match self.extra.first() {
            Some((unexpected, _)) => Err(unpacking::argument_error(format!(
                "unexpected keyword argument '{unexpected}'"
            ))),
            None => Ok(()),
        }
    }
}

/// Binding order: the named parameters, then `*args`, then `**kwargs`.
fn binding_rank(parameter: &crate::ParameterIr) -> u8 {
    match parameter.kind.as_str() {
        "vararg" => 1,
        "kwarg" => 2,
        _ => 0,
    }
}

impl VmInstance {
    pub(super) fn bind_function_arguments(
        &mut self,
        function: &FunctionIr,
        args: Vec<VmValue>,
        kwargs: Vec<(String, VmValue)>,
    ) -> Result<HashMap<String, VmValue>, VmExecutionError> {
        let mut arguments = Arguments::new(function, args, kwargs)?;
        let mut parameters: Vec<_> = function.parameters.iter().collect();
        parameters.sort_by_key(|parameter| binding_rank(parameter));
        // Every value is captured in this order. Capturing charges and can
        // fail, so it must not follow a hash map's random order.
        let mut bound = Vec::with_capacity(parameters.len());
        for parameter in parameters {
            let value = match arguments.take(function, parameter)? {
                Some(value) => value,
                None => self.default_argument(function, parameter)?,
            };
            bound.push((&parameter.name, value));
        }
        arguments.finish(function)?;
        bound
            .into_iter()
            .map(|(name, value)| Ok((name.clone(), self.heap.capture(value)?)))
            .collect()
    }

    fn default_argument(
        &self,
        function: &FunctionIr,
        parameter: &crate::ParameterIr,
    ) -> Result<VmValue, VmExecutionError> {
        if parameter.default.is_none() {
            let kind = if parameter.kind == "keyword_only" {
                "keyword-only argument"
            } else {
                "argument"
            };
            return Err(unpacking::argument_error(format!(
                "missing required {kind} '{}'",
                parameter.name
            )));
        }
        self.function_defaults
            .get(&(function.name.clone(), parameter.name.clone()))
            .cloned()
            .ok_or_else(|| VmExecutionError::new("function default was not initialized"))
    }
}
