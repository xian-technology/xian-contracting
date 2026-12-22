use std::fmt::{Arguments, Write};

use crate::compiler::CompileOptions;
use crate::diagnostic::{CompilerDiagnostic, SourceRange};
use crate::frontend::parse_source;
use crate::lint::{lint_statement_indentation, lint_syntax, span_of_expression, span_of_statement};
use crate::source::SourceUnit;
use crate::source_map::{remap_diagnostics, SourceOrigin};
use crate::syntax::{
    build_syntax_tree, SyntaxBinaryOperator, SyntaxBoolOperator, SyntaxCompareOperator,
    SyntaxComprehension, SyntaxConstant, SyntaxDictEntry, SyntaxExpression, SyntaxKeyword,
    SyntaxModule, SyntaxParameter, SyntaxParameterKind, SyntaxStatement, SyntaxUnaryOperator,
};
use crate::XIAN_VM_V2_PROFILE;

const INDENT: &str = "    ";

pub fn normalize_source(
    module_name: &str,
    source: &str,
    options: &CompileOptions,
) -> Result<String, Vec<CompilerDiagnostic>> {
    Ok(normalize_syntax(&lint_source_to_syntax(
        module_name,
        source,
        options,
    )?))
}

pub(crate) fn lint_source_to_syntax(
    module_name: &str,
    source: &str,
    options: &CompileOptions,
) -> Result<SyntaxModule, Vec<CompilerDiagnostic>> {
    let unit = match SourceUnit::with_profile(module_name, source, &options.vm_profile) {
        Ok(unit) => unit,
        Err(error) => {
            return Err(vec![CompilerDiagnostic::error(
                "xian.source.invalid",
                error.to_string(),
            )]);
        }
    };
    let parsed = parse_source(&unit)?;
    let syntax = build_syntax_tree(&parsed)?;
    let mut diagnostics = lint_syntax(&syntax);
    if options.vm_profile == XIAN_VM_V2_PROFILE {
        diagnostics.extend(lint_statement_indentation(source));
    }
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(syntax)
}

pub fn normalize_syntax(module: &SyntaxModule) -> String {
    let mut formatter = Formatter::default();
    formatter.statements(&module.body, 0, true);
    formatter.text
}

/// Rerender with provenance only when a canonical phase reports a location.
/// Normalized source and IR still use the same formatter and parser.
pub(crate) fn authored_diagnostics(
    module: &SyntaxModule,
    mut diagnostics: Vec<CompilerDiagnostic>,
) -> Vec<CompilerDiagnostic> {
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.range.is_some())
    {
        let mut formatter = Formatter {
            origins: Some(Vec::new()),
            ..Formatter::default()
        };
        formatter.statements(&module.body, 0, true);
        if let Some(origins) = formatter.origins {
            remap_diagnostics(&formatter.text, &origins, &mut diagnostics);
        }
    }
    diagnostics
}

pub(crate) fn format_expression(expression: &SyntaxExpression) -> String {
    let mut formatter = Formatter::default();
    formatter.expression(expression);
    formatter.text
}

#[derive(Default)]
struct Formatter {
    text: String,
    origins: Option<Vec<SourceOrigin>>,
    /// Code inside an f-string field, where the parser cannot read a
    /// backslash-escaped quote: strings there choose quotes that need none.
    in_fstring_field: bool,
}

impl Formatter {
    fn write(&mut self, args: Arguments<'_>) {
        self.text
            .write_fmt(args)
            .expect("writing to a String cannot fail");
    }

    fn mark(&mut self, start: usize, authored: SourceRange) {
        if let Some(origins) = &mut self.origins {
            origins.push(SourceOrigin {
                emitted: start..self.text.len(),
                authored,
            });
        }
    }

    fn indent(&mut self, indent: usize) {
        for _ in 0..indent {
            self.text.push_str(INDENT);
        }
    }

    fn statements(&mut self, statements: &[SyntaxStatement], indent: usize, top_level: bool) {
        for (index, statement) in statements.iter().enumerate() {
            if index > 0 {
                self.text.push('\n');
                if top_level && matches!(statement, SyntaxStatement::FunctionDef { .. }) {
                    self.text.push('\n');
                }
            }
            self.statement(statement, indent);
        }
    }

    fn statement(&mut self, statement: &SyntaxStatement, indent: usize) {
        self.indent(indent);
        let mut start = self.text.len();
        match statement {
            SyntaxStatement::FunctionDef {
                name,
                decorators,
                parameters,
                returns,
                body,
                ..
            } => {
                for decorator in decorators {
                    self.text.push('@');
                    self.expression(decorator);
                    self.text.push('\n');
                    self.indent(indent);
                }
                start = self.text.len();
                self.write(format_args!("def {name}("));
                self.parameters(parameters);
                self.text.push(')');
                if let Some(returns) = returns {
                    self.text.push_str(" -> ");
                    self.expression(returns);
                }
                self.text.push_str(":\n");
                self.block(body, indent + 1);
            }
            SyntaxStatement::Return { value, .. } => {
                self.text.push_str("return");
                if let Some(value) = value {
                    self.text.push(' ');
                    self.expression(value);
                }
            }
            SyntaxStatement::Assign { targets, value, .. } => {
                for (index, target) in targets.iter().enumerate() {
                    self.separator(index, " = ");
                    self.assignment_target(target);
                }
                self.text.push_str(" = ");
                self.expression(value);
            }
            SyntaxStatement::AugAssign {
                target,
                operator,
                value,
                ..
            } => {
                self.expression(target);
                self.write(format_args!(" {}= ", binary_operator_symbol(*operator)));
                self.expression(value);
            }
            SyntaxStatement::For {
                target,
                iter,
                body,
                orelse,
                ..
            } => {
                self.text.push_str("for ");
                self.assignment_target(target);
                self.text.push_str(" in ");
                self.expression(iter);
                self.suite(body, indent);
                self.else_block(orelse, indent);
            }
            SyntaxStatement::While {
                test, body, orelse, ..
            } => {
                self.text.push_str("while ");
                self.expression(test);
                self.suite(body, indent);
                self.else_block(orelse, indent);
            }
            SyntaxStatement::If {
                test, body, orelse, ..
            } => {
                self.conditional("if", test, body, orelse, indent);
            }
            SyntaxStatement::Assert { test, message, .. } => {
                self.text.push_str("assert ");
                self.expression(test);
                if let Some(message) = message {
                    self.text.push_str(", ");
                    self.expression(message);
                }
            }
            SyntaxStatement::Raise {
                exception, cause, ..
            } => match (exception, cause) {
                (Some(exception), cause) => {
                    self.text.push_str("raise ");
                    self.expression(exception);
                    if let Some(cause) = cause {
                        self.text.push_str(" from ");
                        self.expression(cause);
                    }
                }
                (None, _) => self.text.push_str("raise"),
            },
            SyntaxStatement::Import { names, .. } => {
                self.text.push_str("import ");
                for (index, alias) in names.iter().enumerate() {
                    self.separator(index, ", ");
                    let start = self.text.len();
                    self.text.push_str(&alias.name);
                    if let Some(name) = &alias.alias {
                        self.write(format_args!(" as {name}"));
                    }
                    self.mark(start, alias.span);
                }
            }
            SyntaxStatement::Expr { value, .. } => match value {
                SyntaxExpression::Constant {
                    value: SyntaxConstant::Str(value),
                    span,
                } if value.contains('\n') => {
                    self.text.push_str(&quote_triple_string(value));
                    self.mark(start, *span);
                }
                _ => self.expression(value),
            },
            SyntaxStatement::Pass { .. } => self.text.push_str("pass"),
            SyntaxStatement::Break { .. } => self.text.push_str("break"),
            SyntaxStatement::Continue { .. } => self.text.push_str("continue"),
        }
        self.mark(start, *span_of_statement(statement));
    }

    fn block(&mut self, statements: &[SyntaxStatement], indent: usize) {
        if statements.is_empty() {
            self.indent(indent);
            self.text.push_str("pass");
        } else {
            self.statements(statements, indent, false);
        }
    }

    fn suite(&mut self, body: &[SyntaxStatement], indent: usize) {
        self.text.push_str(":\n");
        self.block(body, indent + 1);
    }

    fn else_block(&mut self, statements: &[SyntaxStatement], indent: usize) {
        if !statements.is_empty() {
            self.text.push('\n');
            self.indent(indent);
            self.text.push_str("else");
            self.suite(statements, indent);
        }
    }

    fn conditional(
        &mut self,
        keyword: &str,
        test: &SyntaxExpression,
        body: &[SyntaxStatement],
        orelse: &[SyntaxStatement],
        indent: usize,
    ) {
        self.write(format_args!("{keyword} "));
        self.expression(test);
        self.suite(body, indent);
        if let [SyntaxStatement::If {
            span,
            test,
            body,
            orelse,
        }] = orelse
        {
            self.text.push('\n');
            self.indent(indent);
            let start = self.text.len();
            self.conditional("elif", test, body, orelse, indent);
            self.mark(start, *span);
        } else {
            self.else_block(orelse, indent);
        }
    }

    fn parameters(&mut self, parameters: &[SyntaxParameter]) {
        let mut saw_vararg = false;
        let mut inserted_keyword_only_separator = false;

        for (index, parameter) in parameters.iter().enumerate() {
            self.separator(index, ", ");
            if parameter.kind == SyntaxParameterKind::KeywordOnly
                && !saw_vararg
                && !inserted_keyword_only_separator
            {
                self.text.push_str("*, ");
                inserted_keyword_only_separator = true;
            }
            self.parameter(parameter);
            if parameter.kind == SyntaxParameterKind::Vararg {
                saw_vararg = true;
            }
            if parameter.kind == SyntaxParameterKind::PositionalOnly
                && parameters
                    .get(index + 1)
                    .is_none_or(|next| next.kind != SyntaxParameterKind::PositionalOnly)
            {
                self.text.push_str(", /");
            }
        }
    }

    fn parameter(&mut self, parameter: &SyntaxParameter) {
        match parameter.kind {
            SyntaxParameterKind::Vararg => self.text.push('*'),
            SyntaxParameterKind::Kwarg => self.text.push_str("**"),
            _ => {}
        }
        let start = self.text.len();
        self.text.push_str(&parameter.name);
        if let Some(annotation) = &parameter.annotation {
            self.text.push_str(": ");
            self.expression(annotation);
        }
        self.mark(start, parameter.span);
        if let Some(default) = &parameter.default {
            self.text.push('=');
            self.expression(default);
        }
    }

    fn assignment_target(&mut self, expression: &SyntaxExpression) {
        if let SyntaxExpression::Tuple { elements, span, .. } = expression {
            let start = self.text.len();
            self.bare_tuple(elements);
            self.mark(start, *span);
        } else {
            self.expression(expression);
        }
    }

    fn separator(&mut self, index: usize, separator: &str) {
        if index != 0 {
            self.text.push_str(separator);
        }
    }

    fn expression(&mut self, expression: &SyntaxExpression) {
        self.expression_in(expression, 0);
    }

    fn expression_in(&mut self, expression: &SyntaxExpression, parent_precedence: u8) {
        let precedence = expression_precedence(expression);
        let parenthesized = precedence < parent_precedence;
        if parenthesized {
            self.text.push('(');
        }
        let start = self.text.len();
        self.expression_body(expression, precedence);
        self.mark(start, *span_of_expression(expression));
        if parenthesized {
            self.text.push(')');
        }
    }

    fn expression_body(&mut self, expression: &SyntaxExpression, precedence: u8) {
        match expression {
            SyntaxExpression::Starred { value, .. } => {
                self.text.push('*');
                self.expression_in(value, PRECEDENCE_UNARY);
            }
            SyntaxExpression::Name { id, .. } => self.text.push_str(id),
            SyntaxExpression::Constant { value, .. } => {
                self.text
                    .push_str(&format_constant(value, self.in_fstring_field));
            }
            SyntaxExpression::List { elements, .. } => {
                self.text.push('[');
                self.expression_list(elements);
                self.text.push(']');
            }
            SyntaxExpression::ListComp {
                element,
                generators,
                ..
            } => {
                self.text.push('[');
                self.expression(element);
                self.text.push(' ');
                self.comprehensions(generators);
                self.text.push(']');
            }
            SyntaxExpression::DictComp {
                key,
                value,
                generators,
                ..
            } => {
                self.text.push('{');
                self.expression(key);
                self.text.push_str(": ");
                self.expression(value);
                self.text.push(' ');
                self.comprehensions(generators);
                self.text.push('}');
            }
            SyntaxExpression::Tuple { elements, .. } => self.tuple(elements),
            SyntaxExpression::Dict { entries, .. } => self.dict(entries),
            SyntaxExpression::Attribute { value, attr, .. } => {
                self.attribute_receiver(value);
                self.write(format_args!(".{attr}"));
            }
            SyntaxExpression::Subscript { value, slice, .. } => {
                self.expression_in(value, PRECEDENCE_POSTFIX);
                self.text.push('[');
                self.assignment_target(slice);
                self.text.push(']');
            }
            SyntaxExpression::Slice {
                lower, upper, step, ..
            } => {
                self.slice(lower.as_deref(), upper.as_deref(), step.as_deref());
            }
            SyntaxExpression::Call {
                func,
                args,
                keywords,
                ..
            } => {
                self.expression_in(func, PRECEDENCE_POSTFIX);
                self.text.push('(');
                self.call_arguments(args, keywords);
                self.text.push(')');
            }
            SyntaxExpression::Compare {
                left,
                operators,
                comparators,
                ..
            } => {
                self.compare(left, operators, comparators);
            }
            SyntaxExpression::BoolOp {
                operator, values, ..
            } => self.bool_op(*operator, values),
            SyntaxExpression::BinOp {
                operator,
                left,
                right,
                ..
            } => {
                let left_precedence = precedence + u8::from(*operator == SyntaxBinaryOperator::Pow);
                let right_precedence =
                    precedence + u8::from(*operator != SyntaxBinaryOperator::Pow);
                self.expression_in(left, left_precedence);
                self.write(format_args!(" {} ", binary_operator_symbol(*operator)));
                self.expression_in(right, right_precedence);
            }
            SyntaxExpression::UnaryOp {
                operator, operand, ..
            } => {
                self.text.push_str(match operator {
                    SyntaxUnaryOperator::Not => "not ",
                    SyntaxUnaryOperator::Neg => "-",
                    SyntaxUnaryOperator::Pos => "+",
                    SyntaxUnaryOperator::Invert => "~",
                });
                self.expression_in(operand, precedence);
            }
            SyntaxExpression::IfExpr {
                test, body, orelse, ..
            } => {
                self.expression_in(body, precedence + 1);
                self.text.push_str(" if ");
                self.expression_in(test, precedence + 1);
                self.text.push_str(" else ");
                self.expression_in(orelse, precedence + 1);
            }
            SyntaxExpression::FString { values, .. } => self.fstring(values),
            SyntaxExpression::FormattedValue { .. } => {
                self.text.push('{');
                self.render_fstring_part(self.fstring_part(expression), "'");
                self.text.push('}');
            }
        }
    }
}

const PRECEDENCE_IF_EXPR: u8 = 10;
const PRECEDENCE_OR: u8 = 20;
const PRECEDENCE_AND: u8 = 30;
const PRECEDENCE_NOT: u8 = 35;
const PRECEDENCE_COMPARE: u8 = 40;
const PRECEDENCE_BIT_OR: u8 = 48;
const PRECEDENCE_BIT_XOR: u8 = 49;
const PRECEDENCE_BIT_AND: u8 = 50;
const PRECEDENCE_SHIFT: u8 = 55;
const PRECEDENCE_ADD: u8 = 60;
const PRECEDENCE_MULT: u8 = 70;
const PRECEDENCE_UNARY: u8 = 80;
const PRECEDENCE_POWER: u8 = 90;
const PRECEDENCE_POSTFIX: u8 = 100;
const PRECEDENCE_ATOM: u8 = 110;

fn expression_precedence(expression: &SyntaxExpression) -> u8 {
    match expression {
        SyntaxExpression::IfExpr { .. } => PRECEDENCE_IF_EXPR,
        SyntaxExpression::BoolOp {
            operator: SyntaxBoolOperator::Or,
            ..
        } => PRECEDENCE_OR,
        SyntaxExpression::BoolOp {
            operator: SyntaxBoolOperator::And,
            ..
        } => PRECEDENCE_AND,
        SyntaxExpression::UnaryOp {
            operator: SyntaxUnaryOperator::Not,
            ..
        } => PRECEDENCE_NOT,
        SyntaxExpression::Compare { .. } => PRECEDENCE_COMPARE,
        SyntaxExpression::BinOp { operator, .. } => binary_operator_precedence(*operator),
        SyntaxExpression::UnaryOp { .. } | SyntaxExpression::Starred { .. } => PRECEDENCE_UNARY,
        SyntaxExpression::Attribute { .. }
        | SyntaxExpression::Subscript { .. }
        | SyntaxExpression::Call { .. } => PRECEDENCE_POSTFIX,
        SyntaxExpression::Name { .. }
        | SyntaxExpression::Constant { .. }
        | SyntaxExpression::List { .. }
        | SyntaxExpression::ListComp { .. }
        | SyntaxExpression::DictComp { .. }
        | SyntaxExpression::Tuple { .. }
        | SyntaxExpression::Dict { .. }
        | SyntaxExpression::Slice { .. }
        | SyntaxExpression::FString { .. }
        | SyntaxExpression::FormattedValue { .. } => PRECEDENCE_ATOM,
    }
}

fn binary_operator_precedence(operator: SyntaxBinaryOperator) -> u8 {
    match operator {
        SyntaxBinaryOperator::Pow => PRECEDENCE_POWER,
        SyntaxBinaryOperator::Mult
        | SyntaxBinaryOperator::Div
        | SyntaxBinaryOperator::FloorDiv
        | SyntaxBinaryOperator::Mod => PRECEDENCE_MULT,
        SyntaxBinaryOperator::Add | SyntaxBinaryOperator::Sub => PRECEDENCE_ADD,
        SyntaxBinaryOperator::LShift | SyntaxBinaryOperator::RShift => PRECEDENCE_SHIFT,
        SyntaxBinaryOperator::BitAnd => PRECEDENCE_BIT_AND,
        SyntaxBinaryOperator::BitXor => PRECEDENCE_BIT_XOR,
        SyntaxBinaryOperator::BitOr => PRECEDENCE_BIT_OR,
    }
}

const CPYTHON_PRECEDENCE_TEST: u8 = 4;
const CPYTHON_PRECEDENCE_OR: u8 = 5;
const CPYTHON_PRECEDENCE_AND: u8 = 6;
const CPYTHON_PRECEDENCE_NOT: u8 = 7;
const CPYTHON_PRECEDENCE_COMPARE: u8 = 8;
const CPYTHON_PRECEDENCE_EXPR: u8 = 9;
const CPYTHON_PRECEDENCE_BXOR: u8 = 10;
const CPYTHON_PRECEDENCE_BAND: u8 = 11;
const CPYTHON_PRECEDENCE_SHIFT: u8 = 12;
const CPYTHON_PRECEDENCE_ARITH: u8 = 13;
const CPYTHON_PRECEDENCE_TERM: u8 = 14;
const CPYTHON_PRECEDENCE_FACTOR: u8 = 15;
const CPYTHON_PRECEDENCE_POWER: u8 = 16;
const CPYTHON_PRECEDENCE_ATOM: u8 = 18;

fn cpython_expression_precedence(expression: &SyntaxExpression) -> u8 {
    match expression {
        SyntaxExpression::IfExpr { .. } => CPYTHON_PRECEDENCE_TEST,
        SyntaxExpression::BoolOp {
            operator: SyntaxBoolOperator::Or,
            ..
        } => CPYTHON_PRECEDENCE_OR,
        SyntaxExpression::BoolOp {
            operator: SyntaxBoolOperator::And,
            ..
        } => CPYTHON_PRECEDENCE_AND,
        SyntaxExpression::UnaryOp {
            operator: SyntaxUnaryOperator::Not,
            ..
        } => CPYTHON_PRECEDENCE_NOT,
        SyntaxExpression::Compare { .. } => CPYTHON_PRECEDENCE_COMPARE,
        SyntaxExpression::BinOp { operator, .. } => match operator {
            SyntaxBinaryOperator::BitOr => CPYTHON_PRECEDENCE_EXPR,
            SyntaxBinaryOperator::BitXor => CPYTHON_PRECEDENCE_BXOR,
            SyntaxBinaryOperator::BitAnd => CPYTHON_PRECEDENCE_BAND,
            SyntaxBinaryOperator::LShift | SyntaxBinaryOperator::RShift => CPYTHON_PRECEDENCE_SHIFT,
            SyntaxBinaryOperator::Add | SyntaxBinaryOperator::Sub => CPYTHON_PRECEDENCE_ARITH,
            SyntaxBinaryOperator::Mult
            | SyntaxBinaryOperator::Div
            | SyntaxBinaryOperator::FloorDiv
            | SyntaxBinaryOperator::Mod => CPYTHON_PRECEDENCE_TERM,
            SyntaxBinaryOperator::Pow => CPYTHON_PRECEDENCE_POWER,
        },
        SyntaxExpression::UnaryOp { .. } => CPYTHON_PRECEDENCE_FACTOR,
        _ => CPYTHON_PRECEDENCE_ATOM,
    }
}

enum FStringPart<'a> {
    Literal(&'a str, SourceRange),
    Code(Formatter),
    Field {
        code: Formatter,
        spec: Vec<FStringPart<'a>>,
        origin: SourceRange,
    },
}

impl FStringPart<'_> {
    /// Whether a literal of this part would escape the delimiter's quote.
    fn escapes_quote(&self, delimiter: &str) -> bool {
        let quote = delimiter.chars().next().unwrap_or('\'');
        match self {
            Self::Literal(value, _) => value.contains(quote),
            Self::Code(_) => false,
            Self::Field { spec, .. } => spec.iter().any(|part| part.escapes_quote(delimiter)),
        }
    }

    fn uses_delimiter(&self, delimiter: &str) -> bool {
        match self {
            Self::Literal(..) => false,
            Self::Code(code) => code.text.contains(delimiter),
            Self::Field { code, spec, .. } => {
                code.text.contains(delimiter)
                    || spec.iter().any(|part| part.uses_delimiter(delimiter))
            }
        }
    }
}

impl Formatter {
    fn expression_list(&mut self, expressions: &[SyntaxExpression]) {
        for (index, expression) in expressions.iter().enumerate() {
            self.separator(index, ", ");
            self.expression(expression);
        }
    }

    fn tuple_elements(&mut self, elements: &[SyntaxExpression]) {
        self.expression_list(elements);
        if elements.len() == 1 {
            self.text.push(',');
        }
    }

    fn tuple(&mut self, elements: &[SyntaxExpression]) {
        self.text.push('(');
        self.tuple_elements(elements);
        self.text.push(')');
    }

    fn bare_tuple(&mut self, elements: &[SyntaxExpression]) {
        if elements.is_empty() {
            self.text.push_str("()");
        } else {
            self.tuple_elements(elements);
        }
    }

    fn bool_op(&mut self, operator: SyntaxBoolOperator, values: &[SyntaxExpression]) {
        let mut child_context_precedence = match operator {
            SyntaxBoolOperator::Or => CPYTHON_PRECEDENCE_OR,
            SyntaxBoolOperator::And => CPYTHON_PRECEDENCE_AND,
        };
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                self.write(format_args!(" {} ", bool_operator_symbol(operator)));
            }
            child_context_precedence = (child_context_precedence + 1).min(CPYTHON_PRECEDENCE_ATOM);
            let parenthesized = child_context_precedence > cpython_expression_precedence(value);
            if parenthesized {
                self.text.push('(');
            }
            self.expression(value);
            if parenthesized {
                self.text.push(')');
            }
        }
    }

    // An integer's attribute dot would otherwise tokenize as a decimal point.
    fn attribute_receiver(&mut self, value: &SyntaxExpression) {
        if matches!(
            value,
            SyntaxExpression::Constant {
                value: SyntaxConstant::Int(_),
                ..
            }
        ) {
            self.text.push('(');
            self.expression(value);
            self.text.push(')');
        } else {
            self.expression_in(value, PRECEDENCE_POSTFIX);
        }
    }

    fn dict(&mut self, entries: &[SyntaxDictEntry]) {
        self.text.push('{');
        for (index, entry) in entries.iter().enumerate() {
            self.separator(index, ", ");
            match &entry.key {
                Some(key) => {
                    self.expression(key);
                    self.text.push_str(": ");
                    self.expression(&entry.value);
                }
                // Dictionary unpacking accepts only a bitwise-or operand.
                None => {
                    self.text.push_str("**");
                    self.expression_in(&entry.value, PRECEDENCE_BIT_OR);
                }
            }
        }
        self.text.push('}');
    }

    fn slice(
        &mut self,
        lower: Option<&SyntaxExpression>,
        upper: Option<&SyntaxExpression>,
        step: Option<&SyntaxExpression>,
    ) {
        if let Some(lower) = lower {
            self.expression(lower);
        }
        self.text.push(':');
        if let Some(upper) = upper {
            self.expression(upper);
        }
        if let Some(step) = step {
            self.text.push(':');
            self.expression(step);
        }
    }

    fn call_arguments(&mut self, args: &[SyntaxExpression], keywords: &[SyntaxKeyword]) {
        self.expression_list(args);
        for (index, keyword) in keywords.iter().enumerate() {
            self.separator(args.len() + index, ", ");
            let start = self.text.len();
            if let Some(name) = &keyword.arg {
                self.write(format_args!("{name}="));
            } else {
                self.text.push_str("**");
            }
            self.expression(&keyword.value);
            self.mark(start, keyword.span);
        }
    }

    fn compare(
        &mut self,
        left: &SyntaxExpression,
        operators: &[SyntaxCompareOperator],
        comparators: &[SyntaxExpression],
    ) {
        self.expression_in(left, PRECEDENCE_COMPARE + 1);
        for (operator, comparator) in operators.iter().zip(comparators) {
            self.write(format_args!(" {} ", compare_operator_symbol(*operator)));
            self.expression_in(comparator, PRECEDENCE_COMPARE + 1);
        }
    }

    fn comprehensions(&mut self, comprehensions: &[SyntaxComprehension]) {
        for (index, comprehension) in comprehensions.iter().enumerate() {
            self.separator(index, " ");
            if comprehension.is_async {
                self.text.push_str("async ");
            }
            self.text.push_str("for ");
            self.assignment_target(&comprehension.target);
            self.text.push_str(" in ");
            // Comprehension clauses accept only disjunctions.
            self.expression_in(&comprehension.iter, PRECEDENCE_OR);
            for condition in &comprehension.ifs {
                self.text.push_str(" if ");
                self.expression_in(condition, PRECEDENCE_OR);
            }
        }
    }

    fn fstring(&mut self, values: &[SyntaxExpression]) {
        let parts: Vec<_> = values
            .iter()
            .map(|value| self.fstring_part(value))
            .collect();
        // Keep the established single-quote representation when it is safe.
        let delimiter = ["'", "\"", "\"\"\"", "'''"]
            .into_iter()
            .find(|delimiter| {
                parts.iter().all(|part| {
                    !part.uses_delimiter(delimiter)
                        && !(self.in_fstring_field && part.escapes_quote(delimiter))
                })
            })
            .unwrap_or("\"\"\"");
        self.write(format_args!("f{delimiter}"));
        for part in parts {
            self.render_fstring_part(part, delimiter);
        }
        self.text.push_str(delimiter);
    }

    fn fstring_part<'a>(&self, expression: &'a SyntaxExpression) -> FStringPart<'a> {
        match expression {
            SyntaxExpression::Constant {
                value: SyntaxConstant::Str(value),
                span,
            } => FStringPart::Literal(value, *span),
            SyntaxExpression::FormattedValue {
                value,
                conversion,
                format_spec,
                span,
            } => {
                let mut code = self.field_fragment(value);
                // An adjacent opening brace would be parsed as literal text.
                if code.text.starts_with('{') {
                    let mut wrapped = self.empty_fragment();
                    wrapped.text.push('(');
                    wrapped.append_fragment(code);
                    wrapped.text.push(')');
                    code = wrapped;
                }
                if let Some(conversion) = conversion {
                    code.text.push('!');
                    code.text.push(*conversion);
                }
                let spec = match format_spec.as_deref() {
                    Some(format_spec) => {
                        code.text.push(':');
                        match format_spec {
                            SyntaxExpression::FString { values, .. } => values
                                .iter()
                                .map(|value| self.fstring_part(value))
                                .collect(),
                            other => vec![FStringPart::Code(self.fragment(other))],
                        }
                    }
                    None => Vec::new(),
                };
                FStringPart::Field {
                    code,
                    spec,
                    origin: *span,
                }
            }
            other => FStringPart::Code(self.fragment(other)),
        }
    }

    fn render_fstring_part(&mut self, part: FStringPart<'_>, delimiter: &str) {
        let start = self.text.len();
        match part {
            FStringPart::Literal(value, origin) => {
                self.text
                    .push_str(&escape_fstring_literal(value, delimiter));
                self.mark(start, origin);
            }
            FStringPart::Code(code) => self.append_fragment(code),
            FStringPart::Field { code, spec, origin } => {
                self.text.push('{');
                self.append_fragment(code);
                for part in spec {
                    self.render_fstring_part(part, delimiter);
                }
                self.text.push('}');
                self.mark(start, origin);
            }
        }
    }

    fn empty_fragment(&self) -> Self {
        Self {
            text: String::new(),
            origins: self.origins.as_ref().map(|_| Vec::new()),
            in_fstring_field: self.in_fstring_field,
        }
    }

    fn field_fragment(&self, expression: &SyntaxExpression) -> Self {
        let mut formatter = self.empty_fragment();
        formatter.in_fstring_field = true;
        formatter.expression(expression);
        formatter
    }

    fn fragment(&self, expression: &SyntaxExpression) -> Self {
        let mut formatter = self.empty_fragment();
        formatter.expression(expression);
        formatter
    }

    fn append_fragment(&mut self, fragment: Self) {
        let start = self.text.len();
        self.text.push_str(&fragment.text);
        if let (Some(source), Some(target)) = (fragment.origins, &mut self.origins) {
            target.extend(source.into_iter().map(|origin| SourceOrigin {
                emitted: (start + origin.emitted.start)..(start + origin.emitted.end),
                authored: origin.authored,
            }));
        }
    }
}

fn escape_fstring_literal(value: &str, delimiter: &str) -> String {
    let mut output = String::new();
    let quote = delimiter.chars().next().unwrap_or('\'');
    let escaped_braces = value.replace('{', "{{").replace('}', "}}");
    for character in escaped_braces.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character == quote => {
                output.push('\\');
                output.push(character);
            }
            character if character.is_control() => {
                output.push_str(&format_python_unicode_escape(character));
            }
            _ => output.push(character),
        }
    }
    output
}

fn format_constant(constant: &SyntaxConstant, in_fstring_field: bool) -> String {
    match constant {
        SyntaxConstant::None => "None".to_string(),
        SyntaxConstant::Bool(value) => {
            if *value {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        SyntaxConstant::Int(value) => value.clone(),
        SyntaxConstant::Float(value) => format_float(*value),
        SyntaxConstant::Decimal(value) if value.contains('.') => value.clone(),
        SyntaxConstant::Decimal(value) => format!("{value}.0"),
        SyntaxConstant::Str(value) if in_fstring_field => quote_field_string(value),
        SyntaxConstant::Str(value) => quote_string(value),
        SyntaxConstant::Bytes(value) => quote_bytes(value),
        SyntaxConstant::Tuple(values) => match values.as_slice() {
            [] => "()".to_string(),
            [single] => format!("({},)", format_constant(single, in_fstring_field)),
            _ => format!(
                "({})",
                values
                    .iter()
                    .map(|value| format_constant(value, in_fstring_field))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        },
    }
}

fn quote_string(value: &str) -> String {
    if value.contains('\'') && !value.contains('"') {
        return quote_string_with_delimiter(value, "\"");
    }
    quote_string_with_delimiter(value, "'")
}

/// A string in an f-string field: with both quotes in it, a triple quote that
/// needs no escaped quote, when one exists.
fn quote_field_string(value: &str) -> String {
    if !(value.contains('\'') && value.contains('"')) {
        return quote_string(value);
    }
    // The parser cannot read a `'''` string inside a `"""` f-string field.
    ["\"\"\"", "'''"]
        .into_iter()
        .find(|delimiter| !value.contains(delimiter) && !value.ends_with(&delimiter[..1]))
        .map_or_else(
            || quote_string(value),
            |delimiter| quote_string_with_delimiter(value, delimiter),
        )
}

fn quote_triple_string(value: &str) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            character if character.is_control() && character != '\n' => {
                escaped.push_str(&format_python_unicode_escape(character));
            }
            character => escaped.push(character),
        }
    }
    // Escape the remaining one or two trailing quotes as well as complete
    // triples, so content cannot merge with the closing triple delimiter.
    let trailing_remainder = escaped.chars().rev().take_while(|ch| *ch == '"').count() % 3;
    let body_end = escaped.len() - trailing_remainder;
    let mut content = escaped[..body_end].replace("\"\"\"", "\\\"\\\"\\\"");
    content.push_str(&"\\\"".repeat(trailing_remainder));
    format!("\"\"\"{content}\"\"\"")
}

/// `value` quoted with `delimiter`, which a one-character delimiter escapes.
fn quote_string_with_delimiter(value: &str, delimiter: &str) -> String {
    let mut output = String::new();
    output.push_str(delimiter);
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\'' if delimiter == "'" => output.push_str("\\'"),
            '"' if delimiter == "\"" => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                output.push_str(&format_python_unicode_escape(character));
            }
            character => output.push(character),
        }
    }
    output.push_str(delimiter);
    output
}

fn format_python_unicode_escape(character: char) -> String {
    let codepoint = character as u32;
    if codepoint <= 0xffff {
        format!("\\u{codepoint:04x}")
    } else {
        format!("\\U{codepoint:08x}")
    }
}

fn quote_bytes(hex: &str) -> String {
    let mut output = String::from("b'");
    for chunk in hex.as_bytes().chunks(2) {
        output.push_str("\\x");
        output.push_str(std::str::from_utf8(chunk).unwrap_or("00"));
    }
    output.push('\'');
    output
}

pub(crate) fn format_float(value: f64) -> String {
    if value != 0.0 && value.abs() < 0.0001 {
        return format_scientific_float(value);
    }
    let rendered = value.to_string();
    if rendered.contains('.') || rendered.contains('e') || rendered.contains('E') {
        rendered
    } else {
        format!("{rendered}.0")
    }
}

fn format_scientific_float(value: f64) -> String {
    let rendered = format!("{value:e}");
    let Some((mantissa, exponent)) = rendered.split_once('e') else {
        return rendered;
    };
    let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
    let exponent_value = exponent.parse::<i32>().unwrap_or(0);
    let sign = if exponent_value < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent_value.abs())
}

fn bool_operator_symbol(operator: SyntaxBoolOperator) -> &'static str {
    match operator {
        SyntaxBoolOperator::And => "and",
        SyntaxBoolOperator::Or => "or",
    }
}

fn binary_operator_symbol(operator: SyntaxBinaryOperator) -> &'static str {
    match operator {
        SyntaxBinaryOperator::Add => "+",
        SyntaxBinaryOperator::Sub => "-",
        SyntaxBinaryOperator::Mult => "*",
        SyntaxBinaryOperator::Div => "/",
        SyntaxBinaryOperator::FloorDiv => "//",
        SyntaxBinaryOperator::Mod => "%",
        SyntaxBinaryOperator::Pow => "**",
        SyntaxBinaryOperator::BitAnd => "&",
        SyntaxBinaryOperator::BitOr => "|",
        SyntaxBinaryOperator::BitXor => "^",
        SyntaxBinaryOperator::LShift => "<<",
        SyntaxBinaryOperator::RShift => ">>",
    }
}

fn compare_operator_symbol(operator: SyntaxCompareOperator) -> &'static str {
    match operator {
        SyntaxCompareOperator::Eq => "==",
        SyntaxCompareOperator::NotEq => "!=",
        SyntaxCompareOperator::Gt => ">",
        SyntaxCompareOperator::GtE => ">=",
        SyntaxCompareOperator::Lt => "<",
        SyntaxCompareOperator::LtE => "<=",
        SyntaxCompareOperator::In => "in",
        SyntaxCompareOperator::NotIn => "not in",
        SyntaxCompareOperator::Is => "is",
        SyntaxCompareOperator::IsNot => "is not",
    }
}

#[cfg(test)]
mod tests {
    use crate::compiler::CompileOptions;
    use crate::normalize::{normalize_source, normalize_syntax};
    use crate::source::SourceUnit;
    use crate::syntax::parse_to_syntax;

    #[test]
    fn normalize_syntax_matches_counter_fixture_style() {
        let source = "counter = Variable()\n\n\n@construct\ndef seed():\n    counter.set(0)\n\n\n@export\ndef get():\n    return counter.get()\n\n\n@export\ndef increment():\n    counter.set(counter.get() + 1)\n    return counter.get()\n";
        let unit = SourceUnit::new("con_counter", source).expect("source unit should build");
        let syntax = parse_to_syntax(&unit).expect("syntax should build");

        assert_eq!(
            normalize_syntax(&syntax),
            "counter = Variable()\n\n@construct\ndef seed():\n    counter.set(0)\n\n@export\ndef get():\n    return counter.get()\n\n@export\ndef increment():\n    counter.set(counter.get() + 1)\n    return counter.get()"
        );
    }

    #[test]
    fn normalize_source_always_runs_lint() {
        let error = normalize_source(
            "con_bad",
            "def helper():\n    return 1\n",
            &CompileOptions::default(),
        )
        .expect_err("lint should reject missing export");

        assert_eq!(error[0].code, "xian.lint.E013");
    }

    #[test]
    fn normalize_syntax_escapes_newlines_inside_fstrings() {
        let source = "@export\ndef render(value: str):\n    return f\"prefix\\n{value}\"\n";
        let unit = SourceUnit::new("con_render", source).expect("source unit should build");
        let syntax = parse_to_syntax(&unit).expect("syntax should build");
        let normalized = normalize_syntax(&syntax);

        assert_eq!(
            normalized,
            "@export\ndef render(value: str):\n    return f'prefix\\n{value}'"
        );
        let normalized_unit =
            SourceUnit::new("con_render", &normalized).expect("normalized source unit");
        parse_to_syntax(&normalized_unit).expect("normalized source should stay parseable");
    }

    #[test]
    fn normalize_syntax_formats_control_flow_and_annotations() {
        let source = "@export(typecheck=False)\ndef select(value: int = 1) -> int:\n    if value > 0:\n        return value\n    else:\n        return -value\n";
        let unit = SourceUnit::new("con_select", source).expect("source unit should build");
        let syntax = parse_to_syntax(&unit).expect("syntax should build");

        assert_eq!(
            normalize_syntax(&syntax),
            "@export(typecheck=False)\ndef select(value: int=1) -> int:\n    if value > 0:\n        return value\n    else:\n        return -value"
        );
    }

    #[test]
    fn normalize_syntax_keeps_parentheses_required_by_restricted_operands() {
        for source in [
            "[x for x in (a if b else c)]",
            "[x for x in a if (b if x else c)]",
            "{**(a or b)}",
            "{**(not a)}",
        ] {
            let contract =
                format!("@export\ndef f(a: Any, b: Any, c: Any) -> Any:\n    return {source}\n");
            let normalized = normalize_source("con_norm", &contract, &CompileOptions::default())
                .expect("normalized source should re-parse");
            assert!(normalized.contains(source), "{normalized}");
        }
    }

    #[test]
    fn normalize_syntax_preserves_power_associativity() {
        let source = "@export\ndef calc(a: int, b: int, c: int):\n    return (a ** b) ** c\n";
        let unit = SourceUnit::new("con_power", source).expect("source unit should build");
        let syntax = parse_to_syntax(&unit).expect("syntax should build");

        assert_eq!(
            normalize_syntax(&syntax),
            "@export\ndef calc(a: int, b: int, c: int):\n    return (a ** b) ** c"
        );
    }
}
