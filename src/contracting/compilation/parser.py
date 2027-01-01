import ast

MAX_ANNOTATION_TYPE_LENGTH = 128
MAX_ANNOTATION_DEPTH = 16


def inspection_tree(source: str, *, profile: str | None = None) -> ast.Module:
    """Parse authored text for metadata and compatibility reports."""
    try:
        return ast.parse(source)
    except SyntaxError as error:
        # The compiler can accept a leading BOM or literal nulls that
        # ast.parse rejects. Its canonical text omits the BOM and escapes nulls.
        import xian_compiler_core

        try:
            normalized = xian_compiler_core.normalize_source("__main__", source, vm_profile=profile)
        except xian_compiler_core.CompilerError:
            raise error from None
        return ast.parse(normalized)


def _annotation_type(annotation):
    rendered = _format_annotation(annotation)
    if rendered is None:
        return None
    if len(rendered) > MAX_ANNOTATION_TYPE_LENGTH:
        return None
    return rendered


def _format_annotation(annotation, depth=0):
    if annotation is None or depth > MAX_ANNOTATION_DEPTH:
        return None

    if isinstance(annotation, ast.Name):
        return annotation.id

    if isinstance(annotation, ast.Attribute):
        value = _format_annotation(annotation.value, depth + 1)
        if value is None:
            return None
        return f"{value}.{annotation.attr}"

    if isinstance(annotation, ast.Subscript):
        value = _format_annotation(annotation.value, depth + 1)
        slice_value = _format_annotation(annotation.slice, depth + 1)
        if value is None or slice_value is None:
            return None
        return f"{value}[{slice_value}]"

    if isinstance(annotation, ast.Tuple):
        elements = [_format_annotation(element, depth + 1) for element in annotation.elts]
        if any(element is None for element in elements):
            return None
        return ", ".join(elements)

    if isinstance(annotation, ast.Constant):
        if annotation.value is Ellipsis:
            return "..."
        if annotation.value is None:
            return "None"
        if isinstance(annotation.value, str):
            return repr(annotation.value)

    return None


def _is_export(decorator) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return isinstance(target, ast.Name) and target.id == "export"


def _parameters(args: ast.arguments):
    """Keep the same declaration order as the compiler's IR."""
    yield from args.args
    if args.vararg is not None:
        yield args.vararg
    yield from args.kwonlyargs
    if args.kwarg is not None:
        yield args.kwarg


def methods_for_contract(contract_source: str):
    """The functions a transaction can call, with their arguments."""
    tree = inspection_tree(contract_source)

    funcs = []
    for definition in tree.body:
        if not isinstance(definition, ast.FunctionDef):
            continue
        if not any(map(_is_export, definition.decorator_list)):
            continue

        kwargs = []

        for arg in _parameters(definition.args):
            a = _annotation_type(arg.annotation)

            argument = {"name": arg.arg}
            if a is not None:
                argument["type"] = a
            kwargs.append(argument)

        funcs.append({"name": definition.name, "arguments": kwargs})

    return funcs


def _storage_constructor(value):
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Name):
        return None
    if value.func.id != "__xian_orm_declaration__":
        return value.func.id
    if len(value.args) < 3 or not isinstance(value.args[0], ast.Name):
        return None
    return value.args[0].id


def variables_for_contract(contract_source: str):
    tree = inspection_tree(contract_source)

    variables = []
    hashes = []
    destinations = {"Variable": variables, "Hash": hashes}

    for assign in tree.body:
        if not isinstance(assign, ast.Assign) or not isinstance(assign.targets[0], ast.Name):
            continue
        destination = destinations.get(_storage_constructor(assign.value))
        if destination is not None:
            destination.append(assign.targets[0].id.removeprefix("__"))

    return {"variables": variables, "hashes": hashes}
