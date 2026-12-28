# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

## 0.4.0 - 2026-12-28

### Breaking

- The compiler refuses contracts that deployed before but could not work or
  did something else than they said. The rules for `xian_vm_v1` stay as they
  are. New for `xian_vm_v2` are:
  - statements that hide their indentation after a line continuation or form
    feed (E028)
  - `break` and `continue` outside a loop, `return` outside a function, and
    augmented assignment to a tuple or list (E029)
  - `Hash`, `Variable` and `LogEvent` declared inside a module-level `if`,
    `for` or `while` (E022)
  - a module-level `if`, `for` or `while` that gives a declared `Hash`,
    `Variable` or event, an import or a function another value. The name then
    meant two things at once
  - unknown options and extra arguments in a declaration, such as
    `Hash(default_vaule=0)` (E023)
  - types in an exported function that the VM can't check, such as `'int'` in
    quotes or `dict[int]` (E016 and E018)
  - functions with type parameters, such as `def pay[T](amount: int)`. The
    compiler dropped them from the contract without a word

### Changed

- The admission rules have revision 11. All nodes of a network have to use the
  same revision.
- `@xian-tech/compiler` is about 40% smaller to download. It compiles
  contracts about 30% slower.
