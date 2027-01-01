# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

## 0.2.0 - 2027-01-01

### Changed

- New `ContractingSet` and `ContractingFrozenSet` instances keep booleans
  distinct from numbers as V2 does, including inside tuples and frozen
  sets. Pass `[True, 1]` to keep both. A Python built-in set may already
  have merged them. V1 readers keep historical equality, and V1 writes
  reject sets that would lose members.

### Fixed

- V2 storage encoding rejects surrogate code points in Python strings and
  dictionary keys before serialization. Historical V1 encoding is unchanged.
- `ContractingDecimal` arithmetic rejects text and digit sequences in
  either operand position, matching the V2 VM. Explicit conversion from
  a decimal string remains supported.
- Adding one member to a decoded V2 set no longer compares every existing
  pair again. Historical wrapper equality remains unchanged.
- Mixed decimal arithmetic accepts the full V2 integer range when the
  result fits. Long decimal inputs no longer depend on Python's integer
  string conversion limit.
- Decimal formatting follows the V2 width, precision and UTF-8 byte limits
  and keeps `n` independent of the host's numeric locale.
- V2 wire conversion rejects Python strings containing surrogate code points
  before JSON serialization can merge two different keys.
- Binary wire tags require hex text. Python 3.14 could accept nested
  binary objects that failed later during JSON serialization.
- Reinitializing a frozen set fails before changing its members or
  invalidating an existing dictionary key.
- Comparing, copying or combining sets returned by V2 with local set
  wrappers preserves distinct booleans and integers. Frozen set keys now
  give the same lookup result in either operand order.

## 0.1.9 - 2026-12-28

### Fixed

- Subtracting a datetime from a timedelta is refused, as in a contract. It
  returned a date before.
- `safe_repr` keeps its length limit when it removes an object address from
  the text.
