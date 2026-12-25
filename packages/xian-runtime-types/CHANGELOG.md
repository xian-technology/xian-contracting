# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

### Fixed

- Subtracting a datetime from a timedelta is refused, as in a contract. It
  returned a date before.
- `safe_repr` keeps its length limit when it removes an object address from
  the text.
