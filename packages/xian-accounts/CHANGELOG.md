# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

## 0.3.0 - 2026-12-28

### Breaking

- `CREATE_SCHEME` is gone, together with the account registration it stood for.
  A new account sends its first transaction with `opening_transaction` instead.

### Added

- `opening_transaction` and `parse_opening` write and read the first transaction
  of an account, which carries its public keys. It is signed with the new role
  `opening`.
