# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

## 1.5.0 - 2026-12-25

### Changed

- Contracts run with execution revision 23 of `xian-tech-vm-core`. All nodes
  of a network have to switch together.
- `methods_for_contract` lists only the functions a transaction can call. It
  also returned helpers and the constructor.
- Submitting a contract costs less chi. An empty or padded owner is refused.
- The Python copies of the hash and key functions in
  `contracting.stdlib.bridge` and the `Contract` helper in
  `contracting.storage` are gone. Contracts use the VM for both.
- The package no longer installs `cachetools` and `pynacl`.
