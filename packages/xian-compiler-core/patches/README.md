# RustPython character classes

RustPython parser 0.4.0 imports three predicates from two UNIC crates.
These private path packages implement just those predicates using the
original character sets. They contain no UNIC implementation code. A newer
Unicode version can change token boundaries and diagnostics even where
the compiler subsequently rejects non-ASCII identifiers.

| Property | Input | SHA-256 |
| --- | --- | --- |
| XID_Start, XID_Continue | [Unicode 10.0](https://www.unicode.org/Public/10.0.0/ucd/DerivedCoreProperties.txt) | `e6ca152259189ec4bc2297e93c6c88f86e162cc52814198263497f3c9b46cbe9` |
| Emoji_Presentation | [Emoji 5.0](https://www.unicode.org/Public/emoji/5.0/emoji-data.txt) | `ae7bb765f0ae7ccfdcb5d8a40ebcabc93202597d92391c698f82f99d73f94e86` |

For each property, strip comments, select rows by exact property name
and read the hexadecimal scalar or inclusive range. Emit the start and
one past the end, cancelling adjacent equal boundaries. The arrays must
be strictly increasing. Both npm packages and wheels include the
[Unicode license](../npm/THIRD_PARTY_NOTICES.txt).

Cargo applies patches only at the build root. Keep the compiler and VM
manifests aligned. Their direct test dependencies also let maturin collect
both packages in source archives. Both roots run the same
[lexer test](../tests/lexer_unicode.rs) against a digest recorded with
the registry versions of UNIC 0.9.0 over every Unicode scalar.

When upgrading RustPython, check whether its actual lexer still needs
these dependencies. Remove the patches and direct test dependencies
together when it no longer does. Compare tokenization against this policy
before accepting an upstream change. Keep the digest fixed unless a
compiler admission change has been reviewed.
