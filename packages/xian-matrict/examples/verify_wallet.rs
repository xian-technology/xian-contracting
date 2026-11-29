//! Cross-check public vectors from the wallet interop test with the validator.
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{env, fs, path::PathBuf};
use xian_matrict::{references, verify, Error};

fn main() {
    let path = PathBuf::from(env::args_os().nth(1).expect("wallet fixture directory"));
    // The public wallet fixture uses this fixed scope for reproducible cross-implementation tests.
    let chain = "wallet-fixture";
    let pool = [0xa1; 32];
    for (action, ring_file) in [("pay", "ring.bin"), ("withdraw", "withdraw-ring.bin")] {
        let raw = fs::read(path.join(format!("{action}.bin"))).expect("wallet record");
        let wire = STANDARD.encode(&raw);
        let mut ring = fs::read(path.join(ring_file)).expect("ledger ring");
        assert_eq!(references(action, &wire).unwrap().len(), 100);
        let result = verify(chain, &pool, action, &wire, &ring)
            .expect("native verifier accepts wallet record");
        assert_eq!(result.serials.len(), 2);
        assert_eq!(result.outputs.len(), if action == "pay" { 2 } else { 1 });
        assert_eq!(result.amount_atoms > 0, action == "withdraw");
        assert_eq!(result.withdraw_to.is_some(), action == "withdraw");
        assert_eq!(
            verify("other-scope", &pool, action, &wire, &ring),
            Err(Error::Authority)
        );
        assert_eq!(
            verify(chain, &[0xa2; 32], action, &wire, &ring),
            Err(Error::Authority)
        );
        ring[0] ^= 1;
        assert_eq!(verify(chain, &pool, action, &wire, &ring), Err(Error::Ring));
        println!(
            "{action}: {} record bytes; {} enrolled outputs; {} public atoms",
            raw.len(),
            result.outputs.len(),
            result.amount_atoms
        );
    }
}
