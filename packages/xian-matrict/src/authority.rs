use crate::{wire, Error};
use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
use sha3::{Digest, Sha3_256, Sha3_384};

pub(crate) fn scope(chain: &str, pool: &[u8; 32]) -> Vec<u8> {
    [
        &[chain.len() as u8][..],
        chain.as_bytes(),
        pool,
        b"con_native_shielded_pool\x00currency\x00",
    ]
    .concat()
}

pub(crate) fn verify_inputs(
    context: &[u8],
    spend: &wire::Spend<'_>,
) -> Result<Vec<[u8; 32]>, Error> {
    let serials = spend.serials.as_chunks::<32>().0.to_vec();
    if serials[0] == serials[1] {
        return Err(Error::Authority);
    }
    for (slot, (serial, att)) in serials
        .iter()
        .zip(spend.attestations.as_chunks::<{ wire::AUTH }>().0)
        .enumerate()
    {
        let (pk, signature) = att.split_at(wire::AUTH_KEY);
        let hash = Sha3_256::new()
            .chain_update(b"XIAN-MATRICT-N50-SERIAL\x00\x01")
            .chain_update(pk)
            .finalize();
        if &hash[..] != serial {
            return Err(Error::Authority);
        }
        let intent = Sha3_384::new()
            .chain_update(b"XIAN-MATRICT-N50-SPEND\x00\x01")
            .chain_update(context)
            .chain_update([slot as u8])
            .chain_update(spend.body)
            .finalize();
        let pk = MLDSA65VerificationKey::new(pk.try_into().map_err(|_| Error::Format)?);
        let sig = MLDSA65Signature::new(signature.try_into().map_err(|_| Error::Format)?);
        verify(&pk, &intent, b"", &sig).map_err(|_| Error::Authority)?;
    }
    Ok(serials)
}
