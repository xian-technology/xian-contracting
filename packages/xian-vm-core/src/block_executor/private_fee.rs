//! Experimental account-free native settlement. No call, sender, method,
//! fee recipient or price can be supplied by an outer account document.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha3::{Digest, Sha3_256};
use xian_matrict::{PrivateFee, VerifiedFee, NOTE_BYTES};

const POOL: &str = "con_native_shielded_pool";
const BALANCE: &str = "currency.balances:con_native_shielded_pool";
const OPT_IN: &str = "con_native_shielded_pool.private_fees_v1";

pub(crate) enum Refusal {
    Invalid,
    Storage(Stop),
}
impl From<InvalidBalance> for Refusal {
    fn from(_: InvalidBalance) -> Self {
        Self::Invalid
    }
}
impl From<xian_matrict::Error> for Refusal {
    fn from(_: xian_matrict::Error) -> Self {
        Self::Invalid
    }
}
type Check<T> = Result<T, Refusal>;
fn ensure(ok: bool) -> Check<()> {
    ok.then_some(()).ok_or(Refusal::Invalid)
}
fn read(view: &StateView, key: &str) -> Check<Option<VmValue>> {
    view.get(key).map_err(|s| Refusal::Storage(fault(s)))
}
fn counter(view: &StateView, name: &str) -> Check<u64> {
    let Some(VmValue::Int(n)) = read(view, &format!("{POOL}.{name}"))? else {
        return Err(Refusal::Invalid);
    };
    u64::try_from(n).map_err(|_| Refusal::Invalid)
}
fn scope(view: &StateView) -> Check<[u8; 32]> {
    for key in [OPT_IN, "__runtime_features.matrict"] {
        ensure(read(view, key)? == Some(VmValue::Bool(true)))?;
    }
    let Some(VmValue::String(id)) = read(view, "__matrict_pool_id")? else {
        return Err(Refusal::Invalid);
    };
    let mut pool = [0; 32];
    hex::decode_to_slice(id, &mut pool).map_err(|_| Refusal::Invalid)?;
    Ok(pool)
}

fn ledger(view: &StateView, indices: &[u32]) -> Check<Vec<u8>> {
    let mut bytes = vec![0; indices.len() * NOTE_BYTES];
    for (index, out) in indices.iter().zip(bytes.as_chunks_mut::<NOTE_BYTES>().0) {
        let Some(VmValue::String(note)) = read(view, &format!("{POOL}.notes:{index}"))? else {
            return Err(Refusal::Invalid);
        };
        ensure(STANDARD.decode_slice(note, out) == Ok(NOTE_BYTES))?;
    }
    Ok(bytes)
}

fn units(atoms: u64) -> Check<VmDecimal> {
    Ok(settlement::checked(VmDecimal::from_scaled(
        BigInt::from(atoms) * BigInt::from(10u8).pow(22),
    ))?)
}

pub(crate) struct Plan {
    rate: BigInt,
    pub(crate) chi: u64,
    pub(crate) action: &'static str,
    pub(crate) claims: Vec<String>,
    execution: Execution,
}

impl Plan {
    pub(crate) fn check(view: &StateView, chain: &str, raw: &[u8]) -> Check<Self> {
        let frame = PrivateFee::decode(raw)?;
        let pool = scope(view)?;
        let chi = frame.chi();
        let action = frame.operation();
        let rate = chain_chi_rate(read(view, CHI_RATE_KEY)?).map_err(Refusal::Storage)?;
        ensure(BigInt::from(frame.fee_atoms()) * &rate == BigInt::from(chi) * 100_000_000u64)?;
        let balance = Balance::of(read(view, BALANCE)?.as_ref())?;
        let reservation =
            settlement::reserve(&balance, &chi.into(), &rate)?.ok_or(Refusal::Invalid)?;
        let auth = frame.authorize(chain, &pool)?;
        let mut claims = Vec::new();
        for serial in auth.serials() {
            claim(view, &mut claims, "serials", serial)?;
        }
        let notes = ledger(view, auth.indices())?;
        let movement = auth.verify(&notes)?;
        let mut execution = Execution {
            reservation: Some(reservation),
            status: 0,
            result: VmValue::None,
            exception: None,
            writes: BTreeMap::new(),
            events: Vec::new(),
            chi_used: chi.into(),
            contract_costs: vec![(POOL.into(), (chi * 1000).into())],
            unprepared: false,
        };
        let backing = counter(view, "escrow_atoms")?;
        ensure(backing <= xian_matrict::MAX_PUBLIC_ATOMS && backing >= movement.debit)?;
        ensure(balance.minus(&units(backing)?)?.scaled >= BigInt::zero())?;
        execution.writes.insert(
            format!("{POOL}.escrow_atoms"),
            VmValue::Int((backing - movement.debit).into()),
        );
        if let Some((destination, net)) = movement.payout {
            payout(view, &mut execution, destination, net)?;
        }
        append(view, &mut execution.writes, &mut claims, movement)?;
        Ok(Self {
            rate,
            chi,
            action,
            claims,
            execution,
        })
    }
}

fn claim(view: &StateView, claims: &mut Vec<String>, field: &str, id: &[u8]) -> Check<()> {
    let key = format!("{POOL}.{field}:{}", hex::encode(id));
    ensure(!claims.contains(&key) && read(view, &key)?.is_none())?;
    claims.push(key);
    Ok(())
}

// The pinned pool appends [0,1] for pay, then [1] for fee change.
// Use exactly the public indexes consumed by the ordinary contract and scans.
fn append(
    view: &StateView,
    writes: &mut BTreeMap<String, VmValue>,
    claims: &mut Vec<String>,
    movement: VerifiedFee,
) -> Check<()> {
    let mut count = counter(view, "note_count")?;
    let mut spent = counter(view, "serial_count")?;
    ensure(count <= 1u64 << 32 && count + movement.outputs.len() as u64 <= 1u64 << 32)?;
    ensure(spent <= count && spent + movement.serials.len() as u64 <= count)?;
    for serial in movement.serials {
        writes.insert(
            format!("{POOL}.serial_index:{spent}"),
            VmValue::String(hex::encode(serial)),
        );
        spent += 1;
    }
    for (slot, output) in movement.outputs {
        claim(
            view,
            claims,
            "used_keys",
            &Sha3_256::digest(&output.note[..3584]),
        )?;
        writes.insert(
            format!("{POOL}.notes:{count}"),
            VmValue::String(STANDARD.encode(output.note)),
        );
        writes.insert(
            format!("{POOL}.deliveries:{count}"),
            VmValue::Dict(vec![
                (text("output_index"), VmValue::Int(slot.into())),
                (
                    text("packet"),
                    VmValue::String(STANDARD.encode(output.delivery)),
                ),
            ]),
        );
        count += 1;
    }
    for key in claims.iter() {
        writes.insert(key.clone(), VmValue::Bool(true));
    }
    writes.insert(format!("{POOL}.note_count"), VmValue::Int(count.into()));
    writes.insert(format!("{POOL}.serial_count"), VmValue::Int(spent.into()));
    Ok(())
}

fn payout(
    view: &StateView,
    execution: &mut Execution,
    destination: [u8; 32],
    net: u64,
) -> Check<()> {
    let dest = hex::encode(destination);
    let key = format!("currency.balances:{dest}");
    let amount = units(net)?;
    let credit = Balance::of(read(view, &key)?.as_ref())?.plus(&amount)?;
    let reserved = execution.reservation.as_ref().ok_or(Refusal::Invalid)?;
    let pool = Balance::Fixed(reserved.spendable.clone()).minus(&amount)?;
    execution.writes.insert(key, VmValue::Decimal(credit));
    execution
        .writes
        .insert(BALANCE.into(), VmValue::Decimal(pool));
    execution.events.push(VmEvent {
        contract: "currency".into(),
        event: "Transfer".into(),
        signer: VmValue::None,
        caller: text(POOL),
        data_indexed: vec![("from".into(), text(POOL)), ("to".into(), text(&dest))],
        data: vec![("amount".into(), VmValue::Decimal(amount))],
    });
    Ok(())
}

pub(crate) fn prepare(
    raw: &[u8],
    meta: &crate::transaction_inputs::BlockMeta,
) -> Option<PreparedTx> {
    let frame = PrivateFee::decode(raw).ok()?;
    let mut tx = crate::transaction_inputs::ExternalCall {
        sender: String::new(),
        contract: POOL.into(),
        function: frame.operation().into(),
        kwargs: vec![],
        input_hash: hex::encode(Sha3_256::digest(raw)),
    }
    .prepare(meta, frame.chi().into(), raw.len(), None)?;
    tx.private_frame = Some(raw.into());
    Some(tx)
}

impl BlockExecutor {
    pub(super) fn execute_private(&self, tx: &PreparedTx, raw: &[u8]) -> Settled<TxOutcome> {
        let VmValue::String(chain) = &tx.context.chain_id else {
            return Ok(refused());
        };
        if !self.policy.charge_fees
            || !self.policy.meter_execution
            || !matches!(self.fee_mode, FeeMode::Reserved)
        {
            return Ok(refused());
        }
        // Re-resolve the ordered overlay. A conflicting earlier spend must not
        // debit escrow, a public account or any reward balance on failure.
        let plan = match Plan::check(&self.view, chain, raw) {
            Ok(plan) => plan,
            Err(Refusal::Storage(stop)) => return Err(stop),
            Err(Refusal::Invalid) => return Ok(refused()),
        };
        if tx.chi_budget != BigInt::from(plan.chi) || !self.storable(&plan.execution, tx) {
            return Ok(refused());
        }
        self.settle(tx, plan.execution, Some(&plan.rate), BALANCE)
    }
}

fn refused() -> TxOutcome {
    let rejected = Execution::failed(None, "ValueError", "Private fee spend unavailable");
    TxOutcome {
        status: 1,
        result: rejected.result,
        exception: rejected.exception,
        writes: vec![],
        events: vec![],
        chi_used: BigInt::zero(),
        rewards: None,
        chi_rate: None,
        output_writes: 0,
        contract_costs: vec![],
        unprepared: false,
    }
}
