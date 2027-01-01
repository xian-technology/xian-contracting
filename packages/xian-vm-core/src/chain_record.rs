//! What the chain itself changed in a block: penalties, rebalances, time
//! records, governed patches and the node's own records. No transaction
//! receipt contains these effects, so the block carries one receipt for them.
use crate::block_state::{lock, Stored};
use crate::receipt_wire::value;
use crate::state_view::{decode_entry, StateView};
use crate::stored_value_encoder::write_string;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub(crate) struct ChainRecord {
    recording: bool,
    /// Every key the chain wrote last, with the entry a transaction left in
    /// the overlay before that; `None` when no transaction wrote the key.
    before: BTreeMap<String, Option<Stored>>,
    /// The contract events of system calls, as receipt JSON.
    events: Vec<String>,
}

impl ChainRecord {
    /// Whoever writes a key last answers for its value.
    pub(crate) fn wrote(&mut self, key: &str, previous: Option<&Stored>) {
        if !self.recording {
            self.before.remove(key);
        } else if !self.before.contains_key(key) {
            self.before.insert(key.to_owned(), previous.cloned());
        }
    }
}

impl StateView {
    /// Attribute the overlay's next writes and events to the chain or, when
    /// `on` is false, to the block's transactions.
    pub fn record_chain(&self, on: bool) {
        lock(&self.overlay).chain.recording = on;
    }

    pub(crate) fn chain_event(
        &self,
        event: impl FnOnce() -> Result<String, String>,
    ) -> Result<(), String> {
        let mut overlay = lock(&self.overlay);
        // Like BlockState::write, a preview never contributes to the chain receipt.
        if overlay.chain.recording && !overlay.in_scope() {
            overlay.chain.events.push(event()?);
        }
        Ok(())
    }

    /// The receipt of everything recorded, which it ends: the events in
    /// order, then the changed keys in key order with their final values.
    /// `None` when the chain changed nothing. Values have the format of
    /// transaction receipts; a deletion is `null`.
    pub fn take_chain_receipt(&self) -> Result<Option<String>, String> {
        let record = std::mem::take(&mut lock(&self.overlay).chain);
        let mut state = Vec::new();
        for (key, before) in &record.before {
            let last = lock(&self.overlay).lookup(key).cloned().unwrap_or_default();
            let before = match before {
                Some(entry) => entry.clone(),
                None => self.committed(key)?,
            };
            if last != before {
                state.push(change(key, last.as_deref())?);
            }
        }
        if state.is_empty() && record.events.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!(
            r#"{{"events":[{}],"state":[{}]}}"#,
            record.events.join(","),
            state.join(",")
        )))
    }
}

fn change(key: &str, stored: Option<&[u8]>) -> Result<String, String> {
    let mut out = String::from(r#"{"key":"#);
    write_string(&mut out, key);
    out.push_str(r#","value":"#);
    match stored {
        Some(bytes) => {
            value(&mut out, &decode_entry(key, bytes)?).map_err(|error| error.to_string())?
        }
        None => out.push_str("null"),
    }
    out.push('}');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use crate::block_state::lock;
    use crate::state_view::tests::Fixture;

    const COMMITTED: &[(&str, &[u8])] = &[("a", b"1"), ("b", b"2"), ("c", b"3"), ("d", b"4")];

    fn fixture(name: &str) -> Fixture {
        Fixture::new(name, COMMITTED, &[])
    }
    fn write(fixture: &Fixture, key: &str, value: Option<&str>) {
        lock(fixture.view.overlay()).write(key, value.map(|text| text.as_bytes().into()));
    }

    #[test]
    fn the_receipt_holds_what_no_transaction_explains() {
        let fixture = fixture("chain_receipt");
        let view = &fixture.view;
        view.record_chain(true);
        write(&fixture, "a", Some("10")); // a transaction writes it later
        write(&fixture, "b", Some("20"));
        write(&fixture, "e", Some(r#"{"__time__":[2026,1,2]}"#));
        view.record_chain(false);
        write(&fixture, "a", Some("11"));
        write(&fixture, "c", Some("30"));
        write(&fixture, "d", Some("40"));
        view.record_chain(true);
        write(&fixture, "b", Some("21"));
        write(&fixture, "c", Some("30")); // as the transaction left it
        write(&fixture, "d", Some("4")); // back to the committed value
        write(&fixture, "f", None); // never existed
        view.chain_event(|| Ok("{}".into())).unwrap();
        let expected = concat!(
            r#"{"events":[{}],"state":[{"key":"b","value":21},{"key":"d","value":4},"#,
            r#"{"key":"e","value":"2026-01-02 00:00:00"}]}"#
        );
        assert_eq!(view.take_chain_receipt().unwrap().unwrap(), expected);
        // Taking it ends the record.
        write(&fixture, "b", Some("22"));
        view.chain_event(|| panic!("not recording")).unwrap();
        assert_eq!(view.take_chain_receipt().unwrap(), None);
    }

    #[test]
    fn deletions_are_null_and_unchanged_values_are_left_out() {
        let fixture = fixture("chain_deletions");
        fixture.view.record_chain(true);
        write(&fixture, "a", None);
        write(&fixture, "b", Some("2"));
        write(&fixture, "c", Some("30"));
        write(&fixture, "c", Some("30")); // still not the committed value
        assert_eq!(
            fixture.view.take_chain_receipt().unwrap().unwrap(),
            r#"{"events":[],"state":[{"key":"a","value":null},{"key":"c","value":30}]}"#
        );
    }

    #[test]
    fn an_event_needs_no_state_change() {
        let fixture = fixture("chain_event");
        fixture.view.record_chain(true);
        fixture.view.chain_event(|| Ok("{}".into())).unwrap();
        assert_eq!(
            fixture.view.take_chain_receipt().unwrap().unwrap(),
            r#"{"events":[{}],"state":[]}"#
        );
    }

    #[test]
    fn a_preview_leaves_no_events_in_the_chain_receipt() {
        let fixture = fixture("chain_preview");
        let view = &fixture.view;
        view.record_chain(true);
        view.chain_event(|| Ok(r#"{"value":2}"#.into())).unwrap();
        lock(view.overlay()).begin_discarding().unwrap();
        view.chain_event(|| Ok(r#"{"value":10}"#.into())).unwrap();
        lock(view.overlay()).discard().unwrap();
        view.chain_event(|| Ok(r#"{"value":3}"#.into())).unwrap();
        assert_eq!(
            view.take_chain_receipt().unwrap().unwrap(),
            r#"{"events":[{"value":2},{"value":3}],"state":[]}"#
        );
    }

    #[test]
    fn a_discarded_write_changes_no_attribution() {
        let fixture = fixture("chain_discard");
        fixture.view.record_chain(true);
        write(&fixture, "a", Some("10"));
        fixture.view.record_chain(false);
        lock(fixture.view.overlay()).begin_discarding().unwrap();
        write(&fixture, "a", Some("11"));
        lock(fixture.view.overlay()).discard().unwrap();
        assert_eq!(
            fixture.view.take_chain_receipt().unwrap().unwrap(),
            r#"{"events":[],"state":[{"key":"a","value":10}]}"#
        );
    }

    #[test]
    fn dropping_the_block_drops_its_record() {
        let fixture = fixture("chain_clear");
        fixture.view.record_chain(true);
        write(&fixture, "a", Some("10"));
        lock(fixture.view.overlay()).clear().unwrap();
        assert_eq!(fixture.view.take_chain_receipt().unwrap(), None);
    }
}
