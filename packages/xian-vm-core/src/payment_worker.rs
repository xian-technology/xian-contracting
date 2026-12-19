//! A single look-ahead slot for independent native payments. The application
//! executes one proof locally while an isolated copy of the same extension
//! verifies the next. Neither process shares native scratch space with the other.
#![cfg_attr(not(feature = "python-extension"), allow(dead_code))]
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command};
use std::time::Duration;
use xian_matrict::{Output, Verified};

pub(crate) fn enabled(setting: Option<&std::ffi::OsStr>) -> bool {
    setting.is_none_or(|value| value == "2")
}

pub(crate) struct Payment {
    pub chain: String,
    pub pool: [u8; 32],
    pub record: String,
    pub ring: Vec<u8>,
}

impl Payment {
    fn matches(&self, chain: &str, pool: &[u8; 32], record: &str, ring: &[u8]) -> bool {
        self.chain == chain && &self.pool == pool && self.record == record && self.ring == ring
    }

    fn send(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&self.pool)?;
        write_frame(stream, self.chain.as_bytes())?;
        write_frame(stream, self.record.as_bytes())?;
        write_frame(stream, &self.ring)
    }
}

fn write_frame(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(
        &u32::try_from(bytes.len())
            .map_err(io::Error::other)?
            .to_le_bytes(),
    )?;
    out.write_all(bytes)
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    if size > 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; size];
    input.read_exact(&mut data)?;
    Ok(data)
}

// Keep the wire format private. It is only used across a socket pair
// between two processes running the very same build.
type Reply = (
    Vec<(Vec<u8>, Vec<u8>)>,
    Vec<[u8; 32]>,
    u64,
    Option<[u8; 32]>,
);
fn send_result(out: &mut impl Write, result: Option<&Verified>) -> io::Result<()> {
    let Some(value) = result else {
        return write_frame(out, &[]);
    };
    let outputs: Vec<_> = value
        .outputs
        .iter()
        .map(|o| (&o.note, &o.delivery))
        .collect();
    write_frame(
        out,
        &serde_json::to_vec(&(
            outputs,
            &value.serials,
            value.amount_atoms,
            value.withdraw_to,
        ))?,
    )
}

fn receive_result(input: &mut impl Read) -> io::Result<Option<Verified>> {
    let bytes = read_frame(input)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let (outputs, serials, amount_atoms, withdraw_to): Reply = serde_json::from_slice(&bytes)?;
    let outputs = outputs
        .into_iter()
        .map(|(note, delivery)| Output { note, delivery })
        .collect();
    Ok(Some(Verified {
        outputs,
        serials,
        amount_atoms,
        withdraw_to,
    }))
}

fn serve(input: &mut impl Read, out: &mut impl Write) -> io::Result<()> {
    let mut pool = [0; 32];
    while input.read_exact(&mut pool).is_ok() {
        let chain = String::from_utf8(read_frame(input)?).map_err(io::Error::other)?;
        let record = String::from_utf8(read_frame(input)?).map_err(io::Error::other)?;
        let ring = read_frame(input)?;
        let verified = xian_matrict::verify(&chain, &pool, "pay", &record, &ring);
        send_result(out, verified.ok().as_ref())?;
        out.flush()?;
    }
    Ok(())
}

#[cfg(feature = "python-extension")]
#[pyo3::pyfunction]
pub(crate) fn _payment_worker() -> io::Result<()> {
    serve(&mut io::stdin().lock(), &mut io::stdout().lock())
}

// Load only this extension, without importing the application, the user's
// Python startup environment or a potentially different installed VM.
const CHILD: &str = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location('_native', sys.argv[1])
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
vm._payment_worker()
"#;

struct Worker {
    child: Child,
    socket: UnixStream,
}

impl Worker {
    fn spawn(python: &str, extension: &str) -> io::Result<Self> {
        let (socket, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(1));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        let child = Command::new(python)
            .args(["-I", "-S", "-c", CHILD, extension])
            .stdin(OwnedFd::from(peer.try_clone()?))
            .stdout(OwnedFd::from(peer))
            .spawn()?;
        Ok(Self { child, socket })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

thread_local! {
    static IDLE: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

pub(crate) struct Pending {
    payment: Payment,
    worker: Worker,
}

impl Pending {
    pub(crate) fn start(payment: Payment, python: &str, extension: &str) -> io::Result<Self> {
        let mut worker = match IDLE.take() {
            Some(worker) => worker,
            None => Worker::spawn(python, extension)?,
        };
        payment.send(&mut worker.socket)?;
        Ok(Self { payment, worker })
    }

    pub(crate) fn finish(
        mut self,
        chain: &str,
        pool: &[u8; 32],
        record: &str,
        ring: &[u8],
    ) -> Option<Verified> {
        if !self.payment.matches(chain, pool, record, ring) {
            return None;
        }
        let result = receive_result(&mut self.worker.socket).ok()?;
        IDLE.set(Some(self.worker));
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_overlaps_payments_and_only_two_explicitly_enables_the_helper() {
        assert!(enabled(None));
        assert!(enabled(Some("2".as_ref())));
        for value in ["1", "0", "3", "", "invalid"] {
            assert!(!enabled(Some(value.as_ref())));
        }
    }

    #[test]
    fn preverified_payment_requires_all_original_inputs() {
        let input = Payment {
            chain: "x".into(),
            pool: [1; 32],
            record: "record".into(),
            ring: vec![1, 2],
        };
        assert!(input.matches("x", &[1; 32], "record", &[1, 2]));
        assert!(!input.matches("y", &[1; 32], "record", &[1, 2]));
        assert!(!input.matches("x", &[2; 32], "record", &[1, 2]));
        assert!(!input.matches("x", &[1; 32], "changed", &[1, 2]));
        assert!(!input.matches("x", &[1; 32], "record", &[1, 3]));
    }
    #[test]
    fn a_rejected_job_does_not_desynchronize_the_next_reply() {
        let mut bytes = Vec::new();
        let reply = Verified {
            outputs: vec![Output {
                note: vec![0, 255],
                delivery: vec![1],
            }],
            serials: vec![[2; 32]],
            amount_atoms: 0,
            withdraw_to: None,
        };
        send_result(&mut bytes, None).unwrap();
        send_result(&mut bytes, Some(&reply)).unwrap();
        let mut cursor = &bytes[..];
        assert_eq!(receive_result(&mut cursor).unwrap(), None);
        assert_eq!(receive_result(&mut cursor).unwrap(), Some(reply));
        assert!(receive_result(&mut cursor).is_err());
    }
    #[test]
    fn worker_rejects_bad_records_and_handles_eof() {
        let payment = Payment {
            chain: "test".into(),
            pool: [1; 32],
            record: "not a pay".into(),
            ring: vec![],
        };
        let mut requests = Vec::new();
        payment.send(&mut requests).unwrap();
        payment.send(&mut requests).unwrap();
        let mut replies = Vec::new();
        serve(&mut &requests[..], &mut replies).unwrap();
        assert_eq!(replies, [0; 8]);
        assert!(serve(&mut &requests[..requests.len() - 1], &mut Vec::new()).is_err());
    }

    #[test]
    fn failed_launch_returns_to_the_local_verifier() {
        assert!(Worker::spawn("/nonexistent/xian-python", "unused").is_err());
    }

    #[test]
    fn broken_or_oversized_frames_never_supply_results() {
        for frame in [u32::MAX.to_le_bytes(), 1u32.to_le_bytes()] {
            assert!(read_frame(&mut &frame[..]).is_err());
        }
        assert!(receive_result(&mut &[1, 0, 0, 0, 255][..]).is_err());
    }
}
