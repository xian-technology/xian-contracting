//! A single look-ahead slot for independent native payments. The application
//! executes one proof locally while an isolated copy of the same binary
//! verifies the next. Neither process shares native scratch space with the other.
#![cfg_attr(
    not(any(feature = "python-extension", feature = "validator")),
    allow(dead_code)
)]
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

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Program {
    #[cfg(any(feature = "python-extension", test))]
    Python(String, String),
    #[cfg(feature = "validator")]
    Native(std::path::PathBuf, (u64, u64, i64, i64)),
}

#[cfg(feature = "validator")]
pub(crate) static NATIVE: std::sync::OnceLock<Program> = std::sync::OnceLock::new();

#[cfg(feature = "validator")]
fn identity(path: &std::path::Path) -> io::Result<(u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let stat = path.metadata()?;
    Ok((stat.dev(), stat.ino(), stat.ctime(), stat.ctime_nsec()))
}

/// Called only by the validator executable that also implements worker mode.
/// Never take a helper path from a block, configuration or search path.
#[cfg(feature = "validator")]
pub fn enable_payment_worker() {
    if !enabled(std::env::var_os("XIAN_MATRICT_VERIFY_PROCESSES").as_deref()) {
        return;
    }
    #[cfg(target_os = "linux")]
    let path = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let Ok(path) = std::env::current_exe() else {
        return;
    };
    if let Ok(id) = identity(&path) {
        let _ = NATIVE.set(Program::Native(path, id));
    }
}

impl Program {
    fn command(&self) -> io::Result<Command> {
        match self {
            #[cfg(any(feature = "python-extension", test))]
            Self::Python(python, extension) => {
                let mut cmd = Command::new(python);
                cmd.args(["-I", "-S", "-c", CHILD, extension]);
                Ok(cmd)
            }
            #[cfg(feature = "validator")]
            Self::Native(file, expected) => {
                if identity(file)? != *expected {
                    return Err(io::Error::other("validator executable changed"));
                }
                let mut cmd = Command::new(file);
                cmd.env_clear().arg("--private-payment-worker");
                Ok(cmd)
            }
        }
    }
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

fn read_size(input: &mut impl Read) -> io::Result<usize> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    Ok(u32::from_le_bytes(size) as usize)
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let size = read_size(input)?;
    if size > 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; size];
    input.read_exact(&mut data)?;
    Ok(data)
}

// The worker only verifies pay records. A successful reply contains two
// serials followed by two (note, delivery) pairs. A zero length means rejection.
const OUTPUT_BYTES: usize = xian_matrict::NOTE_BYTES + xian_matrict::DELIVERY_BYTES;
const REPLY_BYTES: usize = 2 * 32 + 2 * OUTPUT_BYTES;

fn send_result(out: &mut impl Write, result: Option<&Verified>) -> io::Result<()> {
    let Some(value) = result else {
        return write_frame(out, &[]);
    };
    if value.serials.len() != 2
        || value.outputs.len() != 2
        || value.amount_atoms != 0
        || value.withdraw_to.is_some()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::with_capacity(REPLY_BYTES);
    bytes.extend_from_slice(value.serials.as_flattened());
    for output in &value.outputs {
        if output.note.len() != xian_matrict::NOTE_BYTES
            || output.delivery.len() != xian_matrict::DELIVERY_BYTES
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.extend_from_slice(&output.note);
        bytes.extend_from_slice(&output.delivery);
    }
    write_frame(out, &bytes)
}

fn receive_result(input: &mut impl Read) -> io::Result<Option<Verified>> {
    match read_size(input)? {
        0 => return Ok(None),
        REPLY_BYTES => (),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    }
    let mut serials = vec![[0; 32]; 2];
    input.read_exact(serials.as_flattened_mut())?;
    let mut outputs = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut note = vec![0; xian_matrict::NOTE_BYTES];
        let mut delivery = vec![0; xian_matrict::DELIVERY_BYTES];
        input.read_exact(&mut note)?;
        input.read_exact(&mut delivery)?;
        outputs.push(Output { note, delivery });
    }
    Ok(Some(Verified {
        outputs,
        serials,
        amount_atoms: 0,
        withdraw_to: None,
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
    run_payment_worker()
}

pub fn run_payment_worker() -> io::Result<()> {
    serve(&mut io::stdin().lock(), &mut io::stdout().lock())
}

// Load only this extension, without importing the application, the user's
// Python startup environment or a potentially different installed VM.
#[cfg(any(feature = "python-extension", test))]
const CHILD: &str = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location('_native', sys.argv[1])
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
vm._payment_worker()
"#;

struct Worker {
    program: Program,
    child: Child,
    socket: UnixStream,
}

impl Worker {
    fn spawn(program: &Program) -> io::Result<Self> {
        let (socket, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(1));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        let child = program
            .command()?
            .stdin(OwnedFd::from(peer.try_clone()?))
            .stdout(OwnedFd::from(peer))
            .spawn()?;
        Ok(Self {
            program: program.clone(),
            child,
            socket,
        })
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
    pub(crate) fn start(payment: Payment, program: &Program) -> io::Result<Self> {
        let mut worker = match IDLE.take() {
            Some(worker) if worker.program == *program => worker,
            _ => Worker::spawn(program)?,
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
    ) -> io::Result<Option<Verified>> {
        if !self.payment.matches(chain, pool, record, ring) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let result = receive_result(&mut self.worker.socket)?;
        IDLE.set(Some(self.worker));
        Ok(result)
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

    fn payment() -> Verified {
        Verified {
            outputs: [1, 2]
                .map(|i| Output {
                    note: vec![i; xian_matrict::NOTE_BYTES],
                    delivery: vec![255 - i; xian_matrict::DELIVERY_BYTES],
                })
                .into(),
            serials: vec![[3; 32], [4; 32]],
            amount_atoms: 0,
            withdraw_to: None,
        }
    }

    #[test]
    fn a_rejected_job_does_not_desynchronize_the_next_reply() {
        let mut bytes = Vec::new();
        let reply = payment();
        send_result(&mut bytes, None).unwrap();
        send_result(&mut bytes, Some(&reply)).unwrap();
        assert_eq!(bytes.len(), 8 + REPLY_BYTES);
        let mut cursor = &bytes[..];
        assert_eq!(receive_result(&mut cursor).unwrap(), None);
        assert_eq!(receive_result(&mut cursor).unwrap(), Some(reply));
        assert!(cursor.is_empty());
        assert!(receive_result(&mut cursor).is_err());
    }

    #[test]
    fn a_rejected_payment_keeps_the_worker_available() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let program = Program::Python("unused".into(), "unused".into());
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let worker = Worker {
            program,
            child,
            socket,
        };
        let payment = Payment {
            chain: "test".into(),
            pool: [1; 32],
            record: "record".into(),
            ring: vec![],
        };
        send_result(&mut peer, None).unwrap();
        let job = Pending { payment, worker };
        assert_eq!(job.finish("test", &[1; 32], "record", &[]).unwrap(), None);
        assert!(IDLE.take().is_some());
    }

    #[test]
    fn only_a_complete_payment_can_be_returned() {
        let mut reply = payment();
        let mut bytes = Vec::new();
        send_result(&mut bytes, Some(&reply)).unwrap();
        assert!(receive_result(&mut &bytes[..bytes.len() - 1]).is_err());
        let size = REPLY_BYTES as u32;
        for size in [1, size - 1, size + 1, u32::MAX] {
            bytes[..4].copy_from_slice(&size.to_le_bytes());
            assert!(receive_result(&mut &bytes[..]).is_err());
        }
        let invalid = |v: &Verified| assert!(send_result(&mut Vec::new(), Some(v)).is_err());
        reply.amount_atoms = 1;
        invalid(&reply);
        reply = payment();
        reply.withdraw_to = Some([5; 32]);
        invalid(&reply);
        reply = payment();
        reply.serials.pop();
        invalid(&reply);
        reply = payment();
        reply.outputs.pop();
        invalid(&reply);
        reply = payment();
        reply.outputs[0].note.pop();
        invalid(&reply);
        reply = payment();
        reply.outputs[1].delivery.push(0);
        invalid(&reply);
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
        assert!(Worker::spawn(&Program::Python(
            "/nonexistent/xian-python".into(),
            "unused".into()
        ))
        .is_err());
    }

    #[test]
    fn broken_or_oversized_frames_never_supply_results() {
        for frame in [u32::MAX.to_le_bytes(), 1u32.to_le_bytes()] {
            assert!(read_frame(&mut &frame[..]).is_err());
        }
        assert!(receive_result(&mut &[1, 0, 0, 0, 255][..]).is_err());
    }
}
