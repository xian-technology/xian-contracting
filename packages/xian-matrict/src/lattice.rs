use crate::Error;
use std::sync::Mutex;

// The upstream native implementation owns mutable work buffers. Every caller of
// the raw ABI in this process must pass through this lock, including tools.
static ENGINE: Mutex<()> = Mutex::new(());

// The freestanding browser build has no system libm. Match the native
// correctly rounded fused operation used by the reference sampler.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn xmt_wasm_fma(a: f64, b: f64, c: f64) -> f64 {
    libm::fma(a, b, c)
}

extern "C" {
    fn xmt_call(op: u32, input: *const u8, ilen: u32, output: *mut u8, olen: u32) -> i32;
}

pub(crate) fn run(op: u32, input: &[u8], output: &mut [u8], err: Error) -> Result<(), Error> {
    let ilen = input.len().try_into().map_err(|_| Error::Format)?;
    let olen = output.len().try_into().map_err(|_| Error::Format)?;
    let _guard = ENGINE.lock().unwrap_or_else(|lock| lock.into_inner());
    // The ABI validates both lengths before using the slices, and retains no
    // pointers to Rust buffers after returning. Zero output is valid for verify.
    loop {
        match unsafe { xmt_call(op, input.as_ptr(), ilen, output.as_mut_ptr(), olen) } {
            0 => return Ok(()),
            // Other native bindings can share this library without taking the
            // Rust mutex. Local scheduling cannot change a consensus verdict.
            4 => std::thread::yield_now(),
            _ => return Err(err),
        }
    }
}
