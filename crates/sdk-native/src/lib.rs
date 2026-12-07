//! Versioned C entry points. See include/aevotum.h for the shared memory contract.
use aevotum_sdk::{
    client::{Commitment, ExternalCheckpoint, MAX_DESCRIPTOR_BYTES},
    evidence::{MAX_BUNDLE_BYTES, ReportInput},
};
use std::{panic::catch_unwind, ptr, slice, str};

const INVALID_INPUT: i32 = -1;
const INVALID_CHECKPOINT: i32 = -2;
const ANCHOR_MISMATCH: i32 = -3;
const OUTPUT_TOO_SMALL: i32 = -4;
const INTERNAL: i32 = -5;
const REPORT_CAPACITY: u32 = 8192;

// SAFETY: Each export forwards its documented caller guarantees. Length is
// bounded before constructing a slice. A zero-length input may use NULL.
unsafe fn bytes<'a>(data: *const u8, len: u32) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len as usize > isize::MAX as usize {
        return Err(INVALID_INPUT);
    }
    // SAFETY: The export requires a live readable allocation of this length.
    Ok(unsafe { slice::from_raw_parts(data, len as usize) })
}

unsafe fn descriptor(data: *const u8, len: u32) -> Result<ExternalCheckpoint, i32> {
    if len as usize > MAX_DESCRIPTOR_BYTES {
        return Err(INVALID_CHECKPOINT);
    }
    // SAFETY: The export's readable input contract applies to this bounded span.
    str::from_utf8(unsafe { bytes(data, len) }?)
        .map_err(|_| INVALID_CHECKPOINT)?
        .parse()
        .map_err(|_| INVALID_CHECKPOINT)
}

unsafe fn output<T: AsRef<[u8]>>(
    ptr_out: *mut u8,
    capacity: u32,
    required: u32,
    work: impl FnOnce() -> Result<T, i32> + std::panic::UnwindSafe,
) -> i32 {
    if ptr_out.is_null() {
        return INVALID_INPUT;
    }
    if capacity < required {
        return OUTPUT_TOO_SMALL;
    }
    catch_unwind(|| {
        let data = work()?;
        let data = data.as_ref();
        if data.len() > required as usize {
            return Err(OUTPUT_TOO_SMALL);
        }
        // SAFETY: Exports require capacity writable bytes. The local result owns
        // its source and has been bounded by required <= capacity.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), ptr_out, data.len()) };
        Ok(data.len() as i32)
    })
    .unwrap_or(Err(INTERNAL))
    .unwrap_or_else(|e| e)
}

/// Compute the commitment to a canonical checkpoint descriptor.
/// # Safety
/// Inputs must be readable for their lengths and unchanged during the call.
/// Output must be writable for capacity bytes and disjoint from all inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aevotum_checkpoint_commitment_v1(
    checkpoint: *const u8,
    checkpoint_len: u32,
    out: *mut u8,
    capacity: u32,
) -> i32 {
    let work = || {
        // SAFETY: The caller guarantees a readable descriptor.
        Ok(unsafe { descriptor(checkpoint, checkpoint_len) }?
            .commitment()
            .0)
    };
    // SAFETY: The caller guarantees a writable, disjoint output buffer.
    unsafe { output(out, capacity, 48, work) }
}

/// Verify externally anchored evidence and return the UTF-8 VerificationReport v1.
/// # Safety
/// Inputs must be readable for their lengths and unchanged during the call.
/// Output must be writable for capacity bytes and disjoint from all inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aevotum_verify_anchored_v1(
    bundle: *const u8,
    bundle_len: u32,
    checkpoint: *const u8,
    checkpoint_len: u32,
    pin: *const u8,
    pin_len: u32,
    out: *mut u8,
    capacity: u32,
) -> i32 {
    let work = || {
        // SAFETY: The caller guarantees a readable descriptor.
        let checkpoint = unsafe { descriptor(checkpoint, checkpoint_len) }?;
        if pin_len != 48 {
            return Err(ANCHOR_MISMATCH);
        }
        // SAFETY: The caller guarantees a 48-byte pin for this length.
        let pin = Commitment(
            unsafe { bytes(pin, pin_len) }?
                .try_into()
                .map_err(|_| ANCHOR_MISMATCH)?,
        );
        let input = if bundle_len as usize > MAX_BUNDLE_BYTES {
            ReportInput::TooLarge
        } else {
            // SAFETY: The caller guarantees a readable bundle for the admitted length.
            ReportInput::Bytes(unsafe { bytes(bundle, bundle_len) }?)
        };
        Ok(checkpoint
            .verify(input, pin)
            .map_err(|_| ANCHOR_MISMATCH)?
            .to_json())
    };
    // SAFETY: The caller guarantees a writable, disjoint output buffer.
    unsafe { output(out, capacity, REPORT_CAPACITY, work) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_pointers_and_short_output_before_reading_input() {
        let mut out = [0xaa; 48];
        // SAFETY: NULL inputs are intentionally rejected, and output is allocated.
        unsafe {
            assert_eq!(
                aevotum_checkpoint_commitment_v1(ptr::null(), 1, out.as_mut_ptr(), 48),
                INVALID_INPUT
            );
            assert_eq!(
                aevotum_checkpoint_commitment_v1(ptr::null(), 306, out.as_mut_ptr(), 48),
                INVALID_CHECKPOINT
            );
            assert_eq!(
                aevotum_checkpoint_commitment_v1(ptr::null(), 0, out.as_mut_ptr(), 47),
                OUTPUT_TOO_SMALL
            );
        }
        assert_eq!(out, [0xaa; 48]);
    }
}
