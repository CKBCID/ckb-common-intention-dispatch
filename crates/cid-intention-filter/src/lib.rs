//! Intention routing (Sequencer) and Process SSRI wire format for batch/handle.
//!
//! - **Routing / ownership:** [`intention_process_type_id`] /
//!   [`intention_belongs_to_process`] — Sequencer-only.
//! - **SSRI wire:** [`BatchPlan`], [`HandleRequest`], [`HandleResult`],
//!   [`IntentionCell`], [`Order`] via serde_molecule. Business reason codes
//!   remain for Process classification.
//!
//! **Not** linked into the CID lock binary — lives outside `cid-protocol` so
//! CID stays byte-identical across filter/handle work.

#![no_std]

extern crate alloc;

mod filter;
mod route;

use alloc::vec::Vec;

pub use filter::{
    decode_batch_plan, decode_handle_request, decode_handle_result, decode_intention_list,
    decode_table, encode_batch_plan, encode_handle_request, encode_handle_result,
    encode_intention_list, encode_table, BatchPlan, HandleRequest, HandleResult, IntentionCell,
    IntentionList, Order, FILTER_ACCEPTED, FILTER_DEPOSIT_BELOW_MINIMUM, FILTER_MALFORMED_CELL,
    FILTER_MALFORMED_DIGEST, FILTER_RESERVED_2, FILTER_RESERVED_3, FILTER_UNSUPPORTED_ACTION,
    FILTER_UNSUPPORTED_ASSET, HANDLE_ASSEMBLE_CONTINUE, HANDLE_ASSEMBLE_EARLY,
};
pub use route::{
    intention_belongs_to_process, intention_process_type_id, intention_process_type_id_parts,
    IntentionRouteError,
};

/// Legacy soft cap for the **stdin** `Process.handle` transport (bytes). Exactly
/// this size is accepted; anything larger is rejected by a guest stdin reader.
/// The in-tree example Process is argv-only and never reads stdin, so this
/// constant survives only for transitional callers
/// (`ProcessExecutor::handle_bytes`) — it is not a protocol limit. argv sizing
/// is the host's budget (executor `MAX_HOST_BUFFER`).
pub const HANDLE_STDIN_MAX: usize = 64 * 1024;

/// Why a capped read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CappedReadError {
    /// More than `max` bytes were offered, or length arithmetic overflowed.
    Overflow,
    /// The underlying reader returned an error.
    Read,
}

/// Accumulate bytes from successive `read` calls up to `max` **inclusive**.
///
/// Returns [`CappedReadError::Overflow`] if more than `max` bytes are offered.
/// Used by the Process guest stdin reader so a payload of exactly `max`
/// succeeds and only `> max` fails — unit-tested with slice-backed readers.
///
/// Grows the buffer to the actual payload size instead of pre-allocating
/// `max + 1`, so a large soft cap does not exhaust guest heap when the
/// request is smaller or when decode also needs room.
pub fn read_capped_from<F>(max: usize, mut read: F) -> Result<Vec<u8>, CappedReadError>
where
    F: FnMut(&mut [u8]) -> Result<usize, CappedReadError>,
{
    let mut buf = alloc::vec::Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next = buf.len().checked_add(n).ok_or(CappedReadError::Overflow)?;
        if next > max {
            return Err(CappedReadError::Overflow);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

#[cfg(test)]
mod capped_read_tests {
    use super::*;
    use alloc::vec;

    fn slice_reader<'a>(
        data: &'a [u8],
        chunk: usize,
    ) -> impl FnMut(&mut [u8]) -> Result<usize, CappedReadError> + 'a {
        let mut offset = 0usize;
        move |dst: &mut [u8]| {
            if offset >= data.len() || dst.is_empty() {
                return Ok(0);
            }
            let n = core::cmp::min(chunk, core::cmp::min(dst.len(), data.len() - offset));
            dst[..n].copy_from_slice(&data[offset..offset + n]);
            offset += n;
            Ok(n)
        }
    }

    #[test]
    fn accepts_exact_max() {
        let data = vec![0xABu8; 100];
        let out = read_capped_from(100, slice_reader(&data, 32)).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn accepts_exact_max_single_read() {
        let data = vec![0xCDu8; 64];
        let out = read_capped_from(64, slice_reader(&data, 64)).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn rejects_one_past_max() {
        let data = vec![0xEFu8; 101];
        assert!(read_capped_from(100, slice_reader(&data, 40)).is_err());
    }

    #[test]
    fn accepts_empty() {
        let data: &[u8] = &[];
        let out = read_capped_from(10, slice_reader(data, 1)).unwrap();
        assert!(out.is_empty());
    }
}
