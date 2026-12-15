//! Process SSRI wire types for `batch` / `handle`, plus stable business reason codes.
//!
//! Encoding uses `serde_molecule` (`to_vec` / `from_slice` with `is_struct = false`).
//! Context bytes themselves are opaque to the sequencer and are **not** wrapped
//! here — see `Process.new_context` / `handle` / `assemble` in the executor.
//!
//! **Callers must route first** with [`crate::intention_process_type_id`] /
//! [`crate::intention_belongs_to_process`]. `Process.handle` does **not** verify
//! CID Type-ID ownership — that is solely the Sequencer's responsibility.

use alloc::vec::Vec;
use cid_protocol::CodecError;
use serde::{Deserialize, Serialize};

/// Accepted by Process business classification (handle / assemble / verify).
pub const FILTER_ACCEPTED: i8 = 0;
/// Packed `CellOutput` / framing for this cell could not be parsed.
pub const FILTER_MALFORMED_CELL: i8 = 1;
/// Reserved (was ownership / not-Intention). Ownership is Sequencer-only.
pub const FILTER_RESERVED_2: i8 = 2;
/// Reserved (was process mismatch). Ownership is Sequencer-only.
pub const FILTER_RESERVED_3: i8 = 3;
/// Typed asset is not supported by this Process (e.g. non-official xUDT).
pub const FILTER_UNSUPPORTED_ASSET: i8 = 4;
/// CKB deposit capacity below this Process's minimum.
pub const FILTER_DEPOSIT_BELOW_MINIMUM: i8 = 5;
/// Intention digest / payload cannot be decoded for this Process's actions.
pub const FILTER_MALFORMED_DIGEST: i8 = 6;
/// Intention encodes an action this Process does not support.
pub const FILTER_UNSUPPORTED_ACTION: i8 = 7;

/// Indexer scan order for `Process.batch` (`Asc` = 0, `Desc` = 1).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Order {
    #[default]
    Asc,
    Desc,
}

impl Order {
    /// Molecule union item id (`Asc = 0`, `Desc = 1`), for indexer order mapping.
    pub fn as_u64(self) -> u64 {
        match self {
            Order::Asc => 0,
            Order::Desc => 1,
        }
    }
}

/// `Process.batch` stdout: max Intentions this round, scan order, handle chunk size.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BatchPlan {
    pub max_intentions: u32,
    pub order: Order,
    pub handle_size: u32,
}

/// One Intention candidate: packed molecule `OutPoint`, packed `CellOutput`, data.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IntentionCell {
    pub out_point: Vec<u8>,
    pub output: Vec<u8>,
    pub data: Vec<u8>,
}

/// `Process.handle` stdin: current context bytes + Intention chunk.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HandleRequest {
    pub context: Vec<u8>,
    #[serde(with = "serde_molecule::dynvec_serde")]
    pub intentions: Vec<IntentionCell>,
}

/// Encode a molecule table with `is_struct = false` (generic serde_molecule helper).
pub fn encode_table<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_molecule::Error> {
    serde_molecule::to_vec(value, false)
}

/// Decode a molecule table with `is_struct = false` (generic serde_molecule helper).
pub fn decode_table<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
) -> Result<T, serde_molecule::Error> {
    serde_molecule::from_slice(bytes, false)
}

/// Encode a [`BatchPlan`] for `Process.batch` stdout.
pub fn encode_batch_plan(plan: &BatchPlan) -> Result<Vec<u8>, CodecError> {
    encode_table(plan).map_err(|_| CodecError::Encode)
}

/// Decode a [`BatchPlan`] from `Process.batch` stdout.
pub fn decode_batch_plan(bytes: &[u8]) -> Result<BatchPlan, CodecError> {
    decode_table(bytes).map_err(|_| CodecError::Decode)
}

/// Encode a [`HandleRequest`] for `Process.handle` stdin.
pub fn encode_handle_request(req: &HandleRequest) -> Result<Vec<u8>, CodecError> {
    encode_table(req).map_err(|_| CodecError::Encode)
}

/// Decode a [`HandleRequest`] from `Process.handle` stdin.
pub fn decode_handle_request(bytes: &[u8]) -> Result<HandleRequest, CodecError> {
    decode_table(bytes).map_err(|_| CodecError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn batch_plan_roundtrip_spec_example() {
        let plan = BatchPlan {
            max_intentions: 50,
            order: Order::Desc,
            handle_size: 5,
        };
        let bytes = encode_batch_plan(&plan).unwrap();
        // Spec codec draft sample for BatchPlan { 50, Desc, 5 }.
        assert_eq!(
            bytes,
            vec![
                0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x18, 0x00,
                0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(decode_batch_plan(&bytes).unwrap(), plan);
    }

    #[test]
    fn batch_plan_asc_is_union_id_zero() {
        let plan = BatchPlan {
            max_intentions: 1,
            order: Order::Asc,
            handle_size: 1,
        };
        let bytes = encode_batch_plan(&plan).unwrap();
        // order field starts at offset 0x14 → bytes[0x14..0x18] = Asc id 0.
        assert_eq!(&bytes[0x14..0x18], &[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(decode_batch_plan(&bytes).unwrap(), plan);
        assert_eq!(Order::Asc.as_u64(), 0);
        assert_eq!(Order::Desc.as_u64(), 1);
    }

    #[test]
    fn handle_request_roundtrip_empty() {
        let req = HandleRequest {
            context: vec![],
            intentions: vec![],
        };
        let bytes = encode_handle_request(&req).unwrap();
        // Spec codec draft empty HandleRequest sample.
        assert_eq!(
            bytes,
            vec![
                0x14, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(decode_handle_request(&bytes).unwrap(), req);
    }

    #[test]
    fn handle_request_roundtrip_with_cells() {
        let req = HandleRequest {
            context: vec![0xAA],
            intentions: vec![
                IntentionCell {
                    out_point: vec![1, 2, 3],
                    output: vec![4, 5],
                    data: vec![],
                },
                IntentionCell {
                    out_point: vec![9],
                    output: vec![8, 7, 6],
                    data: vec![0xAB],
                },
            ],
        };
        let bytes = encode_handle_request(&req).unwrap();
        assert_eq!(decode_handle_request(&bytes).unwrap(), req);
        // Table header then molecule bytes for context `[aa]`.
        assert!(bytes.len() > 12);
        assert_eq!(&bytes[12..17], &[0x01, 0x00, 0x00, 0x00, 0xAA]);
    }

    #[test]
    fn decode_batch_plan_rejects_unknown_order() {
        let mut bytes = encode_batch_plan(&BatchPlan {
            max_intentions: 1,
            order: Order::Asc,
            handle_size: 1,
        })
        .unwrap();
        // Patch Asc (0) → unknown id 2 at order field (offset 0x14).
        bytes[0x14] = 2;
        assert_eq!(decode_batch_plan(&bytes), Err(CodecError::Decode));
    }

    #[test]
    fn decode_handle_request_rejects_truncated() {
        assert_eq!(decode_handle_request(&[]), Err(CodecError::Decode));
        assert_eq!(
            decode_handle_request(&[0x14, 0x00, 0x00, 0x00]),
            Err(CodecError::Decode)
        );
    }

    #[test]
    fn decode_batch_plan_rejects_trailing_bytes() {
        let mut bytes = encode_batch_plan(&BatchPlan {
            max_intentions: 4,
            order: Order::Desc,
            handle_size: 2,
        })
        .unwrap();
        bytes.push(0xFF);
        assert_eq!(decode_batch_plan(&bytes), Err(CodecError::Decode));
    }
}
