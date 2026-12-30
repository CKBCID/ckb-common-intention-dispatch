//! Process SSRI wire types for `batch` / `handle`, plus stable business reason codes.
//!
//! Encoding uses `serde_molecule` (`to_vec` / `from_slice` with `is_struct = false`).
//! `Process.new_context` stdout is still opaque context bytes. `Process.handle`
//! stdout is [`HandleResult`]: those context bytes plus an assemble flag.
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

/// `Process.batch` stdout: scan-order hint and per-call handle throughput.
///
/// `handle_size` is only the maximum number of Intentions in one
/// `Process.handle` invocation. A backend tick keeps feeding handle across
/// the Process's live Intents until the scan is exhausted or handle asks to
/// assemble early. `max_intentions` remains on the wire for compatibility.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BatchPlan {
    pub max_intentions: u32,
    pub order: Order,
    pub handle_size: u32,
}

/// Continue scanning after this `Process.handle` call.
pub const HANDLE_ASSEMBLE_CONTINUE: u8 = 0;
/// Scan is unfinished, but the current context may enter `Process.assemble`.
pub const HANDLE_ASSEMBLE_EARLY: u8 = 1;

/// `Process.handle` stdout: updated opaque context plus an assemble flag.
///
/// `assemble = 0` continues scanning. `assemble = 1` means the scan is not
/// finished, but this context may enter Assemble now. Any other value is
/// invalid. After a tick has scanned every live Intention, the host calls
/// Assemble even when every handle returned `0`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HandleResult {
    pub context: Vec<u8>,
    pub assemble: u8,
}

impl HandleResult {
    /// Wrap context and keep scanning.
    pub fn continue_scan(context: Vec<u8>) -> Self {
        Self {
            context,
            assemble: HANDLE_ASSEMBLE_CONTINUE,
        }
    }

    /// Wrap context and ask the host to assemble before the scan finishes.
    pub fn assemble_early(context: Vec<u8>) -> Self {
        Self {
            context,
            assemble: HANDLE_ASSEMBLE_EARLY,
        }
    }

    /// True when handle asked to enter Assemble before the scan finished.
    pub fn wants_early_assemble(&self) -> bool {
        self.assemble == HANDLE_ASSEMBLE_EARLY
    }
}

fn assemble_flag_ok(assemble: u8) -> bool {
    assemble == HANDLE_ASSEMBLE_CONTINUE || assemble == HANDLE_ASSEMBLE_EARLY
}

/// One Intention candidate: packed molecule `OutPoint`, packed `CellOutput`, data,
/// and confirmation block height (grill 2026-12-17).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IntentionCell {
    pub out_point: Vec<u8>,
    pub output: Vec<u8>,
    pub data: Vec<u8>,
    /// Block height where this Intention cell was confirmed.
    /// Used when payload `order_time` is 0 (first order).
    pub confirmation_block_number: u64,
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

/// Encode a [`HandleRequest`] for legacy `Process.handle` stdin.
pub fn encode_handle_request(req: &HandleRequest) -> Result<Vec<u8>, CodecError> {
    encode_table(req).map_err(|_| CodecError::Encode)
}

/// Encode the Intention dynvec for argv-slot transport (grill: separate argv).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IntentionList {
    #[serde(with = "serde_molecule::dynvec_serde")]
    pub intentions: Vec<IntentionCell>,
}

pub fn encode_intention_list(intentions: &[IntentionCell]) -> Result<Vec<u8>, CodecError> {
    encode_table(&IntentionList {
        intentions: intentions.to_vec(),
    })
    .map_err(|_| CodecError::Encode)
}

pub fn decode_intention_list(bytes: &[u8]) -> Result<Vec<IntentionCell>, CodecError> {
    let list: IntentionList = decode_table(bytes).map_err(|_| CodecError::Decode)?;
    Ok(list.intentions)
}

/// Decode a [`HandleRequest`] from `Process.handle` stdin.
pub fn decode_handle_request(bytes: &[u8]) -> Result<HandleRequest, CodecError> {
    decode_table(bytes).map_err(|_| CodecError::Decode)
}

/// Encode a [`HandleResult`] for `Process.handle` stdout.
pub fn encode_handle_result(result: &HandleResult) -> Result<Vec<u8>, CodecError> {
    if !assemble_flag_ok(result.assemble) {
        return Err(CodecError::Encode);
    }
    encode_table(result).map_err(|_| CodecError::Encode)
}

/// Decode a [`HandleResult`] from `Process.handle` stdout.
///
/// Rejects truncated / trailing bytes and any `assemble` value other than
/// `0` or `1`.
pub fn decode_handle_result(bytes: &[u8]) -> Result<HandleResult, CodecError> {
    let result: HandleResult = decode_table(bytes).map_err(|_| CodecError::Decode)?;
    if !assemble_flag_ok(result.assemble) {
        return Err(CodecError::Decode);
    }
    Ok(result)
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
                    confirmation_block_number: 0,
                },
                IntentionCell {
                    out_point: vec![9],
                    output: vec![8, 7, 6],
                    data: vec![0xAB],
                    confirmation_block_number: 0,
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
    fn intention_list_preserves_zero_bytes() {
        use alloc::format;
        let cell = IntentionCell {
            out_point: vec![0x00, 0x01, 0x00],
            output: vec![0x00],
            data: vec![0x00, 0xAB, 0x00],
            confirmation_block_number: 42,
        };
        let bytes = encode_intention_list(alloc::vec![cell.clone()].as_slice()).unwrap();
        assert!(bytes.contains(&0), "molecule must contain zero bytes");
        // Hex transport must round-trip (same path as SSRI argv slots).
        let hex: alloc::string::String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        let mut decoded_hex = Vec::new();
        let h = hex.as_bytes();
        let mut i = 0;
        while i + 1 < h.len() {
            let s = core::str::from_utf8(&h[i..i + 2]).unwrap();
            decoded_hex.push(u8::from_str_radix(s, 16).unwrap());
            i += 2;
        }
        assert_eq!(decoded_hex, bytes);
        assert_eq!(decode_intention_list(&decoded_hex).unwrap(), vec![cell]);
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

    #[test]
    fn handle_result_roundtrip_continue_and_early() {
        let continue_scan = HandleResult::continue_scan(vec![0xAA, 0x00]);
        let bytes = encode_handle_result(&continue_scan).unwrap();
        assert_eq!(decode_handle_result(&bytes).unwrap(), continue_scan);
        assert!(!continue_scan.wants_early_assemble());

        let early = HandleResult::assemble_early(vec![]);
        let bytes = encode_handle_result(&early).unwrap();
        assert_eq!(decode_handle_result(&bytes).unwrap(), early);
        assert!(early.wants_early_assemble());
    }

    #[test]
    fn handle_result_empty_context_layout() {
        let result = HandleResult::continue_scan(vec![]);
        let bytes = encode_handle_result(&result).unwrap();
        // serde_molecule table, is_struct = false:
        // total_size u32le | context offset | assemble offset | Bytes(context) | u8 assemble
        assert_eq!(
            bytes,
            vec![
                0x11, 0x00, 0x00, 0x00, // total size = 17
                0x0c, 0x00, 0x00, 0x00, // context at 12
                0x10, 0x00, 0x00, 0x00, // assemble at 16
                0x00, 0x00, 0x00, 0x00, // empty Bytes length
                0x00, // assemble = 0
            ]
        );
        assert_eq!(decode_handle_result(&bytes).unwrap(), result);
    }

    #[test]
    fn handle_result_nonempty_context_layout() {
        let result = HandleResult {
            context: vec![0xAA],
            assemble: HANDLE_ASSEMBLE_EARLY,
        };
        let bytes = encode_handle_result(&result).unwrap();
        assert_eq!(
            bytes,
            vec![
                0x12, 0x00, 0x00, 0x00, // total size = 18
                0x0c, 0x00, 0x00, 0x00, // context at 12
                0x11, 0x00, 0x00, 0x00, // assemble at 17
                0x01, 0x00, 0x00, 0x00, 0xAA, // Bytes([0xAA])
                0x01, // assemble = 1
            ]
        );
        assert_eq!(decode_handle_result(&bytes).unwrap(), result);
    }

    #[test]
    fn encode_handle_result_rejects_invalid_assemble() {
        let result = HandleResult {
            context: vec![1],
            assemble: 2,
        };
        assert_eq!(encode_handle_result(&result), Err(CodecError::Encode));
    }

    #[test]
    fn decode_handle_result_rejects_invalid_assemble() {
        let mut bytes = encode_handle_result(&HandleResult::continue_scan(vec![0xAA])).unwrap();
        *bytes.last_mut().unwrap() = 2;
        assert_eq!(decode_handle_result(&bytes), Err(CodecError::Decode));
        *bytes.last_mut().unwrap() = 0xFF;
        assert_eq!(decode_handle_result(&bytes), Err(CodecError::Decode));
    }

    #[test]
    fn decode_handle_result_rejects_truncated() {
        assert_eq!(decode_handle_result(&[]), Err(CodecError::Decode));
        assert_eq!(
            decode_handle_result(&[0x11, 0x00, 0x00, 0x00]),
            Err(CodecError::Decode)
        );
        let bytes = encode_handle_result(&HandleResult::continue_scan(vec![])).unwrap();
        assert_eq!(
            decode_handle_result(&bytes[..bytes.len() - 1]),
            Err(CodecError::Decode)
        );
    }

    #[test]
    fn decode_handle_result_rejects_trailing_bytes() {
        let mut bytes = encode_handle_result(&HandleResult::continue_scan(vec![])).unwrap();
        bytes.push(0xFF);
        assert_eq!(decode_handle_result(&bytes), Err(CodecError::Decode));
    }
}
