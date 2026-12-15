//! Molecule wire types for the Process SSRI engine interface
//! (`new_context` / `batch` / `handle` / `assemble`).
//!
//! Encoding: `serde_molecule::to_vec(&v, false)` / `from_slice(&b, false)`.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Indexer scan order for `Process.batch` (`Asc = 0`, `Desc = 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Order {
    Asc,
    Desc,
}

impl Order {
    pub fn as_u64(self) -> u64 {
        match self {
            Order::Asc => 0,
            Order::Desc => 1,
        }
    }
}

/// `Process.batch` stdout table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPlan {
    pub max_intentions: u32,
    pub order: Order,
    pub handle_size: u32,
}

/// One Intention cell payload shared by `handle` requests.
///
/// Fields are packed molecule `OutPoint`, packed molecule `CellOutput`, and
/// raw cell data — same content as the legacy filter cell triple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentionCell {
    pub out_point: Vec<u8>,
    pub output: Vec<u8>,
    pub data: Vec<u8>,
}

/// `Process.handle` stdin table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleRequest {
    pub context: Vec<u8>,
    #[serde(with = "serde_molecule::dynvec_serde")]
    pub intentions: Vec<IntentionCell>,
}

/// Encode a molecule table with `is_struct = false`.
pub fn encode_table<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_molecule::Error> {
    serde_molecule::to_vec(value, false)
}

/// Decode a molecule table with `is_struct = false`.
pub fn decode_table<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
) -> Result<T, serde_molecule::Error> {
    serde_molecule::from_slice(bytes, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn batch_plan_example_bytes() {
        let plan = BatchPlan {
            max_intentions: 50,
            order: Order::Desc,
            handle_size: 5,
        };
        let bytes = encode_table(&plan).expect("encode");
        assert_eq!(
            bytes,
            vec![
                0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x18, 0x00,
                0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
            ]
        );
        let decoded: BatchPlan = decode_table(&bytes).expect("decode");
        assert_eq!(decoded, plan);
        assert_eq!(Order::Asc.as_u64(), 0);
        assert_eq!(Order::Desc.as_u64(), 1);
    }

    #[test]
    fn empty_handle_request_roundtrip() {
        let req = HandleRequest {
            context: vec![],
            intentions: vec![],
        };
        let bytes = encode_table(&req).expect("encode");
        assert_eq!(
            bytes,
            vec![
                0x14, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
            ]
        );
        let decoded: HandleRequest = decode_table(&bytes).expect("decode");
        assert_eq!(decoded, req);
    }

    #[test]
    fn handle_request_with_context_and_cells() {
        let req = HandleRequest {
            context: vec![0xaa],
            intentions: vec![
                IntentionCell {
                    out_point: vec![1, 2],
                    output: vec![3],
                    data: vec![],
                },
                IntentionCell {
                    out_point: vec![4],
                    output: vec![5, 6, 7],
                    data: vec![8],
                },
            ],
        };
        let bytes = encode_table(&req).expect("encode");
        let decoded: HandleRequest = decode_table(&bytes).expect("decode");
        assert_eq!(decoded, req);
    }

    #[test]
    fn unknown_order_id_rejects() {
        // Valid BatchPlan header with order item id = 2.
        let mut bytes = encode_table(&BatchPlan {
            max_intentions: 1,
            order: Order::Asc,
            handle_size: 1,
        })
        .unwrap();
        // order field starts at offset 0x14 from table start; item id is first 4 bytes of field.
        bytes[0x14] = 2;
        assert!(decode_table::<BatchPlan>(&bytes).is_err());
    }
}
