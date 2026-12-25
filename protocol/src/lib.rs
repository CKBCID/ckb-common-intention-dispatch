//! Shared CID v0.1 byte layout (Calculate ↔ Verify).
//!
//! Lock args: `process_type_hash[32] || molecule_table(CidEntry)`.
//! `CidEntry` is versioned and embeds the user lock [`Script`] plus an opaque
//! [`Payload`]. Constants that appear on-chain and off-chain are dual-written
//! here on purpose.

#![no_std]

extern crate alloc;

mod host_query;

pub use host_query::{is_type_id_script, SCRIPT_HASH_TYPE_TYPE, TYPE_ID_CODE_HASH};

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// CID args version encoded in [`CidEntry::version`].
pub const CID_VERSION: u8 = 0;

/// Process Type Hash prefix length (blake2b script hash).
pub const PROCESS_TYPE_HASH_LEN: usize = 32;

/// Legacy fixed timeout (~36h at ~12s/block). On-chain TimeoutBurn now reads
/// timeout from the Process state cell in CellDep (first serde_molecule field).
/// Kept for off-chain callers / tests that have not migrated.
/// Dual-written historically: on-chain Verify
/// and off-chain Calculate/tests **must** stay in sync.
pub const TIMEOUT_BLOCKS: u64 = 10800;

/// Ceiling on how much CKB capacity (shannons) one DigestIncompatible refund
/// may contribute toward the transaction miner fee. Dual-written: on-chain
/// Verify and off-chain assemblers **must** stay in sync.
///
/// `0.01 CKB` (= `1_000_000` shannons). At testnet `min_fee_rate = 1000`
/// shannons/KW this covers roughly a megabyte of tx weight; even at 100× that
/// rate it still covers a ~10 KB refund tx.
///
/// This is **only a ceiling**, never a license to skim. DigestIncompatible also
/// requires `tx_fee >= sum(shortfalls)` over every DigestIncompatible Intention
/// in the transaction (`fee_covers_shortfalls`), so a shortfall cannot fund
/// other outputs and cannot be double-counted across lock groups. TimeoutBurn
/// keeps exact capacity. No Intention-args field: a fixed protocol constant
/// avoids a v0.1 encoding/version break.
pub const MAX_REFUND_FEE: u64 = 1_000_000;

/// True when a DigestIncompatible refund output's CKB capacity is within the
/// per-Intention fee ceiling (token amount/type checked separately):
/// - `got <= want` (no capacity inflation on the refund cell)
/// - `got >= want.saturating_sub(MAX_REFUND_FEE)` (ceiling)
/// - `got >= occupied` (refund cell must remain liveable)
///
/// Callers must still enforce [`fee_covers_shortfalls`] over the whole tx.
pub fn refund_capacity_allowed(got: u64, want: u64, occupied: u64) -> bool {
    if got > want || got < occupied {
        return false;
    }
    got >= want.saturating_sub(MAX_REFUND_FEE)
}

/// True when miner fee covers the aggregate DigestIncompatible shortfall.
///
/// Let `S` be Σ(intention_cap − refund_cap) over DigestIncompatible inputs and
/// `F = Σinputs − Σoutputs`. Then `F >= S` iff non-refund outputs are fully
/// funded by inputs **not** counted in `S` (non-DigestIncompatible inputs) — so
/// DigestIncompatible shortfalls cannot be redirected into third-party outputs.
/// Each verifying lock group must use the **same** tx-wide `S` (not its own
/// shortfall alone) so fee cannot be reused across Intention groups.
pub fn fee_covers_shortfalls(fee: u64, total_shortfall: u64) -> bool {
    fee >= total_shortfall
}

/// Standard xUDT amount width (little-endian `u128`).
pub const XUDT_AMOUNT_LEN: usize = 16;

/// Data1 code hash of the official xUDT script (mainnet = testnet).
/// Dual-written with `ckb_cinnabar_calculator::operation::udt::XUDT_CODE_HASH`.
pub const XUDT_CODE_HASH: [u8; 32] = [
    0x50, 0xbd, 0x8d, 0x66, 0x80, 0xb8, 0xb9, 0xcf, 0x98, 0xb7, 0x3f, 0x3c, 0x08, 0xfa, 0xf8, 0xb2,
    0xa2, 0x19, 0x14, 0x31, 0x19, 0x54, 0x11, 0x8a, 0xd6, 0x60, 0x9b, 0xe6, 0xe7, 0x8a, 0x1b, 0x95,
];

/// `ScriptHashType::Data1` as packed byte.
pub const SCRIPT_HASH_TYPE_DATA1: u8 = 2;

/// `ScriptHashType::Data2` as packed byte.
pub const SCRIPT_HASH_TYPE_DATA2: u8 = 4;

/// Custom script exit codes. Must match `define_errors!` in the lock crate.
pub const ERROR_ARGS_INVALID: i8 = 20;
pub const ERROR_UNKNOWN_BRANCH: i8 = 21;
pub const ERROR_PROCESS_MISMATCH: i8 = 22;
pub const ERROR_PARTIAL_DIGEST: i8 = 23;
pub const ERROR_REFUND_MISSING: i8 = 24;
pub const ERROR_REFUND_ASSET_MISMATCH: i8 = 25;
pub const ERROR_TIMEOUT_NOT_REACHED: i8 = 26;
pub const ERROR_HEADER_MISSING: i8 = 27;
pub const ERROR_ZERO_ASSET: i8 = 28;
pub const ERROR_UNSUPPORTED_TYPE: i8 = 29;
/// DigestIncompatible tx contains another CID-shaped lock with a different
/// `code_hash` / `hash_type` (other deployment, hash_type alias, or foreign spoof).
pub const ERROR_MIXED_CID_LOCK: i8 = 30;

/// Domain hop names registered in `cinnabar_main!`.
pub const HOP_DIGEST_OK: &str = "digest_ok";
pub const HOP_DIGEST_INCOMPATIBLE: &str = "digest_incompatible";
pub const HOP_TIMEOUT_BURN: &str = "timeout_burn";

/// CKB lock/type script (molecule table via serde_molecule).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Script {
    pub code_hash: [u8; 32],
    pub hash_type: u8,
    pub args: Vec<u8>,
}

/// Opaque intention payload. CID v0.1 does not interpret these bytes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Payload {
    pub data: Vec<u8>,
}

/// Versioned args body after the Process Type Hash prefix.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct CidEntry {
    pub version: u8,
    pub user_lock: Script,
    pub payload: Payload,
}

/// Codec failure while reading or writing lock args.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    TooShort,
    Decode,
    Encode,
    Version,
}

/// Parsed lock args.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CidArgs {
    pub process_type_hash: [u8; 32],
    pub entry: CidEntry,
}

impl CidArgs {
    pub fn new(process_type_hash: [u8; 32], user_lock: Script, payload: Payload) -> Self {
        Self {
            process_type_hash,
            entry: CidEntry {
                version: CID_VERSION,
                user_lock,
                payload,
            },
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        encode_args(&self.process_type_hash, &self.entry)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let (process_type_hash, entry) = decode_args(bytes)?;
        Ok(Self {
            process_type_hash,
            entry,
        })
    }
}

impl Payload {
    /// Encode a beneficiary [`Script`] into opaque payload bytes.
    ///
    /// Process example: `CidEntry.payload` is this molecule table, not a
    /// free-form string. CID itself still treats `data` as opaque.
    pub fn from_script(script: &Script) -> Result<Self, CodecError> {
        Ok(Self {
            data: serde_molecule::to_vec(script, false).map_err(|_| CodecError::Encode)?,
        })
    }

    /// Decode a beneficiary [`Script`] from payload bytes.
    pub fn to_script(&self) -> Result<Script, CodecError> {
        serde_molecule::from_slice(&self.data, false).map_err(|_| CodecError::Decode)
    }
}

/// `process_type_hash[32] || molecule_table(entry)`.
pub fn encode_args(process_type_hash: &[u8; 32], entry: &CidEntry) -> Result<Vec<u8>, CodecError> {
    let body = serde_molecule::to_vec(entry, false).map_err(|_| CodecError::Encode)?;
    let mut out = Vec::with_capacity(PROCESS_TYPE_HASH_LEN + body.len());
    out.extend_from_slice(process_type_hash);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_args(args: &[u8]) -> Result<([u8; 32], CidEntry), CodecError> {
    if args.len() < PROCESS_TYPE_HASH_LEN {
        return Err(CodecError::TooShort);
    }
    let mut process_type_hash = [0u8; 32];
    process_type_hash.copy_from_slice(&args[..PROCESS_TYPE_HASH_LEN]);
    let entry: CidEntry = serde_molecule::from_slice(&args[PROCESS_TYPE_HASH_LEN..], false)
        .map_err(|_| CodecError::Decode)?;
    if entry.version != CID_VERSION {
        return Err(CodecError::Version);
    }
    Ok((process_type_hash, entry))
}

/// TYPE_ID script hash of the CKB testnet xUDT code Cell, output 0 of
/// 0xbf6fb538763efec2a70a6a3dcb7242787087e1030c4e7d86585bc63a9d337f5f.
///
/// This TYPE_ID stays live when the code-cell owner upgrades the cell data.
/// The live lock is secp256k1, so accepting this identity trusts that owner.
/// Official xUDT Data1 ([`XUDT_CODE_HASH`]) pins the binary hash and is the
/// immutable identity. Compile TYPE_ID acceptance in only with the `testnet`
/// feature.
pub const XUDT_TESTNET_TYPE_HASH: [u8; 32] = [
    0x25, 0xc2, 0x9d, 0xc3, 0x17, 0x81, 0x1a, 0x6f, 0x6f, 0x39, 0x85, 0xa7, 0xa9, 0xeb, 0xc4, 0x83,
    0x8b, 0xd3, 0x88, 0xd1, 0x9d, 0x0f, 0xee, 0xec, 0xf0, 0xbc, 0xd6, 0x0f, 0x6c, 0x09, 0x75, 0xbb,
];

/// Match the deployment as a pair. The Process decides which individual
/// tokens (full script hashes) it trades and how many decimals they use.
///
/// Official xUDT is accepted only as `hash_type=data1` plus [`XUDT_CODE_HASH`].
/// That Data1 pin is immutable: a different binary is a different identity.
/// The testnet TYPE_ID pair (`hash_type=type` plus [`XUDT_TESTNET_TYPE_HASH`])
/// is accepted only when the `testnet` feature is enabled. A mainnet build
/// must not allowlist that TYPE_ID, because the upgradeable secp-locked code
/// cell owner can replace the xUDT binary without changing the TYPE_ID.
pub fn is_standard_xudt(code_hash: &[u8], hash_type: u8) -> bool {
    match hash_type {
        SCRIPT_HASH_TYPE_DATA1 => code_hash == XUDT_CODE_HASH,
        #[cfg(feature = "testnet")]
        SCRIPT_HASH_TYPE_TYPE => code_hash == XUDT_TESTNET_TYPE_HASH,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudt_deployment_and_hash_type_must_match() {
        let testnet = XUDT_TESTNET_TYPE_HASH;
        #[cfg(feature = "testnet")]
        assert!(is_standard_xudt(&testnet, SCRIPT_HASH_TYPE_TYPE));
        #[cfg(not(feature = "testnet"))]
        assert!(!is_standard_xudt(&testnet, SCRIPT_HASH_TYPE_TYPE));
        assert!(is_standard_xudt(&XUDT_CODE_HASH, SCRIPT_HASH_TYPE_DATA1));
        assert!(!is_standard_xudt(&testnet, SCRIPT_HASH_TYPE_DATA1));
        assert!(!is_standard_xudt(&XUDT_CODE_HASH, SCRIPT_HASH_TYPE_TYPE));
        assert!(!is_standard_xudt(&[0; 32], SCRIPT_HASH_TYPE_TYPE));
        assert!(!is_standard_xudt(&testnet, SCRIPT_HASH_TYPE_DATA2));
    }

    #[test]
    fn args_roundtrip() {
        let args = CidArgs::new(
            [0x11; 32],
            Script {
                code_hash: [0x22; 32],
                hash_type: SCRIPT_HASH_TYPE_DATA1,
                args: alloc::vec![1, 2, 3],
            },
            Payload {
                data: alloc::vec![9, 8],
            },
        );
        let bytes = args.encode().unwrap();
        assert!(bytes.len() > PROCESS_TYPE_HASH_LEN);
        let decoded = CidArgs::decode(&bytes).unwrap();
        assert_eq!(args, decoded);
    }

    #[test]
    fn rejects_short_and_bad_version() {
        assert_eq!(CidArgs::decode(&[0u8; 16]), Err(CodecError::TooShort));
        let mut args = CidArgs::new([0u8; 32], Script::default(), Payload::default());
        args.entry.version = 7;
        let bytes = encode_args(&args.process_type_hash, &args.entry).unwrap();
        assert_eq!(CidArgs::decode(&bytes), Err(CodecError::Version));
    }

    #[test]
    fn script_payload_roundtrip() {
        let script = Script {
            code_hash: [0xAB; 32],
            hash_type: SCRIPT_HASH_TYPE_DATA1,
            args: alloc::vec![1, 2, 3, 4],
        };
        let payload = Payload::from_script(&script).unwrap();
        assert_eq!(payload.to_script().unwrap(), script);
    }

    #[test]
    fn refund_capacity_window() {
        let want = 200_000_000_000u64;
        let occupied = 6_100_000_000u64; // 61 CKB typical secp cell floor
        assert!(refund_capacity_allowed(want, want, occupied));
        assert!(refund_capacity_allowed(
            want - MAX_REFUND_FEE,
            want,
            occupied
        ));
        assert!(refund_capacity_allowed(
            want - MAX_REFUND_FEE / 2,
            want,
            occupied
        ));
        assert!(!refund_capacity_allowed(
            want - MAX_REFUND_FEE - 1,
            want,
            occupied
        ));
        assert!(!refund_capacity_allowed(want + 1, want, occupied));
        assert!(!refund_capacity_allowed(occupied - 1, want, occupied));
        // Fee room collapses when want is only slightly above occupied.
        let tight = occupied + MAX_REFUND_FEE / 2;
        assert!(refund_capacity_allowed(occupied, tight, occupied));
        assert!(!refund_capacity_allowed(occupied - 1, tight, occupied));
    }

    #[test]
    fn fee_must_cover_aggregate_shortfall() {
        assert!(fee_covers_shortfalls(MAX_REFUND_FEE, MAX_REFUND_FEE));
        assert!(fee_covers_shortfalls(MAX_REFUND_FEE + 1, MAX_REFUND_FEE));
        assert!(!fee_covers_shortfalls(MAX_REFUND_FEE - 1, MAX_REFUND_FEE));
        // Two intentions each shaving MAX require 2× fee — no reuse of one fee.
        assert!(!fee_covers_shortfalls(MAX_REFUND_FEE, MAX_REFUND_FEE * 2));
        assert!(fee_covers_shortfalls(
            MAX_REFUND_FEE * 2,
            MAX_REFUND_FEE * 2
        ));
    }
}
