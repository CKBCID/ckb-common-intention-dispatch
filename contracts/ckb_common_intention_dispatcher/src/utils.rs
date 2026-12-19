use cid_protocol::{is_standard_xudt, CidArgs, Script as CidScript, XUDT_AMOUNT_LEN};
use ckb_cinnabar_verifier::{
    re_exports::ckb_std::{
        ckb_constants::Source,
        ckb_types::{
            core::ScriptHashType,
            packed::Script,
            prelude::{Builder, Entity, Pack, Unpack},
        },
        error::SysError,
        high_level::{
            load_cell_capacity, load_cell_data, load_cell_lock, load_cell_lock_hash,
            load_cell_occupied_capacity, load_cell_type, load_header, load_script, QueryIter,
        },
    },
    Result,
};

use crate::error::CidError;

pub fn packed_script(script: &CidScript) -> Result<Script> {
    let hash_type = match script.hash_type {
        0 => ScriptHashType::Data,
        1 => ScriptHashType::Type,
        2 => ScriptHashType::Data1,
        _ => return Err(CidError::ArgsInvalid.into()),
    };
    Ok(Script::new_builder()
        .code_hash(script.code_hash.pack())
        .hash_type(hash_type)
        .args(script.args.pack())
        .build())
}

pub fn script_hash_bytes(script: &Script) -> [u8; 32] {
    script.calc_script_hash().unpack()
}

pub fn has_input_lock_hash(lock_hash: &[u8; 32]) -> bool {
    QueryIter::new(load_cell_lock_hash, Source::Input).any(|hash| &hash == lock_hash)
}

pub fn find_output_by_lock_hash(lock_hash: &[u8; 32]) -> Option<usize> {
    QueryIter::new(load_cell_lock_hash, Source::Output)
        .enumerate()
        .find_map(|(i, hash)| if &hash == lock_hash { Some(i) } else { None })
}

/// Refunds cannot share a single output across different CID lock groups.
/// Until aggregate refunds are defined, allow one Intention per user per transaction.
pub fn has_shared_refund_user(user_lock_hash: &[u8; 32]) -> Result<bool> {
    let mut count = 0;
    for lock in QueryIter::new(load_cell_lock, Source::Input) {
        // Recognize the argument schema, not code/hash_type: the same binary
        // can be referenced through Data1, Data2 or a deployment Type ID.
        // Conservatively count other programs with the same CID argument schema.
        let Ok(args) = CidArgs::decode(&lock.args().raw_data()) else {
            continue;
        };
        let Ok(user) = packed_script(&args.entry.user_lock) else {
            continue;
        };
        if &script_hash_bytes(&user) == user_lock_hash {
            count += 1;
            if count > 1 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Match the committed Process Type ID on actual cells, never dependencies.
///
/// `process_type_hash` is the script hash of the Process state cell's **type**
/// script (built-in TYPE_ID). Presence of that type hash in `source` is enough;
/// CID does not inspect the Process lock.
pub fn has_matching_process(process_type_hash: &[u8; 32], source: Source) -> bool {
    QueryIter::new(load_cell_type, source)
        .any(|script| script.is_some_and(|script| &script_hash_bytes(&script) == process_type_hash))
}

pub fn has_typed_cells(source: Source) -> bool {
    QueryIter::new(load_cell_type, source).any(|script| script.is_some())
}

pub fn load_pack_block_number() -> Result<u64> {
    let header = load_header(0, Source::GroupInput).map_err(|_| CidError::HeaderMissing)?;
    Ok(header.raw().number().unpack())
}

pub fn load_judge_block_number() -> Result<u64> {
    let mut max = None;
    let mut i = 0;
    loop {
        match load_header(i, Source::HeaderDep) {
            Ok(header) => {
                let number: u64 = header.raw().number().unpack();
                max = Some(max.map_or(number, |m: u64| m.max(number)));
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return Err(CidError::HeaderMissing.into()),
        }
    }
    max.ok_or_else(|| CidError::HeaderMissing.into())
}

pub fn parse_xudt_amount(data: &[u8]) -> Result<u128> {
    if data.len() < XUDT_AMOUNT_LEN {
        return Err(CidError::UnsupportedType.into());
    }
    let mut buf = [0u8; XUDT_AMOUNT_LEN];
    buf.copy_from_slice(&data[..XUDT_AMOUNT_LEN]);
    Ok(u128::from_le_bytes(buf))
}

pub fn load_intention_asset(index: usize, source: Source) -> Result<IntentionAsset> {
    let capacity = load_cell_capacity(index, source)?;
    let occupied = load_cell_occupied_capacity(index, source)?;
    let data = load_cell_data(index, source)?;
    match load_cell_type(index, source)? {
        None => {
            if data.is_empty() && capacity > occupied {
                Ok(IntentionAsset::Ckb { capacity })
            } else if !data.is_empty() {
                Err(CidError::UnsupportedType.into())
            } else {
                Err(CidError::ZeroAsset.into())
            }
        }
        Some(type_script) => {
            let code_hash: [u8; 32] = type_script.code_hash().unpack();
            let hash_type: u8 = type_script.hash_type().into();
            if !is_standard_xudt(&code_hash, hash_type) {
                return Err(CidError::UnsupportedType.into());
            }
            let amount = parse_xudt_amount(&data)?;
            if amount == 0 {
                return Err(CidError::ZeroAsset.into());
            }
            Ok(IntentionAsset::Xudt {
                capacity,
                amount,
                type_hash: type_script.calc_script_hash().unpack(),
            })
        }
    }
}

#[derive(Clone, Debug)]
pub enum IntentionAsset {
    Ckb {
        capacity: u64,
    },
    Xudt {
        capacity: u64,
        amount: u128,
        type_hash: [u8; 32],
    },
}

fn refund_tokens_and_type_match(
    index: usize,
    expected: &IntentionAsset,
) -> Result<(u64, u64, bool)> {
    let capacity = load_cell_capacity(index, Source::Output)?;
    let occupied = load_cell_occupied_capacity(index, Source::Output)?;
    let data = load_cell_data(index, Source::Output)?;
    let type_script = load_cell_type(index, Source::Output)?;
    let tokens_ok = match (expected, type_script) {
        (IntentionAsset::Ckb { .. }, None) => data.is_empty(),
        (
            IntentionAsset::Xudt {
                amount, type_hash, ..
            },
            Some(type_script),
        ) => {
            let got_hash: [u8; 32] = type_script.calc_script_hash().unpack();
            if &got_hash != type_hash {
                false
            } else {
                parse_xudt_amount(&data)? == *amount
            }
        }
        _ => false,
    };
    Ok((capacity, occupied, tokens_ok))
}

/// TimeoutBurn: exact capacity + exact tokens/type (user can fund fees separately).
pub fn refund_assets_match_exact(index: usize, expected: &IntentionAsset) -> Result<bool> {
    let want = match expected {
        IntentionAsset::Ckb { capacity } => *capacity,
        IntentionAsset::Xudt { capacity, .. } => *capacity,
    };
    let (got, _occupied, tokens_ok) = refund_tokens_and_type_match(index, expected)?;
    Ok(tokens_ok && got == want)
}

/// DigestIncompatible: tokens/type exact; CKB capacity within [`MAX_REFUND_FEE`] ceiling.
/// Caller must also enforce tx-wide [`fee_covers_digest_incompatible_shortfalls`].
pub fn refund_assets_match_fee_window(index: usize, expected: &IntentionAsset) -> Result<bool> {
    let want = match expected {
        IntentionAsset::Ckb { capacity } => *capacity,
        IntentionAsset::Xudt { capacity, .. } => *capacity,
    };
    let (got, occupied, tokens_ok) = refund_tokens_and_type_match(index, expected)?;
    Ok(tokens_ok && cid_protocol::refund_capacity_allowed(got, want, occupied))
}

fn sum_capacities(source: Source) -> Result<u64> {
    let mut sum = 0u64;
    for cap in QueryIter::new(load_cell_capacity, source) {
        sum = sum.checked_add(cap).ok_or(CidError::RefundAssetMismatch)?;
    }
    Ok(sum)
}

/// Miner fee in shannons: Σ input capacity − Σ output capacity.
pub fn tx_fee_shannons() -> Result<u64> {
    let inputs = sum_capacities(Source::Input)?;
    let outputs = sum_capacities(Source::Output)?;
    inputs
        .checked_sub(outputs)
        .ok_or_else(|| CidError::RefundAssetMismatch.into())
}

/// True when `lock` is the same CID program as the executing script group.
///
/// Matches `code_hash` + `hash_type` only (args differ per Intention). Used to
/// scope same-program `S` / DigestOk scans. DigestIncompatible also fail-closes
/// on any other CID-shaped identity via [`reject_mixed_cid_lock_inputs`].
fn is_executing_cid_lock(lock: &Script) -> Result<bool> {
    let current = load_script()?;
    Ok(lock.code_hash() == current.code_hash() && lock.hash_type() == current.hash_type())
}

/// Fail-closed: DigestIncompatible txs may not share the transaction with any
/// other CID-shaped lock identity (different deployment, hash_type alias, or a
/// foreign lock that only embeds CID args). Those cannot be safely merged into
/// tx-wide `S` without either spoofing or cross-version fee reuse.
pub fn reject_mixed_cid_lock_inputs() -> Result<()> {
    let current = load_script()?;
    for lock in QueryIter::new(load_cell_lock, Source::Input) {
        if CidArgs::decode(&lock.args().raw_data()).is_err() {
            continue;
        }
        if lock.code_hash() != current.code_hash() || lock.hash_type() != current.hash_type() {
            return Err(CidError::MixedCidLock.into());
        }
    }
    Ok(())
}

/// True when some **this-program** CID Intention in this tx takes DigestOk.
pub fn has_digest_ok_intention() -> Result<bool> {
    for lock in QueryIter::new(load_cell_lock, Source::Input) {
        if !is_executing_cid_lock(&lock)? {
            continue;
        }
        let Ok(args) = CidArgs::decode(&lock.args().raw_data()) else {
            continue;
        };
        if has_matching_process(&args.process_type_hash, Source::Input)
            && has_matching_process(&args.process_type_hash, Source::Output)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Σ(intention_cap − refund_cap) over DigestIncompatible inputs of **this** CID
/// program only (`code_hash` + `hash_type` of `load_script()`).
///
/// Skips DigestOk (process pair) and TimeoutBurn (user lock in inputs) so those
/// paths cannot mint fee-budget and shaved refunds cannot reuse another path's
/// capacity. Every DigestIncompatible group must compare the **same** aggregate
/// against tx fee — preventing per-group fee double-counting. Callers must run
/// [`reject_mixed_cid_lock_inputs`] first so other identities are not present.
pub fn digest_incompatible_total_shortfall() -> Result<u64> {
    let mut total = 0u64;
    let mut index = 0usize;
    loop {
        let lock = match load_cell_lock(index, Source::Input) {
            Ok(lock) => lock,
            Err(SysError::IndexOutOfBound) => break,
            Err(err) => return Err(err.into()),
        };
        if !is_executing_cid_lock(&lock)? {
            index += 1;
            continue;
        }
        let Ok(args) = CidArgs::decode(&lock.args().raw_data()) else {
            index += 1;
            continue;
        };
        if has_matching_process(&args.process_type_hash, Source::Input)
            && has_matching_process(&args.process_type_hash, Source::Output)
        {
            index += 1;
            continue;
        }
        let user = packed_script(&args.entry.user_lock)?;
        let user_hash = script_hash_bytes(&user);
        if has_input_lock_hash(&user_hash) {
            // TimeoutBurn: exact refund; no shortfall credit toward fee.
            index += 1;
            continue;
        }
        let Some(refund_idx) = find_output_by_lock_hash(&user_hash) else {
            index += 1;
            continue;
        };
        let want = load_cell_capacity(index, Source::Input)?;
        let got = load_cell_capacity(refund_idx, Source::Output)?;
        if got > want {
            return Err(CidError::RefundAssetMismatch.into());
        }
        total = total
            .checked_add(want - got)
            .ok_or(CidError::RefundAssetMismatch)?;
        index += 1;
    }
    Ok(total)
}

/// Bind DigestIncompatible capacity haircuts to real miner fee (no diversion).
///
/// Rejects other CID lock identities in the same tx (`MixedCidLock`), and shaved
/// refunds co-bundled with DigestOk. Process example still requires exact
/// beneficiary capacity — backends must keep shaved refunds in separate txs.
pub fn fee_covers_digest_incompatible_shortfalls(this_shortfall: u64) -> Result<()> {
    // Always, including exact (zero shortfall) DigestIncompatible refunds.
    reject_mixed_cid_lock_inputs()?;
    if this_shortfall > 0 && has_digest_ok_intention()? {
        return Err(CidError::PartialDigest.into());
    }
    let total = digest_incompatible_total_shortfall()?;
    let fee = tx_fee_shannons()?;
    if !cid_protocol::fee_covers_shortfalls(fee, total) {
        return Err(CidError::RefundAssetMismatch.into());
    }
    Ok(())
}

pub fn intention_capacity(asset: &IntentionAsset) -> u64 {
    match asset {
        IntentionAsset::Ckb { capacity } => *capacity,
        IntentionAsset::Xudt { capacity, .. } => *capacity,
    }
}

pub fn parse_args(raw: &[u8]) -> Result<CidArgs> {
    CidArgs::decode(raw).map_err(|_| CidError::ArgsInvalid.into())
}

/// Read Process-configured timeout (blocks) from the matching state cell in CellDep.
///
/// Convention (grill 2026-12-17): Process state cell data is a serde_molecule
/// table whose **first field** is `timeout_blocks: u64`. Identify the cell by
/// type script hash == `process_type_hash`. Breaking change vs the old fixed
/// `TIMEOUT_BLOCKS` constant.
pub fn load_process_timeout_from_cell_dep(process_type_hash: &[u8; 32]) -> Result<u64> {
    let mut i = 0;
    loop {
        match load_cell_type(i, Source::CellDep) {
            Ok(Some(type_script)) => {
                let hash: [u8; 32] = type_script.calc_script_hash().unpack();
                if &hash == process_type_hash {
                    let data = load_cell_data(i, Source::CellDep)?;
                    return read_timeout_blocks_first_field(&data);
                }
                i += 1;
            }
            Ok(None) => {
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return Err(CidError::ProcessMismatch.into()),
        }
    }
    Err(CidError::ProcessMismatch.into())
}

/// Decode `timeout_blocks: u64` as the first field of a serde_molecule table
/// (`is_struct = false`).
fn read_timeout_blocks_first_field(data: &[u8]) -> Result<u64> {
    // Table header: total_size(4) + offset0(4) [+ more offsets…]
    if data.len() < 12 {
        return Err(CidError::ArgsInvalid.into());
    }
    let total = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    if total != data.len() {
        return Err(CidError::ArgsInvalid.into());
    }
    let offset0 = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if offset0 + 8 > data.len() {
        return Err(CidError::ArgsInvalid.into());
    }
    Ok(u64::from_le_bytes(
        data[offset0..offset0 + 8].try_into().unwrap(),
    ))
}
