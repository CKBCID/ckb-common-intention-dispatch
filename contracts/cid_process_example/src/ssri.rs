extern crate alloc;

use crate::classify::{
    classify_live_intention_excluding, classify_packed_intention, filter_reason_to_process_error,
};
use crate::host::{self, HostCell};
use crate::ProcessError;
use alloc::vec::Vec;
use cid_intention_filter::{
    decode_intention_list, encode_batch_plan, read_capped_from, BatchPlan, IntentionCell, Order,
    FILTER_ACCEPTED, HANDLE_STDIN_MAX,
};
use cid_process_example_policy::{fee_from_tx_molecule_len, ProcessLockArgs};
use cid_protocol::{CidArgs, TYPE_ID_CODE_HASH};
use ckb_cinnabar_verifier::ssri::{SsriArgs, SsriSource};
use ckb_ssri_std::indexer::{
    Order as IndexerOrder, Script as IndexerScript, ScriptType, SearchKey,
};
use ckb_std::ckb_types::packed::{
    Byte32, Bytes, CellInput, CellOutput, OutPoint, RawTransaction, Script, Transaction,
};
use ckb_std::ckb_types::prelude::*;
use serde::{Deserialize, Serialize};

const BATCH_MAX: u32 = 4;
const HANDLE_SIZE: u32 = 4;

const SHANNONS_PER_BYTE: u64 = 100_000_000;

// Default lock code_hash for beneficiary outputs (placeholder for raw lock_args tests)
const DEFAULT_LOCK_CODE_HASH: [u8; 32] = [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

/// Process-owned assemble context (opaque to the sequencer).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct ExampleContext {
    #[serde(with = "serde_molecule::dynvec_serde")]
    intentions: Vec<IntentionCell>,
}

fn encode_context(ctx: &ExampleContext) -> Result<Vec<u8>, ProcessError> {
    serde_molecule::to_vec(ctx, false).map_err(|_| ProcessError::ReadFailed)
}

fn decode_context(bytes: &[u8]) -> Result<ExampleContext, ProcessError> {
    if bytes.is_empty() {
        return Ok(ExampleContext::default());
    }
    serde_molecule::from_slice(bytes, false).map_err(|_| ProcessError::ReadFailed)
}

/// SSRI handler for `Process.new_context` — empty stdin, initial context bytes.
pub fn new_context_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    encode_context(&ExampleContext::default())
}

/// SSRI handler for `Process.batch` — empty stdin, molecule [`BatchPlan`].
pub fn batch_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    encode_batch_plan(&BatchPlan {
        max_intentions: BATCH_MAX,
        order: Order::Asc,
        handle_size: HANDLE_SIZE,
    })
    .map_err(|_| ProcessError::ReadFailed)
}

/// SSRI handler for `Process.handle`.
///
/// Stdin: molecule [`cid_intention_filter::HandleRequest`].
/// Stdout: updated opaque context bytes.
///
/// Classifies each Intention for business compliance and keeps accepted cells
/// in context (up to `BATCH_MAX`). Does not use host queries.
pub fn handle_handler(
    _src: &SsriSource,
    args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let args = args.with_offset(1);
    if args.len() < 2 {
        return Err(ProcessError::ReadFailed);
    }
    let context_bytes = args
        .as_bytes(0)
        .map_err(|_| ProcessError::ReadFailed)?
        .to_vec();
    let intentions_raw = args
        .as_bytes(1)
        .map_err(|_| ProcessError::ReadFailed)?
        .to_vec();
    let intentions =
        decode_intention_list(&intentions_raw).map_err(|_| ProcessError::ReadFailed)?;
    let mut ctx = decode_context(&context_bytes)?;
    for cell in &intentions {
        if ctx.intentions.len() as u32 >= BATCH_MAX {
            return Err(ProcessError::IncompatibleBatch);
        }
        let reason = classify_packed_intention(&cell.output, &cell.data);
        if reason == FILTER_ACCEPTED {
            ctx.intentions.push(cell.clone());
        }
    }
    encode_context(&ctx)
}

struct IntentionView {
    out_point: OutPoint,
    capacity: u64,
    lock: Script,
    data: Vec<u8>,
    type_script: Option<Script>,
}

/// SSRI handler for `Process.assemble`.
///
/// Stdin: opaque context bytes. Stdout: empty = skip this round; otherwise a
/// complete molecule `Transaction`. Resolves Process state via host `get_cells`
/// (TYPE_ID prefix search matched to Intention `process_type_hash`).
pub fn assemble_handler(
    _src: &SsriSource,
    args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let args = args.with_offset(1);
    let context_bytes = args
        .as_bytes(0)
        .map_err(|_| ProcessError::ReadFailed)?
        .to_vec();
    let ctx = decode_context(&context_bytes)?;
    if ctx.intentions.is_empty() {
        return Ok(Vec::new());
    }

    // Tip probe so backends exercise header/tip host queries during assemble.
    let _ = host::block_hash(0);

    let mut process_type_hash: Option<[u8; 32]> = None;
    let mut intention_ops = Vec::with_capacity(ctx.intentions.len());
    for cell in &ctx.intentions {
        let op = OutPoint::from_slice(&cell.out_point).map_err(|_| ProcessError::ReadFailed)?;
        intention_ops.push(op);
        let output = CellOutput::from_slice(&cell.output).map_err(|_| ProcessError::ReadFailed)?;
        let cid = CidArgs::decode(&output.lock().args().raw_data())
            .map_err(|_| ProcessError::IncompatibleBatch)?;
        if let Some(expected) = process_type_hash {
            if cid.process_type_hash != expected {
                return Err(ProcessError::IncompatibleBatch);
            }
        } else {
            process_type_hash = Some(cid.process_type_hash);
        }
    }
    let process_type_hash = process_type_hash.ok_or(ProcessError::IncompatibleBatch)?;
    let count = intention_ops.len() as u32;
    if count == 0 || count > BATCH_MAX {
        return Err(ProcessError::IncompatibleBatch);
    }

    let (process_op, process_cell) = find_process_state(process_type_hash)?;

    let expected_cid = ProcessLockArgs::decode(&process_cell.output.lock().args().raw_data())
        .map_err(|_| ProcessError::ProcessLockArgsInvalid)?;
    let process_lock_code: [u8; 32] = process_cell.output.lock().code_hash().unpack();

    let mut intentions: Vec<IntentionView> = Vec::with_capacity(intention_ops.len());
    for op in &intention_ops {
        let item = host::get_cell_by_out_point(op)?;
        let lock = item.output.lock();
        let live_cid = CidArgs::decode(&lock.args().raw_data())
            .map_err(|_| ProcessError::IncompatibleBatch)?;
        if live_cid.process_type_hash != process_type_hash {
            return Err(ProcessError::IncompatibleBatch);
        }
        let code_hash: [u8; 32] = lock.code_hash().unpack();
        let hash_type: u8 = lock.hash_type().into();
        if !expected_cid.matches_intention_lock(&code_hash, hash_type) {
            return Err(ProcessError::CidLockMismatch);
        }
        // CID permits one input per full lock group. Keep the first live
        // selection across all handle chunks and leave duplicates unspent.
        if intentions
            .iter()
            .any(|i| i.lock.as_slice() == lock.as_slice())
        {
            continue;
        }
        let capacity: u64 = item.output.capacity().unpack();
        let type_script = item.output.type_().to_opt();
        let reason = classify_live_intention_excluding(
            &lock,
            capacity,
            type_script.as_ref(),
            &item.data,
            Some(&process_lock_code),
        );
        if reason != FILTER_ACCEPTED {
            return Err(
                filter_reason_to_process_error(reason).unwrap_or(ProcessError::IncompatibleBatch)
            );
        }
        intentions.push(IntentionView {
            out_point: op.clone(),
            capacity,
            lock,
            data: item.data.clone(),
            type_script,
        });
    }

    // inputs: Process state first, then Intentions (since = 0).
    let mut inputs = Vec::with_capacity(1 + intentions.len());
    inputs.push(CellInput::new_builder().previous_output(process_op).build());
    for intention in &intentions {
        inputs.push(
            CellInput::new_builder()
                .previous_output(intention.out_point.clone())
                .build(),
        );
    }
    let input_count = inputs.len();
    let empty_witnesses = || -> Vec<Bytes> { (0..input_count).map(|_| Bytes::default()).collect() };

    let mut outputs = Vec::with_capacity(1 + intentions.len());
    let mut outputs_data = Vec::with_capacity(1 + intentions.len());
    outputs.push(process_cell.output.clone());
    outputs_data.push(process_cell.data.clone());
    push_beneficiaries(&mut outputs, &mut outputs_data, &intentions);

    let sized = Transaction::new_builder()
        .raw(
            RawTransaction::new_builder()
                .inputs(inputs.clone().pack())
                .outputs(outputs.pack())
                .outputs_data(outputs_data.into_iter().map(Bytes::from).pack())
                .build(),
        )
        .witnesses(empty_witnesses().pack())
        .build();

    let fee = fee_from_tx_molecule_len(sized.as_slice().len() as u64);
    let process_cap: u64 = process_cell.output.capacity().unpack();
    let occupied = occupied_capacity_shannons(&process_cell.output, process_cell.data.len());
    let recreate_cap = process_cap
        .checked_sub(fee)
        .ok_or(ProcessError::CapacityInsufficient)?;
    if recreate_cap < occupied {
        return Err(ProcessError::CapacityInsufficient);
    }

    let recreate = process_cell
        .output
        .clone()
        .as_builder()
        .capacity(recreate_cap)
        .build();

    let mut outputs = Vec::with_capacity(1 + intentions.len());
    let mut outputs_data = Vec::with_capacity(1 + intentions.len());
    outputs.push(recreate);
    outputs_data.push(process_cell.data.clone());
    push_beneficiaries(&mut outputs, &mut outputs_data, &intentions);

    let tx = Transaction::new_builder()
        .raw(
            RawTransaction::new_builder()
                .inputs(inputs.pack())
                .outputs(outputs.pack())
                .outputs_data(outputs_data.into_iter().map(Bytes::from).pack())
                .build(),
        )
        .witnesses(empty_witnesses().pack())
        .build();
    Ok(tx.as_slice().to_vec())
}

fn indexer_script_hash(script: &IndexerScript) -> Result<[u8; 32], ProcessError> {
    let code_hash =
        Byte32::from_slice(&script.code_hash).map_err(|_| ProcessError::HostQueryFailed)?;
    let packed = Script::new_builder()
        .code_hash(code_hash)
        .hash_type(script.hash_type)
        .args(script.args.clone().pack())
        .build();
    Ok(packed.calc_script_hash().unpack())
}

fn find_process_state(process_type_hash: [u8; 32]) -> Result<(OutPoint, HostCell), ProcessError> {
    let search_key = SearchKey {
        script: IndexerScript {
            code_hash: TYPE_ID_CODE_HASH,
            hash_type: 1,
            args: Vec::new(),
        },
        script_type: ScriptType::Type,
        script_search_mode: None, // prefix default
        filter: None,
        // Metadata only — compare type script from the page before loading data.
        with_data: Some(false),
        group_by_transaction: None,
    };
    let mut cursor: Vec<u8> = Vec::new();
    loop {
        let page = host::get_cells_by_search_key(&search_key, IndexerOrder::Asc, 16, &cursor)?;
        // Exhausted indexer pages may return a nonempty cursor such as `0x`.
        if page.objects.is_empty() {
            break;
        }
        for cell in &page.objects {
            let Some(typ) = cell.output.type_.as_ref() else {
                continue;
            };
            let hash = indexer_script_hash(typ)?;
            if hash != process_type_hash {
                continue;
            }
            let op = OutPoint::new_builder()
                .tx_hash(
                    Byte32::from_slice(&cell.out_point.tx_hash)
                        .map_err(|_| ProcessError::HostQueryFailed)?,
                )
                .index(cell.out_point.index)
                .build();
            // Load live cell (incl. data) only after the type-hash match.
            let live = host::get_cell_by_out_point(&op)?;
            return Ok((op, live));
        }
        if page.last_cursor.is_empty() || page.last_cursor == cursor {
            break;
        }
        cursor = page.last_cursor;
    }
    Err(ProcessError::ReadFailed)
}

fn push_beneficiaries(
    outputs: &mut Vec<CellOutput>,
    outputs_data: &mut Vec<Vec<u8>>,
    intentions: &[IntentionView],
) {
    for intention in intentions {
        let lock = beneficiary_lock(intention.lock.args().raw_data().to_vec());
        let mut output = CellOutput::new_builder()
            .capacity(intention.capacity)
            .lock(lock);
        if let Some(ref typ) = intention.type_script {
            output = output.type_(Some(typ.clone()).pack());
        }
        outputs.push(output.build());
        outputs_data.push(intention.data.clone());
    }
}

fn occupied_capacity_shannons(output: &CellOutput, data_len: usize) -> u64 {
    let lock = output.lock();
    let mut bytes = 8 + 32 + 1 + lock.args().raw_data().len() + data_len;
    if let Some(type_script) = output.type_().to_opt() {
        bytes += 32 + 1 + type_script.args().raw_data().len();
    }
    bytes as u64 * SHANNONS_PER_BYTE
}

fn read_stdin_capped(max: usize) -> Result<Vec<u8>, ProcessError> {
    read_capped_from(max, |dst| {
        ckb_std::syscalls::read(0, dst).map_err(|_| cid_intention_filter::CappedReadError::Read)
    })
    .map_err(|_| ProcessError::ReadFailed)
}

fn beneficiary_lock(lock_args: Vec<u8>) -> Script {
    if let Ok(cid) = CidArgs::decode(&lock_args) {
        if let Ok(script) = cid.entry.payload.to_script() {
            if let Ok(code_hash) = Byte32::from_slice(&script.code_hash) {
                return Script::new_builder()
                    .code_hash(code_hash)
                    .hash_type(script.hash_type)
                    .args(Bytes::from(script.args))
                    .build();
            }
        }
    }

    Script::new_builder()
        .code_hash(Byte32::from_slice(&DEFAULT_LOCK_CODE_HASH).unwrap())
        .hash_type(0u8)
        .args(Bytes::from(lock_args))
        .build()
}
