extern crate alloc;

use crate::classify::{
    classify_live_intention_excluding, classify_packed_intention, filter_reason_to_process_error,
};
use crate::host;
use crate::ProcessError;
use alloc::vec::Vec;
use cid_intention_filter::{
    decode_table, encode_table, read_capped_from, BatchPlan, HandleRequest, IntentionCell, Order,
    FILTER_ACCEPTED, FILTER_STDIN_MAX,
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

const DEFAULT_LOCK_CODE_HASH: [u8; 32] = [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

/// Process-owned opaque context (example guest).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ExampleContext {
    #[serde(with = "serde_molecule::dynvec_serde")]
    intentions: Vec<IntentionCell>,
}

fn encode_context(ctx: &ExampleContext) -> Result<Vec<u8>, ProcessError> {
    encode_table(ctx).map_err(|_| ProcessError::ReadFailed)
}

fn decode_context(bytes: &[u8]) -> Result<ExampleContext, ProcessError> {
    if bytes.is_empty() {
        return Ok(ExampleContext::default());
    }
    decode_table(bytes).map_err(|_| ProcessError::ReadFailed)
}

/// `Process.new_context` — empty stdin, raw initial context bytes.
pub fn new_context_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    encode_context(&ExampleContext::default())
}

/// `Process.batch` — empty stdin, molecule [`BatchPlan`].
pub fn batch_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    encode_table(&BatchPlan {
        max_intentions: BATCH_MAX,
        order: Order::Asc,
        handle_size: HANDLE_SIZE,
    })
    .map_err(|_| ProcessError::ReadFailed)
}

/// `Process.handle` — molecule [`HandleRequest`], updated context bytes out.
///
/// Classifies each Intention and appends accepted ones into context. Rejected
/// cells are dropped from context (remain live on-chain for a later tick /
/// timeout). Sequencer does not interpret outcomes.
pub fn handle_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let raw = read_stdin_capped(FILTER_STDIN_MAX)?;
    let req: HandleRequest = decode_table(&raw).map_err(|_| ProcessError::ReadFailed)?;
    let mut ctx = decode_context(&req.context)?;
    for cell in req.intentions {
        if classify_packed_intention(&cell.output, &cell.data) == FILTER_ACCEPTED {
            ctx.intentions.push(cell);
        }
    }
    // Cap context to one assemble window.
    if ctx.intentions.len() > BATCH_MAX as usize {
        ctx.intentions.truncate(BATCH_MAX as usize);
    }
    encode_context(&ctx)
}

struct IntentionView {
    out_point: OutPoint,
    capacity: u64,
    lock_args: Vec<u8>,
    data: Vec<u8>,
    type_script: Option<Script>,
}

/// `Process.assemble` — raw context stdin; empty stdout = none.
pub fn assemble_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let context_bytes = read_stdin()?;
    let ctx = decode_context(&context_bytes)?;
    if ctx.intentions.is_empty() {
        return Ok(Vec::new());
    }
    if ctx.intentions.len() as u32 > BATCH_MAX {
        return Err(ProcessError::IncompatibleBatch);
    }

    let _ = host::block_hash(0);

    let process = find_process_state()?;
    let expected_cid = ProcessLockArgs::decode(&process.output.lock().args().raw_data())
        .map_err(|_| ProcessError::ProcessLockArgsInvalid)?;
    let process_type_hash: [u8; 32] = process
        .output
        .type_()
        .to_opt()
        .ok_or(ProcessError::ReadFailed)?
        .calc_script_hash()
        .unpack();
    let process_lock_code: [u8; 32] = process.output.lock().code_hash().unpack();

    let mut intentions = Vec::with_capacity(ctx.intentions.len());
    let mut inputs = Vec::with_capacity(1 + ctx.intentions.len());
    inputs.push(
        CellInput::new_builder()
            .previous_output(process.out_point.clone())
            .build(),
    );

    for cell in &ctx.intentions {
        let out_point =
            OutPoint::from_slice(&cell.out_point).map_err(|_| ProcessError::ReadFailed)?;
        let loaded = host::get_cell_by_out_point(&out_point)?;
        let lock = loaded.output.lock();
        let args = lock.args().raw_data();
        let cid = CidArgs::decode(&args).map_err(|_| ProcessError::IncompatibleBatch)?;
        if cid.process_type_hash != process_type_hash {
            return Err(ProcessError::IncompatibleBatch);
        }
        let code_hash: [u8; 32] = lock.code_hash().unpack();
        let hash_type: u8 = lock.hash_type().into();
        if !expected_cid.matches_intention_lock(&code_hash, hash_type) {
            return Err(ProcessError::CidLockMismatch);
        }
        let capacity: u64 = loaded.output.capacity().unpack();
        let type_script = loaded.output.type_().to_opt();
        let reason = classify_live_intention_excluding(
            &lock,
            capacity,
            type_script.as_ref(),
            &loaded.data,
            Some(&process_lock_code),
        );
        if reason != FILTER_ACCEPTED {
            return Err(
                filter_reason_to_process_error(reason).unwrap_or(ProcessError::IncompatibleBatch)
            );
        }
        inputs.push(
            CellInput::new_builder()
                .previous_output(out_point.clone())
                .build(),
        );
        intentions.push(IntentionView {
            out_point,
            capacity,
            lock_args: args.to_vec(),
            data: loaded.data,
            type_script,
        });
    }

    let input_count = inputs.len();
    let empty_witnesses = || -> Vec<Bytes> { (0..input_count).map(|_| Bytes::default()).collect() };

    let mut outputs = Vec::with_capacity(1 + intentions.len());
    let mut outputs_data = Vec::with_capacity(1 + intentions.len());
    outputs.push(process.output.clone());
    outputs_data.push(process.data.clone());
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
    let process_cap: u64 = process.output.capacity().unpack();
    let occupied = occupied_capacity_shannons(&process.output, process.data.len());
    let recreate_cap = process_cap
        .checked_sub(fee)
        .ok_or(ProcessError::CapacityInsufficient)?;
    if recreate_cap < occupied {
        return Err(ProcessError::CapacityInsufficient);
    }

    let recreate = process
        .output
        .clone()
        .as_builder()
        .capacity(recreate_cap)
        .build();

    let mut outputs = Vec::with_capacity(1 + intentions.len());
    let mut outputs_data = Vec::with_capacity(1 + intentions.len());
    outputs.push(recreate);
    outputs_data.push(process.data.clone());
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

struct ProcessState {
    out_point: OutPoint,
    output: CellOutput,
    data: Vec<u8>,
}

fn find_process_state() -> Result<ProcessState, ProcessError> {
    let key = SearchKey {
        script: IndexerScript {
            code_hash: TYPE_ID_CODE_HASH,
            hash_type: 1,
            args: Vec::new(),
        },
        script_type: ScriptType::Type,
        script_search_mode: None,
        filter: None,
        // Indexer may also match TYPE_ID-tagged code cells (full ELF payloads).
        // Load data via get_cell_by_out_point after filtering Process lock args.
        with_data: Some(false),
        group_by_transaction: None,
    };
    let page = host::get_cells_by_search_key(&key, IndexerOrder::Asc, 16, &[])?;
    for obj in page.objects {
        let out_point = OutPoint::new_builder()
            .tx_hash(
                Byte32::from_slice(&obj.out_point.tx_hash)
                    .map_err(|_| ProcessError::HostQueryFailed)?,
            )
            .index(obj.out_point.index)
            .build();
        let cell = host::get_cell_by_out_point(&out_point)?;
        if ProcessLockArgs::decode(&cell.output.lock().args().raw_data()).is_err() {
            continue;
        }
        return Ok(ProcessState {
            out_point,
            output: cell.output,
            data: cell.data,
        });
    }
    Err(ProcessError::HostQueryFailed)
}

fn push_beneficiaries(
    outputs: &mut Vec<CellOutput>,
    outputs_data: &mut Vec<Vec<u8>>,
    intentions: &[IntentionView],
) {
    for intention in intentions {
        let lock = beneficiary_lock(intention.lock_args.clone());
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

fn read_stdin() -> Result<Vec<u8>, ProcessError> {
    read_stdin_capped(16384)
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
