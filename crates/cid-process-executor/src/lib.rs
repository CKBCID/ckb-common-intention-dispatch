//! Greenfield offline SSRI host for CID Process contracts
//!
//! Implements minimal CKB-VM runner with argv-based SSRI method invocation.
//! vm_version = u64::MAX convention for SSRI mode.

pub mod host_query;
pub mod types;
pub mod vm;

pub use host_query::{
    encode_transaction_query_result, HostCell, HostQuery, HostQueryError, MockHost, Pagination,
    SearchKey, TransactionQueryResult,
};
pub use types::{
    build_draft_tx, AssembledTx, DraftCell, ExecutorError, PartialTx, CUSTOM_ERROR_START,
};

use ckb_types::packed::{CellOutput, OutPoint, Script};
use ckb_types::prelude::*;

/// Offline SSRI executor for CID Process contracts
pub struct ProcessExecutor {
    binary: Vec<u8>,
}

impl ProcessExecutor {
    /// Load a Process RISC-V binary
    pub fn new(binary: Vec<u8>) -> Self {
        Self { binary }
    }

    /// Return the initial assemble-round context via SSRI `Process.new_context`.
    ///
    /// Stdin is empty; stdout is opaque context bytes owned by the Process.
    pub fn new_context(&self) -> Result<Vec<u8>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        vm::call_ssri_method(&self.binary, "Process.new_context", &[])
    }

    /// Query the Process batch plan via SSRI `Process.batch`.
    ///
    /// Stdin is empty; stdout is a molecule [`cid_intention_filter::BatchPlan`].
    pub fn get_batch_plan(&self) -> Result<cid_intention_filter::BatchPlan, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let response = vm::call_ssri_method(&self.binary, "Process.batch", &[])?;
        cid_intention_filter::decode_batch_plan(&response)
            .map_err(|e| ExecutorError::InvalidResponse(format!("batch plan: {:?}", e)))
    }

    /// Feed Intentions into the Process via SSRI `Process.handle`.
    ///
    /// Grill: each parameter occupies one argv slot (hex-encoded so Molecule
    /// bytes containing `0x00` round-trip). argv[1] = context, argv[2] =
    /// serde_molecule Intention array. Stdin is empty. Stdout is molecule
    /// [`cid_intention_filter::HandleResult`].
    pub fn handle(
        &self,
        request: &cid_intention_filter::HandleRequest,
    ) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let intentions = cid_intention_filter::encode_intention_list(&request.intentions)
            .map_err(|e| ExecutorError::InvalidResponse(format!("intentions: {:?}", e)))?;
        // Grill: each parameter is one argv slot (hex). No legacy stdin.
        let stdout = vm::call_ssri_method_with_argv(
            &self.binary,
            "Process.handle",
            &[request.context.as_slice(), intentions.as_slice()],
        )?;
        decode_handle_stdout(stdout)
    }

    /// `Process.handle` with pre-encoded argv payloads (context, intentions).
    pub fn handle_argv(
        &self,
        context: &[u8],
        intentions: &[u8],
    ) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let stdout =
            vm::call_ssri_method_with_argv(&self.binary, "Process.handle", &[context, intentions])?;
        decode_handle_stdout(stdout)
    }

    /// `Process.handle` with pre-encoded argv payloads, served by `host`.
    ///
    /// Unlike [`ProcessExecutor::handle_argv`] (empty [`MockHost`]), this lets
    /// the guest issue host queries such as `get_transaction` (2377) while
    /// selecting Intentions.
    pub fn handle_argv_with_host<H: HostQuery + Send + 'static>(
        &self,
        context: &[u8],
        intentions: &[u8],
        host: H,
    ) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let stdout = vm::call_ssri_method_with_argv_and_host(
            &self.binary,
            "Process.handle",
            &[context, intentions],
            host,
        )?;
        decode_handle_stdout(stdout)
    }

    /// `Process.handle` with a decoded request, served by `host` (see
    /// [`ProcessExecutor::handle_argv_with_host`]).
    pub fn handle_with_host<H: HostQuery + Send + 'static>(
        &self,
        request: &cid_intention_filter::HandleRequest,
        host: H,
    ) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
        let intentions = cid_intention_filter::encode_intention_list(&request.intentions)
            .map_err(|e| ExecutorError::InvalidResponse(format!("intentions: {:?}", e)))?;
        self.handle_argv_with_host(request.context.as_slice(), intentions.as_slice(), host)
    }

    /// Legacy stdin handle (kept for transitional callers). argv-only guests —
    /// including the in-tree example Process — reject it.
    pub fn handle_bytes(
        &self,
        request: &[u8],
    ) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let stdout = vm::call_ssri_method(&self.binary, "Process.handle", request)?;
        decode_handle_stdout(stdout)
    }

    /// Assemble an optional digest transaction via SSRI `Process.assemble`.
    ///
    /// Context occupies argv[1] (hex). Empty stdout means skip this round.
    pub fn assemble<H: HostQuery + Send + 'static>(
        &self,
        context: &[u8],
        host: H,
    ) -> Result<Option<AssembledTx>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let response = vm::call_ssri_method_with_argv_and_host(
            &self.binary,
            "Process.assemble",
            &[context],
            host,
        )?;
        if response.is_empty() {
            return Ok(None);
        }
        Ok(Some(AssembledTx::from_bytes(&response)?))
    }

    /// Seed the offline host with both slices. Only `feed` goes to handle,
    /// in caller-provided order, regardless of whether lock arguments decode.
    /// Put Process state and other lookup-only cells in `host_cells`.
    /// For the example guest, an unconfigured Type lock also requires its
    /// live TYPE_ID code cell with the complete guest binary as data. Without
    /// it the guest cannot authenticate the deployment and returns error 42.
    ///
    /// Follows `Process.batch`: Intentions are fed in chunks of `handle_size`,
    /// and counts above `max_intentions` are rejected (no silent truncate).
    /// Handle may ask to assemble early; otherwise assemble runs after every
    /// supplied Intention has been fed. Returns [`ExecutorError::InvalidResponse`]
    /// when assemble skips (`None`).
    pub fn assemble_from_cells(
        &self,
        host_cells: &[DraftCell],
        feed: &[DraftCell],
    ) -> Result<AssembledTx, ExecutorError> {
        let host = MockHost::new();
        host.insert_block_hash(0, [0xAB; 32]);
        for cell in host_cells.iter().chain(feed) {
            host.insert_cell(
                cell.out_point.clone(),
                cell.output.clone(),
                cell.data.clone(),
            );
        }
        let intentions = wire_intentions(feed);

        let plan = self.get_batch_plan()?;
        if plan.max_intentions == 0 || plan.handle_size == 0 {
            return Err(ExecutorError::InvalidResponse(
                "Process.batch returned invalid zero max_intentions/handle_size".into(),
            ));
        }
        if intentions.len() as u32 > plan.max_intentions {
            return Err(ExecutorError::InvalidResponse(format!(
                "intention count {} exceeds Process max_intentions {}",
                intentions.len(),
                plan.max_intentions
            )));
        }

        handle_then_assemble(
            self.new_context()?,
            intentions.chunks(plan.handle_size as usize),
            |context, chunk| {
                self.handle(&cid_intention_filter::HandleRequest {
                    context,
                    intentions: chunk.to_vec(),
                })
            },
            |context| self.assemble(context, host),
        )?
        .ok_or_else(|| ExecutorError::InvalidResponse("assemble returned none (skip round)".into()))
    }
}

/// Feed chunks until handle requests early assembly or the feed runs out.
/// Assemble once with the most recent context in either case.
pub fn handle_then_assemble<C, T, E>(
    mut context: Vec<u8>,
    chunks: impl IntoIterator<Item = C>,
    mut handle: impl FnMut(Vec<u8>, C) -> Result<cid_intention_filter::HandleResult, E>,
    assemble: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<T, E> {
    for chunk in chunks {
        let handled = handle(context, chunk)?;
        let early = handled.wants_early_assemble();
        context = handled.context;
        if early {
            break;
        }
    }
    assemble(&context)
}

fn decode_handle_stdout(
    stdout: Vec<u8>,
) -> Result<cid_intention_filter::HandleResult, ExecutorError> {
    cid_intention_filter::decode_handle_result(&stdout)
        .map_err(|e| ExecutorError::InvalidResponse(format!("handle result: {:?}", e)))
}

/// Wire Intention cells for `Process.handle`. Each item carries the height
/// that confirmed the cell (grill 9.25) — never a hardcoded zero.
fn wire_intentions(feed: &[DraftCell]) -> Vec<cid_intention_filter::IntentionCell> {
    feed.iter()
        .map(|c| cid_intention_filter::IntentionCell {
            out_point: c.out_point.as_slice().to_vec(),
            output: c.output.as_slice().to_vec(),
            data: c.data.clone(),
            confirmation_block_number: c.confirmation_block_number,
        })
        .collect()
}

/// Build an Intention draft cell with its complete, resolved lock script and
/// the block height that confirmed it.
pub fn intention_draft_cell(
    out_point: OutPoint,
    lock: Script,
    capacity: u64,
    type_script: Option<Script>,
    data: Vec<u8>,
    confirmation_block_number: u64,
) -> DraftCell {
    let mut output = CellOutput::new_builder()
        .capacity(capacity.pack())
        .lock(lock);
    if let Some(typ) = type_script {
        output = output.type_(Some(typ).pack());
    }
    DraftCell {
        out_point,
        output: output.build(),
        data,
        confirmation_block_number,
    }
}

/// Build a Process state draft cell (Process lock + TYPE_ID type).
pub fn process_draft_cell(
    out_point: OutPoint,
    process_lock: Script,
    type_id_type: Script,
    capacity: u64,
    data: Vec<u8>,
) -> DraftCell {
    let output = CellOutput::new_builder()
        .capacity(capacity.pack())
        .lock(process_lock)
        .type_(Some(type_id_type).pack())
        .build();
    DraftCell {
        out_point,
        output,
        data,
        // Not an Intention: no order time to carry.
        confirmation_block_number: 0,
    }
}

#[cfg(test)]
#[path = "../../../contracts/cid_process_example/src/type_hash.rs"]
mod example_type_hash;

#[cfg(test)]
mod tests {
    use super::*;
    use cid_protocol::{SCRIPT_HASH_TYPE_TYPE, TYPE_ID_CODE_HASH};
    use ckb_types::packed::{Byte32, CellOutput, OutPoint, RawTransaction, Script, Transaction};
    use ckb_types::prelude::{Builder, Entity, Pack, PackVec, Unpack};

    #[test]
    fn example_candidate_hash_matches_ckb_hash() {
        for fill in [0, 0xff] {
            let bytes = [fill; 85];
            assert_eq!(
                example_type_hash::candidate_hash(&bytes),
                ckb_hash::blake2b_256(bytes)
            );
        }
        // Exercise each byte position, including the partial final word.
        for i in 0..85 {
            let mut bytes = [0; 85];
            bytes[i] = 0xff;
            assert_eq!(
                example_type_hash::candidate_hash(&bytes),
                ckb_hash::blake2b_256(bytes),
                "byte position {i}"
            );
        }
    }

    #[test]
    fn test_batch_plan_codec_in_executor_path() {
        let plan = cid_intention_filter::BatchPlan {
            max_intentions: 4,
            order: cid_intention_filter::Order::Asc,
            handle_size: 4,
        };
        let bytes = cid_intention_filter::encode_batch_plan(&plan).unwrap();
        assert_eq!(
            cid_intention_filter::decode_batch_plan(&bytes).unwrap(),
            plan
        );
    }

    #[test]
    fn test_empty_binary_returns_error() {
        let executor = ProcessExecutor::new(vec![]);
        assert!(matches!(
            executor.get_batch_plan(),
            Err(ExecutorError::VmError(_))
        ));
        assert!(matches!(
            executor.new_context(),
            Err(ExecutorError::VmError(_))
        ));
    }

    #[test]
    fn test_vm_error_on_invalid_binary() {
        let executor = ProcessExecutor::new(vec![0xFF; 100]);
        let result = executor.get_batch_plan();
        assert!(matches!(result, Err(ExecutorError::VmError(_))));
    }

    #[test]
    fn test_syscall_2041_returns_ssri_version() {
        assert_eq!(vm::SSRI_VM_VERSION, u64::MAX);
    }

    #[test]
    fn test_custom_error_start_threshold() {
        assert_eq!(CUSTOM_ERROR_START, 20);
    }

    #[test]
    fn test_incompatible_error_type() {
        let err = ExecutorError::Incompatible(20);
        match err {
            ExecutorError::Incompatible(code) => assert_eq!(code, 20),
            _ => panic!("Wrong error type"),
        }
    }

    #[test]
    fn test_incompatible_error_display() {
        let err = ExecutorError::Incompatible(42);
        let msg = format!("{}", err);
        assert!(msg.contains("Process rejected batch"));
        assert!(msg.contains("42"));
    }

    #[test]
    fn early_assemble_skips_remaining_chunks_and_uses_latest_context() {
        use cid_intention_filter::HandleResult;

        let assembled = handle_then_assemble(
            vec![0],
            [1, 2, 3, 4, 5].chunks(2),
            |context, chunk| match chunk {
                [1, 2] => {
                    assert_eq!(context, [0]);
                    Ok(HandleResult::continue_scan(vec![1]))
                }
                [3, 4] => {
                    assert_eq!(context, [1]);
                    Ok(HandleResult::assemble_early(vec![2]))
                }
                _ => panic!("unexpected handle call for {chunk:?}"),
            },
            |context| Ok::<_, ()>(context.to_vec()),
        )
        .unwrap();
        assert_eq!(assembled, [2]);
    }

    #[test]
    fn test_handle_result_roundtrip_for_executor() {
        use cid_intention_filter::{
            decode_handle_result, encode_handle_result, HandleResult, HANDLE_ASSEMBLE_CONTINUE,
        };

        let result = HandleResult::continue_scan(vec![0x01, 0x02]);
        let bytes = encode_handle_result(&result).unwrap();
        let decoded = decode_handle_result(&bytes).unwrap();
        assert_eq!(decoded, result);
        assert_eq!(decoded.assemble, HANDLE_ASSEMBLE_CONTINUE);
        assert_eq!(
            decode_handle_result(&bytes[..bytes.len() - 1]),
            Err(cid_protocol::CodecError::Decode)
        );
    }

    #[test]
    fn test_handle_request_roundtrip_for_executor() {
        use cid_intention_filter::{
            decode_handle_request, encode_handle_request, HandleRequest, IntentionCell,
        };

        let req = HandleRequest {
            context: vec![0x01, 0x02],
            intentions: vec![IntentionCell {
                out_point: vec![1],
                output: vec![2],
                data: vec![],
                confirmation_block_number: 0,
            }],
        };
        let bytes = encode_handle_request(&req).unwrap();
        assert_eq!(decode_handle_request(&bytes).unwrap(), req);
    }

    #[test]
    fn with_merged_cell_deps_preserves_raw_version() {
        use ckb_types::core::DepType;
        use ckb_types::packed::{
            Bytes, CellDep, CellInput, CellOutput, OutPoint, RawTransaction, Transaction,
        };
        use ckb_types::prelude::*;

        let version = 7u32.pack();
        let tx = Transaction::new_builder()
            .raw(
                RawTransaction::new_builder()
                    .version(version)
                    .inputs(
                        vec![CellInput::new_builder()
                            .previous_output(OutPoint::default())
                            .build()]
                        .pack(),
                    )
                    .outputs(vec![CellOutput::new_builder().capacity(100u64.pack()).build()].pack())
                    .outputs_data(vec![Bytes::default()].pack())
                    .build(),
            )
            .build();
        let assembled = AssembledTx::from_bytes(tx.as_slice()).expect("parse");
        let dep = CellDep::new_builder()
            .out_point(OutPoint::default())
            .dep_type(DepType::Code.into())
            .build();
        let merged = assembled.with_merged_cell_deps(&[dep]);
        let rebuilt = Transaction::from_slice(merged.as_molecule_bytes()).expect("reparse");
        let got: u32 = rebuilt.raw().version().unpack();
        assert_eq!(
            got, 7,
            "with_cell_deps must preserve RawTransaction.version"
        );
    }

    #[test]
    fn test_integration_exit0_success() {
        let binary = include_bytes!("../tests/fixtures/exit0.elf");
        let result = vm::call_ssri_method(binary, "test.method", &[]);
        assert!(result.is_ok(), "Expected Ok, got {:?}", result);
        let output = result.unwrap();
        assert_eq!(
            output,
            Vec::<u8>::new(),
            "Expected empty output for exit(0)"
        );
    }

    #[test]
    fn test_integration_stdout_capture() {
        let binary = include_bytes!("../tests/fixtures/stdout_hello.elf");
        let result = vm::call_ssri_method(binary, "test.method", &[]);
        assert!(result.is_ok(), "Expected Ok, got {:?}", result);
        let output = result.unwrap();
        assert_eq!(output, b"hello", "Expected stdout to capture 'hello'");
    }

    #[test]
    fn test_looping_guest_hits_cycle_budget() {
        let binary = include_bytes!("../tests/fixtures/infinite_loop.elf");
        let result =
            vm::call_ssri_method_with_cycles(binary, "test.method", &[], MockHost::new(), 10_000);
        assert!(
            matches!(result, Err(ExecutorError::CyclesExceeded)),
            "looping guest must stop at the cycle budget, got {:?}",
            result
        );
    }

    fn pack_molecule_tx(
        outputs: Vec<ckb_types::packed::CellOutput>,
        outputs_data: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        Transaction::new_builder()
            .raw(
                RawTransaction::new_builder()
                    .outputs(outputs.pack())
                    .outputs_data(outputs_data.iter().map(|d| d.as_slice().pack()).pack())
                    .build(),
            )
            .build()
            .as_slice()
            .to_vec()
    }

    #[test]
    fn test_assembled_tx_rejects_malicious_output_count() {
        let bytes = [0xff, 0xff, 0xff, 0xff];
        let result = AssembledTx::from_bytes(&bytes);
        assert!(
            matches!(result, Err(ExecutorError::InvalidResponse(_))),
            "malicious short response must be InvalidResponse, got {:?}",
            result
        );
    }

    #[test]
    fn test_assembled_tx_zero_outputs() {
        let parsed = AssembledTx::from_bytes(&pack_molecule_tx(Vec::new(), Vec::new()))
            .expect("empty molecule Transaction");
        assert!(parsed.outputs.is_empty());
        assert!(parsed.outputs_data.is_empty());
        assert!(parsed.inputs.is_empty());
    }

    #[test]
    fn test_assembled_tx_parses_molecule_transaction() {
        let lock = Script::new_builder()
            .code_hash(Byte32::from_slice(&[0x11; 32]).unwrap())
            .hash_type(1u8.into())
            .args([0xAA, 0xBB].pack())
            .build();
        let output = CellOutput::new_builder()
            .capacity(100_000_000_000u64.pack())
            .lock(lock)
            .build();
        let data = vec![0xcc, 0xdd];
        let bytes = pack_molecule_tx(vec![output.clone()], vec![data.clone()]);

        let parsed = AssembledTx::from_bytes(&bytes).expect("parse molecule Transaction");
        assert_eq!(parsed.as_molecule_bytes(), bytes.as_slice());
        assert_eq!(parsed.outputs.len(), 1);
        assert_eq!(parsed.outputs[0].as_slice(), output.as_slice());
        assert_eq!(parsed.outputs_data[0], data);
        let cap: u64 = parsed.outputs[0].capacity().unpack();
        assert_eq!(cap, 100_000_000_000);
    }

    #[test]
    fn test_assembled_tx_rejects_oversized_response() {
        let bytes = vec![0u8; 1024 * 1024 + 1];
        let result = AssembledTx::from_bytes(&bytes);
        assert!(matches!(result, Err(ExecutorError::InvalidResponse(_))));
    }

    #[test]
    fn test_assembled_tx_rejects_too_many_outputs() {
        let outputs = vec![CellOutput::default(); 257];
        let data = vec![Vec::new(); 257];
        let bytes = pack_molecule_tx(outputs, data);
        let result = AssembledTx::from_bytes(&bytes);
        assert!(matches!(result, Err(ExecutorError::InvalidResponse(_))));
    }

    #[test]
    fn test_assembled_tx_rejects_outputs_data_length_mismatch() {
        let bytes = Transaction::new_builder()
            .raw(
                RawTransaction::new_builder()
                    .outputs(vec![CellOutput::default()].pack())
                    .build(),
            )
            .build()
            .as_slice()
            .to_vec();
        let result = AssembledTx::from_bytes(&bytes);
        assert!(matches!(result, Err(ExecutorError::InvalidResponse(_))));
    }

    fn load_process_binary() -> Option<Vec<u8>> {
        let bin_path = "../../build/release/cid_process_example";
        if !std::path::Path::new(bin_path).exists() {
            eprintln!("Skipping test: binary not built");
            return None;
        }
        Some(std::fs::read(bin_path).expect("read binary"))
    }

    fn type_id_script(tag: &[u8]) -> Script {
        let mut args = [0u8; 32];
        let n = tag.len().min(32);
        args[..n].copy_from_slice(&tag[..n]);
        Script::new_builder()
            .code_hash(Byte32::from_slice(&TYPE_ID_CODE_HASH).unwrap())
            .hash_type(SCRIPT_HASH_TYPE_TYPE.into())
            .args(args.as_slice().pack())
            .build()
    }

    const TEST_CID_CODE_HASH: [u8; 32] = [0xC2; 32];
    const TEST_CID_HASH_TYPE: u8 = 2;

    fn intention_lock(args: Vec<u8>) -> Script {
        Script::new_builder()
            .code_hash(Byte32::from_slice(&TEST_CID_CODE_HASH).unwrap())
            .hash_type(TEST_CID_HASH_TYPE.into())
            .args(args.pack())
            .build()
    }

    fn process_lock_script(binary: &[u8]) -> Script {
        // ProcessLockArgs: cid_code_hash[32] || cid_hash_type[1] || salt.
        let mut args = Vec::with_capacity(34);
        args.extend_from_slice(&TEST_CID_CODE_HASH);
        args.push(TEST_CID_HASH_TYPE);
        args.push(0x01);
        Script::new_builder()
            .code_hash(CellOutput::calc_data_hash(binary))
            .hash_type(2u8.into())
            .args(args.pack())
            .build()
    }

    fn make_assemble_cells(binary: &[u8], n: usize) -> Vec<DraftCell> {
        let type_id = type_id_script(b"process-type-id-v0");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let mut cells = Vec::new();
        // Process state cell, locked by the binary under test.
        cells.push(process_draft_cell(
            OutPoint::new_builder()
                .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
                .index(0u32.pack())
                .build(),
            process_lock_script(binary),
            type_id,
            200_000_000_000,
            vec![],
        ));
        for i in 0..n {
            let payload = cid_protocol::Payload::from_script(&cid_protocol::Script {
                code_hash: [0xBE; 32],
                hash_type: 1,
                args: vec![i as u8],
            })
            .unwrap();
            let lock_args =
                cid_protocol::CidArgs::new(pth, cid_protocol::Script::default(), payload)
                    .encode()
                    .unwrap();
            cells.push(intention_draft_cell(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&[0x10 + i as u8; 32]).unwrap())
                    .index(0u32.pack())
                    .build(),
                intention_lock(lock_args),
                100_000_000_000,
                None,
                vec![],
                1_000 + i as u64,
            ));
        }
        cells
    }

    #[test]
    fn wire_intentions_carries_confirmation_height() {
        let cells = make_assemble_cells(&[], 2);
        let wire = wire_intentions(&cells[1..]);
        assert_eq!(wire.len(), 2);
        assert_eq!(
            wire[0].confirmation_block_number,
            cells[1].confirmation_block_number
        );
        assert_eq!(
            wire[1].confirmation_block_number,
            cells[2].confirmation_block_number
        );
        assert_ne!(wire[0].confirmation_block_number, 0);
        assert_ne!(
            wire[0].confirmation_block_number,
            wire[1].confirmation_block_number
        );
    }

    #[test]
    fn test_real_binary_batch_plan_and_new_context() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary);
        let plan = executor.get_batch_plan().expect("batch plan");
        assert_eq!(plan.max_intentions, 4);
        assert_eq!(plan.handle_size, 4);
        assert_eq!(plan.order, cid_intention_filter::Order::Asc);
        let ctx = executor.new_context().expect("new_context");
        assert!(!ctx.is_empty(), "example context is an encoded empty table");
    }

    #[test]
    fn test_assemble_validates_count() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());

        // Empty intentions → assemble returns none → convenience errors
        let result = executor.assemble_from_cells(&[], &[]);
        assert!(
            matches!(result, Err(ExecutorError::InvalidResponse(_))),
            "should skip empty round: {:?}",
            result
        );

        // Count=5 (> max_intentions): reject before handle (no silent truncate).
        let cells = make_assemble_cells(&binary, 5);
        let result = executor.assemble_from_cells(&cells[..1], &cells[1..]);
        assert!(
            matches!(result, Err(ExecutorError::InvalidResponse(ref msg)) if msg.contains("max_intentions")),
            "should reject count=5: {:?}",
            result
        );

        // Count=1 (valid)
        let cells = make_assemble_cells(&binary, 1);
        let result = executor.assemble_from_cells(&cells[..1], &cells[1..]);
        assert!(result.is_ok(), "should accept count=1: {:?}", result);
    }

    #[test]
    fn assemble_keeps_first_input_per_cid_lock_group() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let mut cells = make_assemble_cells(&binary, 3);
        cells[3].output = cells[1].output.clone();
        let assembled = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .unwrap();
        assert_eq!(assembled.inputs.len(), 3);
        assert_eq!(assembled.inputs[1].previous_output(), cells[1].out_point);
        assert_eq!(assembled.inputs[2].previous_output(), cells[2].out_point);
        assert_eq!(assembled.outputs.len(), 3);
        assert_eq!(assembled.witnesses.len(), 3);
    }

    #[test]
    fn test_assemble_returns_complete_tx() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let cells = make_assemble_cells(&binary, 2);
        let assembled = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .expect("assemble complete tx");

        // inputs: process + 2 intentions
        assert_eq!(assembled.inputs.len(), 3);
        // outputs: process recreate + 2 beneficiaries
        assert_eq!(assembled.outputs.len(), 3);
        assert_eq!(assembled.outputs_data.len(), 3);
        // Complete witnesses: one per input; backend must not fill any.
        assert_eq!(assembled.witnesses.len(), assembled.inputs.len());

        let cap0: u64 = assembled.outputs[1].capacity().unpack();
        assert_eq!(cap0, 100_000_000_000);
        assert!(assembled.outputs_data[1].is_empty());
    }

    #[test]
    fn test_assemble_fee_meets_feerate_serialized_size_in_block() {
        use ckb_types::core::FeeRate;

        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let cells = make_assemble_cells(&binary, 1);
        let process_cap_in: u64 = cells[0].output.capacity().unpack();
        let assembled = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .expect("assemble for fee check");
        let process_cap_out: u64 = assembled.outputs[0].capacity().unpack();
        let fee = process_cap_in
            .checked_sub(process_cap_out)
            .expect("fee deducted from process recreate");
        let weight = assembled.as_molecule_bytes().len() as u64 + 4; // serialized_size_in_block
        let min = FeeRate::from_u64(1000).fee(weight).as_u64();
        assert!(
            fee >= min,
            "assemble fee {fee} must be >= FeeRate(1000).fee(serialized_size_in_block={weight})={min}"
        );
    }

    #[test]
    fn test_assemble_preserves_data2_beneficiary_hash_type() {
        use cid_protocol::{CidArgs, Payload, Script as CidScript, SCRIPT_HASH_TYPE_DATA2};

        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let type_id = type_id_script(b"process-type-id-v0");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let beneficiary = CidScript {
            code_hash: [0x11; 32],
            hash_type: SCRIPT_HASH_TYPE_DATA2,
            args: vec![0xAA],
        };
        let lock_args = CidArgs::new(
            pth,
            CidScript::default(),
            Payload::from_script(&beneficiary).unwrap(),
        )
        .encode()
        .unwrap();

        let cells = [
            process_draft_cell(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
                    .index(0u32.pack())
                    .build(),
                process_lock_script(&binary),
                type_id,
                200_000_000_000,
                vec![],
            ),
            intention_draft_cell(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&[0x02; 32]).unwrap())
                    .index(0u32.pack())
                    .build(),
                intention_lock(lock_args),
                100_000_000_000,
                None,
                vec![],
                1_000,
            ),
        ];
        let assembled = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .expect("assemble Data2 beneficiary");
        let ht: u8 = assembled.outputs[1].lock().hash_type().into();
        assert_eq!(ht, SCRIPT_HASH_TYPE_DATA2);
        let args: Vec<u8> = assembled.outputs[1].lock().args().unpack();
        assert_eq!(args, vec![0xAA]);
    }

    #[test]
    fn test_host_query_mock_serves_cells() {
        let host = MockHost::new();
        let op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x11; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let output = CellOutput::new_builder()
            .capacity(42u64.pack())
            .lock(
                Script::new_builder()
                    .code_hash(Byte32::from_slice(&[0x22; 32]).unwrap())
                    .build(),
            )
            .build();
        host.insert_cell(op.clone(), output.clone(), vec![1, 2, 3]);
        let got = host.get_cell(op.as_slice()).expect("cell");
        assert_eq!(got.output.as_slice(), output.as_slice());
        assert_eq!(got.data, vec![1, 2, 3]);
    }

    /// Custom HostQuery that records interactive syscall traffic and uses an
    /// opaque 12-byte indexer-style cursor (not MockHost's 8-byte LE offset).
    struct RecordingHost {
        inner: MockHost,
        finds: std::sync::atomic::AtomicUsize,
        last_get_cells_cursor: std::sync::Mutex<Option<Vec<u8>>>,
        last_get_cells_order: std::sync::Mutex<Option<u64>>,
        opaque_cursor: Vec<u8>,
        chronological: bool,
        fail_on_resume: bool,
        page_limit: u64,
        searches: std::sync::Mutex<Vec<SearchKey>>,
    }

    impl RecordingHost {
        fn wrap(inner: MockHost) -> Self {
            Self {
                inner,
                finds: std::sync::atomic::AtomicUsize::new(0),
                last_get_cells_cursor: std::sync::Mutex::new(None),
                last_get_cells_order: std::sync::Mutex::new(None),
                chronological: false,
                fail_on_resume: false,
                page_limit: 256,
                searches: Default::default(),
                opaque_cursor: vec![
                    0xC0, 0xFF, 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                ],
            }
        }
    }

    impl HostQuery for RecordingHost {
        fn find_cell_by_out_point(&self, out_point: &[u8]) -> Option<Vec<u8>> {
            self.finds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.find_cell_by_out_point(out_point)
        }
        fn find_cell_data_by_out_point(&self, out_point: &[u8]) -> Option<Vec<u8>> {
            self.inner.find_cell_data_by_out_point(out_point)
        }
        fn get_live_cell(
            &self,
            out_point: &[u8],
            with_data: bool,
        ) -> Result<Vec<u8>, host_query::HostQueryError> {
            self.inner.get_live_cell(out_point, with_data)
        }
        fn get_header(&self, block_hash: &[u8]) -> Option<Vec<u8>> {
            self.inner.get_header(block_hash)
        }
        fn get_header_by_number(&self, number: u64) -> Option<Vec<u8>> {
            self.inner.get_header_by_number(number)
        }
        fn get_block_hash(&self, number: u64) -> Option<[u8; 32]> {
            self.inner.get_block_hash(number)
        }
        fn get_cells(
            &self,
            search_key: &[u8],
            order: u64,
            limit: u64,
            last_cursor: &[u8],
        ) -> Result<Vec<u8>, host_query::HostQueryError> {
            *self.last_get_cells_order.lock().unwrap() = Some(order);
            *self.last_get_cells_cursor.lock().unwrap() = Some(last_cursor.to_vec());
            self.searches
                .lock()
                .unwrap()
                .push(serde_molecule::from_slice(search_key, false).unwrap());
            let offset = if last_cursor.is_empty() {
                last_cursor
            } else {
                if self.fail_on_resume {
                    return Err(HostQueryError::Encoding);
                }
                last_cursor
                    .strip_prefix(self.opaque_cursor.as_slice())
                    .ok_or(HostQueryError::InvalidArgs)?
            };
            let bytes =
                self.inner
                    .get_cells(search_key, order, limit.min(self.page_limit), offset)?;
            let mut page: Pagination = serde_molecule::from_slice(&bytes, false).unwrap();
            if self.chronological {
                // This fixture fits each complete query in a single page.
                assert_eq!(order, 0);
                assert!(page.last_cursor.is_empty());
                page.objects
                    .sort_by_key(|cell| (cell.block_number, cell.tx_index, cell.out_point.index));
            }
            if !page.last_cursor.is_empty() {
                page.last_cursor = [self.opaque_cursor.as_slice(), &page.last_cursor].concat();
            }
            Ok(serde_molecule::to_vec(&page, false).unwrap())
        }
    }

    fn context_after_handle(
        executor: &ProcessExecutor,
        cells: &[DraftCell],
    ) -> Result<Vec<u8>, ExecutorError> {
        let intentions = wire_intentions(cells);
        let context = executor.new_context()?;
        let req = cid_intention_filter::HandleRequest {
            context,
            intentions,
        };
        Ok(executor.handle(&req)?.context)
    }

    #[test]
    fn assemble_invokes_custom_host_query_interactively() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let cells = make_assemble_cells(&binary, 4);
        let mock = MockHost::new();
        mock.insert_block_hash(0, [0xAB; 32]);
        for cell in &cells {
            mock.insert_cell(
                cell.out_point.clone(),
                cell.output.clone(),
                cell.data.clone(),
            );
        }
        // Make every matching lock sort before the State.
        let mut state = HostCell::new(cells[0].output.clone(), vec![]);
        state.block_number = Some(1);
        mock.insert_cell_ex(cells[0].out_point.clone(), state);
        for i in 0..300u32 {
            let out_point = OutPoint::new_builder()
                .tx_hash([0xfe; 32].pack())
                .index(i.pack())
                .build();
            let output = cells[0]
                .output
                .clone()
                .as_builder()
                .type_(Some(type_id_script(&i.to_be_bytes())).pack())
                .build();
            mock.insert_cell(out_point, output, vec![]);
        }
        // Arc so we can assert recorded finds after assemble moves the host.
        let host = std::sync::Arc::new(RecordingHost::wrap(mock.clone()));
        let context = context_after_handle(&executor, &cells[1..]).expect("handle");
        let assembled = executor
            .assemble(&context, host.clone())
            .expect("assemble with Arc custom HostQuery")
            .expect("assemble should return a tx");
        assert_eq!(assembled.inputs[0].previous_output(), cells[0].out_point);
        assert!(host
            .last_get_cells_cursor
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.starts_with(&host.opaque_cursor)));
        assert!(host
            .searches
            .lock()
            .unwrap()
            .iter()
            .all(|key| key.script_type == host_query::ScriptType::Lock
                && key.with_data == Some(false)));

        // RpcHostQuery maps RPC errors to Encoding, including on a later page.
        let mut failed = RecordingHost::wrap(mock.clone());
        failed.fail_on_resume = true;
        assert!(matches!(
            executor.assemble(&context, failed),
            Err(ExecutorError::Incompatible(36))
        ));

        // Even distinct, advancing cursors cannot cause unlimited host calls.
        let mut tiny = RecordingHost::wrap(mock);
        tiny.page_limit = 1;
        let tiny = std::sync::Arc::new(tiny);
        assert!(matches!(
            executor.assemble(&context, tiny.clone()),
            Err(ExecutorError::Incompatible(36))
        ));
        assert_eq!(tiny.searches.lock().unwrap().len(), 96);
        assert!(
            host.finds.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "VM must call find_cell_by_out_point interactively on the custom host"
        );
    }

    #[test]
    fn process_artifact_has_bounded_read_only_mirror() {
        let Some(mut binary) = load_process_binary() else {
            return;
        };
        let offset = u64::from_le_bytes(binary[32..40].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(binary[56..58].try_into().unwrap()) as usize;
        let size = binary.len() as u64;
        assert!((4096..=192 * 1024).contains(&size));
        assert_eq!(&binary[54..56], &56u16.to_le_bytes());
        assert!(offset + count * 56 <= 4096);
        let mut mirror = None;
        for pos in (offset..offset + count * 56).step_by(56) {
            let entry = &binary[pos..pos + 56];
            let value = |i| u64::from_le_bytes(entry[i..i + 8].try_into().unwrap());
            if value(16) == 0x200000 {
                assert!(mirror.replace(pos).is_none());
                assert_eq!(value(0), (4 << 32) | 1); // PF_R, PT_LOAD
                assert_eq!(value(8), 0);
                assert_eq!(value(32), size);
                assert_eq!(value(40), size);
                assert_eq!(value(48), 4096);
            }
        }
        // Simulate the raw Cargo artifact by removing the mirror PT_LOAD.
        let pos = mirror.expect("missing program mirror");
        binary[pos..pos + 56].fill(0);
        let cells = make_assemble_cells(&binary, 1);
        assert!(matches!(
            ProcessExecutor::new(binary).assemble_from_cells(&cells[..1], &cells[1..]),
            Err(ExecutorError::Incompatible(36))
        ));
    }

    #[test]
    fn alternate_type_requires_authenticated_offline_code() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let mut cells = make_assemble_cells(&binary, 1);
        let code_type = type_id_script(b"another deployment");
        let lock = cells[0]
            .output
            .lock()
            .as_builder()
            .code_hash(code_type.calc_script_hash())
            .hash_type(1u8.into())
            .build();
        cells[0].output = cells[0].output.clone().as_builder().lock(lock).build();
        let mut host = vec![cells[0].clone()];
        assert!(matches!(
            executor.assemble_from_cells(&host, &cells[1..]),
            Err(ExecutorError::Incompatible(42))
        ));
        host.push(process_draft_cell(
            OutPoint::default(),
            Script::default(),
            code_type,
            200_000_000_000,
            vec![0; binary.len()],
        ));
        assert!(matches!(
            executor.assemble_from_cells(&host, &cells[1..]),
            Err(ExecutorError::Incompatible(42))
        ));
        host[1].data = binary;
        let tx = executor.assemble_from_cells(&host, &cells[1..]).unwrap();
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.inputs[0].previous_output(), host[0].out_point);
    }

    #[test]
    fn live_state_data_is_bounded_and_preserved() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let mut cells = make_assemble_cells(&binary, 4);
        let executor = ProcessExecutor::new(binary);
        cells[0].output = cells[0]
            .output
            .clone()
            .as_builder()
            .capacity(10_000_000_000_000u64.pack())
            .build();
        cells[0].data = vec![0xab; 32 * 1024];
        let tx = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .unwrap();
        assert_eq!(tx.outputs_data[0], cells[0].data);
        cells[0].data.push(0);
        assert!(matches!(
            executor.assemble_from_cells(&cells[..1], &cells[1..]),
            Err(ExecutorError::Incompatible(36))
        ));
    }

    #[test]
    fn alternate_type_code_after_state_in_chronological_order() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let cells = make_assemble_cells(&binary, 1);
        let context = context_after_handle(&executor, &cells[1..]).unwrap();
        let mock = MockHost::new();
        let code_type = type_id_script(&[0x20]);
        let state = &cells[0];
        assert!(
            code_type.args().raw_data() < state.output.type_().to_opt().unwrap().args().raw_data()
        );
        let lock = state
            .output
            .lock()
            .as_builder()
            .code_hash(code_type.calc_script_hash())
            .hash_type(1u8.into())
            .build();
        let mut live = HostCell::new(state.output.clone().as_builder().lock(lock).build(), vec![]);
        live.block_number = Some(100);
        mock.insert_cell_ex(state.out_point.clone(), live);
        let mut code = HostCell::new(
            CellOutput::new_builder()
                .type_(Some(code_type).pack())
                .build(),
            binary,
        );
        code.block_number = Some(200);
        // Share the State's bucket and output index, but not its full tx hash.
        let mut tx_hash = [1u8; 32];
        tx_hash[31] = 2;
        mock.insert_cell_ex(
            OutPoint::new_builder().tx_hash(tx_hash.pack()).build(),
            code,
        );
        mock.insert_cell(
            cells[1].out_point.clone(),
            cells[1].output.clone(),
            cells[1].data.clone(),
        );
        let mut host = RecordingHost::wrap(mock);
        host.chronological = true;
        let tx = executor.assemble(&context, host).unwrap().unwrap();
        assert_eq!(tx.inputs[0].previous_output(), state.out_point);
    }

    #[test]
    fn four_intentions_after_oversized_pages_and_overlapping_code_candidates() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let mut cells = make_assemble_cells(&binary, 4);
        let mock = MockHost::new();
        let data1 = cells[0].output.lock();
        let large = data1
            .clone()
            .as_builder()
            .args(vec![0u8; 1600].pack())
            .build();
        // Both the Data1 and global indexes start with oversized responses.
        // The length-filtered code search revisits 300 of these same cells.
        for i in 0..4606u32 {
            let op = OutPoint::new_builder().index(i.pack()).build();
            let output = cells[0]
                .output
                .clone()
                .as_builder()
                .lock(if i < 64 { large.clone() } else { data1.clone() })
                .type_(Some(type_id_script(&i.to_be_bytes())).pack())
                .build();
            mock.insert_cell(
                op,
                output,
                if i < 300 {
                    vec![0; binary.len()]
                } else {
                    vec![]
                },
            );
        }
        let context = context_after_handle(&executor, &cells[1..]).unwrap();
        for cell in &cells[1..] {
            mock.insert_cell(
                cell.out_point.clone(),
                cell.output.clone(),
                cell.data.clone(),
            );
        }
        let state = &mut cells[0];
        let mut live = HostCell::new(state.output.clone(), vec![]);
        live.block_number = Some(1);
        mock.insert_cell_ex(state.out_point.clone(), live);
        let tx = executor.assemble(&context, mock.clone()).unwrap().unwrap();
        assert_eq!(tx.inputs.len(), 5);

        // Move 100 equal-size candidates outside the lock prefix so both
        // the exhausted lock and previously visited outpoints must be skipped.
        for i in 200..300u32 {
            let op = OutPoint::new_builder().index(i.pack()).build();
            let output = state
                .output
                .clone()
                .as_builder()
                .lock(Script::default())
                .type_(Some(type_id_script(&i.to_be_bytes())).pack())
                .build();
            mock.insert_cell(op, output, vec![0; binary.len()]);
        }
        // Code sorts after State. Success requires 4608 distinct candidate
        // hashes and 9414 entries across the three nonempty searches.
        let code_type = type_id_script(b"z-code");
        let lock = data1
            .as_builder()
            .code_hash(code_type.calc_script_hash())
            .hash_type(1u8.into())
            .build();
        let code = CellOutput::new_builder()
            .type_(Some(code_type).pack())
            .build();
        mock.insert_cell(
            OutPoint::new_builder().tx_hash([0xff; 32].pack()).build(),
            code,
            binary,
        );
        mock.insert_cell(
            state.out_point.clone(),
            state.output.clone().as_builder().lock(lock).build(),
            vec![],
        );
        let tx = executor.assemble(&context, mock.clone()).unwrap().unwrap();
        assert_eq!(tx.inputs.len(), 5);
        assert_eq!(tx.inputs[0].previous_output(), state.out_point);

        // Exercise a large fallback index too. 4406 decoys now
        // precede State outside the exhausted lock prefixes.
        for i in 300..4606u32 {
            let op = OutPoint::new_builder().index(i.pack()).build();
            let output = state
                .output
                .clone()
                .as_builder()
                .lock(Script::default())
                .type_(Some(type_id_script(&i.to_be_bytes())).pack())
                .build();
            mock.insert_cell(op, output, vec![]);
        }
        let tx = executor.assemble(&context, mock).unwrap().unwrap();
        assert_eq!(tx.inputs[0].previous_output(), state.out_point);
    }

    #[test]
    fn assemble_stops_before_cycle_exhaustion_on_oversized_lock_search() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let cells = make_assemble_cells(&binary, 4);
        let executor = ProcessExecutor::new(binary);
        let context = context_after_handle(&executor, &cells[1..]).unwrap();
        let mock = MockHost::new();
        for i in 0..4609u32 {
            let op = OutPoint::new_builder().index(i.pack()).build();
            let output = cells[0]
                .output
                .clone()
                .as_builder()
                .type_(Some(type_id_script(&i.to_be_bytes())).pack())
                .build();
            mock.insert_cell(op, output, vec![]);
        }
        // Budget exhaustion is a host lookup failure, distinct from a
        // completed search without a State or a VM CyclesExceeded error.
        assert!(matches!(
            executor.assemble(&context, mock),
            Err(ExecutorError::Incompatible(36))
        ));
    }

    #[test]
    fn sys_get_cells_passes_opaque_cursor_and_desc_order_via_syscall() {
        // Drive SYS_GET_CELLS through SsriSyscalls (same path as a live guest),
        // not only HostQuery::get_cells directly.
        let host = std::sync::Arc::new(RecordingHost::wrap(MockHost::new()));
        let opaque = host.opaque_cursor.clone();
        let key = host_query::SearchKey {
            script: host_query::Script {
                code_hash: [0x11; 32],
                hash_type: 0,
                args: vec![],
            },
            script_type: host_query::ScriptType::Lock,
            script_search_mode: None,
            filter: None,
            with_data: Some(false),
            group_by_transaction: None,
        };
        let key_bytes = serde_molecule::to_vec(&key, false).unwrap();

        let page = vm::invoke_sys_get_cells_for_test(
            host.clone(),
            &key_bytes,
            /* order Desc */ 1,
            /* limit */ 1,
            &opaque,
        )
        .expect("SYS_GET_CELLS syscall");
        let pag: host_query::Pagination =
            serde_molecule::from_slice(&page, false).expect("pagination");
        assert!(
            pag.last_cursor.is_empty(),
            "second page with opaque cursor should end"
        );
        assert_eq!(
            *host.last_get_cells_order.lock().unwrap(),
            Some(1),
            "syscall must pass Desc order through to HostQuery"
        );
        assert_eq!(
            host.last_get_cells_cursor.lock().unwrap().as_deref(),
            Some(opaque.as_slice()),
            "syscall must pass opaque variable-length cursor bytes through"
        );
    }

    #[test]
    fn test_host_query_get_block_hash_missing_is_none() {
        let host = MockHost::new();
        assert!(host.get_block_hash(0).is_none());
        host.insert_block_hash(0, [0xAB; 32]);
        assert_eq!(host.get_block_hash(0), Some([0xAB; 32]));
        assert!(host.get_block_hash(1).is_none());
    }

    #[test]
    fn assemble_ignores_unrelated_typed_cells_in_host() {
        // Extra TYPE_ID cells in the host that do not match process_type_hash
        // are ignored; assemble still spends Process + Intentions only.
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let mut cells = make_assemble_cells(&binary, 4);
        let funding = process_draft_cell(
            OutPoint::new_builder().tx_hash([0xFE; 32].pack()).build(),
            // CID-shaped args on an unrelated lock must not count against max.
            Script::new_builder()
                .args(cells[1].output.lock().args())
                .build(),
            type_id_script(b"unrelated-funding"),
            50_000_000_000,
            vec![],
        );
        cells.insert(0, funding);
        let assembled = executor
            .assemble_from_cells(&cells[..2], &cells[2..])
            .expect("unrelated TYPE_ID cell must not block assemble");
        assert_eq!(assembled.inputs.len(), 5, "process + four intentions");
    }

    #[test]
    fn test_assemble_inputs_use_zero_since() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let cells = make_assemble_cells(&binary, 1);
        let assembled = executor
            .assemble_from_cells(&cells[..1], &cells[1..])
            .expect("assemble");
        for input in &assembled.inputs {
            let since: u64 = input.since().unpack();
            assert_eq!(since, 0, "new assemble builds inputs with since=0");
        }
    }

    #[test]
    fn test_assemble_rejects_fee_below_occupied_capacity() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary.clone());
        let type_id = type_id_script(b"process-type-id-v0");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let payload = cid_protocol::Payload::from_script(&cid_protocol::Script {
            code_hash: [0xBE; 32],
            hash_type: 1,
            args: vec![0x01],
        })
        .unwrap();
        let lock_args = cid_protocol::CidArgs::new(pth, cid_protocol::Script::default(), payload)
            .encode()
            .unwrap();
        // Mirror Process guest occupied formula: pin capacity exactly at floor
        // so any nonzero fee leaves recreate below occupied.
        let process_lock = process_lock_script(&binary);
        let occupied_bytes = 8
            + 32
            + 1
            + process_lock.args().raw_data().len()
            + 32
            + 1
            + type_id.args().raw_data().len();
        let occupiedish = occupied_bytes as u64 * 100_000_000;
        let cells = [
            process_draft_cell(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
                    .index(0u32.pack())
                    .build(),
                process_lock,
                type_id,
                occupiedish,
                vec![],
            ),
            intention_draft_cell(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&[0x02; 32]).unwrap())
                    .index(0u32.pack())
                    .build(),
                intention_lock(lock_args),
                100_000_000_000,
                None,
                vec![],
                1_000,
            ),
        ];
        let result = executor.assemble_from_cells(&cells[..1], &cells[1..]);
        assert!(
            matches!(result, Err(ExecutorError::Incompatible(37))),
            "fee below occupied should be CapacityInsufficient(37): {:?}",
            result
        );
    }
}
