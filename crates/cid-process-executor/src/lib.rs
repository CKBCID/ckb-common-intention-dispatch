//! Greenfield offline SSRI host for CID Process contracts
//!
//! Implements minimal CKB-VM runner with argv-based SSRI method invocation.
//! vm_version = u64::MAX convention for SSRI mode.
//!
//! Engine SSRI methods (`Process.new_context` / `batch` / `handle` / `assemble`)
//! use the serde_molecule codec in [`cid_intention_filter`].

pub mod host_query;
pub mod types;
pub mod vm;

pub use host_query::{HostCell, HostQuery, HostQueryError, MockHost, Pagination, SearchKey};
pub use types::{
    build_draft_tx, AssembledTx, DraftCell, ExecutorError, PartialTx, CUSTOM_ERROR_START,
};

use cid_intention_filter::{decode_table, BatchPlan, HandleRequest};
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

    /// `Process.new_context` — empty stdin, raw context bytes on stdout.
    pub fn new_context(&self) -> Result<Vec<u8>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        vm::call_ssri_method(&self.binary, "Process.new_context", &[])
    }

    /// `Process.batch` — empty stdin, molecule [`BatchPlan`] on stdout.
    pub fn get_batch_plan(&self) -> Result<BatchPlan, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let response = vm::call_ssri_method(&self.binary, "Process.batch", &[])?;
        decode_table(&response)
            .map_err(|e| ExecutorError::InvalidResponse(format!("batch plan: {e}")))
    }

    /// `Process.handle` — molecule [`HandleRequest`] stdin, raw context stdout.
    ///
    /// Does not use host queries — Intention payloads are embedded in the request.
    pub fn handle(&self, request: &HandleRequest) -> Result<Vec<u8>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let stdin = cid_intention_filter::encode_table(request)
            .map_err(|e| ExecutorError::InvalidResponse(format!("handle request: {e}")))?;
        vm::call_ssri_method(&self.binary, "Process.handle", &stdin)
    }

    /// `Process.handle` with pre-encoded stdin bytes.
    pub fn handle_bytes(&self, request: &[u8]) -> Result<Vec<u8>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        vm::call_ssri_method(&self.binary, "Process.handle", request)
    }

    /// `Process.assemble` — raw context stdin; empty stdout = none, else molecule tx.
    pub fn assemble<H: HostQuery + Send + 'static>(
        &self,
        context: &[u8],
        host: H,
    ) -> Result<Option<AssembledTx>, ExecutorError> {
        if self.binary.is_empty() {
            return Err(ExecutorError::VmError("empty binary".into()));
        }
        let response =
            vm::call_ssri_method_with_host(&self.binary, "Process.assemble", context, host)?;
        if response.is_empty() {
            return Ok(None);
        }
        AssembledTx::from_bytes(&response).map(Some)
    }
}

/// Build an Intention draft cell with its complete, resolved lock script.
pub fn intention_draft_cell(
    out_point: OutPoint,
    lock: Script,
    capacity: u64,
    type_script: Option<Script>,
    data: Vec<u8>,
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cid_intention_filter::{encode_table, Order};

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

    #[test]
    fn encode_handle_request_for_executor() {
        let req = HandleRequest {
            context: vec![],
            intentions: vec![],
        };
        let bytes = encode_table(&req).unwrap();
        assert!(!bytes.is_empty());
        let plan = BatchPlan {
            max_intentions: 4,
            order: Order::Asc,
            handle_size: 4,
        };
        assert_eq!(plan.order.as_u64(), 0);
    }

    fn load_process_binary() -> Option<Vec<u8>> {
        let bin_path = "../../build/release/cid_process_example";
        if !std::path::Path::new(bin_path).exists() {
            eprintln!("Skipping test: binary not built");
            return None;
        }
        Some(std::fs::read(bin_path).expect("read binary"))
    }

    #[test]
    fn test_real_binary_batch_plan_when_built() {
        let Some(binary) = load_process_binary() else {
            return;
        };
        let executor = ProcessExecutor::new(binary);
        let plan = executor.get_batch_plan().expect("batch plan");
        assert!(plan.max_intentions >= 1);
        assert!(plan.handle_size >= 1);
        assert!(plan.handle_size <= plan.max_intentions);
        let ctx = executor.new_context().expect("new_context");
        // Empty context is valid for the example guest.
        let _ = ctx;
    }
}
