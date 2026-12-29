use crate::host_query::{matches_type_id, HostQuery, HostQueryError, MockHost};
use crate::{ExecutorError, CUSTOM_ERROR_START};
use ckb_hash::blake2b_256;
use ckb_types::{packed::CellOutput, prelude::*};
use ckb_vm::cost_model::estimate_cycles;
use ckb_vm::registers::{A0, A1, A2, A3, A4, A5, A6, A7};
use ckb_vm::{
    Bytes, CoreMachine, DefaultCoreMachine, DefaultMachineBuilder, Error as VmError, Memory,
    Register, SparseMemory, SupportMachine, Syscalls, ISA_A, ISA_B, ISA_IMC, ISA_MOP,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const SSRI_VM_VERSION: u64 = u64::MAX;
const MAX_CYCLES: u64 = 70_000_000;
/// Cap captured stdout / pipe buffers so a looping guest cannot grow host RAM.
const MAX_HOST_BUFFER: usize = 1024 * 1024;

/// Syscall numbers (Linux-style, for fixture tests)
const SYS_READ: u64 = 63;
const SYS_WRITE: u64 = 64;
const SYS_EXIT: u64 = 93;
const SYS_CKB_VM_VERSION: u64 = 2041;

/// Syscall numbers (ckb-std 1.1.0 from ckb_constants.rs)
const SYS_SPAWN: u64 = 2049;
const SYS_LOAD_CELL_DATA: u64 = 2081;
const SYS_LOAD_BLOCK_EXTENSION: u64 = 2137;
const SYS_DEBUG: u64 = 2177;
const SYS_PIPE: u64 = 2604;
const SYS_CKB_WRITE: u64 = 2605;
const SYS_CKB_READ: u64 = 2606;
const SYS_INHERITED_FDS: u64 = 2607;
const SYS_CLOSE: u64 = 2608;

/// ckb-ssri-std host-query catalog (native injection) + CID get_transaction.
const SYS_FIND_CELL_BY_OUT_POINT: u64 = 2287;
const SYS_FIND_CELL_DATA_BY_OUT_POINT: u64 = 2297;
const SYS_GET_LIVE_CELL: u64 = 2317;
const SYS_GET_HEADER: u64 = 2327;
const SYS_GET_HEADER_BY_NUMBER: u64 = 2337;
const SYS_GET_BLOCK_HASH: u64 = 2347;
const SYS_GET_CELLS: u64 = 2367;
/// CID extension (not in ckb-ssri-std): packed molecule Transaction by tx hash.
const SYS_GET_TRANSACTION: u64 = 2377;
const SYS_FIND_TYPE_ID: u64 = 2387;
const SYS_MATCH_PROGRAM: u64 = 2397;

/// CKB syscall errno for syscall_load results.
const ERRNO_OK: u64 = 0;
const ERRNO_INDEX_OUT_OF_BOUND: u64 = 1;
const ERRNO_ITEM_MISSING: u64 = 2;
/// Transient host/RPC failure for `get_transaction` (`HostQueryError::Unavailable`).
const ERRNO_FAILURE: u64 = 5;

/// Pipe pair (read_fd, write_fd)
#[derive(Clone, Debug)]
struct Pipe {
    buffer: Vec<u8>,
}

/// SSRI stdio syscalls + interactive [`HostQuery`] (MockHost or live RPC host).
struct SsriSyscalls<H: HostQuery> {
    input: Arc<Mutex<Vec<u8>>>,
    output: Arc<Mutex<Vec<u8>>>,
    exit_code: Arc<Mutex<Option<i8>>>,
    pipes: Arc<Mutex<HashMap<u64, Pipe>>>,
    next_fd: Arc<Mutex<u64>>,
    host: H,
    program_hash: [u8; 32],
}

impl<H: HostQuery> SsriSyscalls<H> {
    fn new(input: Vec<u8>, host: H, binary: &[u8]) -> Self {
        Self {
            input: Arc::new(Mutex::new(input)),
            output: Arc::new(Mutex::new(Vec::new())),
            exit_code: Arc::new(Mutex::new(None)),
            pipes: Arc::new(Mutex::new(HashMap::new())),
            next_fd: Arc::new(Mutex::new(3)), // Start at fd 3 (0=stdin, 1=stdout, 2=stderr)
            host,
            program_hash: blake2b_256(binary),
        }
    }

    fn matches_program(&self, hash: &[u8; 32], hash_type: u64) -> Result<bool, HostQueryError> {
        match hash_type {
            0 | 2 | 4 => Ok(hash == &self.program_hash),
            1 => {
                let Some(op) = self.host.find_type_id(hash)? else {
                    return Ok(false);
                };
                let output = self
                    .host
                    .find_cell_by_out_point(op.as_slice())
                    .ok_or(HostQueryError::Unavailable)?;
                let output =
                    CellOutput::from_slice(&output).map_err(|_| HostQueryError::Encoding)?;
                if !output
                    .type_()
                    .to_opt()
                    .is_some_and(|typ| matches_type_id(&typ, hash))
                {
                    return Err(HostQueryError::Unavailable);
                }
                let data = self
                    .host
                    .find_cell_data_by_out_point(op.as_slice())
                    .ok_or(HostQueryError::Unavailable)?;
                Ok(blake2b_256(data) == self.program_hash)
            }
            _ => Ok(false),
        }
    }
}

fn append_capped(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), VmError> {
    let new_len = buf.len().saturating_add(data.len());
    if new_len > MAX_HOST_BUFFER {
        return Err(VmError::External("host buffer cap exceeded".into()));
    }
    buf.try_reserve(data.len())
        .map_err(|_| VmError::External("host buffer reserve failed".into()))?;
    buf.extend_from_slice(data);
    Ok(())
}

fn load_guest_bytes<Mac: SupportMachine>(
    machine: &mut Mac,
    addr: u64,
    len: u64,
) -> Result<Bytes, VmError> {
    if len as usize > MAX_HOST_BUFFER {
        return Err(VmError::External(
            "guest write exceeds host buffer cap".into(),
        ));
    }
    machine.memory_mut().load_bytes(addr, len)
}

/// syscall_load convention: a0=buf, a1=*len (capacity in / actual out), return errno in a0.
fn serve_load<Mac: SupportMachine>(machine: &mut Mac, data: Option<&[u8]>) -> Result<(), VmError> {
    let buf_addr = machine.registers()[A0].to_u64();
    let len_ptr = machine.registers()[A1].to_u64();
    let len_bytes = machine.memory_mut().load_bytes(len_ptr, 8)?;
    let capacity = usize::from_le_bytes(len_bytes.as_ref().try_into().unwrap());

    let Some(data) = data else {
        machine.set_register(A0, Mac::REG::from_u64(ERRNO_ITEM_MISSING));
        return Ok(());
    };

    machine
        .memory_mut()
        .store_bytes(len_ptr, &(data.len() as u64).to_le_bytes())?;

    if data.len() > capacity {
        // LengthNotEnough path: errno 0 with actual > capacity, or we mirror
        // ckb-ssri-std which checks actual_data_len > load_len after errno 0.
        machine.set_register(A0, Mac::REG::from_u64(ERRNO_OK));
        return Ok(());
    }

    machine.memory_mut().store_bytes(buf_addr, data)?;
    machine.set_register(A0, Mac::REG::from_u64(ERRNO_OK));
    Ok(())
}

fn read_out_point_arg<Mac: SupportMachine>(machine: &mut Mac) -> Result<Vec<u8>, VmError> {
    let ptr = machine.registers()[A2].to_u64();
    // OutPoint molecule TOTAL_SIZE is 36.
    const OUT_POINT_SIZE: u64 = 36;
    Ok(machine
        .memory_mut()
        .load_bytes(ptr, OUT_POINT_SIZE)?
        .to_vec())
}

impl<Mac: SupportMachine, H: HostQuery + Send> Syscalls<Mac> for SsriSyscalls<H> {
    fn initialize(&mut self, _machine: &mut Mac) -> Result<(), VmError> {
        Ok(())
    }

    fn ecall(&mut self, machine: &mut Mac) -> Result<bool, VmError> {
        let syscall_num = machine.registers()[A7].to_u64();

        match syscall_num {
            // Linux-style read (for fixture tests)
            SYS_READ => {
                let fd = machine.registers()[A0].to_u64();
                let buf_addr = machine.registers()[A1].to_u64();
                let len = machine.registers()[A2].to_u64() as usize;

                if fd == 0 {
                    // stdin
                    let mut input = self.input.lock().unwrap();
                    let to_read = std::cmp::min(len, input.len());
                    if to_read > 0 {
                        let data = input.drain(..to_read).collect::<Vec<_>>();
                        machine.memory_mut().store_bytes(buf_addr, &data)?;
                    }
                    machine.set_register(A0, Mac::REG::from_u64(to_read as u64));
                } else {
                    machine.set_register(A0, Mac::REG::from_u64(0));
                }
                Ok(true)
            }
            // Linux-style write (for fixture tests)
            SYS_WRITE => {
                let fd = machine.registers()[A0].to_u64();
                let buf_addr = machine.registers()[A1].to_u64();
                let len = machine.registers()[A2].to_u64();

                if fd == 1 {
                    let buf = load_guest_bytes(machine, buf_addr, len)?;
                    append_capped(&mut self.output.lock().unwrap(), &buf)?;
                    machine.set_register(A0, Mac::REG::from_u64(len));
                } else {
                    machine.set_register(A0, Mac::REG::from_u64(len));
                }
                Ok(true)
            }
            // ckb-std pipe(): create pipe pair, write [read_fd, write_fd] to pointer
            SYS_PIPE => {
                let fds_ptr = machine.registers()[A0].to_u64();

                let read_fd = *self.next_fd.lock().unwrap();
                let write_fd = read_fd + 1;
                *self.next_fd.lock().unwrap() = write_fd + 1;

                // Store pipe for write_fd (writes to this fd append to pipe buffer)
                self.pipes
                    .lock()
                    .unwrap()
                    .insert(write_fd, Pipe { buffer: Vec::new() });

                // Write [read_fd, write_fd] as two u64s at fds_ptr
                let mut fds_bytes = Vec::with_capacity(16);
                fds_bytes.extend_from_slice(&read_fd.to_le_bytes());
                fds_bytes.extend_from_slice(&write_fd.to_le_bytes());
                machine.memory_mut().store_bytes(fds_ptr, &fds_bytes)?;

                // Success: a0 = 0
                machine.set_register(A0, Mac::REG::from_u64(0));
                Ok(true)
            }
            // ckb-std write(fd, buf_ptr, len_ptr)
            // Success: a0=0, *len_ptr=bytes_written; Fail: a0!=0
            SYS_CKB_WRITE => {
                let fd = machine.registers()[A0].to_u64();
                let buf_ptr = machine.registers()[A1].to_u64();
                let len_ptr = machine.registers()[A2].to_u64();

                // Read length from pointer
                let len_bytes = machine.memory_mut().load_bytes(len_ptr, 8)?;
                let len = u64::from_le_bytes(len_bytes.as_ref().try_into().unwrap()) as usize;

                let data = load_guest_bytes(machine, buf_ptr, len as u64)?;

                if let Some(pipe) = self.pipes.lock().unwrap().get_mut(&fd) {
                    append_capped(&mut pipe.buffer, &data)?;
                    append_capped(&mut self.output.lock().unwrap(), &data)?;
                } else if fd == 1 {
                    append_capped(&mut self.output.lock().unwrap(), &data)?;
                }

                // Write back length
                machine
                    .memory_mut()
                    .store_bytes(len_ptr, &(len as u64).to_le_bytes())?;

                // Success: a0 = 0
                machine.set_register(A0, Mac::REG::from_u64(0));
                Ok(true)
            }
            // ckb-std read(fd, buf_ptr, len_ptr)
            // Success: a0=0, *len_ptr=bytes_read; Fail: a0!=0
            SYS_CKB_READ => {
                let fd = machine.registers()[A0].to_u64();
                let buf_ptr = machine.registers()[A1].to_u64();
                let len_ptr = machine.registers()[A2].to_u64();

                // Read length from pointer
                let len_bytes = machine.memory_mut().load_bytes(len_ptr, 8)?;
                let len = u64::from_le_bytes(len_bytes.as_ref().try_into().unwrap()) as usize;

                let bytes_read = if fd == 0 {
                    // stdin
                    let mut input = self.input.lock().unwrap();
                    let to_read = std::cmp::min(len, input.len());
                    if to_read > 0 {
                        let data = input.drain(..to_read).collect::<Vec<_>>();
                        machine.memory_mut().store_bytes(buf_ptr, &data)?;
                    }
                    to_read
                } else {
                    0 // Other fds not supported
                };

                // Write back length
                machine
                    .memory_mut()
                    .store_bytes(len_ptr, &(bytes_read as u64).to_le_bytes())?;

                // Success: a0 = 0
                machine.set_register(A0, Mac::REG::from_u64(0));
                Ok(true)
            }
            // ckb-std close(fd)
            SYS_CLOSE => {
                let fd = machine.registers()[A0].to_u64();
                self.pipes.lock().unwrap().remove(&fd);

                // Success: a0 = 0
                machine.set_register(A0, Mac::REG::from_u64(0));
                Ok(true)
            }
            SYS_EXIT => {
                let code = machine.registers()[A0].to_i8();
                *self.exit_code.lock().unwrap() = Some(code);
                Err(VmError::InvalidEcall(SYS_EXIT))
            }
            SYS_CKB_VM_VERSION => {
                // Return u64::MAX to signal SSRI mode
                machine.set_register(A0, Mac::REG::from_u64(SSRI_VM_VERSION));
                Ok(true)
            }
            SYS_FIND_CELL_BY_OUT_POINT => {
                let out_point = read_out_point_arg(machine)?;
                let data = self.host.find_cell_by_out_point(&out_point);
                serve_load(machine, data.as_deref())?;
                Ok(true)
            }
            SYS_FIND_CELL_DATA_BY_OUT_POINT => {
                let out_point = read_out_point_arg(machine)?;
                let data = self.host.find_cell_data_by_out_point(&out_point);
                serve_load(machine, data.as_deref())?;
                Ok(true)
            }
            SYS_GET_LIVE_CELL => {
                let out_point = read_out_point_arg(machine)?;
                let with_data = machine.registers()[A3].to_u64() != 0;
                match self.host.get_live_cell(&out_point, with_data) {
                    Ok(bytes) => {
                        serve_load(machine, Some(&bytes))?;
                    }
                    Err(HostQueryError::Unavailable) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_FAILURE));
                    }
                    Err(HostQueryError::InvalidArgs | HostQueryError::Encoding) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_INDEX_OUT_OF_BOUND));
                    }
                }
                Ok(true)
            }
            SYS_GET_HEADER => {
                let ptr = machine.registers()[A2].to_u64();
                let len = machine.registers()[A3].to_u64();
                if len != 32 {
                    machine.set_register(A0, Mac::REG::from_u64(ERRNO_INDEX_OUT_OF_BOUND));
                    return Ok(true);
                }
                let hash = machine.memory_mut().load_bytes(ptr, len)?.to_vec();
                let data = self.host.get_header(&hash);
                serve_load(machine, data.as_deref())?;
                Ok(true)
            }
            // Same register layout as SYS_GET_HEADER: a2 = 32-byte hash ptr,
            // a3 = hash length (must be 32); result uses the syscall_load
            // convention (a0 = buf, a1 = *len). Payload is a serde_molecule
            // TransactionQueryResult (block_number + packed Transaction).
            // Errno 5 = HostQueryError::Unavailable (transient RPC failure).
            SYS_GET_TRANSACTION => {
                let ptr = machine.registers()[A2].to_u64();
                let len = machine.registers()[A3].to_u64();
                if len != 32 {
                    machine.set_register(A0, Mac::REG::from_u64(ERRNO_INDEX_OUT_OF_BOUND));
                    return Ok(true);
                }
                let hash = machine.memory_mut().load_bytes(ptr, len)?.to_vec();
                match self.host.get_transaction(&hash) {
                    Ok(data) => {
                        serve_load(machine, data.as_deref())?;
                    }
                    Err(HostQueryError::Unavailable) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_FAILURE));
                    }
                    Err(HostQueryError::InvalidArgs | HostQueryError::Encoding) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_INDEX_OUT_OF_BOUND));
                    }
                }
                Ok(true)
            }
            SYS_FIND_TYPE_ID => {
                let ptr = machine.registers()[A2].to_u64();
                let bytes = machine.memory_mut().load_bytes(ptr, 32)?;
                let hash = bytes.as_ref().try_into().unwrap();
                match self.host.find_type_id(hash) {
                    Ok(op) => serve_load(machine, op.as_ref().map(Entity::as_slice))?,
                    Err(_) => machine.set_register(A0, Mac::REG::from_u64(ERRNO_FAILURE)),
                }
                Ok(true)
            }
            SYS_MATCH_PROGRAM => {
                let ptr = machine.registers()[A0].to_u64();
                let hash_type = machine.registers()[A1].to_u64();
                let bytes = machine.memory_mut().load_bytes(ptr, 32)?;
                let hash = bytes.as_ref().try_into().unwrap();
                let errno = match self.matches_program(hash, hash_type) {
                    Ok(true) => ERRNO_OK,
                    Ok(false) => ERRNO_ITEM_MISSING,
                    Err(_) => ERRNO_FAILURE,
                };
                machine.set_register(A0, Mac::REG::from_u64(errno));
                Ok(true)
            }
            SYS_GET_HEADER_BY_NUMBER => {
                let number = machine.registers()[A3].to_u64();
                let data = self.host.get_header_by_number(number);
                serve_load(machine, data.as_deref())?;
                Ok(true)
            }
            SYS_GET_BLOCK_HASH => {
                let number = machine.registers()[A3].to_u64();
                let hash = HostQuery::get_block_hash(&self.host, number);
                let data = hash.as_ref().map(|h| h.as_slice());
                serve_load(machine, data)?;
                Ok(true)
            }
            SYS_GET_CELLS => {
                let sk_ptr = machine.registers()[A2].to_u64();
                let sk_len = machine.registers()[A3].to_u64();
                let order = machine.registers()[A4].to_u64();
                let limit = machine.registers()[A5].to_u64();
                let cursor_ptr = machine.registers()[A6].to_u64();
                let search_key = load_guest_bytes(machine, sk_ptr, sk_len)?.to_vec();
                let cursor_len_bytes = machine.memory_mut().load_bytes(cursor_ptr, 4)?;
                let cursor_len =
                    u32::from_le_bytes(cursor_len_bytes.as_ref().try_into().unwrap()) as u64;
                let last_cursor = if cursor_len == 0 {
                    Vec::new()
                } else {
                    load_guest_bytes(machine, cursor_ptr + 4, cursor_len)?.to_vec()
                };
                match self.host.get_cells(&search_key, order, limit, &last_cursor) {
                    Ok(bytes) => serve_load(machine, Some(&bytes))?,
                    Err(HostQueryError::Unavailable) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_FAILURE));
                    }
                    Err(HostQueryError::InvalidArgs | HostQueryError::Encoding) => {
                        machine.set_register(A0, Mac::REG::from_u64(ERRNO_INDEX_OUT_OF_BOUND));
                    }
                }
                Ok(true)
            }
            // Stub implementations for syscalls we don't need for SSRI but might be called
            SYS_SPAWN => {
                // Spawn not supported in offline mode
                machine.set_register(A0, Mac::REG::from_u64(1)); // error
                Ok(true)
            }
            SYS_LOAD_CELL_DATA => {
                // Cell data loading not supported in offline mode
                machine.set_register(A0, Mac::REG::from_u64(1)); // error
                Ok(true)
            }
            SYS_LOAD_BLOCK_EXTENSION => {
                // Block extension not available in offline mode
                machine.set_register(A0, Mac::REG::from_u64(1)); // error
                Ok(true)
            }
            SYS_DEBUG => {
                // debug! macro - no-op success
                machine.set_register(A0, Mac::REG::from_u64(0));
                Ok(true)
            }
            SYS_INHERITED_FDS => {
                // Return no inherited fds
                machine.set_register(A0, Mac::REG::from_u64(0)); // success, 0 fds
                Ok(true)
            }
            _ if (2041..=3000).contains(&syscall_num) => {
                // CKB / SSRI syscall range - return error for unsupported ones
                // Prefer ItemMissing-style for load-shaped calls.
                let _ = ERRNO_INDEX_OUT_OF_BOUND;
                machine.set_register(A0, Mac::REG::from_u64(1)); // error
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Convert method path to hex-encoded method ID for argv[0]
/// ssri_methods! expects argv[0] to be hex of u64::from_le_bytes(blake2b_256(path)[0..8])
fn ssri_method_argv0(method_path: &str) -> String {
    let hash = blake2b_256(method_path.as_bytes());
    let id_bytes = &hash[0..8];
    hex::encode(id_bytes)
}

/// Invoke SSRI method with additional argv slots (hex-encoded payloads).
///
/// `argv[0]` = method id hex; `extra_argv[i]` is hex-encoded into `argv[1+i]`.
/// Stdin is empty. Preserves Molecule bytes that contain `0x00` via hex.
pub fn call_ssri_method_with_argv(
    binary: &[u8],
    method_path: &str,
    extra_argv: &[&[u8]],
) -> Result<Vec<u8>, ExecutorError> {
    call_ssri_method_with_argv_and_host(binary, method_path, extra_argv, MockHost::new())
}

/// Like [`call_ssri_method_with_argv`] but feeds `legacy_stdin` to fd 0 for
/// Process guests that still decode `HandleRequest` / context from stdin.
pub fn call_ssri_method_with_argv_legacy_stdin(
    binary: &[u8],
    method_path: &str,
    extra_argv: &[&[u8]],
    legacy_stdin: &[u8],
) -> Result<Vec<u8>, ExecutorError> {
    call_ssri_method_with_argv_cycles_stdin(
        binary,
        method_path,
        extra_argv,
        legacy_stdin,
        MockHost::new(),
        MAX_CYCLES,
    )
}

pub fn call_ssri_method_with_argv_and_host<H: HostQuery + Send + 'static>(
    binary: &[u8],
    method_path: &str,
    extra_argv: &[&[u8]],
    host: H,
) -> Result<Vec<u8>, ExecutorError> {
    call_ssri_method_with_argv_cycles(binary, method_path, extra_argv, host, MAX_CYCLES)
}

pub fn call_ssri_method_with_argv_cycles<H: HostQuery + Send + 'static>(
    binary: &[u8],
    method_path: &str,
    extra_argv: &[&[u8]],
    host: H,
    max_cycles: u64,
) -> Result<Vec<u8>, ExecutorError> {
    // Default stdin = first argv payload (assemble context) for transitional guests.
    let stdin = extra_argv.first().copied().unwrap_or(&[]).to_vec();
    call_ssri_method_with_argv_cycles_stdin(
        binary,
        method_path,
        extra_argv,
        &stdin,
        host,
        max_cycles,
    )
}

pub fn call_ssri_method_with_argv_cycles_stdin<H: HostQuery + Send + 'static>(
    binary: &[u8],
    method_path: &str,
    extra_argv: &[&[u8]],
    stdin: &[u8],
    host: H,
    max_cycles: u64,
) -> Result<Vec<u8>, ExecutorError> {
    let syscalls = SsriSyscalls::new(stdin.to_vec(), host, binary);
    let output_handle = syscalls.output.clone();
    let exit_handle = syscalls.exit_code.clone();

    let isa = ISA_IMC | ISA_A | ISA_B | ISA_MOP;
    let core_machine =
        DefaultCoreMachine::<u64, SparseMemory<u64>>::new(isa, SSRI_VM_VERSION as u32, max_cycles);

    let mut machine = DefaultMachineBuilder::new(core_machine)
        .instruction_cycle_func(Box::new(estimate_cycles))
        .syscall(Box::new(syscalls))
        .build();

    let code = Bytes::from(binary.to_vec());
    let method_id_hex = ssri_method_argv0(method_path);
    let mut args = vec![Bytes::from(method_id_hex.as_bytes().to_vec())];
    for payload in extra_argv {
        let hex_str = hex::encode(payload);
        args.push(Bytes::from(hex_str.into_bytes()));
    }
    machine
        .load_program(&code, args.into_iter().map(Ok))
        .map_err(|e| ExecutorError::VmError(format!("failed to load program: {:?}", e)))?;

    let result = machine.run();
    let final_code = if let Some(code) = exit_handle.lock().unwrap().as_ref() {
        *code
    } else {
        machine.registers()[A0].to_i8()
    };

    match result {
        Err(VmError::CyclesExceeded) => Err(ExecutorError::CyclesExceeded),
        Ok(_) | Err(VmError::InvalidEcall(SYS_EXIT)) => {
            if final_code != 0 {
                if final_code >= CUSTOM_ERROR_START {
                    return Err(ExecutorError::Incompatible(final_code));
                }
                return Err(ExecutorError::VmError(format!("exit code {}", final_code)));
            }
            let output = output_handle.lock().unwrap().clone();
            Ok(output)
        }
        Err(e) => Err(ExecutorError::VmError(format!("VM error: {:?}", e))),
    }
}

pub fn call_ssri_method(
    binary: &[u8],
    method_path: &str,
    input: &[u8],
) -> Result<Vec<u8>, ExecutorError> {
    call_ssri_method_with_host(binary, method_path, input, MockHost::new())
}

pub fn call_ssri_method_with_host<H: HostQuery + Send + 'static>(
    binary: &[u8],
    method_path: &str,
    input: &[u8],
    host: H,
) -> Result<Vec<u8>, ExecutorError> {
    call_ssri_method_with_cycles(binary, method_path, input, host, MAX_CYCLES)
}

pub fn call_ssri_method_with_cycles<H: HostQuery + Send + 'static>(
    binary: &[u8],
    method_path: &str,
    input: &[u8],
    host: H,
    max_cycles: u64,
) -> Result<Vec<u8>, ExecutorError> {
    let syscalls = SsriSyscalls::new(input.to_vec(), host, binary);
    let output_handle = syscalls.output.clone();
    let exit_handle = syscalls.exit_code.clone();

    let isa = ISA_IMC | ISA_A | ISA_B | ISA_MOP;
    let core_machine =
        DefaultCoreMachine::<u64, SparseMemory<u64>>::new(isa, SSRI_VM_VERSION as u32, max_cycles);

    let mut machine = DefaultMachineBuilder::new(core_machine)
        .instruction_cycle_func(Box::new(estimate_cycles))
        .syscall(Box::new(syscalls))
        .build();

    // Load program with argv[0] = hex-encoded method ID
    let code = Bytes::from(binary.to_vec());
    let method_id_hex = ssri_method_argv0(method_path);
    let args = vec![Bytes::from(method_id_hex.as_bytes().to_vec())];
    machine
        .load_program(&code, args.into_iter().map(Ok))
        .map_err(|e| ExecutorError::VmError(format!("failed to load program: {:?}", e)))?;

    // Run
    let result = machine.run();

    // Check if exit was called via syscall, or get return value from a0
    let final_code = if let Some(code) = exit_handle.lock().unwrap().as_ref() {
        *code
    } else {
        // VM completed naturally - check register a0 for return value
        machine.registers()[A0].to_i8()
    };

    // Check result and exit code
    match result {
        Err(VmError::CyclesExceeded) => Err(ExecutorError::CyclesExceeded),
        Ok(_) | Err(VmError::InvalidEcall(SYS_EXIT)) => {
            // Program exited (either via sys_exit or naturally)
            // Use final_code which is either from SYS_EXIT or from register a0
            if final_code != 0 {
                if final_code >= CUSTOM_ERROR_START {
                    return Err(ExecutorError::Incompatible(final_code));
                }
                return Err(ExecutorError::VmError(format!("exit code {}", final_code)));
            }
            // Exit code 0 - success
            let output = output_handle.lock().unwrap().clone();
            Ok(output)
        }
        Err(e) => Err(ExecutorError::VmError(format!("VM error: {:?}", e))),
    }
}

/// Test-only: invoke `SYS_GET_CELLS` through [`SsriSyscalls`] (same register /
/// memory layout as a live guest), so opaque cursors and Asc/Desc order are
/// exercised on the syscall path — not only via direct `HostQuery::get_cells`.
#[cfg(test)]
pub fn invoke_sys_get_cells_for_test<H: HostQuery + Send>(
    host: H,
    search_key: &[u8],
    order: u64,
    limit: u64,
    last_cursor: &[u8],
) -> Result<Vec<u8>, ExecutorError> {
    const BUF_ADDR: u64 = 0x10_0000;
    const LEN_ADDR: u64 = 0x11_0000;
    const KEY_ADDR: u64 = 0x12_0000;
    const CURSOR_ADDR: u64 = 0x13_0000;
    const RESP_CAP: usize = 64 * 1024;

    let mut syscalls = SsriSyscalls::new(Vec::new(), host, &[]);
    let isa = ISA_IMC | ISA_A | ISA_B | ISA_MOP;
    let mut machine =
        DefaultCoreMachine::<u64, SparseMemory<u64>>::new(isa, SSRI_VM_VERSION as u32, MAX_CYCLES);

    // Response buffer + capacity (syscall_load convention).
    machine
        .memory_mut()
        .store_bytes(BUF_ADDR, &vec![0u8; RESP_CAP])
        .map_err(|e| ExecutorError::VmError(format!("store buf: {e:?}")))?;
    machine
        .memory_mut()
        .store_bytes(LEN_ADDR, &(RESP_CAP as u64).to_le_bytes())
        .map_err(|e| ExecutorError::VmError(format!("store len: {e:?}")))?;

    // Search key bytes.
    machine
        .memory_mut()
        .store_bytes(KEY_ADDR, search_key)
        .map_err(|e| ExecutorError::VmError(format!("store key: {e:?}")))?;

    // Cursor: u32 LE length ‖ opaque bytes (ckb-ssri-std native layout).
    let cursor_len = u32::try_from(last_cursor.len())
        .map_err(|_| ExecutorError::VmError("cursor too long".into()))?;
    let mut cursor_blob = Vec::with_capacity(4 + last_cursor.len());
    cursor_blob.extend_from_slice(&cursor_len.to_le_bytes());
    cursor_blob.extend_from_slice(last_cursor);
    machine
        .memory_mut()
        .store_bytes(CURSOR_ADDR, &cursor_blob)
        .map_err(|e| ExecutorError::VmError(format!("store cursor: {e:?}")))?;

    machine.set_register(A0, BUF_ADDR);
    machine.set_register(A1, LEN_ADDR);
    machine.set_register(A2, KEY_ADDR);
    machine.set_register(A3, search_key.len() as u64);
    machine.set_register(A4, order);
    machine.set_register(A5, limit);
    machine.set_register(A6, CURSOR_ADDR);
    machine.set_register(A7, SYS_GET_CELLS);

    let handled = syscalls
        .ecall(&mut machine)
        .map_err(|e| ExecutorError::VmError(format!("ecall: {e:?}")))?;
    if !handled {
        return Err(ExecutorError::VmError("SYS_GET_CELLS not handled".into()));
    }
    let errno = machine.registers()[A0];
    if errno != 0 {
        return Err(ExecutorError::VmError(format!(
            "SYS_GET_CELLS errno {errno}"
        )));
    }
    let len_bytes = machine
        .memory_mut()
        .load_bytes(LEN_ADDR, 8)
        .map_err(|e| ExecutorError::VmError(format!("load len: {e:?}")))?;
    let actual = u64::from_le_bytes(len_bytes.as_ref().try_into().unwrap()) as usize;
    if actual > RESP_CAP {
        return Err(ExecutorError::VmError(format!(
            "response len {actual} exceeds capacity"
        )));
    }
    let data = machine
        .memory_mut()
        .load_bytes(BUF_ADDR, actual as u64)
        .map_err(|e| ExecutorError::VmError(format!("load resp: {e:?}")))?;
    Ok(data.to_vec())
}
