//! Process example integration tests with real SSRI invocation and on-chain verify.

use std::path::Path;

use cid_process_example_calculator::{
    assembled_tx_round_trip_bytes, process_digest_ok, process_digest_ok_with_extras,
    process_digest_ok_with_process, AssembleExtras, DraftCellDep, IntentionCell, ProcessLockArgs,
    ProcessStateCell, MIN_DEPOSIT_CAPACITY, PROCESS_CONTRACT_NAME,
};
use ckb_cinnabar_calculator::{
    address::{Address, AddressPayload},
    instruction::Instruction,
    operation::basic::AddOutputCell,
    re_exports::ckb_hash::blake2b_256,
    re_exports::ckb_types::{
        core::ScriptHashType,
        packed::{CellOutput, OutPoint, Script},
        prelude::{Builder, Entity, Pack, Unpack},
    },
    rpc::Network,
    simulation::{
        always_success_script, fake_header_view, fake_outpoint, AddFakeAlwaysSuccessCelldep,
        AddFakeContractCelldepByName, AddFakeInputCell, FakeRpcClient, TransactionSimulator,
    },
    skeleton::{CellOutputEx, ScriptEx, TransactionSkeleton},
    CalculatorError, TransactionCalculator, TYPE_ID_CODE_HASH,
};
use ckb_common_intention_dispatcher_calculator::{
    cid_lock, digest_incompatible, digest_ok, encode_cid_args, timeout_burn, CidScript, Payload,
    TIMEOUT_BLOCKS,
};

use crate::faker::{
    dest_lock, dest_script, encode_process_timeout_data, outpoint_ids, script_to_cid,
    seed_fakenet_xudt_cell, seed_header, seed_intention, user_lock, user_lock_cid,
    xudt_type_script, CKB_CAPACITY, CONTRACT_BIN, CONTRACT_NAME, PACK_BLOCK, USER_CELL_CAPACITY,
    XUDT_AMOUNT, XUDT_BIN,
};

const CID_CONTRACT_NAME: &str = "ckb_common_intention_dispatcher";
const MAX_CYCLES: u64 = 50_000_000;

const ERROR_BENEFICIARY_MISSING: i8 = 32;
const ERROR_BENEFICIARY_AMOUNT_MISMATCH: i8 = 33;
const ERROR_TYPE_ID_INVALID: i8 = 35;
const ERROR_CAPACITY_INSUFFICIENT: i8 = 37;
const ERROR_DEPOSIT_BELOW_MINIMUM: i8 = 39;
const ERROR_CID_LOCK_MISMATCH: i8 = 40;
const ERROR_PROCESS_LOCK_ARGS_INVALID: i8 = 41;

/// Default CID Type ID args on the prepared skeleton (`prepared_process_skeleton`).
const DEFAULT_CID_TYPE_ID_ARGS: [u8; 32] = [0x71u8; 32];

fn cid_code_hash_for_type_id_args(type_id_args: [u8; 32]) -> [u8; 32] {
    let typ = Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(ScriptHashType::Type)
        .args(type_id_args.to_vec().pack())
        .build();
    typ.calc_script_hash().unpack()
}

fn default_process_lock_args(salt: u8) -> Vec<u8> {
    let cid_code = cid_code_hash_for_type_id_args(DEFAULT_CID_TYPE_ID_ARGS);
    ProcessLockArgs::new(cid_code, 1, vec![salt])
        .encode()
        .expect("process lock args")
}

fn require_binaries() {
    let cid_path = format!("{CONTRACT_BIN}/{CID_CONTRACT_NAME}");
    let process_path = format!("{CONTRACT_BIN}/{PROCESS_CONTRACT_NAME}");

    assert!(
        Path::new(&cid_path).exists(),
        "CID binary missing; run 'make build' in contracts/ckb_common_intention_dispatcher ({cid_path})"
    );
    assert!(
        Path::new(&process_path).exists(),
        "Process binary missing; run 'make build' in contracts/cid_process_example ({process_path})"
    );
}

/// Minimal non-empty code dep so `process_digest_ok_with_process` cannot emit a
/// dep-less tx (submit path requires CID/Process/xUDT deps).
fn minimal_code_deps() -> Vec<DraftCellDep> {
    let out = fake_outpoint();
    vec![DraftCellDep {
        cell_dep: ckb_cinnabar_calculator::re_exports::ckb_types::packed::CellDep::new_builder()
            .out_point(out)
            .dep_type(ckb_cinnabar_calculator::re_exports::ckb_types::core::DepType::Code)
            .build(),
        output: CellOutput::new_builder()
            .capacity(10_000_000_000u64)
            .lock(always_success_script(vec![]))
            .build(),
        data: vec![0xDE, 0xAD],
    }]
}

fn process_example_binary() -> Vec<u8> {
    std::fs::read(format!("{CONTRACT_BIN}/{PROCESS_CONTRACT_NAME}")).unwrap()
}

/// Process example binary as the state-cell **lock** (CID identity in args).
fn process_example_lock_script() -> Script {
    process_example_lock_script_with(ScriptHashType::Data1, default_process_lock_args(0x01))
}

fn process_example_lock_script_with(hash_type: ScriptHashType, args: Vec<u8>) -> Script {
    Script::new_builder()
        .code_hash(blake2b_256(process_example_binary()).pack())
        .hash_type(hash_type)
        .args(args.pack())
        .build()
}

fn process_example_lock_ex() -> ScriptEx {
    ScriptEx::new_code(
        blake2b_256(process_example_binary()),
        default_process_lock_args(0x01),
    )
}

/// Built-in TYPE_ID type of the Process state cell (Process Type ID).
fn process_example_type_script(tag: Vec<u8>) -> Script {
    let mut args = [0u8; 32];
    let n = tag.len().min(32);
    args[..n].copy_from_slice(&tag[..n]);
    Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(ScriptHashType::Type)
        .args(args.to_vec().pack())
        .build()
}

fn process_example_type_hash(script: &Script) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(script.calc_script_hash().as_slice());
    hash
}

fn beneficiary_args(process_type_hash: [u8; 32], beneficiary: &Script) -> Vec<u8> {
    encode_cid_args(
        process_type_hash,
        user_lock_cid(),
        Payload::from_script(&script_to_cid(beneficiary)).expect("encode beneficiary script"),
    )
}

fn mock_process_type_id() -> Script {
    process_example_type_script(b"process-type-id-v0".to_vec())
}

fn mock_intention(i: u32, process_type_hash: [u8; 32]) -> IntentionCell {
    let payload = Payload::from_script(&CidScript {
        code_hash: [0xBE; 32],
        hash_type: 1,
        args: i.to_le_bytes().to_vec(),
    })
    .unwrap();
    let lock_args = encode_cid_args(process_type_hash, CidScript::default(), payload);
    let lock = Script::new_builder()
        .code_hash([0xC1; 32].pack())
        .hash_type(ScriptHashType::Type)
        .args(lock_args.clone().pack())
        .build();
    IntentionCell {
        out_point: fake_outpoint(),
        lock_args,
        capacity: 100_000_000_000,
        data: vec![],
        type_script: None,
        lock: Some(lock),
        confirmation_block_number: 0,
    }
}

fn mock_process_state() -> ProcessStateCell {
    // Matches mock_intention CID identity (code_hash=[0xC1;32], hash_type=type).
    let args = ProcessLockArgs::new([0xC1; 32], 1, vec![0x01])
        .encode()
        .unwrap();
    ProcessStateCell {
        out_point: fake_outpoint(),
        lock: process_example_lock_script_with(ScriptHashType::Data1, args),
        type_script: mock_process_type_id(),
        capacity: CKB_CAPACITY,
        data: vec![],
    }
}

fn dest_script_data2() -> Script {
    dest_script()
        .as_builder()
        .hash_type(ScriptHashType::Data2)
        .build()
}

/// Default fixture: CID code celldep carries a Type ID so Intention locks
/// resolve as `hash_type=type` — required for shared classify / filter ownership.
fn prepared_process_skeleton(rpc: &FakeRpcClient) -> TransactionSkeleton {
    prepared_process_skeleton_with_cid_type_id(rpc, Some([0x71u8; 32]))
}

/// When `cid_type_id_args` is set, the CID code celldep carries a Type ID type
/// script so `ScriptEx::Reference` / Intention locks resolve as `hash_type=type`.
fn prepared_process_skeleton_with_cid_type_id(
    rpc: &FakeRpcClient,
    cid_type_id_args: Option<[u8; 32]>,
) -> TransactionSkeleton {
    let prepare = Instruction::<FakeRpcClient>::new(vec![
        Box::new(AddFakeAlwaysSuccessCelldep {}),
        Box::new(AddFakeContractCelldepByName {
            contract: CONTRACT_NAME.into(),
            type_id_args: cid_type_id_args.map(Into::into),
            contract_binary_path: CONTRACT_BIN.into(),
        }),
        Box::new(AddFakeContractCelldepByName {
            contract: PROCESS_CONTRACT_NAME.into(),
            type_id_args: None,
            contract_binary_path: CONTRACT_BIN.into(),
        }),
        // Official xUDT code dep — required for any draft that spends/creates xUDT.
        Box::new(AddFakeContractCelldepByName {
            contract: "xudt".into(),
            type_id_args: None,
            contract_binary_path: XUDT_BIN.into(),
        }),
    ]);
    TransactionCalculator::default()
        .instruction(prepare)
        .new_skeleton(rpc)
        .expect("prepare process skeleton")
        .0
}

fn seed_process_example_cell(
    rpc: &mut FakeRpcClient,
    lock_script: Script,
    type_script: Script,
) -> OutPoint {
    seed_process_example_cell_with_data(rpc, lock_script, type_script, vec![])
}

fn seed_process_example_cell_with_data(
    rpc: &mut FakeRpcClient,
    lock_script: Script,
    type_script: Script,
    data: Vec<u8>,
) -> OutPoint {
    let cell =
        CellOutputEx::new_from_scripts(lock_script, Some(type_script), data, Some(CKB_CAPACITY))
            .expect("process example cell");
    let out = fake_outpoint();
    rpc.insert_fake_cell(out.clone(), cell, Some(fake_header_view(2, 2, 2)));
    out
}

async fn verify(
    rpc: &FakeRpcClient,
    skeleton: TransactionSkeleton,
    instructions: Vec<Instruction<FakeRpcClient>>,
) -> Result<u64, CalculatorError> {
    TransactionSimulator::default()
        .skeleton(skeleton)
        .link_cell_to_header(rpc.get_outpoint_to_headers())
        .async_verify(rpc, instructions, MAX_CYCLES)
        .await
}

fn exit(err: CalculatorError) -> i8 {
    err.script_exit_code()
        .unwrap_or_else(|| panic!("expected script_exit_code, got {err:?}"))
}

fn assert_digest_counts(n: usize) {
    require_binaries();
    let process = mock_process_state();
    let pth = process_example_type_hash(&process.type_script);
    let intentions: Vec<IntentionCell> = (0..n as u32).map(|i| mock_intention(i, pth)).collect();
    let rpc = FakeRpcClient::default();
    let (skeleton, _instructions) = process_digest_ok_with_process(
        &rpc,
        intentions,
        process,
        minimal_code_deps(),
        CONTRACT_BIN,
    )
    .unwrap_or_else(|e| panic!("should assemble skeleton for {n} intention(s): {e}"));
    // Process cell + n intentions
    assert_eq!(
        skeleton.inputs.len(),
        n + 1,
        "skeleton inputs = process + intentions"
    );
    // Process recreate + n beneficiaries
    assert_eq!(
        skeleton.outputs.len(),
        n + 1,
        "skeleton outputs = process recreate + beneficiaries"
    );
    println!(
        "digest n={n} with real SSRI full-tx: SUCCESS (inputs={}, outputs={})",
        skeleton.inputs.len(),
        skeleton.outputs.len()
    );
}

fn apply_transfer(
    rpc: &mut FakeRpcClient,
    beneficiary: ScriptEx,
    capacity: u64,
    data: Vec<u8>,
) -> TransactionSkeleton {
    apply_transfer_to(rpc, beneficiary, &dest_script(), capacity, data)
}

fn apply_transfer_to(
    rpc: &mut FakeRpcClient,
    output_lock: ScriptEx,
    payload_beneficiary: &Script,
    capacity: u64,
    data: Vec<u8>,
) -> TransactionSkeleton {
    let mut skeleton = prepared_process_skeleton(rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, payload_beneficiary);
    let intention = seed_intention(rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: output_lock,
            type_script: None,
            data,
            capacity,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(rpc, &mut skeleton)
        .unwrap();
    skeleton
}

#[tokio::test]
async fn single_intention_digest_real_ssri() {
    assert_digest_counts(1);
}

/// Intention locked via Type ID (`hash_type=type`, `code_hash` = Type ID script
/// hash) must still DigestOk through the CID lock + Process example.
#[tokio::test]
async fn type_id_referenced_intention_digest_ok() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let cid_type_id_args = [0x71u8; 32];
    let mut skeleton = prepared_process_skeleton_with_cid_type_id(&rpc, Some(cid_type_id_args));

    let resolved = cid_lock(vec![]).to_script(&skeleton).expect("cid lock");
    let ht: u8 = resolved.hash_type().into();
    assert_eq!(
        ht, 1,
        "CID Reference must resolve to hash_type=type when dep has Type ID"
    );
    let code: [u8; 32] = resolved.code_hash().unpack();
    let data_hash = blake2b_256(std::fs::read(format!("{CONTRACT_BIN}/{CONTRACT_NAME}")).unwrap());
    assert_ne!(
        code, data_hash,
        "Type ID code_hash must not be the binary data hash"
    );

    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .expect("assemble type-id DigestOk");

    let in_lock = skeleton.inputs[0].output.lock_script();
    let in_ht: u8 = in_lock.hash_type().into();
    assert_eq!(in_ht, 1, "seeded Intention must use hash_type=type");
    let in_code: [u8; 32] = in_lock.code_hash().unpack();
    assert_eq!(in_code, code);

    verify(&rpc, skeleton, vec![])
        .await
        .expect("Type-ID-referenced Intention DigestOk must pass CID + Process VM");
}

#[tokio::test]
async fn multi_intention_digest_n2_real_ssri() {
    assert_digest_counts(2);
}

#[tokio::test]
async fn multi_intention_digest_n4_real_ssri() {
    assert_digest_counts(4);
}

#[tokio::test]
async fn reject_empty_batch_real_ssri() {
    require_binaries();
    let rpc = FakeRpcClient::default();
    let err = process_digest_ok(&rpc, vec![], CONTRACT_BIN)
        .err()
        .expect("should reject empty batch");
    match err {
        ckb_cinnabar_calculator::CalculatorError::Other(msg) => {
            assert!(
                msg.contains("out of bounds") || msg.contains("Incompatible"),
                "error should mention bounds: {msg}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
    println!("Empty batch rejected: SUCCESS");
}

#[tokio::test]
async fn reject_count_exceeds_max_real_ssri() {
    require_binaries();
    let process = mock_process_state();
    let pth = process_example_type_hash(&process.type_script);
    let intentions: Vec<IntentionCell> = (0..5).map(|i| mock_intention(i, pth)).collect();
    let rpc = FakeRpcClient::default();
    let err = process_digest_ok_with_process(
        &rpc,
        intentions,
        process,
        minimal_code_deps(),
        CONTRACT_BIN,
    )
    .err()
    .expect("should reject 5 intentions (> BATCH_MAX=4)");
    match err {
        ckb_cinnabar_calculator::CalculatorError::Other(msg) => {
            assert!(
                msg.contains("out of bounds") || msg.contains("Incompatible"),
                "error should mention bounds: {msg}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
    println!("Count > BATCH_MAX rejected: SUCCESS");
}

#[tokio::test]
async fn create_process_accepts_type_id_init() {
    require_binaries();
    let rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let ix = Instruction::new(vec![
        Box::new(AddFakeInputCell {
            lock_script: always_success_script(vec![]).into(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
        }),
        Box::new(AddOutputCell {
            // Process as lock; built-in TYPE_ID as type (type_id: true fills args).
            lock_script: process_example_lock_ex(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: true,
        }),
    ]);
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    verify(&rpc, skeleton, vec![])
        .await
        .expect("Create with Process lock + TYPE_ID type must pass");
}

#[tokio::test]
async fn transfer_rejects_non_type_id_type() {
    // Lock scripts do not run on Create-only; TYPE_ID presence is enforced on Transfer.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let bad_type = dest_script();
    let bad_hash = process_example_type_hash(&bad_type);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), bad_type);
    // Intention matches the non-TYPE_ID type hash; Process Transfer rejects it.
    let args = beneficiary_args(bad_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Transfer without TYPE_ID type must fail");
    assert_eq!(exit(err), ERROR_TYPE_ID_INVALID);
}

#[tokio::test]
async fn reject_wrong_beneficiary() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, user_lock(), CKB_CAPACITY, vec![]);
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("wrong beneficiary lock must fail");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

#[tokio::test]
async fn reject_beneficiary_capacity_mismatch() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY - 1, vec![]);
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("capacity mismatch must fail");
    assert_eq!(exit(err), ERROR_BENEFICIARY_AMOUNT_MISMATCH);
}

#[tokio::test]
async fn reject_beneficiary_data_mismatch() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![0xAA]);
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("data mismatch must fail");
    assert_eq!(exit(err), ERROR_BENEFICIARY_AMOUNT_MISMATCH);
}

#[tokio::test]
async fn transfer_matching_beneficiary_succeeds() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![]);
    verify(&rpc, skeleton, vec![])
        .await
        .expect("matching beneficiary Script/capacity/data must pass");
}

/// Happy path: CKB deposit is fulfilled by consuming the Intention cell's
/// capacity into the beneficiary (no extra funding input).
#[tokio::test]
async fn deposit_fulfilled_by_consuming_intention() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, dest_lock(), MIN_DEPOSIT_CAPACITY, vec![]);
    assert_eq!(
        skeleton.inputs[0].output.capacity_shannons(),
        MIN_DEPOSIT_CAPACITY,
        "Intention input carries the deposit"
    );
    assert_eq!(
        skeleton.outputs[1].capacity_shannons(),
        MIN_DEPOSIT_CAPACITY,
        "beneficiary is funded from Intention capacity"
    );
    verify(&rpc, skeleton, vec![])
        .await
        .expect("deposit via Intention consume must pass on-chain");
}

/// Rejection: createable Intention capacity below the Process deposit minimum
/// cannot DigestOk.
#[tokio::test]
async fn reject_deposit_below_process_minimum() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    // Well above typical occupied capacity, but below Process MIN_DEPOSIT.
    let below_min = MIN_DEPOSIT_CAPACITY / 2;
    let intention = seed_intention(&mut rpc, &skeleton, args, below_min, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: below_min,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("deposit below Process min must fail");
    assert_eq!(exit(err), ERROR_DEPOSIT_BELOW_MINIMUM);
}

/// Edge: capacity exactly one shannon below MIN_DEPOSIT_CAPACITY is rejected.
#[tokio::test]
async fn reject_deposit_one_below_minimum() {
    require_binaries();
    let below = MIN_DEPOSIT_CAPACITY - 1;
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, below, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: below,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("MIN_DEPOSIT_CAPACITY - 1 must fail");
    assert_eq!(exit(err), ERROR_DEPOSIT_BELOW_MINIMUM);
}

/// Batch: one of N CKB deposits below the minimum fails the whole Process verify.
#[tokio::test]
async fn reject_batch_when_one_deposit_below_minimum() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args_ok = beneficiary_args(process_hash, &dest_script());
    let other_dest = always_success_script(vec![0xBD]);
    let args_bad = beneficiary_args(process_hash, &other_dest);
    let int_ok = seed_intention(
        &mut rpc,
        &skeleton,
        args_ok,
        MIN_DEPOSIT_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let below = MIN_DEPOSIT_CAPACITY - 1;
    let int_bad = seed_intention(&mut rpc, &skeleton, args_bad, below, None, PACK_BLOCK);

    // Manual multi-intention DigestOk: Process + two Intentions → two beneficiaries.
    let ix_a = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_ok),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: MIN_DEPOSIT_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix_a)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    // Add the under-min Intention as an extra input + matching beneficiary.
    skeleton
        .input(
            ckb_cinnabar_calculator::skeleton::CellInputEx::new_from_outpoint(
                &rpc,
                outpoint_ids(&int_bad).0,
                outpoint_ids(&int_bad).1,
                None,
                true,
            )
            .unwrap(),
        )
        .unwrap()
        .witness(Default::default());
    skeleton.output(CellOutputEx::new_from_scripts(other_dest, None, vec![], Some(below)).unwrap());

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("batch with one sub-min deposit must fail");
    assert_eq!(exit(err), ERROR_DEPOSIT_BELOW_MINIMUM);
}

/// xUDT DigestOk Intentions are not CKB deposits: capacity below MIN_DEPOSIT is OK.
#[tokio::test]
async fn xudt_intention_exempt_from_ckb_deposit_minimum() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    seed_fakenet_xudt_cell(&mut rpc);
    let mut skeleton = prepared_process_skeleton(&rpc);
    let xudt = xudt_type_script();
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    // Below Process CKB deposit min but above typical xUDT occupied capacity.
    let cap = MIN_DEPOSIT_CAPACITY / 2;
    assert!(cap < MIN_DEPOSIT_CAPACITY);
    let intention = seed_intention(
        &mut rpc,
        &skeleton,
        args,
        cap,
        Some((xudt.clone(), XUDT_AMOUNT)),
        PACK_BLOCK,
    );

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: Some(xudt),
            data: XUDT_AMOUNT.to_le_bytes().to_vec(),
            capacity: cap,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    verify(&rpc, skeleton, vec![])
        .await
        .expect("xUDT Intention below CKB deposit min must still verify");
}

#[tokio::test]
async fn reject_two_processes_sharing_one_beneficiary() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let type_b = process_example_type_script(b"process-type-id-v1".to_vec());
    // Distinct lock args → distinct Process lock groups (1→1 each).
    let lock_a =
        process_example_lock_script_with(ScriptHashType::Data1, default_process_lock_args(0xA1));
    let lock_b =
        process_example_lock_script_with(ScriptHashType::Data1, default_process_lock_args(0xB2));
    let process_a = seed_process_example_cell(&mut rpc, lock_a, type_a.clone());
    let process_b = seed_process_example_cell(&mut rpc, lock_b, type_b.clone());
    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &dest_script()),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_b), &dest_script()),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let first = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_a),
        outpoint_ids(&process_a),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    let second = digest_ok::<FakeRpcClient>(outpoint_ids(&int_b), outpoint_ids(&process_b), None);
    TransactionCalculator::default()
        .instruction(first)
        .instruction(second)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("two Processes must not share one beneficiary output");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

#[tokio::test]
async fn digest_ok_accepts_subminimum_deposit_for_another_process() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let example_type = process_example_type_script(b"example-process".to_vec());
    let other_type = process_example_type_script(b"other-process".to_vec());
    let other_dest = always_success_script(vec![0xBD]);

    let example_digest = (
        process_example_lock_script(),
        example_type,
        dest_script(),
        MIN_DEPOSIT_CAPACITY,
    );
    let other_digest = (
        always_success_script(vec![0xB2]),
        other_type,
        other_dest,
        MIN_DEPOSIT_CAPACITY / 2,
    );

    for (process_lock, type_script, beneficiary, capacity) in [example_digest, other_digest] {
        let process_hash = process_example_type_hash(&type_script);
        let process = seed_process_example_cell(&mut rpc, process_lock, type_script);
        let intention = seed_intention(
            &mut rpc,
            &skeleton,
            beneficiary_args(process_hash, &beneficiary),
            capacity,
            None,
            PACK_BLOCK,
        );
        let digest = digest_ok::<FakeRpcClient>(
            outpoint_ids(&intention),
            outpoint_ids(&process),
            Some(AddOutputCell {
                lock_script: beneficiary.into(),
                type_script: None,
                data: vec![],
                capacity,
                absolute_capacity: true,
                type_id: false,
            }),
        );
        TransactionCalculator::default()
            .instruction(digest)
            .apply_skeleton(&rpc, &mut skeleton)
            .unwrap();
    }

    verify(&rpc, skeleton, vec![])
        .await
        .expect("example Process applies its deposit minimum only to its own Intentions");
}

#[tokio::test]
async fn digest_ok_plus_unrelated_refund_succeeds() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_a =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());

    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &dest_script()),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let user_b = always_success_script(vec![0xBB]);
    let payload_v = always_success_script(vec![0xCC]);
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        encode_cid_args(
            [0xAB; 32],
            script_to_cid(&user_b),
            Payload::from_script(&script_to_cid(&payload_v)).expect("payload V"),
        ),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let digest = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_a),
        outpoint_ids(&process_a),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    let refund = digest_incompatible::<FakeRpcClient>(
        outpoint_ids(&int_b),
        user_b.into(),
        CKB_CAPACITY,
        None,
    );
    TransactionCalculator::default()
        .instruction(digest)
        .instruction(refund)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    verify(&rpc, skeleton, vec![])
        .await
        .expect("Process A DigestOk plus unrelated DigestIncompatible refund must succeed");
}

/// A's payload beneficiary equals B's refund user_lock. One shared C-capacity
/// output cannot settle both the DigestOk payment and the DigestIncompatible refund.
#[tokio::test]
async fn reject_digest_beneficiary_shared_with_refund() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_a =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());
    let user_b = always_success_script(vec![0xBB]);
    let payload_v = always_success_script(vec![0xCC]);

    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &user_b),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        encode_cid_args(
            [0xAB; 32],
            script_to_cid(&user_b),
            Payload::from_script(&script_to_cid(&payload_v)).expect("payload V"),
        ),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let digest = digest_ok::<FakeRpcClient>(outpoint_ids(&int_a), outpoint_ids(&process_a), None);
    let refund = digest_incompatible::<FakeRpcClient>(
        outpoint_ids(&int_b),
        user_b.into(),
        CKB_CAPACITY,
        None,
    );
    TransactionCalculator::default()
        .instruction(digest)
        .instruction(refund)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("payment and refund must not share one output");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

/// Same overlap as `reject_digest_beneficiary_shared_with_refund`, but two
/// independent C-capacity outputs to B's user_lock settle both obligations.
#[tokio::test]
async fn digest_beneficiary_and_refund_independent_outputs_succeeds() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_a =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());
    let user_b = always_success_script(vec![0xBB]);
    let payload_v = always_success_script(vec![0xCC]);

    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &user_b),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        encode_cid_args(
            [0xAB; 32],
            script_to_cid(&user_b),
            Payload::from_script(&script_to_cid(&payload_v)).expect("payload V"),
        ),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let digest = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_a),
        outpoint_ids(&process_a),
        Some(AddOutputCell {
            lock_script: user_b.clone().into(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    let refund = digest_incompatible::<FakeRpcClient>(
        outpoint_ids(&int_b),
        user_b.into(),
        CKB_CAPACITY,
        None,
    );
    TransactionCalculator::default()
        .instruction(digest)
        .instruction(refund)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    verify(&rpc, skeleton, vec![])
        .await
        .expect("independent payment and refund outputs to the same lock must succeed");
}

fn address_of(script: Script) -> Address {
    Address::new(Network::Fake, AddressPayload::from(script))
}

fn seed_user_lock_cell(rpc: &mut FakeRpcClient, lock: Script, capacity: u64) {
    let cell =
        CellOutputEx::new_from_scripts(lock, None, vec![], Some(capacity)).expect("user cell");
    rpc.insert_fake_cell(fake_outpoint(), cell, Some(fake_header_view(1, 1, 1)));
}

/// DigestOk A + TimeoutBurn B. B has user_lock in inputs, pack/judge headers at
/// TIMEOUT_BLOCKS, and a full user_lock refund. A's beneficiary is B.user_lock.
fn digest_ok_plus_timeout_burn(
    independent_payment_output: bool,
) -> (FakeRpcClient, TransactionSkeleton) {
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_a =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());
    // Separate Process type for TimeoutBurn B so DigestOk A and TimeoutBurn B stay independent.
    let type_b = process_example_type_script(b"process-type-id-timeout-b".to_vec());
    let process_b = seed_process_example_cell_with_data(
        &mut rpc,
        process_example_lock_script(),
        type_b.clone(),
        encode_process_timeout_data(TIMEOUT_BLOCKS),
    );
    let user_b = always_success_script(vec![0xBB]);
    let payload_v = always_success_script(vec![0xCC]);
    seed_user_lock_cell(&mut rpc, user_b.clone(), USER_CELL_CAPACITY);
    let judge = PACK_BLOCK + TIMEOUT_BLOCKS;
    seed_header(&mut rpc, judge);

    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &user_b),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        encode_cid_args(
            process_example_type_hash(&type_b),
            script_to_cid(&user_b),
            Payload::from_script(&script_to_cid(&payload_v)).expect("payload V"),
        ),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    // TimeoutBurn first so AddHeaderDepByInputIndex(0) is B's pack header.
    let timeout = timeout_burn::<FakeRpcClient>(
        outpoint_ids(&int_b),
        address_of(user_b.clone()),
        user_b.clone().into(),
        CKB_CAPACITY,
        None,
        judge,
        outpoint_ids(&process_b),
    );
    let payment = if independent_payment_output {
        Some(AddOutputCell {
            lock_script: user_b.into(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        })
    } else {
        None
    };
    let digest =
        digest_ok::<FakeRpcClient>(outpoint_ids(&int_a), outpoint_ids(&process_a), payment);
    TransactionCalculator::default()
        .instruction(timeout)
        .instruction(digest)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    (rpc, skeleton)
}

/// A's payload beneficiary equals B's TimeoutBurn user_lock. One shared
/// C-capacity output cannot settle both the payment and the timeout refund.
#[tokio::test]
async fn reject_digest_beneficiary_shared_with_timeout_burn() {
    require_binaries();
    let (rpc, skeleton) = digest_ok_plus_timeout_burn(false);
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("payment and TimeoutBurn refund must not share one output");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

/// Same overlap as `reject_digest_beneficiary_shared_with_timeout_burn`, but
/// two independent C-capacity outputs to B's user_lock settle both obligations.
#[tokio::test]
async fn digest_beneficiary_and_timeout_burn_independent_outputs_succeeds() {
    require_binaries();
    let (rpc, skeleton) = digest_ok_plus_timeout_burn(true);
    verify(&rpc, skeleton, vec![])
        .await
        .expect("independent payment and TimeoutBurn refund outputs must succeed");
}

/// Data1 and Data2 lock deployments of this binary still cannot unique-assign
/// the same beneficiary output (distinct Process Type IDs).
#[tokio::test]
async fn reject_data1_data2_processes_sharing_one_beneficiary() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let type_b = process_example_type_script(b"process-type-id-v1".to_vec());
    let lock_a =
        process_example_lock_script_with(ScriptHashType::Data1, default_process_lock_args(0xA1));
    let lock_b =
        process_example_lock_script_with(ScriptHashType::Data2, default_process_lock_args(0xB2));
    let process_a = seed_process_example_cell(&mut rpc, lock_a, type_a.clone());
    let process_b = seed_process_example_cell(&mut rpc, lock_b, type_b.clone());
    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &dest_script()),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_b), &dest_script()),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let first = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_a),
        outpoint_ids(&process_a),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    let second = digest_ok::<FakeRpcClient>(outpoint_ids(&int_b), outpoint_ids(&process_b), None);
    TransactionCalculator::default()
        .instruction(first)
        .instruction(second)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Data1 and Data2 Processes must not share one beneficiary output");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

#[tokio::test]
async fn assemble_and_verify_data2_beneficiary() {
    require_binaries();
    let dest = dest_script_data2();
    let rpc = FakeRpcClient::default();
    let process = mock_process_state();
    let pth = process_example_type_hash(&process.type_script);
    let args = beneficiary_args(pth, &dest);
    let lock = Script::new_builder()
        .code_hash([0xC1; 32].pack())
        .hash_type(ScriptHashType::Type)
        .args(args.clone().pack())
        .build();
    let (assembled, _) = process_digest_ok_with_process(
        &rpc,
        vec![IntentionCell {
            out_point: fake_outpoint(),
            lock_args: args,
            capacity: CKB_CAPACITY,
            data: vec![],
            type_script: None,
            lock: Some(lock),
            confirmation_block_number: 0,
        }],
        process,
        minimal_code_deps(),
        CONTRACT_BIN,
    )
    .expect("assemble Data2 payload");
    // outputs[0] = Process recreate; outputs[1] = beneficiary
    let ht: u8 = assembled.outputs[1].lock_script().hash_type().into();
    assert_eq!(ht, Into::<u8>::into(ScriptHashType::Data2));

    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer_to(&mut rpc, dest.clone().into(), &dest, CKB_CAPACITY, vec![]);
    verify(&rpc, skeleton, vec![])
        .await
        .expect("on-chain verify must accept a Data2 beneficiary that assemble emitted");
}

#[tokio::test]
async fn reject_unsupported_beneficiary_hash_type() {
    // Shared policy / filter / assemble / verify all reject hash_type=3.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let bad_payload = Payload::from_script(&CidScript {
        code_hash: [0xBE; 32],
        hash_type: 3,
        args: vec![0x01],
    })
    .unwrap();
    let args = encode_cid_args(process_hash, user_lock_cid(), bad_payload);
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("unsupported beneficiary hash_type must fail");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

#[tokio::test]
async fn reject_excess_process_state_capacity_debit() {
    // State-cell debit must be bounded by the shared fee policy (not unlimited).
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![]);
    // ConsumeProcess recreates Process as outputs[0] at full input capacity; drain
    // far beyond any plausible FeeRate(1000) fee for this tx.
    let drain = 50_0000_0000u64; // 50 CKB
    assert!(drain > 1_000_000, "drain must exceed any tiny fee budget");
    let process_out = &mut skeleton.outputs[0];
    let before = process_out.capacity_shannons();
    process_out.output = process_out
        .output
        .clone()
        .as_builder()
        .capacity(before - drain)
        .build();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("excess Process state debit must fail");
    assert_eq!(exit(err), ERROR_CAPACITY_INSUFFICIENT);
}

#[tokio::test]
async fn reject_diverted_process_state_debit_not_paid_as_fee() {
    // Debit Process state by a small amount (<= fee allowance) but give that
    // capacity to the beneficiary so net tx_fee does not cover the debit.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![]);
    assert!(skeleton.outputs.len() >= 2);
    let process_before = skeleton.outputs[0].capacity_shannons();
    let bene_before = skeleton.outputs[1].capacity_shannons();
    let divert = 10_000u64; // tiny vs fee allowance, still must be paid as fee
    skeleton.outputs[0].output = skeleton.outputs[0]
        .output
        .clone()
        .as_builder()
        .capacity(process_before - divert)
        .build();
    skeleton.outputs[1].output = skeleton.outputs[1]
        .output
        .clone()
        .as_builder()
        .capacity(bene_before + divert)
        .build();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("diverted Process debit must fail when tx_fee < debit");
    assert_eq!(exit(err), ERROR_CAPACITY_INSUFFICIENT);
}

#[tokio::test]
async fn reject_process_debit_diverted_to_peer_process_lock_group() {
    // Process A debited by D (within fee allowance) while Process B (same
    // Process code_hash+hash_type, different lock_args) is credited by D so
    // net tx_fee == 0. Global code_hash netting would hide this; per-lock-group
    // positive debits must still require tx_fee >= D → CapacityInsufficient.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let type_b = process_example_type_script(b"process-type-id-v1".to_vec());
    let args_a = default_process_lock_args(0xA1);
    let args_b = default_process_lock_args(0xB2);
    let lock_a = process_example_lock_script_with(ScriptHashType::Data1, args_a.clone());
    let lock_b = process_example_lock_script_with(ScriptHashType::Data1, args_b.clone());
    let process_a = seed_process_example_cell(&mut rpc, lock_a, type_a.clone());
    let process_b = seed_process_example_cell(&mut rpc, lock_b, type_b.clone());
    let dest_a = dest_script();
    let dest_b = always_success_script(vec![0xBD]);
    let int_a = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_a), &dest_a),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );
    let int_b = seed_intention(
        &mut rpc,
        &skeleton,
        beneficiary_args(process_example_type_hash(&type_b), &dest_b),
        CKB_CAPACITY,
        None,
        PACK_BLOCK,
    );

    let first = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_a),
        outpoint_ids(&process_a),
        Some(AddOutputCell {
            lock_script: dest_a.into(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    let second = digest_ok::<FakeRpcClient>(
        outpoint_ids(&int_b),
        outpoint_ids(&process_b),
        Some(AddOutputCell {
            lock_script: dest_b.into(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(first)
        .instruction(second)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    // Locate Process recreate outputs by full ProcessLockArgs (salt 0xA1 / 0xB2).
    let mut idx_a = None;
    let mut idx_b = None;
    for (i, out) in skeleton.outputs.iter().enumerate() {
        let args = out.lock_script().args().raw_data();
        if args.as_ref() == args_a.as_slice() {
            idx_a = Some(i);
        } else if args.as_ref() == args_b.as_slice() {
            idx_b = Some(i);
        }
    }
    let idx_a = idx_a.expect("Process A recreate output");
    let idx_b = idx_b.expect("Process B recreate output");
    let divert = 10_000u64;
    let cap_a = skeleton.outputs[idx_a].capacity_shannons();
    let cap_b = skeleton.outputs[idx_b].capacity_shannons();
    skeleton.outputs[idx_a].output = skeleton.outputs[idx_a]
        .output
        .clone()
        .as_builder()
        .capacity(cap_a - divert)
        .build();
    skeleton.outputs[idx_b].output = skeleton.outputs[idx_b]
        .output
        .clone()
        .as_builder()
        .capacity(cap_b + divert)
        .build();

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Process A debit diverted to Process B must fail when tx_fee < debit");
    assert_eq!(exit(err), ERROR_CAPACITY_INSUFFICIENT);
}

#[tokio::test]
async fn reject_beneficiary_using_process_lock_code_hash() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process_lock = process_example_lock_script();
    let process = seed_process_example_cell(&mut rpc, process_lock.clone(), type_script);
    // Beneficiary reuses Process binary code_hash (Verify skips such outputs).
    let bad_bene = process_lock
        .as_builder()
        .args([0xEEu8, 0xFFu8].pack())
        .build();
    let args = beneficiary_args(process_hash, &bad_bene);
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: ScriptEx::from(bad_bene),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Process-lock-code_hash beneficiary must fail");
    assert_eq!(exit(err), ERROR_BENEFICIARY_MISSING);
}

#[tokio::test]
async fn assemble_and_verify_xudt_beneficiary() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    seed_fakenet_xudt_cell(&mut rpc);
    // CID lock Type-ID referenced (`hash_type=type`) as on live deployments.
    let skeleton = prepared_process_skeleton_with_cid_type_id(&rpc, Some([0x71u8; 32]));
    let xudt = xudt_type_script();
    let xudt_packed = xudt.clone().to_script(&skeleton).expect("xudt script");
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_a);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a);
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(
        &mut rpc,
        &skeleton,
        args.clone(),
        CKB_CAPACITY,
        Some((xudt.clone(), XUDT_AMOUNT)),
        PACK_BLOCK,
    );

    let process_state = ProcessStateCell {
        out_point: process.clone(),
        lock: process_example_lock_script(),
        type_script: process_example_type_script(b"process-type-id-v0".to_vec()),
        capacity: CKB_CAPACITY,
        data: vec![],
    };

    // Draft must carry CID + Process + xUDT code deps for a submittable tx.
    let deps: Vec<_> = skeleton
        .celldeps
        .iter()
        .map(|d| DraftCellDep {
            cell_dep: d.celldep.clone(),
            output: d.output.output.clone(),
            data: d.output.data.clone(),
        })
        .collect();

    let intention_lock = cid_lock(args.clone())
        .to_script(&skeleton)
        .expect("CID lock script");
    let (assembled_skel, assembled_tx, _) = process_digest_ok_with_extras(
        &rpc,
        vec![IntentionCell {
            out_point: intention.clone(),
            lock_args: args,
            capacity: CKB_CAPACITY,
            data: XUDT_AMOUNT.to_le_bytes().to_vec(),
            type_script: Some(xudt_packed.as_slice().to_vec()),
            lock: Some(intention_lock),
            confirmation_block_number: 0,
        }],
        process_state,
        AssembleExtras {
            funding_cells: vec![],
            cell_deps: deps,
        },
        CONTRACT_BIN,
    )
    .expect("assemble xUDT intention");
    // outputs[0] = Process recreate; outputs[1] = beneficiary
    let assembled_out = &assembled_skel.outputs[1];
    assert_eq!(
        assembled_out
            .type_script()
            .expect("assembled beneficiary keeps xUDT type")
            .as_slice(),
        xudt_packed.as_slice()
    );
    assert_eq!(assembled_out.data, XUDT_AMOUNT.to_le_bytes().to_vec());
    assert!(
        !assembled_tx.cell_deps.is_empty(),
        "assembled tx must keep draft cell_deps for submit"
    );

    // Byte-identical submit path (packed molecule → skeleton → packed).
    // Full VM verify uses FakeRpc's TransactionScriptsVerifier (same stack as
    // ckb-testtool; ckb-testtool 1.x needs ckb-types 1.1, workspace is 0.119).
    let packed = assembled_tx.as_molecule_bytes().to_vec();
    assert_eq!(
        assembled_tx_round_trip_bytes(&assembled_tx).expect("round-trip"),
        packed.as_slice()
    );

    // Direct FakeRpc verify of the assembled skeleton (no beneficiary rewrite).
    verify(&rpc, assembled_skel.clone(), vec![])
        .await
        .expect("assembled full tx must verify on-chain as-is");

    // Also confirm digest_ok path with assembled beneficiary still works.
    let mut verify_skel = prepared_process_skeleton_with_cid_type_id(&rpc, Some([0x71u8; 32]));
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: assembled_out.lock_script().into(),
            type_script: assembled_out.type_script().map(Into::into),
            data: assembled_out.data.clone(),
            capacity: assembled_out.capacity_shannons(),
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut verify_skel)
        .unwrap();
    verify(&rpc, verify_skel, vec![])
        .await
        .expect("assembled xUDT beneficiary must verify on-chain");
}

/// Theft: Process recreate migrates to TYPE_ID_B while an attacker output keeps
/// TYPE_ID_A so CID DigestOk still matches. Process lock must reject (continuity).
#[tokio::test]
async fn reject_type_id_continuity_theft() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_a);
    let process =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY - 10_000_000_000,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    // Process recreate is outputs[0] (ConsumeProcess); give it a fresh TYPE_ID_B.
    let process_out_idx = 0usize;
    let type_b_args = skeleton
        .calc_type_id(process_out_idx)
        .expect("calc_type_id for Process recreate");
    let type_b = Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(ScriptHashType::Type)
        .args(type_b_args.as_ref().to_vec().pack())
        .build();
    skeleton.outputs[process_out_idx].output = skeleton.outputs[process_out_idx]
        .output
        .clone()
        .as_builder()
        .type_(Some(type_b).pack())
        .build();

    // Attacker cell carries TYPE_ID_A so CID DigestOk still sees A in outputs.
    skeleton.output(CellOutputEx::new(
        CellOutput::new_builder()
            .capacity(10_000_000_000u64)
            .lock(always_success_script(vec![0xA1]))
            .type_(Some(type_a))
            .build(),
        vec![],
    ));

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("TYPE_ID A→B swap with attacker holding A must fail");
    assert_eq!(exit(err), ERROR_TYPE_ID_INVALID);
}

/// Process recreate drops TYPE_ID while attacker holds the original Type ID for
/// CID matching — Process lock must reject (missing type on Process pair).
#[tokio::test]
async fn reject_type_id_dropped_on_process_recreate() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_a = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_a);
    let process =
        seed_process_example_cell(&mut rpc, process_example_lock_script(), type_a.clone());
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);

    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY - 10_000_000_000,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();

    skeleton.outputs[0].output = skeleton.outputs[0]
        .output
        .clone()
        .as_builder()
        .type_(None)
        .build();
    skeleton.output(CellOutputEx::new(
        CellOutput::new_builder()
            .capacity(10_000_000_000u64)
            .lock(always_success_script(vec![0xA2]))
            .type_(Some(type_a))
            .build(),
        vec![],
    ));

    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Process recreate without TYPE_ID must fail");
    assert_eq!(exit(err), ERROR_TYPE_ID_INVALID);
}

#[tokio::test]
async fn reject_forged_non_cid_lock_with_matching_args() {
    // Forged lock: CID-shaped args + our process_type_hash, but wrong code_hash.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let process = seed_process_example_cell(&mut rpc, process_example_lock_script(), type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    // Seed a cell that looks like an Intention in args but uses AlwaysSuccess lock.
    let forged_lock = always_success_script(args.clone());
    let forged = {
        let cell = CellOutputEx::new_from_scripts(forged_lock, None, vec![], Some(CKB_CAPACITY))
            .expect("forged cell");
        let op = fake_outpoint();
        rpc.insert_fake_cell(op.clone(), cell, Some(fake_header_view(PACK_BLOCK, 1, 1)));
        op
    };
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&forged),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("forged non-CID lock must not count as ours");
    assert_eq!(exit(err), ERROR_CID_LOCK_MISMATCH);
}

#[tokio::test]
async fn accept_correct_cid_lock_identity() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![]);
    verify(&rpc, skeleton, vec![])
        .await
        .expect("matching CID lock identity + Process TYPE_ID must pass");
}

#[tokio::test]
async fn reject_wrong_intention_hash_type() {
    // Intention keeps a resolvable CID Type-ID lock (`hash_type=type`). Process
    // lock args embed the same code_hash but `cid_hash_type=Data1` so Verify
    // returns CidLockMismatch — building Intention as Data1 with a Type-ID
    // code_hash instead yields ScriptNotFound before Process runs.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let cid_code = cid_code_hash_for_type_id_args(DEFAULT_CID_TYPE_ID_ARGS);
    let mismatched_args = ProcessLockArgs::new(cid_code, 2, vec![0x01])
        .encode()
        .expect("process lock args with cid_hash_type=Data1");
    let process = seed_process_example_cell(
        &mut rpc,
        process_example_lock_script_with(ScriptHashType::Data1, mismatched_args),
        type_script,
    );
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("wrong Intention hash_type must fail");
    assert_eq!(exit(err), ERROR_CID_LOCK_MISMATCH);
}

#[tokio::test]
async fn reject_wrong_intention_hash_type_data_hash_pair() {
    // Resolvable Intention-side hash_type mismatch: same CID binary data-hash
    // as code_hash, Intention uses Data1, ProcessLockArgs expects Data2.
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    let cid_data_hash = blake2b_256(
        std::fs::read(format!("{CONTRACT_BIN}/{CID_CONTRACT_NAME}")).expect("cid binary"),
    );
    let process_args = ProcessLockArgs::new(cid_data_hash, 4, vec![0x01])
        .encode()
        .expect("process lock args with cid_hash_type=Data2");
    let process = seed_process_example_cell(
        &mut rpc,
        process_example_lock_script_with(ScriptHashType::Data1, process_args),
        type_script,
    );
    let args = beneficiary_args(process_hash, &dest_script());
    let intention_lock = Script::new_builder()
        .code_hash(cid_data_hash.pack())
        .hash_type(ScriptHashType::Data1)
        .args(args.pack())
        .build();
    let intention = {
        let cell = CellOutputEx::new_from_scripts(intention_lock, None, vec![], Some(CKB_CAPACITY))
            .expect("data1 intention");
        let op = fake_outpoint();
        rpc.insert_fake_cell(op.clone(), cell, Some(fake_header_view(PACK_BLOCK, 1, 1)));
        op
    };
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("Intention Data1 vs ProcessLockArgs Data2 must fail");
    assert_eq!(exit(err), ERROR_CID_LOCK_MISMATCH);
}

#[tokio::test]
async fn reject_changed_process_lock_args_on_recreate() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = apply_transfer(&mut rpc, dest_lock(), CKB_CAPACITY, vec![]);
    // Swap recreate lock args to a different salt (same CID identity shape).
    let new_args = default_process_lock_args(0xEE);
    let old = skeleton.outputs[0].lock_script();
    skeleton.outputs[0].output = skeleton.outputs[0]
        .output
        .clone()
        .as_builder()
        .lock(old.as_builder().args(new_args.pack()).build())
        .build();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("changing Process lock args on recreate must fail");
    // Different args → input lock group has no matching output (Burn) or pair fail.
    assert_eq!(exit(err), 30); // ProcessPairInvalid
}

#[tokio::test]
async fn reject_malformed_process_lock_args() {
    require_binaries();
    let mut rpc = FakeRpcClient::default();
    let mut skeleton = prepared_process_skeleton(&rpc);
    let type_script = process_example_type_script(b"process-type-id-v0".to_vec());
    let process_hash = process_example_type_hash(&type_script);
    // Too-short args: not valid ProcessLockArgs.
    let bad_lock = process_example_lock_script_with(ScriptHashType::Data1, vec![0x01]);
    let process = seed_process_example_cell(&mut rpc, bad_lock, type_script);
    let args = beneficiary_args(process_hash, &dest_script());
    let intention = seed_intention(&mut rpc, &skeleton, args, CKB_CAPACITY, None, PACK_BLOCK);
    let ix = digest_ok::<FakeRpcClient>(
        outpoint_ids(&intention),
        outpoint_ids(&process),
        Some(AddOutputCell {
            lock_script: dest_lock(),
            type_script: None,
            data: vec![],
            capacity: CKB_CAPACITY,
            absolute_capacity: true,
            type_id: false,
        }),
    );
    TransactionCalculator::default()
        .instruction(ix)
        .apply_skeleton(&rpc, &mut skeleton)
        .unwrap();
    let err = verify(&rpc, skeleton, vec![])
        .await
        .expect_err("malformed Process lock args must fail");
    assert_eq!(exit(err), ERROR_PROCESS_LOCK_ARGS_INVALID);
}

#[test]
fn ssri_finds_state_after_unrelated_type_ids_with_context_only() {
    use cid_process_example_calculator::HandleRequest;
    use cid_process_executor::{ExecutorError, MockHost, ProcessExecutor};

    let mut state = mock_process_state();
    // Lock-prefix queries order equal locks by block, tx and output index.
    state.out_point = state.out_point.as_builder().index(5000u32).build();
    let binary = process_example_binary();
    let code_type = process_example_type_script(b"other-deployment-code".to_vec());
    let other_deployment_lock = state
        .lock
        .clone()
        .as_builder()
        .code_hash(code_type.calc_script_hash())
        .hash_type(ScriptHashType::Type)
        .build();
    let configured_hash = option_env!("CID_PROCESS_EXAMPLE_CODE_HASH")
        .unwrap_or("9efaaa094bdbdc463813d26c82021a2bcc2fc9cf886a3c2cfd04612e44c5f16d");
    let configured_hash = configured_hash
        .strip_prefix("0x")
        .unwrap_or(configured_hash);
    let configured_hash: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(&configured_hash[2 * i..2 * i + 2], 16).unwrap()
    });
    let configured_hash_type = match option_env!("CID_PROCESS_EXAMPLE_HASH_TYPE") {
        Some("data") => ScriptHashType::Data,
        Some("data1") => ScriptHashType::Data1,
        Some("data2") => ScriptHashType::Data2,
        _ => ScriptHashType::Type,
    };
    let configured_lock = state
        .lock
        .clone()
        .as_builder()
        .code_hash(configured_hash.pack())
        .hash_type(configured_hash_type)
        .build();

    let intention = mock_intention(0, process_example_type_hash(&state.type_script));
    let output = CellOutput::new_builder()
        .lock(intention.lock.clone().unwrap())
        .capacity(intention.capacity)
        .build();
    let executor = ProcessExecutor::new(binary.clone());
    let host = MockHost::new();
    let empty = executor.new_context().unwrap();
    assert!(executor.assemble(&empty, host.clone()).unwrap().is_none());
    let handled = executor
        .handle(&HandleRequest {
            context: empty,
            intentions: vec![cid_process_example_calculator::WireIntentionCell {
                out_point: intention.out_point.as_slice().to_vec(),
                output: output.as_slice().to_vec(),
                data: vec![],
                confirmation_block_number: 0,
            }],
        })
        .unwrap();
    assert_eq!(
        handled.assemble,
        cid_process_example_calculator::HANDLE_ASSEMBLE_CONTINUE
    );
    let context = handled.context;
    host.insert_cell_bytes(intention.out_point.as_slice(), output.as_slice(), vec![])
        .unwrap();
    let state_output = CellOutput::new_builder()
        .capacity(state.capacity)
        .lock(state.lock.clone())
        .type_(Some(state.type_script.clone()).pack())
        .build();
    let code_op = OutPoint::new_builder().tx_hash([0xfc; 32].pack()).build();
    let code_output = CellOutput::new_builder()
        .lock(always_success_script(vec![]))
        .type_(Some(code_type).pack())
        .build();

    let unrelated_data_lock = state
        .lock
        .clone()
        .as_builder()
        .code_hash([0x91; 32].pack())
        .build();
    for lock in [&configured_lock, &state.lock, &other_deployment_lock] {
        for index in 0..4380u32 {
            let op = OutPoint::new_builder()
                .tx_hash([0xfe; 32].pack())
                .index(index)
                .build();
            // All decoys sort before the target and share its full lock.
            let decoy = state_output
                .clone()
                .as_builder()
                .lock(lock.clone())
                .type_(Some(process_example_type_script(index.to_be_bytes().to_vec())).pack())
                .build();
            // The alternate code sorts before State, after enough equal-size
            // candidates to exhaust the hash budget if hashed a second time.
            let data = if lock == &other_deployment_lock && index < 300 {
                vec![0; binary.len()]
            } else {
                vec![]
            };
            host.insert_cell_bytes(op.as_slice(), decoy.as_slice(), data)
                .unwrap();
        }
        if lock == &configured_lock {
            assert!(matches!(
                executor.assemble(&context, host.clone()),
                Err(ExecutorError::Incompatible(20))
            ));
        }
        for rejected_lock in [&unrelated_data_lock, &other_deployment_lock] {
            let output = state_output
                .clone()
                .as_builder()
                .lock(rejected_lock.clone())
                .build();
            host.insert_cell_bytes(
                state.out_point.as_slice(),
                output.as_slice(),
                b"state".to_vec(),
            )
            .unwrap();
            host.insert_cell_bytes(
                code_op.as_slice(),
                code_output.as_slice(),
                vec![0x91; binary.len()],
            )
            .unwrap();
            assert!(matches!(
                executor.assemble(&context, host.clone()),
                Err(ExecutorError::Incompatible(42))
            ));
        }

        host.insert_cell_bytes(code_op.as_slice(), code_output.as_slice(), binary.clone())
            .unwrap();
        let output = state_output.clone().as_builder().lock(lock.clone()).build();
        host.insert_cell_bytes(
            state.out_point.as_slice(),
            output.as_slice(),
            b"state".to_vec(),
        )
        .unwrap();
        let tx = executor.assemble(&context, host.clone()).unwrap().unwrap();
        let packed =
            ckb_cinnabar_calculator::re_exports::ckb_types::packed::Transaction::from_slice(
                tx.as_molecule_bytes(),
            )
            .unwrap();
        assert_eq!(packed.raw().inputs().len(), 2);
        assert_eq!(
            packed.raw().inputs().get(0).unwrap().previous_output(),
            state.out_point
        );
        let recreated = packed.raw().outputs().get(0).unwrap();
        assert_eq!(recreated.lock(), *lock);
        assert_eq!(recreated.type_().to_opt(), Some(state.type_script.clone()));
        assert_eq!(tx.outputs_data[0], b"state");
    }
}
