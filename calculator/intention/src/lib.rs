//! Off-chain CID v0.1 recipes. Each function is one transition-table row.
//!
//! Calculate assembles. The create recipe checks the CID input format because
//! the lock verifier only runs when the Intention is spent.

use cid_protocol::XUDT_AMOUNT_LEN;

use ckb_cinnabar_calculator::{
    address::Address,
    indexer::{CellQueryOptions, GetCellsIter, SearchMode},
    instruction::Instruction,
    occupied_capacity_shannons,
    operation::{
        basic::{
            AddCellDep, AddHeaderDepByBlockNumber, AddHeaderDepByInputIndex, AddInputCellByAddress,
            AddInputCellByOutPoint, AddOutputCell,
        },
        udt::AddXudtCelldep,
        Log, Operation,
    },
    re_exports::ckb_types::{
        core::DepType,
        packed::CellOutput,
        prelude::{Builder, Entity, Pack, Unpack},
    },
    rpc::RPC,
    skeleton::{CellInputEx, CellOutputEx, ScriptEx, TransactionSkeleton},
    types::Hash256,
    CalculatorError, Result,
};

/// FakeRpc / skeleton name of this lock binary (`build/release/<name>`).
pub const CONTRACT_NAME: &str = "ckb_common_intention_dispatcher";

/// Build a CID lock that resolves against the named contract celldep.
pub fn cid_lock(args: Vec<u8>) -> ScriptEx {
    ScriptEx::Reference(CONTRACT_NAME.into(), args)
}

/// Encode lock args: Process Type Hash prefix + molecule(`CidEntry`).
pub fn encode_cid_args(
    process_type_hash: [u8; 32],
    user_lock: CidScript,
    payload: Payload,
) -> Vec<u8> {
    cid_protocol::CidArgs::new(process_type_hash, user_lock, payload)
        .encode()
        .expect("cid args encode")
}

fn xudt_data(amount: u128) -> Vec<u8> {
    amount.to_le_bytes()[..XUDT_AMOUNT_LEN].to_vec()
}

/// Check the CID v0.1.4 args accepted by the creation tools.
/// Process-specific payload bytes remain opaque.
pub fn validate_intention_args(args: &[u8]) -> std::result::Result<(), String> {
    let args =
        CidArgs::decode(args).map_err(|error| format!("invalid CID args for v0.1.4: {error:?}"))?;
    let hash_type = args.entry.user_lock.hash_type;
    if !matches!(hash_type, 0..=2) {
        return Err(format!(
            "CID user lock hash_type must be data, type or data1 (got {hash_type})"
        ));
    }
    Ok(())
}

struct ValidateCreateIntention {
    args: Vec<u8>,
    xudt: Option<(ScriptEx, u128)>,
}

impl<T: RPC> Operation<T> for ValidateCreateIntention {
    fn run(self: Box<Self>, _: &T, skeleton: &mut TransactionSkeleton, _: &mut Log) -> Result<()> {
        validate_intention_args(&self.args).map_err(CalculatorError::Other)?;
        if let Some((type_script, amount)) = self.xudt {
            if amount == 0 {
                return Err(CalculatorError::Other(
                    "Intention xUDT amount must be nonzero".into(),
                ));
            }
            let typ = type_script.to_script(skeleton)?;
            let code_hash: [u8; 32] = typ.code_hash().unpack();
            if !cid_protocol::is_standard_xudt(&code_hash, typ.hash_type().into()) {
                return Err(CalculatorError::Other(
                    {
                        #[cfg(feature = "testnet")]
                        {
                            "Intention xUDT type must use the official xUDT Data1 code hash or testnet xUDT TYPE_ID"
                        }
                        #[cfg(not(feature = "testnet"))]
                        {
                            "Intention xUDT type must use the official xUDT Data1 code hash"
                        }
                    }
                    .into(),
                ));
            }
        }
        Ok(())
    }
}

// Collect by the full type script, not by issuer authority. Never mint tokens.
struct CollectXudt {
    payer: ScriptEx,
    type_script: ScriptEx,
    amount: u128,
}

impl<T: RPC> Operation<T> for CollectXudt {
    fn run(
        self: Box<Self>,
        rpc: &T,
        skeleton: &mut TransactionSkeleton,
        _: &mut Log,
    ) -> Result<()> {
        let typ = self.type_script.to_script(skeleton)?;
        let payer = self.payer.to_script(skeleton)?;
        let mut query = CellQueryOptions::new_lock(payer.clone());
        query.with_data = Some(true);
        query.script_search_mode = Some(SearchMode::Exact);
        query.secondary_script = Some(typ.clone());
        let mut cells = GetCellsIter::new(rpc, query.into());
        let mut collected = 0u128;
        let mut inputs = Vec::new();
        while let Some(cell) = cells.next()? {
            if skeleton
                .inputs
                .iter()
                .any(|i| i.input.previous_output() == cell.out_point)
                || inputs
                    .iter()
                    .any(|i: &CellInputEx| i.input.previous_output() == cell.out_point)
            {
                continue;
            }
            // Recheck indexer results locally, including exact type/lock equality.
            if cell.output.lock() != payer || cell.output.type_().to_opt() != Some(typ.clone()) {
                continue;
            }
            let bytes: [u8; 16] = cell
                .output_data
                .as_slice()
                .try_into()
                .map_err(|_| CalculatorError::Other("expected 16-byte xUDT amount".into()))?;
            collected = collected
                .checked_add(u128::from_le_bytes(bytes))
                .ok_or_else(|| CalculatorError::Other("xUDT amount overflow".into()))?;
            inputs.push(CellInputEx::new_from_live_cell(cell, None));
            if collected >= self.amount {
                break;
            }
        }
        if collected < self.amount {
            return Err(CalculatorError::NoAvailableCells(format!(
                "insufficient xUDT balance: need {}, collected {}",
                self.amount, collected
            )));
        }
        let change = if collected > self.amount {
            Some(CellOutputEx::new_from_scripts(
                payer,
                Some(typ),
                xudt_data(collected - self.amount),
                None,
            )?)
        } else {
            None
        };
        for input in inputs {
            skeleton.input(input)?.witness(Default::default());
        }
        if let Some(change) = change {
            skeleton.output(change);
        }
        Ok(())
    }
}

// Input assets need their type code even when the recipe emits no output.
struct AddInputAssetDeps;
impl<T: RPC> Operation<T> for AddInputAssetDeps {
    fn run(
        self: Box<Self>,
        rpc: &T,
        skeleton: &mut TransactionSkeleton,
        log: &mut Log,
    ) -> Result<()> {
        let has_xudt = skeleton.inputs.iter().any(|input| {
            input.output.type_script().is_some_and(|typ| {
                let hash: [u8; 32] = typ.code_hash().unpack();
                cid_protocol::is_standard_xudt(&hash, typ.hash_type().into())
            })
        });
        if has_xudt {
            Box::new(AddXudtCelldep {}).run(rpc, skeleton, log)?;
        }
        Ok(())
    }
}

/// Create an Intention cell. Lock Create does **not** run CID Verify.
///
/// CKB-only Intentions need at least one shannon above occupied capacity to be
/// spendable. xUDT Intentions can use exactly their occupied capacity. Process
/// deposit minima are enforced separately at deposit time.
///
/// Applying the instruction validates CID args and the asset before funding.
/// `xudt` attaches the supported xUDT type, nonzero 16-byte amount and
/// the xUDT celldep. A named type script must resolve from an existing dep.
/// The CKB-only path uses empty data and `type_script = None`.
pub fn create_intention<T: RPC>(
    payer: Address,
    args: Vec<u8>,
    capacity: u64,
    xudt: Option<(ScriptEx, u128)>,
) -> Instruction<T> {
    let mut ops: Vec<Box<dyn Operation<T>>> = vec![
        Box::new(ValidateCreateIntention {
            args: args.clone(),
            xudt: xudt.clone(),
        }),
        Box::new(AddInputCellByAddress {
            address: payer.clone(),
        }),
    ];
    let (type_script, data) = match xudt {
        Some((type_script, amount)) => {
            ops.push(Box::new(AddXudtCelldep {}));
            ops.push(Box::new(CollectXudt {
                payer: payer.payload().into(),
                type_script: type_script.clone(),
                amount,
            }));
            (Some(type_script), xudt_data(amount))
        }
        None => (None, Vec::new()),
    };
    ops.push(Box::new(AddIntentionOutput {
        lock_script: cid_lock(args),
        type_script,
        data,
        capacity,
    }));
    Instruction::new(ops)
}

/// Size the output without creating a CKB-only Intention with zero spendable capacity.
struct AddIntentionOutput {
    lock_script: ScriptEx,
    type_script: Option<ScriptEx>,
    data: Vec<u8>,
    capacity: u64,
}

impl<T: RPC> Operation<T> for AddIntentionOutput {
    fn run(
        self: Box<Self>,
        _rpc: &T,
        skeleton: &mut TransactionSkeleton,
        _: &mut Log,
    ) -> Result<()> {
        let lock = self.lock_script.to_script(skeleton)?;
        let typ = self
            .type_script
            .map(|t| t.to_script(skeleton))
            .transpose()?;
        let draft = CellOutput::new_builder()
            .lock(lock)
            .type_(typ.pack())
            .build();
        let occupied = occupied_capacity_shannons(&draft, self.data.len());
        let minimum = occupied + u64::from(draft.type_().to_opt().is_none());
        let cap = self.capacity.max(minimum);
        let output = draft.as_builder().capacity(cap).build();
        skeleton.output(CellOutputEx::new(output, self.data));
        Ok(())
    }
}

// Consume the Process cell and recreate its state, rather than referencing it.
struct ConsumeProcess {
    process: (Hash256, u32),
}

impl<T: RPC> Operation<T> for ConsumeProcess {
    fn run(
        self: Box<Self>,
        rpc: &T,
        skeleton: &mut TransactionSkeleton,
        _: &mut Log,
    ) -> Result<()> {
        let input =
            CellInputEx::new_from_outpoint(rpc, self.process.0, self.process.1, None, true)?;
        if input.output.type_script().is_none() {
            return Err(CalculatorError::Other(
                "Process cell must have a type script".into(),
            ));
        }
        let output = input.output.clone();
        skeleton.input(input)?.witness(Default::default());
        skeleton.output(output);
        Ok(())
    }
}

/// Consume the Intention and Process, and recreate the Process unchanged.
/// No input or signature from the Intention's User Lock is required.
/// The caller supplies code deps and witnesses for the Process lock/type scripts,
/// and may update the recreated Process state as those scripts permit.
/// `asset_output` may include partial user proceeds. Process code/data deps
/// remain ordinary CKB requirements; the live Process state is not a CellDep.
pub fn digest_ok<T: RPC>(
    intention: (Hash256, u32),
    process: (Hash256, u32),
    asset_output: Option<AddOutputCell>,
) -> Instruction<T> {
    let mut ops: Vec<Box<dyn Operation<T>>> = vec![
        Box::new(AddInputCellByOutPoint {
            tx_hash: intention.0,
            index: intention.1,
            since: None,
        }),
        Box::new(ConsumeProcess { process }),
    ];
    ops.push(Box::new(AddInputAssetDeps));
    if let Some(output) = asset_output {
        ops.push(Box::new(output));
    }
    Instruction::new(ops)
}

/// Incompatible digest: destroy + refund assets to User Lock (user not in inputs).
///
/// `capacity` may be up to [`MAX_REFUND_FEE`] below the Intention capacity so a
/// keyless assembler can pay the **miner fee** from the refund cell itself.
/// On-chain Verify also requires `tx_fee >= Σ shortfalls` across every
/// DigestIncompatible Intention in the tx (no diversion into other outputs, no
/// per-group fee reuse). Do not co-bundle shaved refunds with DigestOk.
/// Token amounts (when present) must stay exact; only CKB capacity may shrink.
pub fn digest_incompatible<T: RPC>(
    intention: (Hash256, u32),
    user_lock: ScriptEx,
    capacity: u64,
    xudt: Option<(ScriptEx, u128)>,
) -> Instruction<T> {
    refund_burn(intention, user_lock, capacity, xudt, None, false, None)
}

/// Timeout reclaim: user lock in inputs + pack/judge headers + User Lock refund.
///
/// `process_state` is the Process state cell whose type script hash equals the
/// Intention's `process_type_hash`. It is attached as a CellDep so CID lock can
/// read `timeout_blocks` from its data (first serde_molecule field).
pub fn timeout_burn<T: RPC>(
    intention: (Hash256, u32),
    user: Address,
    user_lock: ScriptEx,
    capacity: u64,
    xudt: Option<(ScriptEx, u128)>,
    judge_block_number: u64,
    process_state: (Hash256, u32),
) -> Instruction<T> {
    refund_burn(
        intention,
        user_lock,
        capacity,
        xudt,
        Some((user, judge_block_number)),
        true,
        Some(process_state),
    )
}

fn refund_burn<T: RPC>(
    intention: (Hash256, u32),
    user_lock: ScriptEx,
    capacity: u64,
    xudt: Option<(ScriptEx, u128)>,
    timeout: Option<(Address, u64)>,
    add_pack_header: bool,
    process_state: Option<(Hash256, u32)>,
) -> Instruction<T> {
    let mut ops: Vec<Box<dyn Operation<T>>> = vec![Box::new(AddInputCellByOutPoint {
        tx_hash: intention.0,
        index: intention.1,
        since: None,
    })];
    if let Some((user, judge)) = timeout {
        ops.push(Box::new(AddInputCellByAddress { address: user }));
        if add_pack_header {
            ops.push(Box::new(AddHeaderDepByInputIndex { input_index: 0 }));
        }
        ops.push(Box::new(AddHeaderDepByBlockNumber {
            block_number: judge,
        }));
    }
    if let Some((tx_hash, index)) = process_state {
        ops.push(Box::new(AddCellDep {
            name: format!("process-state-timeout-{index}"),
            tx_hash,
            index,
            dep_type: DepType::Code.into(),
            with_data: true,
        }));
    }
    let (type_script, data) = match xudt {
        Some((type_script, amount)) => {
            ops.push(Box::new(AddXudtCelldep {}));
            (Some(type_script), xudt_data(amount))
        }
        None => (None, Vec::new()),
    };
    ops.push(Box::new(AddOutputCell {
        lock_script: user_lock,
        type_script,
        data,
        capacity,
        absolute_capacity: true,
        type_id: false,
    }));
    Instruction::new(ops)
}

pub use cid_protocol::{
    fee_covers_shortfalls, refund_capacity_allowed, CidArgs, CidEntry, Payload,
    Script as CidScript, CID_VERSION, ERROR_ARGS_INVALID, ERROR_HEADER_MISSING,
    ERROR_MIXED_CID_LOCK, ERROR_PARTIAL_DIGEST, ERROR_PROCESS_MISMATCH,
    ERROR_REFUND_ASSET_MISMATCH, ERROR_REFUND_MISSING, ERROR_TIMEOUT_NOT_REACHED,
    ERROR_UNKNOWN_BRANCH, ERROR_UNSUPPORTED_TYPE, ERROR_ZERO_ASSET, HOP_DIGEST_INCOMPATIBLE,
    HOP_DIGEST_OK, HOP_TIMEOUT_BURN, MAX_REFUND_FEE, TIMEOUT_BLOCKS, XUDT_CODE_HASH,
    XUDT_TESTNET_TYPE_HASH,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_cinnabar_calculator::{
        address::AddressPayload, rpc::Network, simulation::FakeRpcClient, TransactionCalculator,
    };

    fn assert_invalid_create(args: Vec<u8>, asset: Option<(ScriptEx, u128)>, reason: &str) {
        let mut skeleton = TransactionSkeleton::default();
        let payer = Address::new(
            Network::Fake,
            AddressPayload::from(CellOutput::default().lock()),
        );
        let result = TransactionCalculator::default()
            .instruction(create_intention(payer, args, 1, asset))
            .apply_skeleton(&FakeRpcClient::default(), &mut skeleton);
        let error = result.unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
        assert!(skeleton.inputs.is_empty());
        assert!(skeleton.outputs.is_empty());
    }

    #[test]
    fn create_rejects_invalid_cid_args() {
        let mut wrong_version = CidArgs::new([1; 32], CidScript::default(), Payload::default());
        wrong_version.entry.version = CID_VERSION + 1;
        for args in [vec![0; 12], vec![0; 64], wrong_version.encode().unwrap()] {
            assert_invalid_create(args, None, "invalid CID args");
        }
    }

    #[test]
    fn create_rejects_unsupported_user_lock_hash_type() {
        for hash_type in [4, 255] {
            let user_lock = CidScript {
                hash_type,
                ..CidScript::default()
            };
            let args = encode_cid_args([1; 32], user_lock, Payload::default());
            assert_invalid_create(args, None, "user lock hash_type");
        }
    }

    #[test]
    fn create_rejects_zero_xudt_amount() {
        let args = encode_cid_args([1; 32], CidScript::default(), Payload::default());
        let asset = ScriptEx::new_code(XUDT_CODE_HASH, Vec::new());
        assert_invalid_create(args, Some((asset, 0)), "xUDT amount must be nonzero");
    }

    #[test]
    fn create_rejects_unsupported_xudt_identity() {
        for asset in [
            ScriptEx::new_type(XUDT_CODE_HASH, Vec::new()),
            ScriptEx::new_code([0xAA; 32], Vec::new()),
            ScriptEx::new_code(XUDT_TESTNET_TYPE_HASH, Vec::new()),
        ] {
            let args = encode_cid_args([1; 32], CidScript::default(), Payload::default());
            assert_invalid_create(args, Some((asset, 1)), "official xUDT Data1");
        }
        #[cfg(not(feature = "testnet"))]
        {
            let args = encode_cid_args([1; 32], CidScript::default(), Payload::default());
            let asset = ScriptEx::new_type(XUDT_TESTNET_TYPE_HASH, Vec::new());
            assert_invalid_create(args, Some((asset, 1)), "official xUDT Data1");
        }
    }
}
