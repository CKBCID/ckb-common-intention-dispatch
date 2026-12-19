use ckb_cinnabar_verifier::{
    re_exports::ckb_std::{ckb_constants::Source, debug, high_level::load_cell_capacity},
    Result, Verification,
};

use crate::{
    context::Context,
    error::CidError,
    utils::{
        fee_covers_digest_incompatible_shortfalls, intention_capacity, load_judge_block_number,
        load_pack_block_number, load_process_timeout_from_cell_dep, refund_assets_match_exact,
        refund_assets_match_fee_window,
    },
};

#[derive(Default)]
pub struct DigestOk;

impl Verification<Context> for DigestOk {
    fn verify(&mut self, name: &str, ctx: &mut Context) -> Result<Option<&str>> {
        debug!("Entering [{name}]");
        // Root requires the committed Process type hash in both inputs and outputs.
        // CKB executes the Process input lock and type script; no user re-signing.
        if !ctx.process_matched {
            return Err(CidError::ProcessMismatch.into());
        }
        Ok(None)
    }
}

#[derive(Default)]
pub struct DigestIncompatible;

impl Verification<Context> for DigestIncompatible {
    fn verify(&mut self, name: &str, ctx: &mut Context) -> Result<Option<&str>> {
        debug!("Entering [{name}]");
        // Keyless path: capacity may fund miner fee up to MAX_REFUND_FEE, but only
        // when tx fee covers the tx-wide DigestIncompatible shortfall aggregate.
        let refund = ctx.refund_output.ok_or(CidError::RefundMissing)?;
        let asset = ctx.asset.as_ref().ok_or(CidError::ZeroAsset)?;
        if !refund_assets_match_fee_window(refund, asset)? {
            return Err(CidError::RefundAssetMismatch.into());
        }
        let want = intention_capacity(asset);
        let got = load_cell_capacity(refund, Source::Output)?;
        let shortfall = want.checked_sub(got).ok_or(CidError::RefundAssetMismatch)?;
        fee_covers_digest_incompatible_shortfalls(shortfall)?;
        Ok(None)
    }
}

#[derive(Default)]
pub struct TimeoutBurn;

impl Verification<Context> for TimeoutBurn {
    fn verify(&mut self, name: &str, ctx: &mut Context) -> Result<Option<&str>> {
        debug!("Entering [{name}]");
        if !ctx.user_lock_in_inputs {
            return Err(CidError::UnknownBranch.into());
        }
        // User-authorized path: exact refund only; fee comes from user inputs.
        let refund = ctx.refund_output.ok_or(CidError::RefundMissing)?;
        let asset = ctx.asset.as_ref().ok_or(CidError::ZeroAsset)?;
        if !refund_assets_match_exact(refund, asset)? {
            return Err(CidError::RefundAssetMismatch.into());
        }
        let args = ctx.args.as_ref().ok_or(CidError::ArgsInvalid)?;
        let timeout_blocks = load_process_timeout_from_cell_dep(&args.process_type_hash)?;
        let pack = load_pack_block_number()?;
        let judge = load_judge_block_number()?;
        if judge < pack || judge - pack < timeout_blocks {
            return Err(CidError::TimeoutNotReached.into());
        }
        Ok(None)
    }
}
