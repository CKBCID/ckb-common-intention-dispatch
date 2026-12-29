//! Process SDK wrappers over ckb-ssri-std host queries (mockable in the offline VM).
//!
//! Backend authors: implement the same syscall numbers / encodings documented in
//! `docs/ssri-backend-interface.md` (ckb-ssri-std catalog).

#![allow(dead_code)] // SDK surface for Process authors / future assemble paths

extern crate alloc;

use crate::ProcessError;
use alloc::vec::Vec;
use ckb_ssri_std::high_level::{
    find_cell_by_out_point, find_cell_data_by_out_point, get_block_hash, get_cells,
    get_header_by_number,
};
use ckb_ssri_std::indexer::{Order, SearchKey};
use ckb_std::ckb_types::packed::{Byte32, CellOutput, Header, OutPoint};
use ckb_std::ckb_types::prelude::Entity;

/// Cell loaded from the SSRI host by out point.
#[derive(Clone, Debug)]
pub struct HostCell {
    pub output: CellOutput,
    pub data: Vec<u8>,
}

pub fn get_cell_by_out_point(out_point: &OutPoint) -> Result<HostCell, ProcessError> {
    let output =
        find_cell_by_out_point(out_point.clone()).map_err(|_| ProcessError::HostQueryFailed)?;
    let data = find_cell_data_by_out_point(out_point.clone())
        .map_err(|_| ProcessError::HostQueryFailed)?;
    Ok(HostCell { output, data })
}

/// Indexer `get_cells` with explicit order and opaque cursor.
///
/// `order` is [`Order::Asc`] / [`Order::Desc`]. `last_cursor` is an opaque
/// indexer cursor of arbitrary length (empty = first page); pass through
/// `Pagination.last_cursor` from the previous page unchanged.
pub fn get_cells_by_search_key(
    search_key: &SearchKey,
    order: Order,
    limit: u64,
    last_cursor: &[u8],
) -> Result<ckb_ssri_std::indexer::Pagination, ProcessError> {
    get_cells(search_key, order, limit, last_cursor).map_err(|_| ProcessError::HostQueryFailed)
}

/// Tip / header helpers. Pass the tip height the backend advertises (or a
/// header-dep height from the draft tx).
pub fn header_by_number(block_number: u64) -> Result<Header, ProcessError> {
    get_header_by_number(block_number).map_err(|_| ProcessError::HostQueryFailed)
}

pub fn block_hash(block_number: u64) -> Result<Byte32, ProcessError> {
    get_block_hash(block_number).map_err(|_| ProcessError::HostQueryFailed)
}

/// CID extension: resolve a live built-in TYPE_ID by its full script hash.
pub fn find_type_id(hash: &[u8; 32]) -> Result<Option<OutPoint>, ProcessError> {
    let mut bytes = [0u8; OutPoint::TOTAL_SIZE];
    let mut len = bytes.len();
    let errno: usize;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") bytes.as_mut_ptr() => errno,
            in("a1") &mut len,
            in("a2") hash.as_ptr(),
            in("a7") 2387usize,
        );
    }
    match errno {
        0 if len == bytes.len() => OutPoint::from_slice(&bytes)
            .map(Some)
            .map_err(|_| ProcessError::HostQueryFailed),
        2 => Ok(None),
        _ => Err(ProcessError::HostQueryFailed),
    }
}

/// CID extension: check whether a lock code reference resolves to this guest.
pub fn matches_program(hash: &[u8; 32], hash_type: u8) -> Result<bool, ProcessError> {
    let errno: usize;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") hash.as_ptr() => errno,
            in("a1") usize::from(hash_type),
            in("a7") 2397usize,
        );
    }
    match errno {
        0 => Ok(true),
        2 => Ok(false),
        _ => Err(ProcessError::HostQueryFailed),
    }
}
