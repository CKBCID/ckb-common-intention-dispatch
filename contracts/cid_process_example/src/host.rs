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
use ckb_ssri_std::syscalls::{native, SysError};
use ckb_std::ckb_types::{
    packed::{Byte32, CellOutput, CellOutputReader, Header, OutPoint},
    prelude::{Entity, Reader},
};

/// Cell loaded from the SSRI host by out point.
#[derive(Clone, Debug)]
pub struct HostCell {
    pub output: CellOutput,
    pub data: Vec<u8>,
}

// Small responses need one syscall. Cap the retry before allocating any
// host-reported size, including when the live cell differs from the index.
fn bounded_read(
    limit: usize,
    read: impl Fn(&mut [u8]) -> Result<usize, SysError>,
) -> Result<Vec<u8>, ProcessError> {
    let mut small = [0; 512];
    match read(&mut small) {
        Ok(n) => Ok(small[..n].to_vec()),
        Err(SysError::LengthNotEnough(size)) if size <= limit => {
            let mut buf = Vec::new();
            buf.try_reserve_exact(size)
                .map_err(|_| ProcessError::HostQueryFailed)?;
            buf.resize(size, 0);
            let n = read(&mut buf).map_err(|_| ProcessError::HostQueryFailed)?;
            buf.truncate(n);
            Ok(buf)
        }
        _ => Err(ProcessError::HostQueryFailed),
    }
}

pub fn live_output(op: &OutPoint) -> Result<CellOutput, ProcessError> {
    let bytes = bounded_read(96 * 1024, |buf| {
        native::find_cell_by_out_point(buf, op.as_slice())
    })?;
    CellOutputReader::verify(&bytes, false).map_err(|_| ProcessError::HostQueryFailed)?;
    Ok(CellOutput::new_unchecked(bytes.into()))
}

pub fn state_data(op: &OutPoint) -> Result<Vec<u8>, ProcessError> {
    // Leave room for the packed transaction and its intermediate copies.
    bounded_read(32 * 1024, |buf| {
        native::find_cell_data_by_out_point(buf, op.as_slice())
    })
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
