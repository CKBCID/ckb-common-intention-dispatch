//! State discovery using only the standard SSRI indexer and live-cell calls.
extern crate alloc;

use crate::{host, ProcessError};
use alloc::{vec, vec::Vec};
use cid_protocol::TYPE_ID_CODE_HASH;
use ckb_ssri_std::{
    indexer::{Order, Script, ScriptType, SearchKey, SearchKeyFilter},
    syscalls::{native, SysError},
};
use ckb_std::ckb_types::{packed::OutPoint, prelude::Entity};
use ProcessError::HostQueryFailed;

const PAGE: u64 = 256;
const MAX_REQUESTS: usize = 96;
const MAX_CELLS: usize = 9_600;
const MAX_HASHES: usize = 4_608;

// Shared across all searches, including oversize retries and code resolution.
// Reserve cycles for the binary hash, live reads and transaction construction.
#[derive(Default)]
pub struct Lookup {
    requests: usize,
    cells: usize,
    hashes: usize,
    data_hash: Option<[u8; 32]>,
}

fn word(bytes: &[u8], offset: usize) -> Result<usize, ProcessError> {
    let raw = bytes.get(offset..offset + 4).ok_or(HostQueryFailed)?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()) as usize)
}

// Read one field of a Molecule table or dynvec without allocating the other
// fields. Only a candidate outpoint is trusted enough to request a live read.
fn field(bytes: &[u8], index: usize, count: usize) -> Result<&[u8], ProcessError> {
    let start = word(bytes, 4 + 4 * index)?;
    let end = if index + 1 == count {
        bytes.len()
    } else {
        word(bytes, 8 + 4 * index)?
    };
    if start < 4 + 4 * count || word(bytes, 0)? != bytes.len() {
        return Err(HostQueryFailed);
    }
    bytes.get(start..end).ok_or(HostQueryFailed)
}

impl Lookup {
    fn scan(
        &mut self,
        key: SearchKey,
        hash: &[u8; 32],
        searched: &[&Script],
    ) -> Result<Option<OutPoint>, ProcessError> {
        let mut buf = vec![0; 96 * 1024];
        let mut cursor = Vec::new();
        let mut limit = PAGE;
        loop {
            let len = loop {
                self.requests += 1;
                if self.requests > MAX_REQUESTS {
                    return Err(HostQueryFailed);
                }
                match native::get_cells(&mut buf, &key, Order::Asc, limit, &cursor) {
                    Ok(n) => break n,
                    Err(SysError::LengthNotEnough(_)) if limit > 1 => limit /= 2,
                    _ => return Err(HostQueryFailed),
                }
            };
            let page = &buf[..len];
            let objects = field(page, 0, 2)?;
            let cursor_bytes = field(page, 1, 2)?;
            let next = cursor_bytes.get(4..).ok_or(HostQueryFailed)?;
            if word(cursor_bytes, 0)? != next.len() || word(objects, 0)? != objects.len() {
                return Err(HostQueryFailed);
            }
            if objects.len() == 4 {
                return Ok(None);
            }
            let header = word(objects, 4)?;
            if header < 8
                || header % 4 != 0
                || header > objects.len()
                || header / 4 - 1 > limit as usize
            {
                return Err(HostQueryFailed);
            }
            let count = header / 4 - 1;
            for i in 0..count {
                self.cells += 1;
                if self.cells > MAX_CELLS {
                    return Err(HostQueryFailed);
                }
                let cell = field(objects, i, count)?;
                let output = field(cell, 0, 5)?;
                // The compatibility search can encounter the same cells again.
                // Avoid paying for a second script hash after exhausting a lock.
                if !searched.is_empty() {
                    let lock = field(output, 1, 3)?;
                    if searched.iter().any(|script| {
                        lock.get(16..48) == Some(&script.code_hash)
                            && lock.get(48) == Some(&script.hash_type)
                    }) {
                        continue;
                    }
                }
                let typ = field(output, 2, 3)?;
                // Packed Script table, 32-byte code hash, hash type, Bytes(32).
                if typ.len() != 85 {
                    continue;
                }
                self.hashes += 1;
                if self.hashes > MAX_HASHES {
                    return Err(HostQueryFailed);
                }
                if ckb_hash::blake2b_256(typ) == *hash {
                    return OutPoint::from_slice(field(cell, 2, 5)?)
                        .map(Some)
                        .map_err(|_| HostQueryFailed);
                }
            }
            if next.is_empty() {
                return Ok(None);
            }
            if next == cursor {
                return Err(HostQueryFailed);
            }
            cursor.clear();
            cursor.extend_from_slice(next);
        }
    }

    fn data_hash(&mut self) -> Result<[u8; 32], ProcessError> {
        if let Some(hash) = self.data_hash {
            return Ok(hash);
        }
        let hash = ckb_hash::blake2b_256(program()?);
        self.data_hash = Some(hash);
        Ok(hash)
    }

    fn by_lock(
        &mut self,
        hash: &[u8; 32],
        lock: &Script,
    ) -> Result<Option<OutPoint>, ProcessError> {
        self.scan(
            SearchKey {
                script: lock.clone(),
                script_type: ScriptType::Lock,
                filter: Some(SearchKeyFilter {
                    script: Some(type_id()),
                    ..Default::default()
                }),
                with_data: Some(false),
                ..Default::default()
            },
            hash,
            &[],
        )
    }

    pub fn state(&mut self, hash: &[u8; 32], lock: Script) -> Result<OutPoint, ProcessError> {
        if let Some(op) = self.by_lock(hash, &lock)? {
            return Ok(op);
        }
        let data1 = Script {
            code_hash: self.data_hash()?,
            hash_type: 2,
            args: Vec::new(),
        };
        if data1 != lock {
            if let Some(op) = self.by_lock(hash, &data1)? {
                return Ok(op);
            }
        }
        // Other Type deployments cannot be derived from a binary hash.
        let fallback = SearchKey {
            script: type_id(),
            script_type: ScriptType::Type,
            with_data: Some(false),
            ..Default::default()
        };
        self.scan(fallback, hash, &[&lock, &data1])?
            .ok_or(ProcessError::ReadFailed)
    }

    pub fn matches_program(
        &mut self,
        hash: &[u8; 32],
        hash_type: u8,
    ) -> Result<bool, ProcessError> {
        match hash_type {
            0 | 2 | 4 => Ok(self.data_hash()? == *hash),
            1 => {
                let binary = program()?;
                let size = binary.len() as u64;
                let key = SearchKey {
                    script: type_id(),
                    script_type: ScriptType::Type,
                    filter: Some(SearchKeyFilter {
                        output_data_len_range: Some([size, size + 1]),
                        ..Default::default()
                    }),
                    with_data: Some(false),
                    ..Default::default()
                };
                let Some(op) = self.scan(key, hash, &[])? else {
                    return Ok(false);
                };
                let code = host::get_cell_by_out_point(&op)?;
                Ok(code.output.type_().to_opt().is_some_and(|typ| {
                    typ.code_hash().as_slice() == TYPE_ID_CODE_HASH
                        && typ.hash_type().as_slice() == [1]
                        && typ.args().raw_data().len() == 32
                        && typ.calc_script_hash().as_slice() == hash
                }) && code.data == binary)
            }
            _ => Ok(false),
        }
    }
}

fn type_id() -> Script {
    Script {
        code_hash: TYPE_ID_CODE_HASH,
        hash_type: 1,
        args: Vec::new(),
    }
}

// scripts/map_program.py maps the complete ELF read-only, including the
// initial writable data and section table. Read its PT_LOAD file length.
fn program() -> Result<&'static [u8], ProcessError> {
    const BASE: usize = 0x200000;
    // SAFETY: the build reserves this address for the ELF mirror in CKB-VM.
    let header = unsafe { core::slice::from_raw_parts(BASE as *const u8, 4096) };
    if !header.starts_with(b"\x7fELF") {
        return Err(HostQueryFailed);
    }
    let start = word(header, 32)?;
    let count = u16::from_le_bytes([header[56], header[57]]) as usize;
    for i in 0..count {
        let pos = start + 56 * i;
        if word(header, pos)? == 1 && word(header, pos + 16)? == BASE {
            let len = word(header, pos + 32)?;
            if !(4096..=0x100000).contains(&len) {
                return Err(HostQueryFailed);
            }
            // SAFETY: this PT_LOAD covers the entire file at BASE.
            return Ok(unsafe { core::slice::from_raw_parts(BASE as *const u8, len) });
        }
    }
    Err(HostQueryFailed)
}
