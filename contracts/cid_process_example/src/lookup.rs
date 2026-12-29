//! State discovery using only the standard SSRI indexer and live-cell calls.
extern crate alloc;

use crate::ProcessError;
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
    // A prefix only selects a live-read candidate. Authentication always
    // checks the full live type hash and binary. 52 * 4608 fits a 256 KiB block.
    candidates: Vec<([u8; 16], [u8; 36])>,
    searched: Vec<Script>,
    through: Option<[u8; 32]>,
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
        resolving_code: bool,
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
                if !self.searched.is_empty() {
                    let lock = field(output, 1, 3)?;
                    if self.searched.iter().any(|script| {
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
                // TYPE_ID prefix results are ordered by args. Everything
                // through the State was cached, including earlier lock scans.
                let args = &typ[53..];
                if self
                    .through
                    .as_ref()
                    .is_some_and(|end| args <= end.as_slice())
                {
                    continue;
                }
                self.hashes += 1;
                if self.hashes > MAX_HASHES {
                    return Err(HostQueryFailed);
                }
                let digest = ckb_hash::blake2b_256(typ);
                if digest == *hash {
                    if !resolving_code && matches!(key.script_type, ScriptType::Type) {
                        self.through = Some(args.try_into().unwrap());
                    }
                    return OutPoint::from_slice(field(cell, 2, 5)?)
                        .map(Some)
                        .map_err(|_| HostQueryFailed);
                }
                if !resolving_code {
                    let op = field(cell, 2, 5)?.try_into().map_err(|_| HostQueryFailed)?;
                    self.candidates.push((digest[..16].try_into().unwrap(), op));
                }
            }
            if len <= buf.len() / 2 {
                limit = PAGE.min(limit * 2);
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
        let result = self.scan(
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
            false,
        )?;
        if result.is_none() {
            self.searched.push(lock.clone());
        }
        Ok(result)
    }

    pub fn state(&mut self, hash: &[u8; 32], lock: Script) -> Result<OutPoint, ProcessError> {
        self.candidates
            .try_reserve_exact(MAX_HASHES)
            .map_err(|_| HostQueryFailed)?;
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
        self.scan(fallback, hash, false)?
            .ok_or(ProcessError::ReadFailed)
    }

    fn code_cell(&mut self, hash: &[u8; 32], size: u64) -> Result<Option<OutPoint>, ProcessError> {
        // Release the cache before allocating a page or reading the binary.
        for (prefix, op) in core::mem::take(&mut self.candidates) {
            if prefix == hash[..16] {
                let op = OutPoint::from_slice(&op).map_err(|_| HostQueryFailed)?;
                if matches_type(&op, hash)? {
                    return Ok(Some(op));
                }
            }
        }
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
        if let Some(op) = self.scan(key, hash, true)? {
            if matches_type(&op, hash)? {
                return Ok(Some(op));
            }
        }
        Ok(None)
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
                let Some(op) = self.code_cell(hash, binary.len() as u64)? else {
                    return Ok(false);
                };
                // Bound the live read even when an indexed cell has changed.
                let mut data = Vec::new();
                data.try_reserve_exact(binary.len())
                    .map_err(|_| HostQueryFailed)?;
                data.resize(binary.len(), 0);
                match native::find_cell_data_by_out_point(&mut data, op.as_slice()) {
                    Ok(n) => Ok(n == binary.len() && data == binary),
                    Err(SysError::LengthNotEnough(_)) => Ok(false),
                    Err(_) => Err(HostQueryFailed),
                }
            }
            _ => Ok(false),
        }
    }
}

fn matches_type(op: &OutPoint, hash: &[u8; 32]) -> Result<bool, ProcessError> {
    let output = ckb_ssri_std::high_level::find_cell_by_out_point(op.clone())
        .map_err(|_| HostQueryFailed)?;
    Ok(output.type_().to_opt().is_some_and(|typ| {
        typ.code_hash().as_slice() == TYPE_ID_CODE_HASH
            && typ.hash_type().as_slice() == [1]
            && typ.args().raw_data().len() == 32
            && typ.calc_script_hash().as_slice() == hash
    }))
}

fn type_id() -> Script {
    Script {
        code_hash: TYPE_ID_CODE_HASH,
        hash_type: 1,
        args: Vec::new(),
    }
}

// The linker provides the original mapped ELF header even in raw Cargo
// builds. Inspect it before touching the optional read-only file mirror.
fn program() -> Result<&'static [u8], ProcessError> {
    const BASE: u64 = 0x200000;
    extern "C" {
        static __ehdr_start: [u8; 4096];
    }
    // SAFETY: LLD defines __ehdr_start in the first readable PT_LOAD.
    // Packaging also checks that it contains the full header page.
    let header = unsafe { &__ehdr_start };
    if !header.starts_with(b"\x7fELF\x02\x01") || header[54..56] != 56u16.to_le_bytes() {
        return Err(HostQueryFailed);
    }
    let start = u64::from_le_bytes(header[32..40].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes([header[56], header[57]]) as usize;
    let table = header
        .get(start..)
        .and_then(|bytes| bytes.get(..count * 56))
        .ok_or(HostQueryFailed)?;
    for entry in table.as_chunks::<56>().0 {
        let value = |i| u64::from_le_bytes(entry[i..i + 8].try_into().unwrap());
        let len = value(32);
        if word(entry, 0)? == 1
            && word(entry, 4)? == 4
            && value(8) == 0
            && value(16) == BASE
            && value(40) == len
            && value(48) == 4096
            && (4096..=192 * 1024).contains(&len)
        {
            // SAFETY: the loader mapped this read-only PT_LOAD from file offset zero.
            return Ok(unsafe { core::slice::from_raw_parts(BASE as *const u8, len as usize) });
        }
    }
    Err(HostQueryFailed)
}
