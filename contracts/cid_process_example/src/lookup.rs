//! State discovery using only the standard SSRI indexer and live-cell calls.
extern crate alloc;

use crate::{type_hash::candidate_hash, ProcessError};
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
const BUCKETS: usize = 8192;
const NONE: u16 = u16::MAX;

struct Candidate {
    prefix: [u8; 16],
    op: [u8; 36],
    next: u16,
}

// Mix the transaction hash with the output index so outputs of the same
// transaction spread across buckets. Only full outpoint equality is a hit.
fn bucket(op: &[u8; 36]) -> usize {
    let tx = u16::from_le_bytes([op[0], op[1]]);
    let index = u16::from_le_bytes([op[32], op[33]]);
    usize::from(tx ^ index) % BUCKETS
}

// Shared across all searches, including oversize retries and code resolution.
// Reserve cycles for the binary hash, live reads and transaction construction.
#[derive(Default)]
pub struct Lookup {
    requests: usize,
    cells: usize,
    hashes: usize,
    // A prefix only selects a live-read candidate. Authentication always
    // checks the full live type hash and binary. 54 * 4608 fits a 256 KiB block.
    candidates: Vec<Candidate>,
    searched: Vec<Script>,
    fallback_start: usize,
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
        visited: Option<&[u16]>,
    ) -> Result<Option<OutPoint>, ProcessError> {
        let mut comparisons = 0;
        let mut buf = Vec::new();
        buf.try_reserve_exact(96 * 1024)
            .map_err(|_| HostQueryFailed)?;
        buf.resize(96 * 1024, 0);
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
            'cells: for i in 0..count {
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
                let Ok(typ) = typ.try_into() else {
                    continue;
                };
                let op: [u8; 36] = field(cell, 2, 5)?.try_into().map_err(|_| HostQueryFailed)?;
                // The host may order TYPE_ID cells by position, independently
                // of args. Only skip actual outpoints from the fallback scan.
                if let Some(heads) = visited {
                    let mut pos = heads[bucket(&op)];
                    while pos != NONE {
                        // Bound work even for deliberately colliding outpoints.
                        comparisons += 1;
                        if comparisons > 2 * MAX_CELLS {
                            return Err(HostQueryFailed);
                        }
                        let candidate = &self.candidates[pos as usize];
                        if candidate.op == op {
                            continue 'cells;
                        }
                        pos = candidate.next;
                    }
                }
                self.hashes += 1;
                if self.hashes > MAX_HASHES {
                    return Err(HostQueryFailed);
                }
                let digest = candidate_hash(typ);
                if visited.is_none() {
                    self.candidates.push(Candidate {
                        prefix: digest[..16].try_into().unwrap(),
                        op,
                        next: NONE,
                    });
                }
                if digest == *hash {
                    return OutPoint::from_slice(&op)
                        .map(Some)
                        .map_err(|_| HostQueryFailed);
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
            None,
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
            self.candidates = Vec::new();
            return Ok(op);
        }
        let data1 = Script {
            code_hash: self.data_hash()?,
            hash_type: 2,
            args: Vec::new(),
        };
        if data1 != lock {
            if let Some(op) = self.by_lock(hash, &data1)? {
                self.candidates = Vec::new();
                return Ok(op);
            }
        }
        // Other Type deployments cannot be derived from a binary hash.
        self.fallback_start = self.candidates.len();
        let fallback = SearchKey {
            script: type_id(),
            script_type: ScriptType::Type,
            with_data: Some(false),
            ..Default::default()
        };
        self.scan(fallback, hash, None)?
            .ok_or(ProcessError::ReadFailed)
    }

    fn code_cell(&mut self, hash: &[u8; 32], size: u64) -> Result<Option<OutPoint>, ProcessError> {
        for candidate in &self.candidates {
            if candidate.prefix == hash[..16] {
                let op = OutPoint::from_slice(&candidate.op).map_err(|_| HostQueryFailed)?;
                if matches_type(&op, hash)? {
                    return Ok(Some(op));
                }
            }
        }
        // Exhausted lock prefixes are already excluded by scan.
        let mut heads = vec![NONE; BUCKETS];
        for (i, candidate) in self
            .candidates
            .iter_mut()
            .enumerate()
            .skip(self.fallback_start)
        {
            let head = &mut heads[bucket(&candidate.op)];
            candidate.next = *head;
            *head = i as u16;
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
        if let Some(op) = self.scan(key, hash, Some(&heads))? {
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
                self.candidates = Vec::new();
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
    let output = crate::host::live_output(op)?;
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
