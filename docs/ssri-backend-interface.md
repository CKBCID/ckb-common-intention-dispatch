# SSRI backend interface (Process assemble + host query)

The [Process SSRI methods](../README.md#ssri) let an off-chain host run
the bundled Process in CKB-VM. This guide covers the state the host
must provide, the call sequence and the wire format.

## Process state cell

| Field | Value |
|-------|--------|
| **lock** | Process contract, referenced by its **code Type ID** (`hash_type = type`) |
| **type** | Built-in **TYPE_ID** script (`code_hash = TYPE_ID`, `hash_type = type`, unique args) |
| **identity** | Script hash of the TYPE_ID type script (= Intention `process_type_hash`) |
| **data** | `serde_molecule` table whose **first field** is `timeout_blocks: u64` |

For [settlement](cid-verification.md#settlement), CID checks that the
chosen type hash appears in both inputs and outputs. Process Verify
enforces the application rules, including `TYPE_ID` continuity and the
restriction on reusing the same Type ID on unrelated outputs.

**Timeout is Process-configured.** CID `timeout_burn` reads `timeout_blocks`
from this state cell in **CellDep** (never Input/Output), located by type
script hash == the Intention's `process_type_hash`. The cell must therefore be
attached as a CellDep on every timeout reclaim; a missing or undecodable state
cell fails closed. This replaces the old fixed `TIMEOUT_BLOCKS = 10800`
constant — a breaking change that does not preserve old live Intentions.

**Process lock args** encode CID Intention lock identity plus an instance salt:

`cid_code_hash[32] || cid_hash_type[1] || instance_salt[0..]`. On-chain Verify
(and assemble, which reads the live Process state cell) count an Intention as
ours only when its lock `code_hash`/`hash_type` match those fields **and**
`process_type_hash` equals this Process TYPE_ID. `Process.handle` stays
business-only (no Process state). Args must be distinct per live instance.

**Creation:** CKB builds lock groups from inputs, so an output-only Process lock
on first mint never runs `verify_create`. Creation tools (CLI / deploy) must
validate Process **lock** + **TYPE_ID** shape off-chain; on-chain Process lock
checks run on **spend** (Transfer).

## DigestOk transaction shape

```
inputs:
  - Intention cell(s)   (CID lock; optional xUDT type)
  - Process state cell  (Process lock + TYPE_ID type)
  - optional counterparty / fee cells added by Process

outputs:
  - Process state cell recreate (same TYPE_ID type; lock stays Process)
  - beneficiary / asset cells required by the Process
  - optional change

cell_deps / header_deps / witnesses:
  - filled by Process.assemble as needed (example may leave `cell_deps` empty)
```

**Example submit path (host merge):** the sample Process guest may return a
complete molecule `Transaction` with **empty** `cell_deps`. The calculator /
sequencer then merges required code deps (CID, Process, xUDT — first-wins by
out_point) and **re-sizes the Process recreate fee** to
`FeeRate(FEE_RATE).fee(serialized_size_in_block)` on the **final** molecule
(including those deps). Witness encodings and non-fee fields stay as returned
by assemble; do not invent inputs/outputs. Other Processes may emit their own
deps — ownership of `cell_deps` remains an open implementation choice; this
repo’s example keeps host-merge + post-merge fee adjust.

## Sequencer flow (new_context → batch → handle → assemble)

1. Call `Process.new_context` for the initial opaque context.
2. Read `Process.batch` for scan order and `handle_size`. `handle_size` is
   only the per-call throughput of one `Process.handle` invocation.
3. Scan the Process's live Intentions from the sequencer cursor according to
   the plan. [`intention_process_type_id`](../crates/cid-intention-filter/src/route.rs)
   checks the configured CID code Type ID and `hash_type = type`, then
   extracts `process_type_hash`. Route each cell to that Process.
4. One backend tick feeds `Process.handle` across those live Intentions,
   carrying the same context, in chunks of at most `handle_size`. Keep the
   returned `HandleResult.context` for the next call. Stop feeding when the
   scan is exhausted, or when handle returns `assemble = 1`.
5. After a tick has scanned every live Intention, the backend defaults to
   calling `Process.assemble`. Handle does not need to signal that. If
   handle returned `assemble = 1` earlier, assemble may run before the scan
   finishes. Empty assemble output skips this round. Otherwise, finalize
   the proposed transaction as described above.

Other Processes may be able to assemble before every on-chain Intention has
been seen. Orderbook generally cannot know whether a trade is possible until
later Intents are seen, so it should leave `assemble = 0` unless it can
prove otherwise. The example payment Process always returns `assemble = 0`.

The [Process calculator](../calculator/process/src/lib.rs#L510-L564) already
has the candidate cells. It checks the batch plan and the supplied state
before creating a context, feeds handle in `handle_size` chunks, honors an
early-assemble flag, and otherwise assembles after the supplied list is
exhausted. Its submit helpers report a skipped round as an error because
the caller requested an assembled transaction.

The [Process calculator](../calculator/process/src/lib.rs#L510-L564) already
has the candidate cells. It checks the batch plan and the supplied state
before creating a context. Its submit helpers report a skipped round as
an error because the caller requested an assembled transaction.

## SSRI methods

### `Process.new_context`

- **stdin:** empty
- **stdout:** opaque context bytes (Process-owned serde)

### `Process.batch`

- **stdin:** empty
- **stdout:** molecule table `BatchPlan { max_intentions: u32, order: Order, handle_size: u32 }`
  via `serde_molecule::to_vec(..., false)`
- **Order:** molecule union — `Asc = 0`, `Desc = 1` (ckb-indexer order)
- **`handle_size`:** maximum Intentions in one `Process.handle` call. It is
  not a tick-level scan cap.
- Example Process: `max_intentions = 4`, `order = Asc`, `handle_size = 4`

### `Process.handle`

- **argv:** `argv[0]` is the hex SSRI method id; parameters are hex-encoded
  argv slots, because Molecule bytes contain `0x00` and raw argv would not
  round-trip:
  - `argv[1]` — current opaque context bytes
  - `argv[2]` — molecule [`IntentionList`](../crates/cid-intention-filter/src/filter.rs)
    via `encode_intention_list`: a single-field table wrapping a dynvec of
    `IntentionCell { out_point, output, data, confirmation_block_number }` —
    packed molecule `OutPoint` / `CellOutput`, cell data, and the block height
    that confirmed the cell
  - **stdin is empty** and is not read by the guest
  - **Callers must route first**
- **stdout:** molecule table `HandleResult { context: Bytes, assemble: u8 }`
  via `serde_molecule::to_vec(..., false)` (`is_struct = false`, same style
  as `BatchPlan`). Helpers: `encode_handle_result` / `decode_handle_result`.
  - `assemble = 0`: continue scanning
  - `assemble = 1`: the scan is not finished, but the current context may
    enter Assemble now
  - any other `assemble` value is invalid
- **Semantics:** Process picks which Intentions to keep in context; sequencer
  does not interpret context. After a full scan the host assembles even if
  every handle returned `assemble = 0`. Example Process drops non-accepted
  cells, aborts if context would exceed `max_intentions`, and returns
  `assemble = 0`.

`confirmation_block_number` is the height that confirmed the Intention cell. It
is the first-order time whenever the payload's `order_time` is 0, so the
sequencer must feed it from indexer metadata — never a hardcoded zero. The
sequencer must also stop dropping lock-identical Intentions during discovery;
same-lock cells reach `handle` and the settlement-stage limits apply instead.

`HANDLE_STDIN_MAX` (64 KiB) remains exported only for the legacy stdin
transport (`ProcessExecutor::handle_bytes`), which the argv-only example guest
rejects. It is not a protocol limit: argv sizing is the host's budget
(executor `MAX_HOST_BUFFER`).

Business reason codes (shared with on-chain Verify / assemble classification):

| Reason | Code | Meaning |
|--------|------|---------|
| `FILTER_ACCEPTED` | 0 | Meets this Process's business requirements |
| `FILTER_MALFORMED_CELL` | 1 | Packed `CellOutput` / framing invalid |
| `FILTER_RESERVED_2` | 2 | Reserved (was ownership / not-Intention) |
| `FILTER_RESERVED_3` | 3 | Reserved (was process mismatch) |
| `FILTER_UNSUPPORTED_ASSET` | 4 | Unsupported type or asset data |
| `FILTER_DEPOSIT_BELOW_MINIMUM` | 5 | CKB deposit below Process minimum |
| `FILTER_MALFORMED_DIGEST` | 6 | Payload / digest undecodable for this Process |
| `FILTER_UNSUPPORTED_ACTION` | 7 | Action not supported (reserved) |

Example Process **business** classification is shared with assemble / on-chain
verify via `crates/cid-process-example-policy` (`classify_intention`).

`Process.handle` has no Process state cell and cannot learn its own lock
`code_hash`, so it does **not** reject beneficiaries that reuse the Process
binary as lock. Assemble and Verify do (via
`classify_intention_excluding_process_lock`).

### `Process.assemble`

- **argv:** `argv[1]` — final opaque context bytes (hex); stdin is not read
- **stdout:** empty = none (skip round); otherwise packed molecule `Transaction`
  with `inputs`, `outputs`, `outputs_data`, `cell_deps`, `header_deps`,
  `witnesses`. The example guest may leave `cell_deps` empty; the host merges
  submit deps and adjusts fee (see above) before broadcast.

The example uses the standard `get_cells` syscall (2367). It searches the
configured Process lock prefix first, then the rebuilt guest's Data1 lock
prefix. Both searches filter for built-in TYPE_ID cells and omit cell data.
The guest hashes 85-byte packed type scripts directly from each page with a
single-block implementation of CKB BLAKE2b-256. On a match it loads the live
output and data by out point and verifies the built-in TYPE_ID, 32-byte args
and full script hash against the Intention's `process_type_hash`. Live script
hashes use the standard CKB hasher.

The context contains a hash, without the type script args needed for an exact
indexer query. For other deployments the guest falls back to TYPE_ID pages,
skipping locks already searched. This can still scan the whole TYPE_ID index
for a missing State. All searches in one assembly share limits of 96 indexer
requests (including retries), 9,600 entries and 4,608 candidate script hashes.
The guest requests up to 256 entries and halves the page size if the packed
response exceeds 96 KiB. A page using at most half the buffer doubles the
next limit up to 256. Exhausting a limit, a stalled cursor or a host error
returns `HostQueryFailed` (36). A completed search without a State returns
`ReadFailed` (20). A sufficiently late State can exceed these limits. An
unbounded population would require an indexed lookup by script hash or
additional State information from the caller.

The default build trusts the recorded testnet Process code Type ID. To trust
a different deployment set `CID_PROCESS_EXAMPLE_CODE_HASH` (64 hex digits,
optionally prefixed with `0x`) and `CID_PROCESS_EXAMPLE_HASH_TYPE` (`type`,
`data`, `data1` or `data2`, default `type`). This explicit pair bypasses
binary verification. Other Data, Data1 and Data2 locks must match the actual
guest data hash. For other Type locks the guest caches a 16-byte hash prefix
and out point for each candidate hashed during State discovery. A prefix
match only triggers a live read. If the code was not seen, a binary-length
filtered TYPE_ID query skips exhausted lock prefixes and exact outpoints
already hashed in the fallback search. This works with chronological and
script-args ordering. A bucket collision requires a full outpoint comparison.
The guest allows 19,200 comparisons during code lookup before returning
error 36. Revisited entries still count toward the entry and request limits.
The guest verifies the full live TYPE_ID script hash and compares the entire
live code with the guest in both paths.

The guest releases the candidate cache on a configured or Data1 lookup hit,
before reading the code binary, and before fetching State data. Live State
and code cell outputs are limited to 96 KiB each. State data is limited to
32 KiB to leave room for transaction construction. Oversized reads return
error 36.

These limits are empirical safeguards under the 70M cycle cap. Recheck the
four-Intention stress case on the packaged guest when changing the toolchain
or lookup logic. VM cycle counts depend on rustc code generation, binary size,
the assembly context and how the indexer fills its pages.

Offline callers using `ProcessExecutor::assemble_from_cells` can supply just
State in `host_cells` and Intentions in `feed` for configured locks and
matching data-hash locks. **For any other Type lock, also supply its live
TYPE_ID code cell in `host_cells`**, including the output, out point and
complete binary as data. The example calculator seeds these cells from
`AssembleExtras.cell_deps`. Keep the code cell out of `feed`. A Type hash
identifies a script whose cell data can change on upgrade. State and
Intentions alone cannot establish which binary that script currently
selects. A completed search with no code cell or a binary mismatch returns
`ProcessLockMismatch` (42).

Use the Process artifact in `build/release` from `make build`. Its Python 3
packaging step replaces the unused ELF GNU stack header with a read-only
load segment at 0x200000 covering the complete file. This lets the guest
read the original bytes, including initial writable data and section headers,
without a VM extension or a self-referential hash. Packaging and the guest
limit the file to 192 KiB so the code read fits a 256 KiB allocator block
after releasing the candidate cache. The guest checks the original ELF
header via the linker symbol `__ehdr_start` before accessing the mirror.
A raw Cargo artifact lacks this mapping and returns error 36 when the
guest needs its binary.

The guest recreates the Process cell (capacity minus a guest-side fee estimate),
emits one beneficiary per kept Intention, and attaches one empty witness per
input. After host dep merge, fee must match the **final** molecule length
(`serialized_size_in_block = molecule_len + 4`). If fee would drop the state
cell below occupied capacity, assemble / fee adjust fails with
`CapacityInsufficient` (37).

The example pays the fee from the Process state. The calculator rejects a
non-empty `funding_cells` list before calling the guest. `Process.handle` skips
individual CKB Intentions below `MIN_DEPOSIT_CAPACITY`. If none are eligible,
`Process.assemble` returns `None` and the calculator reports a skipped round.
Otherwise, assembly reloads the selected live cells and returns
`DepositBelowMinimum` (39) if a selected CKB deposit falls below the minimum.
On-chain Process lock Verify also enforces the minimum for its own DigestOk
CKB inputs.

## Host-query syscalls (ckb-ssri-std)

Process SDK wrappers live in `contracts/cid_process_example/src/host.rs` and
call **ckb-ssri-std** native-injection syscalls. The offline executor exposes the
same catalog through the `HostQuery` trait in `crates/cid-process-executor`.

| Syscall | Number | Purpose |
|---------|--------|---------|
| `find_cell_by_out_point` | 2287 | `CellOutput` molecule for an out point |
| `find_cell_data_by_out_point` | 2297 | cell data bytes |
| `get_live_cell` | 2317 | molecule live cell (optional richer path) |
| `get_header` | 2327 | header by hash |
| `get_header_by_number` | 2337 | header by number (tip / deps) |
| `get_block_hash` | 2347 | block hash by number (tip probe) |
| `get_cells` | 2367 | indexer search with the requested order and cursor |
| `get_transaction` | 2377 | CID extension: serde_molecule `TransactionQueryResult` `{ block_number: u64, transaction: Vec<u8> }` for a 32-byte tx hash (`a2` = hash pointer, `a3` = 32), `syscall_load` convention like `get_header`. `transaction` is the packed molecule `Transaction`. Return errno: `0` success, `1` bad args, `2` item missing (unknown / not committed), `5` transient host/RPC failure (guest must abort the SSRI round, not treat as missing). Hosts that do not implement it return missing (`Ok(None)`). |

Host-query split for this interface: `new_context` / `batch` / the no-host
`handle` helpers use an empty MockHost (no chain queries). Prefer
`ProcessExecutor::handle_with_host` / `handle_argv_with_host` when the guest
needs chain lookups (e.g. residual provenance via `get_transaction`);
`assemble` always receives a real host.

### Calling convention (`syscall_load`)

Registers match ckb-ssri-std `native.rs`:

- `a0` = response buffer pointer  
- `a1` = pointer to `usize` length (capacity in, actual length out)  
- `a2`…`a6` = method-specific (out point pointer, search key, block number, …)  
- `a7` = syscall number  

Return in `a0`: `0` success, `1` index/args error, `2` item missing,
`5` transient host/RPC failure (currently used by `get_transaction` —
guest must abort the SSRI round, not treat as missing). If actual length
exceeds capacity, guest retries with a larger buffer
(`SysError::LengthNotEnough`).

### Minimal Process SDK surface

```text
get_cell_by_out_point(out_point) -> (CellOutput, data)
get_cells_by_search_key(search_key, order, limit, last_cursor) -> Pagination
header_by_number(n) / block_hash(n)       -> tip / header info
```

`order` is Asc (`0`) or Desc (`1`). `last_cursor` is an **opaque** indexer
cursor of **arbitrary length** (empty = first page) — pass
`Pagination.last_cursor` from the previous page through unchanged.

## Executor API (Rust)

```rust
use cid_process_example_calculator::{
    process_digest_ok_with_extras, AssembleExtras,
};

let (_, assembled, _) = process_digest_ok_with_extras(
    &rpc,
    intentions,
    process_state,
    AssembleExtras {
        funding_cells: vec![],
        cell_deps, // Live CID, Process, and applicable xUDT code dependencies.
    },
    bin_dir,
)?;
let transaction = assembled.as_molecule_bytes();
```

`ProcessExecutor` exposes `new_context`, `get_batch_plan`, `handle` (decodes
`HandleResult`), and `assemble(context, host) -> Option<AssembledTx>`
(empty stdout = `None`).

Calculator helpers require a **live** [`ProcessStateCell`]. **Documented submit
entry:** `process_digest_ok_with_extras` / `process_digest_ok_with_host` with
non-empty `AssembleExtras.cell_deps` and empty `funding_cells`.

## Intention CLI

`process_type_script` in the create request is the Process state cell’s
**TYPE_ID type script**, not the Process code cell. Its `calc_script_hash` is
written into Intention lock args as `process_type_hash`. The CLI rejects
non-TYPE_ID `process_type_script` values (code hash, `hash_type=type`, 32-byte
args). Process lock Create still does not run on-chain at mint — validate the
Process lock script off-chain when deploying the state cell.
