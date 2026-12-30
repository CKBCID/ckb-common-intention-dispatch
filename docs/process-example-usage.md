# CID Process Example Usage

This payment Process shows how an application uses the
[CID contract](../README.md#contract). Its deposit minimum, beneficiary
rules and fee policy belong to this example.

## A payment of 600 CKB

Alice signs a transaction that creates a 600 CKB Intention. Its `user_lock`
points back to Alice for refunds. Its `payload` encodes Bob’s payment script.
The sequencer can settle the payment while Alice is offline.

| Inputs | Outputs |
| --- | --- |
| Alice’s Intention (600 CKB) | Bob’s cell (600 CKB) |
| Process state (500 CKB) | Process state (500 CKB minus the fee, same `TYPE_ID`) |

The sequencer calls SSRI, adds code dependencies and confirmation headers,
adjusts the fee and submits the transaction. CID validates the Intention
and checks that the chosen state appears in both inputs and outputs.
Process Verify checks that the state keeps its script and `TYPE_ID`, Bob
receives the full 600 CKB and the state pays only the permitted fee.

The Intention’s `process_type_hash` identifies the state by the script hash
of its `TYPE_ID`. The state references the Process code by its code cell’s
type script hash. The transaction spends the state and includes the code
as a `CellDep`.

## Components

| Path | Role |
|------|------|
| `contracts/cid_process_example/` | RISC-V Process Verify, SSRI and host SDK wrappers |
| `crates/cid-process-executor/` | Offline SSRI VM + `MockHost` for cell/tip queries |
| `calculator/process/` | submit: `process_digest_ok_with_extras` (required deps); `_with_process` also requires deps |
| `tests/src/process_example.rs` | FakeRpc + SSRI round-trips |

## Build / test

```bash
make prepare
./scripts/build-all-contracts.sh
cargo test -p cid-process-executor
cargo test -p cid_process_example-calculator
cd tests && cargo test process_example -- --nocapture
```

## SSRI

1. `Process.new_context` returns the initial opaque context.
2. `Process.batch` requests ascending order and a handle chunk size of four. `handle_size` is only that per-call throughput.
3. `Process.handle` receives the context in `argv[1]` and a Molecule `IntentionList` in `argv[2]`. It returns Molecule `HandleResult { context, assemble }`. This example always sets `assemble = 0`.
4. After the tick has fed every live Intention, the host calls `Process.assemble` with the final context in `argv[1]`. Assemble queries the host for the state by `TYPE_ID` and returns a Molecule `Transaction` or empty output to skip the round.

The host hex-encodes the arguments. See the [SSRI interface](ssri-backend-interface.md)
for the wire format and the host’s fee adjustment.

## On-chain verification (Process **lock**)

CKB builds lock groups from **inputs**, so an output-only Process lock on first
mint never runs. Off-chain creation tools must validate Process lock + TYPE_ID;
on-chain Process lock checks run on **spend**:

1. **Transfer** (1→1 lock pair): TYPE_ID on both sides **with equal type-script
   hash** (identity continuity); that TYPE_ID must not appear on any
   non-Process-lock output; batch `[1,4]`; unique beneficiary / refund
   assignment.  
2. **Burn** rejected.  
3. **Create** path in `verify.rs` exists for completeness but is not executed
   for output-only mints.

**Lock args** (`ProcessLockArgs`):

```text
cid_code_hash[32] || cid_hash_type[1] || instance_salt[0..]
```

- `cid_code_hash` / `cid_hash_type`: exact Intention lock identity this Process
  authenticates on-chain (live CID code Type ID script hash + `hash_type=type`
  in normal deployments).
- `instance_salt`: optional trailing bytes so multiple state cells that share
  Process code + CID identity still have distinct locks (identical locks merge
  into one group → N→N / `ProcessPairInvalid`).

Recreate must keep lock args byte-identical (CID identity must not change).
Malformed args → `ProcessLockArgsInvalid` (41). An Intention targeting this
Process TYPE_ID whose lock `code_hash`/`hash_type` differ → `CidLockMismatch`
(40).

| Code | Error |
|------|--------|
| 30 | `ProcessPairInvalid` |
| 31 | `BatchCountInvalid` |
| 32 | `BeneficiaryMissing` |
| 33 | `BeneficiaryAmountMismatch` |
| 34 | `UnsupportedAsset` |
| 35 | `TypeIdInvalid` (missing / non-TYPE_ID / continuity break / smuggled Type ID) |
| 36 | `HostQueryFailed` |
| 37 | `CapacityInsufficient` (fee would drop state below occupied capacity) |
| 38 | `UnsupportedFundingLock` (extra funding input) |
| 39 | `DepositBelowMinimum` (CKB Intention capacity &lt; Process `MIN_DEPOSIT_CAPACITY`) |
| 40 | `CidLockMismatch` (Intention lock ≠ CID identity in Process lock args) |
| 41 | `ProcessLockArgsInvalid` (malformed Process state lock args) |

## Intention handle (`Process.handle`)

Sequencer tick: `new_context` → `batch` → scan → `handle` (chunks) → `assemble`:

1. Sequencer **routes** with `cid_intention_filter::intention_process_type_id`
   / `intention_belongs_to_process` (ownership is Sequencer-only).
2. Calls `Process.handle` (host: `process_handle`) with context + Intention
   chunks sized by `BatchPlan.handle_size`, carrying the same context across
   the Process's live Intentions until the scan ends or handle returns
   `assemble = 1`.
3. Handle judges **business compliance only** (deposit / asset / digest) from
   `cid-process-example-policy` — it does **not** re-check ownership — and
   keeps accepted cells in opaque context. The example returns `assemble = 0`.
4. After a full scan, `Process.assemble` builds a tx from context (or returns
   none to skip). Handle does not need to request that default assemble.

Wire format: [ssri-backend-interface.md](ssri-backend-interface.md).

## CKB deposit minimum (Intention consume)

CKB Intention creation uses `max(requested, occupied + 1 shannon)` because the
CID lock requires spendable capacity. xUDT creation uses
`max(requested, occupied)`. Each Process owns its deposit minima.

This example Process treats DigestOk **CKB** Intentions **for its own**
`process_type_hash` as deposits fulfilled by consuming the Intention into the
beneficiary, and rejects capacities below its Process-local minimum:

| Constant | Value | Where |
|----------|-------|--------|
| `MIN_DEPOSIT_CAPACITY` | 600 CKB | `crates/cid-process-example-policy` (shared by on-chain contract + calculator/CLI) |

`Process.handle` skips below-minimum CKB deposits and keeps eligible Intentions
in the same batch. If none are eligible, `Process.assemble` returns `None` and
the calculator reports a skipped round. During assembly, the Process rechecks
selected live cells and returns `DepositBelowMinimum` (39) for a below-minimum
CKB deposit. On-chain Process lock Verify enforces the same minimum for its own
DigestOk CKB inputs. xUDT Intentions are exempt from this minimum (token amount
rules are separate).

### Upgrading an existing Process deployment

**This release changes Process lock args** (CID identity embedded) and the
Process binary.

**Do not replace the Process code cell in place at the same code Type ID.** New
Verify rejects legacy state cells whose lock args are not `ProcessLockArgs`
(e.g. opaque `0x01`), while recreate requires byte-identical lock scripts —
so an in-place swap **permanently strands** those legacy state cells.

Recommended cutover (parallel deployment):

1. Deploy a **new** Process **code** cell under a **new** code Type ID (new
   binary with this Verify).
2. Create **new** Process **state** cells locked to that code Type ID with
   `ProcessLockArgs` = `cid_code_hash[32]||cid_hash_type[1]||salt` matching the
   live CID Intention lock (typically Type ID script hash + `hash_type=type`).
3. Point new Intentions / registry entries at the new state cell TYPE_IDs.
4. Keep the **old** Process code cell live until legacy state cells are drained
   (settle / refund with the previous assembler + binary) or **explicitly
   abandoned** (Lucas’s direct cutover: leave them unspendable and stop
   routing to them). Consensus does not include a legacy-args migration path.

Deposit-minimum note: once Intentions target a Process instance on the new
code Type ID, the 600 CKB example floor applies. Pause new deposits on the old
instance and settle or refund sub-minimum Intentions with the previous
assembler before abandoning that instance. After cutover, remaining
sub-minimum Intentions on the new code fail DigestOk with error 39.

## Capacity / fee (example assemble)

`Process.assemble` sizes fee as `FeeRate(FEE_RATE).fee(serialized_size_in_block)`
— i.e. `floor((molecule_len + 4) × FEE_RATE / 1000)` with Process-owned
`FEE_RATE = 1000` (testnet `min_fee_rate`, shared via
`cid-process-example-policy`) — and deducts it from the recreated state cell.
The `+ 4` matches CKB `serialized_size_in_block` (molecule `NUMBER_SIZE` in the
block). If the result would be below occupied capacity, assemble errors.
On-chain Transfer verify (1) caps each Process state-cell debit by that fee
formula on the **submitted** tx and (2) requires
`tx_fee = Σ(input caps) − Σ(output caps)` to cover the **sum of per-lock-group
positive debits** across Process locks sharing this binary’s
`code_hash`/`hash_type` (group = full lock script; a credit on Process B does
**not** offset a debit on Process A — rejects diverted drains with
`CapacityInsufficient` / 37).

**Submit path for this example:** the guest may leave `cell_deps` empty. The
calculator merges CID / Process / xUDT code deps after assemble, then re-applies
the fee formula to the **final** molecule (including those deps) by lowering
Process recreate capacity as needed. Hosts that merge deps must keep fee matched
to the broadcast transaction.
