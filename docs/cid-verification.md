# CID verification rules

The [cell diagram](../README.md#intention-cell-and-process-state-cell)
shows how an Intention selects a Process instance. This reference explains
when CID permits settlement, a keyless refund or a timeout reclaim.

## Intention arguments and assets

The [protocol crate](../protocol/src/lib.rs) encodes the arguments as
`process_type_hash[32] || molecule(CidEntry { version, user_lock, payload })`.
The first 32 bytes identify the Process state by its type script hash.
The current `CidEntry` version is `0`. The embedded `user_lock` is the
refund script and accepts `data`, `type` or `data1`. CID treats the payload
as opaque bytes.

Validate the asset before signing. Creating an output alone does not run
CID verification. A malformed Intention can fail every spend path.

| Asset | Type and data | Required capacity |
| --- | --- | --- |
| CKB | No type script and empty data. | At least one shannon above occupied capacity. |
| xUDT | Official xUDT data hash with `hash_type=data1`. A `--features testnet` build also accepts the testnet code TYPE_ID `0x25c29dc317811a6f6f3985a7a9ebc4838bd388d19d0feeecf0bcd60f6c0975bb` with `hash_type=type`. Data1 pins the binary hash and is immutable. Accepting the TYPE_ID trusts the upgradeable secp-locked code-cell owner, who can replace the cell data without changing the TYPE_ID. Default/mainnet builds reject the TYPE_ID. Crossed pairs are rejected. The full token script must match on refund. The first 16 bytes hold a nonzero little-endian `u128` amount. | May equal occupied capacity. |

The [Intention calculator](../calculator/intention/src/lib.rs) validates
arguments when the creation instruction runs. Its xUDT builder collects
16-byte token cells by exact type script and returns token change to the
payer. Balance CKB separately. Applications can impose additional requirements,
such as a [minimum deposit](process-example-usage.md#ckb-deposit-minimum-intention-consume).

## How CID checks a transaction

[Root](../contracts/ckb_common_intention_dispatcher/src/root.rs) requires one
input and zero outputs per complete CID script group. Two cells with identical
scripts must settle in separate transactions. Cells with different scripts can
settle together even if they name the same refund destination.

![CID selects settlement for a matching Process pair. Otherwise, an input using the refund script requires a timeout reclaim. Without one, only a keyless refund can pass.](cid-spend.svg)

### Settlement

`digest_ok` takes priority when an input and an output each carry the
committed type script hash. The state itself participates in the transaction.
A reference to the code or state in `cell_deps` alone cannot establish that
pair. CID checks identity. CKB also runs the scripts governing the Process
state, which enforce application-specific conditions such as payout amounts.

The [state transition tests](../tests/src/tests.rs#L1796-L1915) cover settlement
without a user input, one-sided pairs, mismatched state identities and a
Process rejecting the transaction.

### Refunds

Without a matching pair, CID checks the first output to `user_lock`.
A missing refund fails. A second input with decodable CID arguments for
the same user also fails the refund check. Both paths preserve the xUDT
type hash and amount.

| Condition | Required refund |
| --- | --- |
| No input uses `user_lock` | `digest_incompatible` may deduct a bounded miner fee from the original capacity. |
| An input uses `user_lock` | `timeout_burn` requires proof of the timeout and the full original capacity. Other inputs fund the fee. |

For `digest_incompatible`, the refund must cover occupied capacity and cannot
exceed the original capacity. Each shortfall is capped at `MAX_REFUND_FEE`
(1,000,000 shannons, or 0.01 CKB). The miner fee must cover the **sum** of all
shortfalls in the transaction.

- Keep reduced refunds separate from `digest_ok`. An exact refund can share a
  transaction with a settlement if all other checks pass.
- All inputs with decodable CID arguments must use the same `code_hash` and
  `hash_type` on this path, even for exact refunds.
- A fee sponsor must use a different script from `user_lock`. Otherwise CID
  selects the timeout path.

For `timeout_burn`, attach the matching Process state as a `CellDep`. CID
reads `timeout_blocks: u64` from the first field of its Molecule table.
The highest supplied header must be at least that many blocks after the
Intention’s confirmation block. There is no fixed fallback. The
[bundled state creation helpers](../calculator/process/src/lib.rs#L95-L116)
write empty data, so timeout reclaim is unavailable while that state stays
empty.

See [refund and timeout checks](../contracts/ckb_common_intention_dispatcher/src/utils.rs),
[verification branches](../contracts/ckb_common_intention_dispatcher/src/hops.rs)
and [transaction tests](../tests/src/tests.rs).

## Build and deployment

Use stable Rust for `cargo check --locked` and `cargo build --locked`.
Host builds that link OpenSSL need its development headers and `pkg-config`.
The [test commands](../README.md#build-and-test) cover host and RISC-V targets.
Default `make build` is a mainnet lock (official xUDT Data1 only).
`make test` rebuilds with `--features testnet` so CKB-VM tests can spend the
testnet xUDT TYPE_ID. `make build` replaces `build/release/`. To retain other
artifacts, use [the contract build script](../scripts/build-all-contracts.sh).
Local `data_hash` values vary by toolchain; the live testnet v0.1.5 hashes
are recorded in [deployment notes](../deployment/README.md).

Give each Process instance distinct arguments. The bundled Process uses
`cid_code_hash[32] || cid_hash_type[1] || instance_salt`. Distinct salts
keep different instances in separate script groups.

Check the live code and state layout before migrating. Older Intentions
that reference a data hash still require a live code cell containing the
original bytes. Settle them or preserve that binary before consuming the
old code cell. [Deployment records](../deployment/README.md) can differ from
local builds. See [Process upgrades](process-example-usage.md#upgrading-an-existing-process-deployment)
and the [deployment runner](../runner/).

The [CI workflow](../.github/workflows/ci.yml) rebuilds CID with the same
toolchain at the PR base and the proposed revision. The
[Makefile](../Makefile) provides `check-cid-unchanged` for that comparison
and `check-cid-hash` for the absolute pin in the original build environment.
An intentional binary change needs a new, nonempty `cid-lock-change-approved`
file explaining the change. Remove the marker after merging. The check
rejects markers inherited from the base.
