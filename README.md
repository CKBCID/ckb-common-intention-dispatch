# Common Intention Dispatch (CID)

**CID is a shared CKB contract that lets users authorize settlement before
the final transaction is known.**

A user commits CKB or xUDT to an **Intention** cell, chooses an application
contract (a **Process**) to interpret the request, and specifies where a refund
must go. A third party can then assemble the settlement while the user is offline.

A payment Process can check who gets paid. An exchange Process can enforce
a limit price. Both can use the same CID contract to enforce the user’s
choice of Process and protect the refund.

[Contract](#contract) · [Calculator](#calculator) · [SSRI](#ssri) · [Build and test](#build-and-test)

![An Intention calculator prepares a cell. A Process calculator or backend calls Process SSRI off chain. CKB checks the submitted transaction with both CID and Process Verify.](docs/architecture.svg)

## Contract

The [CID contract](contracts/ckb_common_intention_dispatcher/src/root.rs)
runs when a transaction spends an Intention. It checks whether the transaction
uses the chosen Process or satisfies the refund rules. On settlement, CKB
also runs [Process Verify](contracts/cid_process_example/src/verify.rs) to
check the state transition and enforce the application’s rules.

Each Intention records the user’s choices in its [script arguments](protocol/src/lib.rs).

| Field | What it determines |
| --- | --- |
| `process_type_hash` | Identifies a specific Process state cell by its type script hash. Several instances can share the same code. |
| `user_lock` | Specifies the script that must receive a refund. |
| `payload` | Encodes the application’s terms. CID leaves these bytes for the Process to interpret. |

### How CID chooses a spend path

CID validates the arguments and asset. For each distinct CID script, it
requires **one input and zero outputs** with that exact script. A transaction
can settle multiple Intentions with different scripts. The inputs and outputs
determine which path CID checks for each Intention.

![If the Process type hash appears in inputs and outputs, CID selects settlement. Otherwise an input using user_lock selects timeout reclaim. Without that input, only a keyless refund can pass.](docs/cid-spend.svg)

**Settlement takes priority.** Spending and recreating the chosen state
with the same type hash selects settlement, even if an output pays the user.
A read-only dependency (`CellDep`) [does not count](tests/src/tests.rs#L195-L241).
If Process Verify rejects the settlement, the transaction fails. CID cannot
fall back to a refund.

**Without a matching state pair**, CID checks for a refund to `user_lock`.
Both paths preserve the xUDT type and amount.

- **Keyless refund** applies when no input uses `user_lock`. Up to 0.01 CKB
  per Intention can go toward the actual miner fee.
- **Timeout reclaim** requires an input using `user_lock` and a full refund.
  CID reads the timeout from the Process state supplied as a `CellDep` and
  checks the elapsed blocks using the supplied headers.

See the [verification rules](docs/cid-verification.md) and
[branch implementations](contracts/ckb_common_intention_dispatcher/src/hops.rs).

## Calculator

The Rust calculators build transactions off chain. Use the **Intention
calculator** to compose individual inputs and outputs, or the **Process
calculator** to have the Process propose a settlement through SSRI.
The caller handles any required signatures and submits the transaction.

### Intention calculator

[`calculator/intention`](calculator/intention/src/lib.rs) returns unsigned
instructions that a caller applies to a transaction skeleton.

| Operation | What the instruction builds |
| --- | --- |
| `create_intention` | Validates the arguments and asset and adds the Intention output. Creation alone does not run CID Verify. |
| `digest_ok` | Consumes the Intention and the Process state, then recreates the state. The caller supplies application outputs, Process dependencies and witnesses. |
| `digest_incompatible` | Builds a refund from the supplied script and amounts. CID checks them against the Intention. |
| `timeout_burn` | Adds the user input, state dependency and headers. Supply the refund script and full amounts. |

### Process calculator

[`calculator/process`](calculator/process/src/lib.rs) creates a `TYPE_ID`
state cell with `create_process_state` or `create_process_state_by_outpoint`.
Both helpers leave the data empty. [Timeout reclaim](docs/cid-verification.md#refunds)
is unavailable until the state contains a timeout.

For settlement, supply routed Intentions, the live state and code dependencies.

- `process_digest_ok_with_extras` uses the supplied cells to populate a local `MockHost`.
- `process_digest_ok_with_host` lets the caller supply a `HostQuery` implementation for assembly, including one backed by RPC.

Both [run the Process through SSRI](calculator/process/src/lib.rs#L510-L564),
merge code dependencies and adjust the fee for the final transaction size.
They return a transaction skeleton, the packed `AssembledTx` and an empty
list of further instructions. The older `process_digest_ok` helper lacks a
live state and always returns an error.

## SSRI

**Script-Sourced Rich Information (SSRI)** lets the Process provide its
own selection and assembly logic to off-chain callers. The
[CID backend](https://github.com/CKBCID/ckb-cid-backend-server) and the
Process calculator use [`ProcessExecutor`](crates/cid-process-executor/src/lib.rs)
to call [SSRI methods](contracts/cid_process_example/src/ssri.rs) in CKB-VM.
The [same Process binary](contracts/cid_process_example/src/main.rs) runs
Verify on CKB. A proposal must pass verification regardless of who built it.

| Phase | Process method | What the host receives |
| --- | --- | --- |
| Utility | `new_context` | A fresh, opaque context for this round. |
| Utility | `batch` | A scan limit, scan order and maximum chunk size. |
| Utility | `handle` | An updated context after the Process evaluates one chunk of routed Intentions. |
| Assemble | `assemble` | A packed transaction proposal, or no transaction for this round. |

The host [routes cells by Process](crates/cid-intention-filter/src/route.rs)
before `handle` and passes each updated context to the next call.
During `assemble` the Process can [query the host](contracts/cid_process_example/src/host.rs)
for live state. The context lasts one round. Only a committed transaction
changes on-chain state. An empty result leaves the Intentions live and
triggers no refund.

See the [SSRI interface](docs/ssri-backend-interface.md) for argument encoding,
return values and host queries. The [integration test](tests/src/process_example.rs#L1508-L1598)
traces a transaction from the calculator through SSRI to CKB-VM verification.

### Process examples

- [Payment](docs/process-example-usage.md) shows how the bundled Process checks a beneficiary payment.
- [Spore Blind Box](https://github.com/CKBCID/cid-spore-blindbox#opening-a-spore-blind-box) shows a custom Process transferring a Spore and settling payment in one transaction (CID v0.1.4).

## Build and test

Use stable Rust for the host crates. Contract builds need Make and Clang 16
or newer. CI uses Clang 18.

```sh
cargo test --locked
make prepare
make build CARGO_ARGS=--locked
make test CARGO_ARGS=--locked
```

<details>
<summary>Code map, exported crates and integration tests</summary>

![The Process exposes SSRI and Verify. The Test module groups the exported Rust crates and CKB-VM tests.](docs/ckb-architecture.svg)

The [protocol](protocol/src/lib.rs), [routing](crates/cid-intention-filter/src/lib.rs)
and [executor](crates/cid-process-executor/src/lib.rs) crates are reusable.
The [policy crate](crates/cid-process-example-policy/src/lib.rs) contains
the bundled Process’s application rules. [Integration tests](tests/src/)
use FakeRpc and the [bundled xUDT binary](tests/binaries/README.md).

</details>

[Build and deployment notes](docs/cid-verification.md#build-and-deployment) · [Intention CLI](docs/cid-intention-cli.md) · [Original design notes](https://app.notion.com/p/ckb-devrel/Common-Intention-Dispatch-3de9f5bf382080249b91d32ad72639d9)
