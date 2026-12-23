# Common Intention Dispatch (CID)

CID lets users commit CKB or xUDT to an Intention and choose a Process
to settle it later.

## Code architecture

**Contract** contains the code that builds transactions off chain and
verifies them on CKB. **Test** groups the integration tests and the Rust
crates shared with external applications.

![Contract contains SSRI with Utility and Assemble, plus Verify. Test contains exported Rust crates and internal tests.](docs/ckb-architecture.svg)

### Contract

The [example Process](contracts/cid_process_example/src/main.rs) contains
both SSRI and Verify code in the same binary.

- **[SSRI](contracts/cid_process_example/src/ssri.rs)** runs off chain.
  - **Utility** prepares the assembly context. `Process.new_context` starts
    a round, `Process.batch` sets scan order and batch limits, and
    `Process.handle` selects eligible Intentions.
  - **Assemble** uses [host queries](contracts/cid_process_example/src/host.rs)
    to read live cells through the caller. `Process.assemble` returns a
    proposed transaction or an empty result if nothing qualifies.
- **Verify** runs on CKB. For a settlement, [CID](contracts/ckb_common_intention_dispatcher/src/root.rs)
  checks that the transaction consumes and recreates the chosen Process
  state. The [Process](contracts/cid_process_example/src/verify.rs) checks
  the state transition, payments and fees.

The backend uses [ProcessExecutor](crates/cid-process-executor/src/lib.rs)
at two stages. The scheduler calls `new_context` and `batch` to
plan an indexer scan. Then a worker calls `handle` for each chunk and
`assemble` to propose a transaction. Both worker calls can query CKB
through the host. The backend checks and submits the proposal. See the
[SSRI interface](docs/ssri-backend-interface.md) for arguments and return values.

**How the scheduler and worker call the same Process** · 2 min 31 sec

The SSRI chapter starts at **00:47**. Unmute for English narration.
English and Chinese subtitles are visible throughout.

https://github.com/user-attachments/assets/85edb17a-6357-4416-9649-a08259fb6172

[Jump to the Spore example](#spore-blind-box) · [Download MP4](https://raw.githubusercontent.com/CKBCID/ckb-cid-backend-server/4a2cf8760ea8e142eeb8444e1f42ece5f1874777/docs/flow/backend-flow.mp4)

### Test

The [integration tests](tests/src/) use FakeRpc to supply chain data and
CKB-VM to run the contract code. The [xUDT settlement test](tests/src/process_example.rs#L1509-L1598)
runs SSRI, checks the beneficiary’s token type and amount, then passes
the assembled transaction directly to Verify.

#### Exported crates

External applications import these workspace crates directly. For example,
the [CID backend](https://github.com/CKBCID/ckb-cid-backend-server) uses
the first four libraries to process live Intentions.

| Crate | Public API |
| --- | --- |
| [`cid-protocol`](protocol/src/lib.rs) | Encode and decode Intention arguments with `CidArgs` and `Payload`. |
| [`cid-intention-filter`](crates/cid-intention-filter/src/lib.rs) | Route Intentions to a Process and encode `BatchPlan` and `HandleRequest`. |
| [`cid-process-executor`](crates/cid-process-executor/src/lib.rs) | Call SSRI through `ProcessExecutor` with `MockHost` or a custom `HostQuery`. |
| [`cid-process-example-policy`](crates/cid-process-example-policy/src/lib.rs) | Reuse the example’s deposit, asset and fee rules. |
| [Intention calculator](calculator/intention/src/lib.rs) | Build unsigned instructions for creating, settling and refunding Intentions. |
| [Process calculator](calculator/process/src/lib.rs) | Create Process state and assemble settlements with code dependencies and fees. |

## Process example

Alice wants to pay Bob **600 CKB**. She signs a transaction that creates
an Intention. Its `user_lock` points back to Alice for refunds and its
`payload` encodes Bob’s payment lock. The sequencer can settle the payment
while Alice is offline.

```text
Inputs                            Outputs
Process state (500 CKB)           Process state (500 CKB − fee, same TYPE_ID)
Alice’s Intention (600 CKB)       Bob’s cell (600 CKB)
```

The sequencer uses SSRI to assemble the payment, adds code dependencies
and confirmation headers, adjusts the fee and submits the transaction.
CKB then runs two checks for this example.

- The [CID verification code](contracts/ckb_common_intention_dispatcher/src/root.rs)
  validates the asset and checks that the chosen Process state appears in
  both inputs and outputs.
- The [Process verification code](contracts/cid_process_example/src/verify.rs) checks
  that the state keeps its lock and `TYPE_ID`, Bob receives all 600 CKB
  and the state pays only the permitted fee.

The Intention’s `process_type_hash` identifies the state cell by its
`TYPE_ID` script hash. The state lock references the code cell by its
type script hash. Settlement spends and recreates the state cell and
references the executable as a `CellDep`.

<details>
<summary>View the wallet, sequencer and cell interactions for this example</summary>

The example requests up to four Intentions in ascending order. It settles
one to four per transaction, selecting at most one per complete CID lock
script. Each beneficiary output preserves capacity, type and data.

![A wallet creates an Intention. The sequencer spends it together with the Process state cell and recreates that state.](docs/architecture.svg)

</details>

### Spore blind box

This 64-second example shows how the buyer signs an Intention and the
backend runs a Process to transfer a Spore to the recipient’s wallet.

https://github.com/user-attachments/assets/1b117297-e48c-48ff-b523-8ae2fdef87f3

[Example and SSRI compatibility](https://github.com/CKBCID/ckb-cid-backend-server/blob/main/docs/flow/README.md#the-spore-example) · [Download MP4](https://raw.githubusercontent.com/CKBCID/ckb-cid-backend-server/4a2cf8760ea8e142eeb8444e1f42ece5f1874777/docs/flow/spore-blind-box.mp4)

## How CID chooses a spend path

Each group of cells with the same complete CID lock script must have exactly
one input and zero outputs. Once the arguments and asset pass validation,
CID checks for a **Process pair** — the committed type hash on both an input
and an output. The transaction must satisfy every rule of the selected path.

```mermaid
flowchart LR
    Pair{"Process pair?"}
    Pair -->|Yes| Execute["digest_ok"]
    Pair -->|No| User{"User Lock input?"}
    User -->|No| Refund["digest_incompatible"]
    User -->|Yes| Timeout["timeout_burn"]
```

| Path | What the transaction must do |
| --- | --- |
| `digest_ok` | Spend and recreate the matching Process state. The Process lock enforces the application rules. This path takes precedence even if an output pays the User Lock. |
| `digest_incompatible` | Refund the embedded User Lock without spending a User Lock input. A bounded reduction in CKB capacity can cover the miner fee. |
| `timeout_burn` | Spend a User Lock input, prove the timeout with block headers and refund the full capacity. Other inputs pay the fee. |

Both refund paths check the **first** output to the User Lock and preserve
the xUDT type hash and amount. A refund fails if any other input has
decodable CID arguments for the same User Lock. Different CID lock groups
for the same user can still settle together through `digest_ok`.

**Timeout support depends on the Process state.** Attach the matching state
cell as a `CellDep` for `timeout_burn`. Its data must be a Molecule table
whose first field is `timeout_blocks: u64`. The highest supplied header must
be at least that many blocks after the Intention’s confirmation block. There
is no fixed fallback. The [example state builder](tools/cid-intention-cli/src/process_build.rs)
creates empty data, so a state created with `create-process` cannot support
this reclaim path while its data stays empty.

<details>
<summary>Fee limits for keyless refunds</summary>

Each `digest_incompatible` refund can contribute at most `MAX_REFUND_FEE`
(1,000,000 shannons, or 0.01 CKB). Its capacity must stay between occupied
capacity and the original Intention capacity. The actual transaction fee
must cover the **sum** of all refund shortfalls.

- Keep reduced refunds separate from `digest_ok`. Exact refunds can share a
  transaction with settlement if all other checks pass.
- All inputs with decodable CID arguments must use the same `code_hash` and
  `hash_type` for a `digest_incompatible` transaction, even for exact refunds.
- Use a different lock for a fee sponsor. A User Lock input selects
  `timeout_burn` when the Process pair is absent.

See the [refund checks](contracts/ckb_common_intention_dispatcher/src/utils.rs)
and [transaction tests](tests/src/tests.rs).

</details>

<a id="intention-creation-with-cid-v014"></a>

## Creating an Intention

The [protocol crate](protocol/src/lib.rs) encodes the CID lock arguments as
`process_type_hash[32] || molecule(CidEntry { version, user_lock, payload })`.
The User Lock is the refund destination. It accepts `data`, `type` or
`data1`. The example interprets the payload as the beneficiary’s lock.

Validate the asset **before signing**. An output-only lock does not run at
creation, so an invalid asset can make every spend path fail.

| Asset | Type and data | Capacity |
| --- | --- | --- |
| CKB | No type script and empty data | At least one shannon above occupied capacity. The example’s 600 CKB minimum is an additional Process rule. |
| xUDT | Official xUDT data hash with `hash_type=data1`. The first 16 bytes encode a nonzero little-endian `u128`. | May equal occupied capacity. |

### Intention CLI

The [CLI guide](docs/cid-intention-cli.md) gives the request formats for
CKB-only Intentions and Process states. Both creation commands sign offline
using `CID_INTENTION_PRIVKEY` from the environment. The separate `send`
command accepts a signed transaction and checks the testnet genesis hash.

```bash
cargo run --locked -p cid-intention-cli -- --help
cargo run --locked -p cid-intention-cli -- create --request req.json --output tx.json
```

Use the live CID code cell’s `type_script` in `cid_lock_dep`. The CLI
references the code by Type ID and enforces the example’s deposit minimum
by default. Check the [timeout requirements](#how-cid-chooses-a-spend-path)
before using `create-process`.

### Rust calculators

- [Intention recipes](calculator/intention/src/lib.rs) return unsigned
  instructions for creation, settlement and refunds. `create_intention`
  collects existing 16-byte xUDT cells by exact type script and returns
  token change to the payer. Balance CKB separately.
- [Process assembly](calculator/process/src/lib.rs) requires a live Process
  state and code dependencies. Use `process_digest_ok_with_extras` with
  local cells or `process_digest_ok_with_host` for RPC-backed queries.
  The old `process_digest_ok` helper lacks the state and returns an error.

Finalize outputs, dependencies, fees and change before signing any required
input groups. Check the actual fee against the signed size and dry-run the
transaction before broadcast. See the [signed tests](tests/src/signed.rs)
and [Process tests](tests/src/process_example.rs) for working examples.

## Build and test

Use stable Rust. Host builds that link OpenSSL need its development headers
and `pkg-config`. Contract builds need Make and Clang 16 or newer. CI uses
Clang 18.

```bash
# Host libraries, calculators, policy, routing and executor
cargo check --locked
cargo build --locked
cargo test --locked

# RISC-V contracts, then FakeRpc and CKB-VM integration tests
make prepare
make build CARGO_ARGS=--locked
make test CARGO_ARGS=--locked
```

`make build` replaces `build/release/`. To keep existing artifacts and
rebuild both contracts, use [`scripts/build-all-contracts.sh`](scripts/build-all-contracts.sh).
The tests use the bundled [xUDT binary](tests/binaries/README.md) and a
test-only Process fixture. The CLI and [Cinnabar deploy runner](runner/)
are optional workspace members.

## Deployment and upgrades

Use different lock arguments for each Process instance. The example accepts
`cid_code_hash[32] || cid_hash_type[1] || instance_salt`. Distinct salts
keep instances in separate CKB lock groups.

Check the live code and state layout before migrating. Older Intentions
that reference a data hash still need a live code cell containing the
original bytes. Settle them or preserve that binary before consuming the
old code cell. Historical [deployment records](deployment/README.md) can
differ from local builds. See the [Process upgrade steps](docs/process-example-usage.md#upgrading-an-existing-process-deployment)
for a parallel deployment.

<details>
<summary>CID binary checks for contributors</summary>

The [CI workflow](.github/workflows/ci.yml) runs `make check-cid-unchanged`
against the PR base or the previous push revision, rebuilding both with
the same toolchain. `make check-cid-hash` checks the absolute SHA-256 pin
in the [Makefile](Makefile) for the original build environment.

An intentional binary change requires a new, nonempty
`cid-lock-change-approved` file explaining the change. The check refuses a
marker inherited from the base. Remove it from the main branch once the
approved change lands so the next change can carry its own explanation.

</details>

[Original design notes](https://app.notion.com/p/ckb-devrel/Common-Intention-Dispatch-3de9f5bf382080249b91d32ad72639d9)
