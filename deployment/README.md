# CID lock deployment notes

This directory holds **historical** testnet deployment metadata
(`testnet/*.json`). Those JSON files are **not** automatically updated by CI
and can differ from a fresh local rebuild.

## Live CKB testnet CID v0.1.5

The current public testnet deployment is the v0.1.5 migrate recorded in
`testnet/ckb_common_intention_dispatcher.json`:

| Field | Value |
|-------|--------|
| Version | `v0.1.5` |
| Migrate tx | `0xaf8b5f1097dcbd4686156ffad14f68827d2423e1c8d187ba193627141aab98fb` |
| Out index | `0` |
| CKB `data_hash` | `0x23e284262e4c3a39f3c39ce3a63b3e313faae065dffee1e8df77efb4c61c3d52` |
| CID TYPE_ID | `0xf3f8a56c2594030f99f05b09ff1b6a1b07e6e07ed04309c1c4e246561faad326` |
| TYPE_ID args | `0xdfe0a1416c7373e8aaae5257445e940b6ff08e9cbc62ebca8541d28997370f25` |

Those hashes identify the **already deployed** cell. They are not a claim
that a later source revision rebuilds to the same `data_hash`.

## Local rebuild hashes vary by toolchain

`make build` produces `build/release/ckb_common_intention_dispatcher`. The
CKB `data_hash` (blake2b-256, personalization `ckb-default-hash`) and the
SHA-256 artifact checksum depend on Clang, rustc, target, and host OS.
A clean clang-18 `--locked` build on one machine is not interchangeable
with Homebrew clang on another, or with the GitHub Actions runner.

Do **not** treat a locally rebuilt hash as the live v0.1.5 `data_hash`.
Recompute both values after `make build` in the environment that will
deploy, then refresh `testnet/*.json` only after a real migrate.

Default `make build` is a **mainnet** lock: official xUDT Data1 only.
Compile the testnet xUDT TYPE_ID in with
`make build CARGO_ARGS='--locked --features testnet'`.

## xUDT identities

Official xUDT is pinned by Data1:

- `hash_type=data1`
- code hash `0x50bd8d6680b8b9cf98b73f3c08faf8b2a21914311954118ad6609be6e78a1b95`

That Data1 identity is immutable: the code hash is the binary hash.

The CKB testnet xUDT code cell is referenced by TYPE_ID:

- `hash_type=type`
- TYPE_ID `0x25c29dc317811a6f6f3985a7a9ebc4838bd388d19d0feeecf0bcd60f6c0975bb`
- live cell `0xbf6fb538763efec2a70a6a3dcb7242787087e1030c4e7d86585bc63a9d337f5f:0`

Accepting that TYPE_ID **trusts the upgradeable secp256k1-locked code-cell
owner**. The owner can replace the cell data without changing the TYPE_ID.
A `--features testnet` lock allowlists this identity. A default/mainnet
build does not.

Crossed pairs (TYPE_ID hash with `data1`, or the official Data1 hash with
`type`) are never standard xUDT.

## Expected RISC-V `cid_lock` for bounded refunds

Bounded DigestIncompatible fee haircuts require Intentions locked to a binary
that includes fee-binding Verify (including `MixedCidLock` fail-closed checks).
**Do not enable shaved refunds against an older deployed cell.** TimeoutBurn
remains **exact capacity** on the new binary as well.

## Reproduce / verify

```bash
# From repo root (matches CI: clang-18 + locked deps). Default is mainnet.
make prepare
make build CLANG=clang-18 CARGO_ARGS=--locked

# Testnet lock, including the xUDT TYPE_ID:
make build CLANG=clang-18 CARGO_ARGS='--locked --features testnet'

# CKB data hash (what Script.code_hash uses with hash_type Data1/Data2)
python3 - <<'PY'
import hashlib, pathlib
data = pathlib.Path("build/release/ckb_common_intention_dispatcher").read_bytes()
h = hashlib.blake2b(digest_size=32, person=b"ckb-default-hash")
h.update(data)
print("0x" + h.hexdigest())
PY

# Optional artifact checksum
sha256sum build/release/ckb_common_intention_dispatcher
```

Before configuring a backend / CLI `cid_lock_dep` for bounded refunds, confirm
the printed `data_hash` against the cell you will actually spend, not against
a stale local pin. After a real redeploy, refresh `testnet/*.json` with the
on-chain tx/outpoint/`data_hash`.
