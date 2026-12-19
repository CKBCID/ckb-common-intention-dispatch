# Orderbook grill follow-ups (2026-12-17)

## CID lock TimeoutBurn

- Reads `timeout_blocks` from the Process state cell in **CellDep** (not Input/Output).
- Identifies the cell by type script hash == Intention `process_type_hash`.
- Convention: Process state data is a serde_molecule table whose **first field** is `timeout_blocks: u64`.
- Breaking change vs fixed `TIMEOUT_BLOCKS = 10800`. Old live Intentions are not preserved.

## Intention feed wire

- `IntentionCell` adds `confirmation_block_number: u64` for first-order time (payload `order_time == 0`).
- `Process.handle` / `assemble` prefer argv slots (hex) so Molecule bytes containing `0x00` round-trip.
  - handle: argv[1]=context, argv[2]=intention list
  - assemble: argv[1]=context

## Backend companion

- Sequencer must stop dropping lock-identical Intentions during discovery.
- Feed confirmation height from indexer metadata into `IntentionCell`.
