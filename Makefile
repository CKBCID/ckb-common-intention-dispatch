# We cannot use $(shell pwd), which will return unix path format on Windows,
# making it hard to use.
cur_dir = $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

TOP := $(cur_dir)
CUSTOM_RUSTFLAGS := -C debug-assertions=yes
CARGO_ARGS := $(CARGO_ARGS)
MODE := release
CLANG := $(shell $(TOP)/scripts/find_clang)
CONTRACT :=
CLEAN_BUILD_DIR_FIRST := true
BUILD_DIR := build/$(MODE)

export CUSTOM_RUSTFLAGS
export TOP
export CARGO_ARGS
export MODE
export CLANG
export BUILD_DIR

default: build test

build:
	@if [ "x$(CLEAN_BUILD_DIR_FIRST)" = "xtrue" ]; then \
		echo "Cleaning $(BUILD_DIR) directory..."; \
		rm -rf $(BUILD_DIR); \
	fi
	mkdir -p $(BUILD_DIR)
	@set -eu; \
	if [ "x$(CONTRACT)" = "x" ]; then \
		for contract in $(wildcard contracts/*); do \
			$(MAKE) -e -C $$contract build; \
		done; \
	else \
		$(MAKE) -e -C contracts/$(CONTRACT) build; \
	fi

# VM tests spend Intentions that use the testnet xUDT TYPE_ID, so rebuild the
# RISC-V contracts with `--features testnet` before running them. Default
# `make build` stays mainnet and allowlists only official xUDT Data1.
test:
	$(MAKE) build CARGO_ARGS="$(strip $(CARGO_ARGS) --features testnet)"
	cd tests && cargo test $(CARGO_ARGS) --features testnet -- --nocapture

# Expected sha256 of `ckb_common_intention_dispatcher` after `make build` in the
# known deploy / agent environment. Filter/Sequencer work must not change this
# binary (CID Type ID redeploy). Local/deploy: `make check-cid-hash`. GitHub
# Actions must never use this absolute pin (GHA produces a different hash for
# the same source) — CI always uses `check-cid-unchanged` against the PR base
# or push `before` SHA instead.
#
# Refreshed for the intentional testnet xUDT TYPE_ID support on
# the agent machine that rebuilt it: Homebrew clang 16.0.6, rustc 1.99.1,
# arm64-apple-darwin. A different toolchain produces a different hash.
CID_LOCK_SHA256 := 9cd8f07710d60f1b92cab413e33f6c7066fd3da0889100e02fc4da34a8d0a42f

check-cid-hash:
	@test -f build/release/ckb_common_intention_dispatcher || { \
		echo "missing build/release/ckb_common_intention_dispatcher — run make build first"; \
		exit 1; \
	}
	@if echo "$(CID_LOCK_SHA256)  build/release/ckb_common_intention_dispatcher" | sha256sum -c -; then \
		: ; \
	else \
		echo "actual: $$(sha256sum build/release/ckb_common_intention_dispatcher)"; \
		echo "expected (deploy/agent pin): $(CID_LOCK_SHA256)"; \
		exit 1; \
	fi

# Compare the already-built CID lock binary to one rebuilt from BASE_SHA with
# the same CLANG / CARGO_ARGS. Usage:
#   make build CLANG=clang-18 CARGO_ARGS=--locked
#   make check-cid-unchanged BASE_SHA=<git-sha> CLANG=clang-18 CARGO_ARGS=--locked
#
# An intentional CID lock change is approved by committing a non-empty
# CID_LOCK_CHANGE_MARKER file that does not exist in BASE_SHA: the guard then
# prints a warning with the file's contents and passes. Without the marker it
# still fails closed, and a marker inherited from BASE_SHA is refused, so every
# CID lock change carries its own reviewable approval.
BASE_SHA ?=
CID_LOCK_CHANGE_MARKER := cid-lock-change-approved
check-cid-unchanged:
	@test -n "$(BASE_SHA)" || { echo "BASE_SHA is required"; exit 1; }
	@test -f build/release/ckb_common_intention_dispatcher || { \
		echo "missing build/release/ckb_common_intention_dispatcher — run make build first"; \
		exit 1; \
	}
	@set -eu; \
	CURRENT=$$(sha256sum build/release/ckb_common_intention_dispatcher | awk '{print $$1}'); \
	echo "current CID sha256=$$CURRENT"; \
	WT=$$(mktemp -d /tmp/cid-base-XXXXXX); \
	cleanup() { git worktree remove --force "$$WT" 2>/dev/null || rm -rf "$$WT"; }; \
	trap cleanup EXIT; \
	git worktree add --detach "$$WT" "$(BASE_SHA)"; \
	$(MAKE) -C "$$WT" build CONTRACT=ckb_common_intention_dispatcher \
		CLANG="$(CLANG)" CARGO_ARGS="$(CARGO_ARGS)"; \
	BASE=$$(sha256sum "$$WT/build/release/ckb_common_intention_dispatcher" | awk '{print $$1}'); \
	echo "base ($(BASE_SHA)) CID sha256=$$BASE"; \
	if [ "$$CURRENT" = "$$BASE" ]; then \
		echo "CID lock binary unchanged vs $(BASE_SHA)"; \
		exit 0; \
	fi; \
	echo "CID lock binary changed vs $(BASE_SHA) — filter/Sequencer work must not alter it"; \
	if git cat-file -e "$(BASE_SHA):$(CID_LOCK_CHANGE_MARKER)" 2>/dev/null; then \
		echo "REFUSED: $(CID_LOCK_CHANGE_MARKER) already exists in $(BASE_SHA) — an approval marker must be introduced by the PR that changes the CID lock"; \
		exit 1; \
	fi; \
	if [ ! -s "$(CID_LOCK_CHANGE_MARKER)" ]; then \
		echo "REFUSED: commit a non-empty $(CID_LOCK_CHANGE_MARKER) on this branch to approve an intentional CID lock change"; \
		exit 1; \
	fi; \
	echo "WARNING: intentional CID lock change approved by $(CID_LOCK_CHANGE_MARKER):"; \
	sed 's/^/  /' "$(CID_LOCK_CHANGE_MARKER)"; \
	echo "CID lock binary changed vs $(BASE_SHA) — approved by marker"

prepare:
	rustup target add riscv64imac-unknown-none-elf

clean:
	rm -rf build
	cargo clean

.PHONY: build test check-cid-hash check-cid-unchanged prepare clean
