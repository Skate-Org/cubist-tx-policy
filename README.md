# Cubist Transaction Policy

A custom Rust-based transaction signing policy built on the **Cubist Policy SDK**. It enforces a strict, multi-stage validation layer for two signing flows — ERC-4337 `PackedUserOperation` typed data signing, and EIP-7702 authorization signing — before any signature is ever produced.

---

## Overview

This policy intercepts all signing requests and validates them against independently verifiable on-chain and off-chain data. It supports two request types, controlled by a `type` field in the request metadata:

- **`sign_typed_data`** — validates an ERC-4337 `PackedUserOperation` by cross-referencing calldata anchored on Solana (via IPFS) and re-deriving the EIP-712 digest from scratch.
- **`sign_authorization`** — validates an EIP-7702 authorization tuple by checking the target address against a hardcoded delegated contract address and re-encoding the RLP payload independently.

The core design principle is **fail-closed**: any missing field, fetch failure, address mismatch, or digest discrepancy results in an explicit `Deny`. There is no accidental `Allow`.

---

## How It Works

### `sign_authorization` Flow

When `type == "sign_authorization"`, the policy:

1. Reads `resolved_address` from the request metadata and compares it against the hardcoded `DELEGATED_CONTRACT_ADDRESS` constant. If they don't match, the request is denied immediately — only the pre-approved contract may be delegated to.
2. Re-derives the EIP-7702 authorization message by RLP-encoding `[chain_id, resolved_address, nonce]` with a `0x05` magic prefix and keccak256-hashing the result.
3. Base64-encodes the hash and compares it against the `message_base64` field in the sign request. Any mismatch is denied.

### `sign_typed_data` Flow

When `type == "sign_typed_data"`, the policy performs three sequential verification stages:

#### Stage 1 — Solana On-Chain Anchor Verification

The request metadata must include a `solana_tx_hash`. The policy calls a Solana RPC node to fetch that transaction and inspects its program logs. It checks:

- The transaction was emitted by the **authorized Program ID** (configured in `constants.rs`).
- A log line matching the expected `"Stateless action created"` message contains an `ipfs://` CID, which is extracted for the next stage.

If the transaction doesn't exist, belongs to the wrong program, or contains no valid IPFS CID, the request is denied immediately.

#### Stage 2 — IPFS Data Integrity Check

Using the CID extracted from the Solana logs, the policy fetches the JSON payload from an IPFS gateway. The payload is a list of `{ to, data, value }` objects — the raw EVM calls the operation intends to execute.

This is compared against the `calldata` field provided in the request metadata. If they don't match, the request is denied. This ensures that what was committed on-chain is exactly what the user is now trying to sign — preventing any post-commitment substitution attack.

#### Stage 3 — EIP-712 Digest Re-construction

Even if the calldata checks out, the policy independently re-constructs the full EIP-712 digest that the user is requesting a signature over. It does this by:

1. ABI-encoding the IPFS calldata as an `executeBatch(Execution[])` call.
2. Building the `PackedUserOperation` struct from the request metadata (sender, nonce, gas limits, paymaster data, etc.).
3. Computing the EIP-712 domain separator using the provided domain metadata (name, version, chainId, verifyingContract).
4. Hashing the struct and domain separator together using the standard `\x19\x01` prefix to produce the final digest.
5. Base64-encoding the result and comparing it against the `message_base64` field in the sign request.

If the policy's independently derived digest doesn't match what was submitted for signing, the request is denied.

---

## Request & Denial Flow

```
Incoming sign request
        │
        ▼
  Metadata present? ──── No ──► DENY (MissingMetadata)
        │ Yes
        ▼
  message_base64 present? ──── No ──► DENY (MissingMessageBase64)
        │ Yes
        ▼
  type == "sign_authorization"?
        │ Yes
        ▼
  resolved_address present? ──── No ──► DENY (MissingResolvedAddress)
        │ Yes
        ▼
  resolved_address == DELEGATED_CONTRACT_ADDRESS? ──── No ──► DENY (ResolvedAddressMismatch)
        │ Yes
        ▼
  Re-derive RLP authorization hash ──── matches message_base64? ──── No ──► DENY (MessageBase64Mismatch)
        │ Yes
        ▼
      ALLOW ✓


  type == "sign_typed_data"?
        │ Yes
        ▼
  calldata present & valid? ──── No ──► DENY (MissingCalldata / InvalidCalldata)
        │ Yes
        ▼
  solana_tx_hash present? ──── No ──► DENY (MissingOrInvalidSolanaTxHash)
        │ Yes
        ▼
  Fetch IPFS hash from Solana ──── Fail (×2 retries) ──► DENY (SolanaError)
        │ OK
        ▼
  Fetch IPFS data ──── Fail (×2 retries) ──► DENY (IpfsError)
        │ OK
        ▼
  calldata == ipfs_data? ──── No ──► DENY (CalldataMismatch)
        │ Yes
        ▼
  Re-derive EIP-712 digest ──── matches message_base64? ──── No ──► DENY (MessageBase64Mismatch)
        │ Yes
        ▼
      ALLOW ✓


  type is neither of the above?
        ▼
      DENY (InvalidType)
```

---

## Project Structure

```
src/
├── main.rs                  # Policy entry point; orchestrates all validation stages
└── utils/
    ├── mod.rs               # Module declarations
    ├── constants.rs         # PROGRAM_ID, RPC_URL, IPFS_BASE_URL, type strings, log message
    ├── functions.rs         # fetch_solana_tx_ipfs_hash, fetch_ipfs_data, generate_*_message_base64
    └── types.rs             # IpfsData, DenyReason, Solidity type bindings (via alloy sol! macro)
```

### Key Types

**`IpfsData`** — represents a single EVM call intent:

```rust
pub struct IpfsData {
    pub to: String,    // Target contract address
    pub data: String,  // ABI-encoded calldata (hex)
    pub value: String, // Native token value (decimal string)
}
```

**`DenyReason`** — a typed enum covering every possible denial case, with human-readable `Display` output for audit logging.

**Solidity bindings** (via `alloy_sol_types::sol!`) — `Execution`, `executeBatch`, `PackedUserOperation`, and `EIP712Domain` are defined using Solidity syntax and compiled to Rust structs at build time, ensuring ABI encoding exactly matches on-chain expectations.

---

## Tech Stack

| Component       | Details                                            |
| --------------- | -------------------------------------------------- |
| Language        | Rust (Edition 2021)                                |
| Policy SDK      | Cubist Policy SDK                                  |
| EVM ABI / types | `alloy-sol-types`, `alloy-primitives`, `alloy-rlp` |
| Serialization   | `serde`, `serde_json`                              |
| Encoding        | `hex`, `base64`                                    |
| Async HTTP      | Cubist SDK HTTP client (`cubist_policy_sdk::http`) |
| On-chain data   | Solana JSON-RPC (`getTransaction`)                 |
| Off-chain data  | IPFS via HTTP gateway                              |

---

## Setup & Configuration

### Prerequisites

- Rust (latest stable) — install via [rustup](https://rustup.rs/)
- Access to a Solana RPC endpoint (e.g. a local validator, Helius, QuickNode, etc.)
- Access to an IPFS gateway that serves your pinned CIDs

### Configuration

Edit `src/utils/constants.rs` before building:

```rust
// The Solana program that emits "Stateless action created" log lines with IPFS CIDs
pub const PROGRAM_ID: &str = "your_program_id_here";

// Your Solana RPC endpoint
pub const RPC_URL: &str = "https://your-rpc-url.com";

// Your IPFS gateway base URL (CID is appended as /{hash})
pub const IPFS_BASE_URL: &str = "https://your-ipfs-gateway.com";

// The only contract address permitted as an EIP-7702 delegation target
pub const DELEGATED_CONTRACT_ADDRESS: &str = "0xYourContractAddress";

// These rarely need changing
pub const SIGN_TYPED_DATA: &str = "sign_typed_data";
pub const SING_AUTHORIZATION: &str = "sign_authorization";
pub const EXPECTED_ACTION_CREATED_LOG_MESSAGE: &str = "Stateless action created";
```

### Building

```bash
cargo build --release
```

The compiled policy binary will be at `target/release/cubist_tx_policy`.

---

## Resilience

Both the Solana RPC call and the IPFS fetch include an automatic **retry loop (up to 2 attempts)** to handle transient network failures. If both attempts fail, the request is denied with the underlying error message preserved in the `DenyReason` for debugging.

---

## Security Properties

- **No trust in the requester**: the calldata provided in the request is never used directly — it must be independently corroborated by the IPFS-anchored version.
- **No trust in IPFS alone**: the IPFS CID must itself have been published to Solana by the authorized program, tying the data to an on-chain event.
- **Cryptographic finality**: even if both prior checks pass, the policy re-derives the EIP-712 digest (or EIP-7702 authorization hash) from scratch and rejects any signing request where the digest doesn't match, closing off any encoding or parameter-substitution attacks.
- **Hardcoded delegation target**: the `sign_authorization` flow only permits delegation to a single pre-approved contract address, making it impossible to authorize an arbitrary target even with a well-formed request.
- **Fail-closed**: any missing field, fetch failure, or mismatch results in an explicit `Deny`, never an accidental `Allow`.
