use std::fmt;

use alloy_sol_types::sol;
use cubist_policy_sdk::error::PolicySdkError;
use serde::{Deserialize, Serialize};
use serde_json::Error;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct IpfsData {
    pub to: String,
    pub data: String,
    pub value: String,
}

pub enum GenerateSignAuthorizationMessageBase64Error {
    InvalidAddressFormat,
    MissingOrInvalidNonce,
    MissingOrInvalidChainId,
    MissingOrInvalidResolvedAddress,
}

impl fmt::Display for GenerateSignAuthorizationMessageBase64Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let msg = match self {
            Self::InvalidAddressFormat => "Invalid address format",
            Self::MissingOrInvalidNonce => "Missing or invalid nonce",
            Self::MissingOrInvalidChainId => "Missing or invalid chain_id",
            Self::MissingOrInvalidResolvedAddress => "Missing or invalid resolved_address",
        };

        write!(f, "{}", msg)
    }
}

pub enum GenerateSignTypedDataMessageBase64Error {
    InvalidNonce,
    MissingNonce,
    MissingSender,
    InvalidInitCode,
    InvalidSenderAddress,
    MissingPreVerification,
    InvalidPreVerification,
    InvalidPaymasterAndData,

    MissingDomainName,
    MissingDomainVersion,
    MissingOrInvalidChainId,
    MissingDomainVerifyingContract,
    InvalidVerifyingContractAddress,

    InvalidIpfsValue,
    FieldTooLong(String),
    InvalidIpfsCalldataHex,
    InvalidFieldHex(String),
    InvalidIpfsTargetAddress,
    MissingOrNonStringField(String),
}

impl fmt::Display for GenerateSignTypedDataMessageBase64Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let msg = match self {
            Self::MissingNonce => "Missing nonce",
            Self::InvalidNonce => "Invalid nonce format",
            Self::InvalidInitCode => "Invalid initCode hex",
            Self::MissingSender => "Missing sender in metadata",
            Self::MissingPreVerification => "Missing preVerificationGas",
            Self::InvalidSenderAddress => "Invalid sender address format",
            Self::InvalidPaymasterAndData => "Invalid paymasterAndData hex",
            Self::InvalidPreVerification => "Invalid preVerification format",

            Self::MissingDomainName => "Missing domain name",
            Self::MissingDomainVersion => "Missing domain version",
            Self::MissingOrInvalidChainId => "Missing or invalid chainId",
            Self::MissingDomainVerifyingContract => "Missing domain verifyingContract",
            Self::InvalidVerifyingContractAddress => "Invalid verifyingContract address",

            Self::InvalidIpfsValue => "Invalid value in IPFS data",
            Self::InvalidIpfsCalldataHex => "Invalid hex in IPFS calldata",
            Self::InvalidIpfsTargetAddress => "Invalid target address in IPFS data",
            Self::InvalidFieldHex(field) => return write!(f, "Invalid hex in {}", field),
            Self::MissingOrNonStringField(field) => {
                return write!(f, "Missing or non-string field: {}", field)
            }
            Self::FieldTooLong(field) => {
                return write!(f, "Field {} is too long (max 32 bytes)", field)
            }
        };

        write!(f, "{}", msg)
    }
}

pub enum DenyReason {
    InvalidType,
    MissingType,
    MissingMetadata,
    MissingMessageBase64,
    InvalidSignRequest(PolicySdkError),

    MissingResolvedAddress,
    ResolvedAddressMismatch,

    MissingCalldata,
    CalldataMismatch,
    IpfsError(String),
    SolanaError(String),
    MessageBase64Mismatch,
    InvalidCalldata(Error),
    MissingOrInvalidSolanaTxHash,
    FailedMessageReconstruct(String),
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let msg = match self {
            Self::InvalidType => "Invalid 'type' in metadata",
            Self::MissingType => "Missing 'type' in metadata",
            Self::MissingMetadata => "Missing 'metadata' in request",
            Self::MissingMessageBase64 => "Missing 'message_base64' in request",
            Self::InvalidSignRequest(e) => return write!(f, "Invalid sign request: {}", e),

            Self::MissingResolvedAddress => "Missing 'resolved_address' in request",
            Self::ResolvedAddressMismatch => {
                "The passed resolved address does match the expected address"
            }

            Self::MissingCalldata => "Missing 'calldata' in metadata",
            Self::IpfsError(e) => return write!(f, "IPFS Error: {}", e),
            Self::SolanaError(e) => return write!(f, "Solana Error: {}", e),
            Self::InvalidCalldata(e) => return write!(f, "Invalid calldata format: {}", e),
            Self::MissingOrInvalidSolanaTxHash => "Missing or invalid 'solana_tx_hash' in metadata",
            Self::FailedMessageReconstruct(e) => {
                return write!(f, "Failed to reconstruct message base64: {}", e)
            }
            Self::CalldataMismatch => {
                "The provided calldata does not match the data recorded on IPFS"
            }
            Self::MessageBase64Mismatch => {
                "The generated message base64 does not match the passed message base64 to sign"
            }
        };

        write!(f, "{}", msg)
    }
}

sol! {
    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    function executeBatch(Execution[] executions);

    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
    }

    struct EIP712Domain {
        string name;
        string version;
        uint256 chainId;
        address verifyingContract;
    }
}
