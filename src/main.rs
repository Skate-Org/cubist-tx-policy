mod utils;

use crate::utils::{
    constants::{DELEGATED_CONTRACT_ADDRESS, SIGN_TYPED_DATA, SING_AUTHORIZATION},
    functions::{
        fetch_ipfs_data, fetch_solana_tx_ipfs_hash, generate_sign_authorization_message_base64,
        generate_sign_typed_data_message_base64,
    },
    types::{DenyReason, IpfsData},
};
use cubist_policy_sdk::{error::Result, policy, AccessDecision, AccessRequest};

#[policy]
async fn main(request: AccessRequest) -> Result<AccessDecision> {
    let metadata = match request.metadata() {
        Some(m) => m.clone(),
        None => {
            return Ok(AccessDecision::Deny(
                DenyReason::MissingMetadata.to_string(),
            ))
        }
    };

    let sign_request: serde_json::Value = match request.sign_request() {
        Ok(r) => r,
        Err(err) => {
            return Ok(AccessDecision::Deny(
                DenyReason::InvalidSignRequest(err).to_string(),
            ))
        }
    };

    let message_base64 = match sign_request.get("message_base64") {
        Some(m) => m.clone(),
        None => {
            return Ok(AccessDecision::Deny(
                DenyReason::MissingMessageBase64.to_string(),
            ))
        }
    };

    let sign_type = match metadata.get("type").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => return Ok(AccessDecision::Deny(DenyReason::MissingType.to_string())),
    };

    if sign_type == SING_AUTHORIZATION {
        let resolved_address = match metadata.get("resolved_address") {
            Some(data) => data,
            None => {
                return Ok(AccessDecision::Deny(
                    DenyReason::MissingResolvedAddress.to_string(),
                ))
            }
        };

        if resolved_address != DELEGATED_CONTRACT_ADDRESS {
            return Ok(AccessDecision::Deny(
                DenyReason::ResolvedAddressMismatch.to_string(),
            ));
        }

        let generated_message_base64 = match generate_sign_authorization_message_base64(
            metadata.clone(),
            resolved_address.clone(),
        ) {
            Ok(msg) => msg,
            Err(err) => {
                return Ok(AccessDecision::Deny(
                    DenyReason::FailedMessageReconstruct(err).to_string(),
                ))
            }
        };

        if generated_message_base64 != message_base64 {
            return Ok(AccessDecision::Deny(
                DenyReason::MessageBase64Mismatch.to_string(),
            ));
        }

        return Ok(AccessDecision::Allow);
    }

    if sign_type == SIGN_TYPED_DATA {
        let calldata_raw = match metadata.get("calldata") {
            Some(data) => data,
            None => {
                return Ok(AccessDecision::Deny(
                    DenyReason::MissingCalldata.to_string(),
                ))
            }
        };

        let calldata: Vec<IpfsData> = match serde_json::from_value(calldata_raw.clone()) {
            Ok(data) => data,
            Err(err) => {
                return Ok(AccessDecision::Deny(
                    DenyReason::InvalidCalldata(err).to_string(),
                ))
            }
        };

        let solana_tx_hash = match metadata.get("solana_tx_hash").and_then(|v| v.as_str()) {
            Some(tx_hash) => tx_hash,
            None => {
                return Ok(AccessDecision::Deny(
                    DenyReason::MissingOrInvalidSolanaTxHash.to_string(),
                ))
            }
        };

        let mut tx_ipfs_hash = Err("Solana Error".to_string());
        for _attempt in 1..=2 {
            match fetch_solana_tx_ipfs_hash(solana_tx_hash).await {
                Ok(ipfs_hash) => {
                    tx_ipfs_hash = Ok(ipfs_hash);
                    break;
                }
                Err(err) => {
                    tx_ipfs_hash = Err(err);
                }
            }
        }

        let tx_ipfs_hash = match tx_ipfs_hash {
            Ok(ipfs_hash) => ipfs_hash,
            Err(err) => {
                return Ok(AccessDecision::Deny(
                    DenyReason::SolanaError(err).to_string(),
                ))
            }
        };

        let mut ipfs_data = Err("IPFS Error".to_string());
        for _attempt in 1..=2 {
            match fetch_ipfs_data(&tx_ipfs_hash).await {
                Ok(data) => {
                    ipfs_data = Ok(data);
                    break;
                }
                Err(err) => {
                    ipfs_data = Err(err);
                }
            }
        }

        let ipfs_data = match ipfs_data {
            Ok(data) => data,
            Err(err) => return Ok(AccessDecision::Deny(DenyReason::IpfsError(err).to_string())),
        };

        if calldata != ipfs_data {
            return Ok(AccessDecision::Deny(
                DenyReason::CalldataMismatch.to_string(),
            ));
        }

        let generated_message_base64 =
            match generate_sign_typed_data_message_base64(metadata, calldata) {
                Ok(msg) => msg,
                Err(err) => {
                    return Ok(AccessDecision::Deny(
                        DenyReason::FailedMessageReconstruct(err).to_string(),
                    ))
                }
            };

        if generated_message_base64 != message_base64 {
            return Ok(AccessDecision::Deny(
                DenyReason::MessageBase64Mismatch.to_string(),
            ));
        }

        return Ok(AccessDecision::Allow);
    }

    Ok(AccessDecision::Deny(DenyReason::InvalidType.to_string()))
}
