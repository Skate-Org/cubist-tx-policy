use crate::utils::{
    constants::{EXPECTED_ACTION_CREATED_LOG_MESSAGE, IPFS_BASE_URL, PROGRAM_ID, RPC_URL},
    types::{
        executeBatchCall, EIP712Domain, Execution, GenerateSignAuthorizationMessageBase64Error,
        GenerateSignTypedDataMessageBase64Error, IpfsData, PackedUserOperation,
    },
};
use alloy_primitives::{hex::FromHex, keccak256, Address, Bytes, FixedBytes, U256};
use alloy_rlp::{Encodable, Header};
use alloy_sol_types::{SolCall, SolStruct};
use base64::{engine::general_purpose, Engine as _};
use cubist_policy_sdk::{
    error::Result,
    http::{body::StreamedBody, Client, Method, Request, Uri},
    io::{empty, AsyncRead, Cursor},
};
use serde_json::Value;

pub fn generate_sign_authorization_message_base64(
    metadata: Value,
    resolved_address: Value,
) -> Result<String, String> {
    let chain_id =
        U256::from(metadata["chain_id"].as_u64().ok_or(
            GenerateSignAuthorizationMessageBase64Error::MissingOrInvalidChainId.to_string(),
        )?);

    let nonce =
        U256::from(metadata["nonce"].as_u64().ok_or(
            GenerateSignAuthorizationMessageBase64Error::MissingOrInvalidNonce.to_string(),
        )?);

    let address: Address = resolved_address
        .as_str()
        .ok_or(
            GenerateSignAuthorizationMessageBase64Error::MissingOrInvalidResolvedAddress
                .to_string(),
        )?
        .parse()
        .map_err(|_| {
            GenerateSignAuthorizationMessageBase64Error::InvalidAddressFormat.to_string()
        })?;

    let mut inner_buffer = Vec::new();
    chain_id.encode(&mut inner_buffer);
    address.encode(&mut inner_buffer);
    nonce.encode(&mut inner_buffer);

    let mut rlp_encoded = Vec::new();
    let header = Header {
        list: true,
        payload_length: inner_buffer.len(),
    };

    header.encode(&mut rlp_encoded);
    rlp_encoded.extend_from_slice(&inner_buffer);

    let mut final_payload = Vec::with_capacity(1 + rlp_encoded.len());
    final_payload.push(0x05);
    final_payload.extend_from_slice(&rlp_encoded);

    let final_hash = keccak256(&final_payload);
    Ok(general_purpose::STANDARD.encode(final_hash.as_slice()))
}

pub async fn fetch_solana_tx_ipfs_hash(tx_hash: &str) -> Result<String, String> {
    let body_bytes = serde_json::json!({
        "id": 1,
        "jsonrpc": "2.0",
        "params": [
            tx_hash,
            {
                "encoding": "jsonParsed",
                "maxSupportedTransactionVersion": 0,
            },
        ],
        "method": "getTransaction"
    })
    .to_string()
    .into_bytes();

    let body_cursor = Cursor::new(body_bytes);
    let request_body = StreamedBody::new(body_cursor);

    let request = Request::builder()
        .method(Method::POST)
        .uri(Uri::try_from(RPC_URL).map_err(|e| e.to_string())?)
        .header("Content-Type", "application/json")
        .body(request_body)
        .map_err(|e| format!("Request build error: {:?}", e))?;

    let mut response = Client::new()
        .send(request)
        .await
        .map_err(|e| e.to_string())?;
    let mut body_contents = Vec::new();

    response
        .body_mut()
        .read_to_end(&mut body_contents)
        .await
        .map_err(|e| e.to_string())?;

    let res_val: serde_json::Value =
        serde_json::from_slice(&body_contents).map_err(|e| e.to_string())?;

    let logs = res_val["result"]["meta"]["logMessages"]
        .as_array()
        .ok_or("Logs not found in transaction")?;

    if let Some(first_log) = logs.get(0).and_then(|v| v.as_str()) {
        let parts: Vec<&str> = first_log.split_whitespace().collect();

        if parts.get(1) != Some(&PROGRAM_ID) {
            return Err("Invalid Txn Program ID".into());
        }
    }

    for log_val in logs {
        let log = log_val.as_str().unwrap_or("");
        if log.contains(EXPECTED_ACTION_CREATED_LOG_MESSAGE) && log.contains("ipfs://") {
            if let Some(ipfs_idx) = log.find("ipfs://") {
                let ipfs_hash_start = ipfs_idx + 7;
                let remaining = &log[ipfs_hash_start..];

                if let Some(comma_idx) = remaining.find(',') {
                    return Ok(remaining[..comma_idx].to_string());
                }
            }
        }
    }

    Err("No IPFS Hash found in logs".into())
}

pub async fn fetch_ipfs_data(ipfs_hash: &str) -> Result<Vec<IpfsData>, String> {
    let url = format!("{}/{}", IPFS_BASE_URL, ipfs_hash);

    let request = Request::builder()
        .method(Method::GET)
        .uri(Uri::try_from(url.as_str()).map_err(|e| e.to_string())?)
        .body(empty())
        .map_err(|e| e.to_string())?;

    let mut response = Client::new()
        .send(request)
        .await
        .map_err(|e| e.to_string())?;
    let mut body_contents = Vec::new();

    response
        .body_mut()
        .read_to_end(&mut body_contents)
        .await
        .map_err(|e| e.to_string())?;

    let data: Vec<IpfsData> = serde_json::from_slice(&body_contents).map_err(|e| e.to_string())?;
    Ok(data)
}

pub fn generate_sign_typed_data_message_base64(
    metadata: Value,
    calldata: Vec<IpfsData>,
) -> Result<String, String> {
    let executions: Vec<Execution> = calldata
        .into_iter()
        .map(|item| {
            Ok(Execution {
                target: item.to.parse::<Address>().map_err(|_| {
                    GenerateSignTypedDataMessageBase64Error::InvalidIpfsTargetAddress.to_string()
                })?,
                value: U256::from_str_radix(&item.value, 10).map_err(|_| {
                    GenerateSignTypedDataMessageBase64Error::InvalidIpfsValue.to_string()
                })?,
                callData: Bytes::from_hex(item.data.strip_prefix("0x").unwrap_or(&item.data))
                    .map_err(|_| {
                        GenerateSignTypedDataMessageBase64Error::InvalidIpfsCalldataHex.to_string()
                    })?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let encoded_call_data = executeBatchCall { executions }.abi_encode();

    let parse_bytes32_strict = |val: &Value, field_name: &str| -> Result<FixedBytes<32>, String> {
        let s = val.as_str().ok_or(
            GenerateSignTypedDataMessageBase64Error::MissingOrNonStringField(
                field_name.to_string(),
            )
            .to_string(),
        )?;
        let hex = s.strip_prefix("0x").unwrap_or(s);

        let decoded = hex::decode(hex).map_err(|_| {
            GenerateSignTypedDataMessageBase64Error::InvalidFieldHex(field_name.to_string())
                .to_string()
        })?;
        if decoded.len() > 32 {
            return Err(GenerateSignTypedDataMessageBase64Error::FieldTooLong(
                field_name.to_string(),
            )
            .to_string());
        }

        let mut res = [0u8; 32];
        res[32 - decoded.len()..].copy_from_slice(&decoded);
        Ok(FixedBytes::from(res))
    };

    let user_op = PackedUserOperation {
        sender: metadata["sender"]
            .as_str()
            .ok_or(GenerateSignTypedDataMessageBase64Error::MissingSender.to_string())?
            .parse()
            .map_err(|_| {
                GenerateSignTypedDataMessageBase64Error::InvalidSenderAddress.to_string()
            })?,

        nonce: U256::from_str_radix(
            metadata["nonce"]
                .as_str()
                .ok_or(GenerateSignTypedDataMessageBase64Error::MissingNonce.to_string())?,
            10,
        )
        .map_err(|_| GenerateSignTypedDataMessageBase64Error::InvalidNonce.to_string())?,
        initCode: Bytes::from_hex(
            metadata["initCode"]
                .as_str()
                .unwrap_or("0x")
                .strip_prefix("0x")
                .unwrap_or(""),
        )
        .map_err(|_| GenerateSignTypedDataMessageBase64Error::InvalidInitCode.to_string())?,

        callData: Bytes::from(encoded_call_data),
        accountGasLimits: parse_bytes32_strict(&metadata["accountGasLimits"], "accountGasLimits")?,

        preVerificationGas: U256::from_str_radix(
            metadata["preVerificationGas"].as_str().ok_or(
                GenerateSignTypedDataMessageBase64Error::MissingPreVerification.to_string(),
            )?,
            10,
        )
        .map_err(|_| GenerateSignTypedDataMessageBase64Error::InvalidPreVerification.to_string())?,

        gasFees: parse_bytes32_strict(&metadata["gasFees"], "gasFees")?,
        paymasterAndData: Bytes::from_hex(
            metadata["paymasterAndData"]
                .as_str()
                .unwrap_or("0x")
                .strip_prefix("0x")
                .unwrap_or(""),
        )
        .map_err(|_| {
            GenerateSignTypedDataMessageBase64Error::InvalidPaymasterAndData.to_string()
        })?,
    };

    let domain_data = &metadata["domain"];

    let domain = EIP712Domain {
        name: domain_data["name"]
            .as_str()
            .ok_or(GenerateSignTypedDataMessageBase64Error::MissingDomainName.to_string())?
            .to_string(),
        version: domain_data["version"]
            .as_str()
            .ok_or(GenerateSignTypedDataMessageBase64Error::MissingDomainVersion.to_string())?
            .to_string(),
        chainId: U256::from(
            domain_data["chainId"].as_u64().ok_or(
                GenerateSignTypedDataMessageBase64Error::MissingOrInvalidChainId.to_string(),
            )?,
        ),
        verifyingContract: domain_data["verifyingContract"]
            .as_str()
            .ok_or(
                GenerateSignTypedDataMessageBase64Error::MissingDomainVerifyingContract.to_string(),
            )?
            .parse()
            .map_err(|_| {
                GenerateSignTypedDataMessageBase64Error::InvalidVerifyingContractAddress.to_string()
            })?,
    };

    let domain_separator = domain.eip712_hash_struct();
    let struct_hash = user_op.eip712_hash_struct();

    let mut digest_input = Vec::with_capacity(2 + 32 + 32);
    digest_input.extend_from_slice(b"\x19\x01");
    digest_input.extend_from_slice(domain_separator.as_slice());
    digest_input.extend_from_slice(struct_hash.as_slice());

    let final_hash = keccak256(digest_input);

    Ok(general_purpose::STANDARD.encode(final_hash.as_slice()))
}
