use std::io::Read;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use vout_domain::WalletNetwork;
pub use vout_domain::RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES;
use crate::rgb_endpoints;

const LOCAL_RGB_PROXY_ENDPOINT: &str = "http://127.0.0.1:7777/json-rpc";
const JSON_RPC_VERSION: &str = "2.0";
const JSON_RPC_ID: &str = "vout-rgb-proof-v1";
const CONSIGNMENT_NOT_FOUND: i64 = -400;
const CONSIGNMENT_CONFLICT: i64 = -101;
const ACK_CONFLICT: i64 = -100;
const MAX_ENCODED_CONSIGNMENT_BYTES: usize = RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES.div_ceil(3) * 4;
const MAX_PROXY_RESPONSE_BYTES: usize = MAX_ENCODED_CONSIGNMENT_BYTES + 4_096;
const MAX_UPLOAD_RESPONSE_BYTES: usize = 4_096;
const ENDPOINT_COMMITMENT_DOMAIN: &[u8] = b"VOUT/rgb-v0.12/http-proof-endpoint/v1";
const UPLOAD_RECEIPT_DOMAIN: &[u8] = b"VOUT/rgb-v0.12/loopback-proof-upload-receipt/v1";
const ACK_POST_RECEIPT_DOMAIN: &[u8] = b"VOUT/rgb-v0.12/http-proof-ack-post-receipt/v1";

fn fixed_rgb_proxy_endpoint(
    network: WalletNetwork,
) -> Result<&'static str, RgbProofTransportError> {
    match network {
        WalletNetwork::FractalMainnet => Err(RgbProofTransportError::InvalidEndpoint),
        WalletNetwork::Regtest => Ok(LOCAL_RGB_PROXY_ENDPOINT),
        WalletNetwork::Testnet4 => rgb_endpoints().and_then(|e| e.testnet4.proof_url).ok_or(RgbProofTransportError::InvalidEndpoint),
        WalletNetwork::Mainnet => {
            rgb_endpoints().and_then(|e| e.mainnet.proof_url).ok_or(RgbProofTransportError::InvalidEndpoint)
        }
    }
}

pub(crate) fn rgb_invoice_transport_endpoint(
    network: WalletNetwork,
) -> Result<String, RgbProofTransportError> {
    let endpoint = fixed_rgb_proxy_endpoint(network)?;
    let endpoint_url =
        reqwest::Url::parse(endpoint).map_err(|_| RgbProofTransportError::InvalidEndpoint)?;
    validate_endpoint(network, &endpoint_url, false)?;

    rgb_invoice_endpoint_from_http(&endpoint_url)
}

fn rgb_invoice_endpoint_from_http(
    endpoint_url: &reqwest::Url,
) -> Result<String, RgbProofTransportError> {
    if let Some(authority_and_path) = endpoint_url.as_str().strip_prefix("https://") {
        Ok(format!("https+json-rpc://{authority_and_path}"))
    } else if let Some(authority_and_path) = endpoint_url.as_str().strip_prefix("http://") {
        Ok(format!("http+json-rpc://{authority_and_path}"))
    } else {
        Err(RgbProofTransportError::InvalidEndpoint)
    }
}

fn build_http_client() -> Result<reqwest::blocking::Client, RgbProofTransportError> {
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| RgbProofTransportError::Unavailable)
}

fn shared_public_http_client() -> Result<reqwest::blocking::Client, RgbProofTransportError> {
    static CLIENT: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| build_http_client().ok())
        .as_ref()
        .cloned()
        .ok_or(RgbProofTransportError::Unavailable)
}

pub struct RgbProofTransport {
    client: reqwest::blocking::Client,
    endpoint: String,
    endpoint_commitment: [u8; 32],
    network: WalletNetwork,
}

impl RgbProofTransport {
    pub fn new(network: WalletNetwork) -> Result<Self, RgbProofTransportError> {
        let endpoint = fixed_rgb_proxy_endpoint(network)?;
        Self::build(network, endpoint, false)
    }

    fn build(
        network: WalletNetwork,
        endpoint: &str,
        deterministic_test: bool,
    ) -> Result<Self, RgbProofTransportError> {
        let endpoint_url =
            reqwest::Url::parse(endpoint).map_err(|_| RgbProofTransportError::InvalidEndpoint)?;
        validate_endpoint(network, &endpoint_url, deterministic_test)?;
        let client = if deterministic_test {
            build_http_client()?
        } else {
            shared_public_http_client()?
        };
        Ok(Self {
            client,
            endpoint: endpoint_url.to_string(),
            endpoint_commitment: endpoint_commitment(network, endpoint_url.as_str()),
            network,
        })
    }

    #[cfg(any(test, feature = "deterministic-test-transport"))]
    pub fn for_deterministic_test_endpoint(endpoint: &str) -> Result<Self, RgbProofTransportError> {
        let mut transport = Self::build(WalletNetwork::Testnet4, endpoint, true)?;
        transport.endpoint_commitment =
            endpoint_commitment(WalletNetwork::Testnet4, fixed_rgb_proxy_endpoint(WalletNetwork::Testnet4)?);
        Ok(transport)
    }

    #[must_use]
    pub const fn network(&self) -> WalletNetwork {
        self.network
    }

    #[must_use]
    pub const fn endpoint_commitment(&self) -> [u8; 32] {
        self.endpoint_commitment
    }

    pub fn fetch_consignment(
        &self,
        recipient_id: &str,
    ) -> Result<Option<Vec<u8>>, RgbProofTransportError> {
        validate_recipient_id(recipient_id).map_err(|_| RgbProofTransportError::InvalidResponse)?;
        let response = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "method": "consignment.get",
                "params": { "recipient_id": recipient_id },
            }))
            .send()
            .map_err(|_| RgbProofTransportError::Unavailable)?;
        if !response.status().is_success() {
            return Err(RgbProofTransportError::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PROXY_RESPONSE_BYTES as u64)
        {
            return Err(RgbProofTransportError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        response
            .take((MAX_PROXY_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| RgbProofTransportError::Unavailable)?;
        parse_proxy_response(&bytes)
    }

    pub fn fetch_ack(&self, recipient_id: &str) -> Result<Option<bool>, RgbProofTransportError> {
        validate_recipient_id(recipient_id).map_err(|_| RgbProofTransportError::InvalidResponse)?;
        let response = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "method": "ack.get",
                "params": { "recipient_id": recipient_id },
            }))
            .send()
            .map_err(|_| RgbProofTransportError::Unavailable)?;
        read_bounded_response(response, MAX_UPLOAD_RESPONSE_BYTES)
            .and_then(|bytes| parse_ack_get_response(&bytes))
    }

    pub(crate) fn post_ack(
        &self,
        recipient_id: &str,
        accepted: bool,
    ) -> Result<RgbProofAckPostReceipt, RgbProofAckPostError> {
        validate_recipient_id(recipient_id).map_err(|_| RgbProofAckPostError::InvalidResponse)?;
        let response = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "method": "ack.post",
                "params": {
                    "recipient_id": recipient_id,
                    "ack": accepted,
                },
            }))
            .send()
            .map_err(|_| RgbProofAckPostError::Unavailable)?;
        let bytes = read_bounded_response(response, MAX_UPLOAD_RESPONSE_BYTES).map_err(
            |error| match error {
                RgbProofTransportError::Unavailable => RgbProofAckPostError::Unavailable,
                RgbProofTransportError::InvalidEndpoint
                | RgbProofTransportError::InvalidResponse => RgbProofAckPostError::InvalidResponse,
            },
        )?;
        parse_ack_post_response(&bytes)?;
        Ok(RgbProofAckPostReceipt {
            commitment: ack_post_receipt_commitment(recipient_id, accepted),
        })
    }

    pub fn upload_consignment(
        &self,
        recipient_id: &str,
        transaction_id: &str,
        consignment: &[u8],
    ) -> Result<RgbProofUploadReceipt, RgbProofUploadError> {
        validate_upload_identity(recipient_id, transaction_id, consignment)?;
        let params = serde_json::to_string(&serde_json::json!({
            "recipient_id": recipient_id,
            "txid": transaction_id,
        }))
        .map_err(|_| RgbProofUploadError::InvalidResponse)?;
        let file = reqwest::blocking::multipart::Part::bytes(consignment.to_vec())
            .file_name("recipient-consignment.rgbc")
            .mime_str("application/octet-stream")
            .map_err(|_| RgbProofUploadError::InvalidResponse)?;
        let form = reqwest::blocking::multipart::Form::new()
            .text("jsonrpc", JSON_RPC_VERSION)
            .text("id", JSON_RPC_ID)
            .text("method", "consignment.post")
            .text("params", params)
            .part("file", file);
        let response = self
            .client
            .post(&self.endpoint)
            .multipart(form)
            .send()
            .map_err(|_| RgbProofUploadError::Unavailable)?;
        if !response.status().is_success() {
            return Err(RgbProofUploadError::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_UPLOAD_RESPONSE_BYTES as u64)
        {
            return Err(RgbProofUploadError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        response
            .take((MAX_UPLOAD_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| RgbProofUploadError::Unavailable)?;
        parse_upload_response(&bytes)?;
        Ok(RgbProofUploadReceipt {
            commitment: upload_receipt_commitment(recipient_id, transaction_id, consignment),
        })
    }
}

pub trait RgbAckTransport {
    fn network(&self) -> WalletNetwork;
    fn endpoint_commitment(&self) -> [u8; 32];
    fn post_positive_ack(
        &self,
        recipient_id: &str,
    ) -> Result<RgbProofAckPostReceipt, RgbProofAckPostError>;
}

pub trait RgbSenderAckTransport {
    fn network(&self) -> WalletNetwork;
    fn endpoint_commitment(&self) -> [u8; 32];
    fn fetch_receiver_ack(
        &self,
        recipient_id: &str,
    ) -> Result<Option<bool>, RgbProofTransportError>;
}

impl RgbSenderAckTransport for RgbProofTransport {
    fn network(&self) -> WalletNetwork {
        self.network
    }

    fn endpoint_commitment(&self) -> [u8; 32] {
        self.endpoint_commitment
    }

    fn fetch_receiver_ack(
        &self,
        recipient_id: &str,
    ) -> Result<Option<bool>, RgbProofTransportError> {
        self.fetch_ack(recipient_id)
    }
}

impl RgbAckTransport for RgbProofTransport {
    fn network(&self) -> WalletNetwork {
        self.network
    }

    fn endpoint_commitment(&self) -> [u8; 32] {
        self.endpoint_commitment
    }

    fn post_positive_ack(
        &self,
        recipient_id: &str,
    ) -> Result<RgbProofAckPostReceipt, RgbProofAckPostError> {
        self.post_ack(recipient_id, true)
    }
}

fn read_bounded_response(
    response: reqwest::blocking::Response,
    maximum: usize,
) -> Result<Vec<u8>, RgbProofTransportError> {
    if !response.status().is_success() {
        return Err(RgbProofTransportError::Unavailable);
    }
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    let mut bytes = Vec::new();
    response
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RgbProofTransportError::Unavailable)?;
    if bytes.len() > maximum {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    Ok(bytes)
}

pub struct RgbProofUploadReceipt {
    commitment: [u8; 32],
}

impl RgbProofUploadReceipt {
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
}

pub struct RgbProofAckPostReceipt {
    commitment: [u8; 32],
}

impl RgbProofAckPostReceipt {
    #[must_use]
    pub const fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_deterministic_test(recipient_id: &str) -> Self {
        Self {
            commitment: ack_post_receipt_commitment(recipient_id, true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbProofTransportError {
    InvalidEndpoint,
    Unavailable,
    InvalidResponse,
}

impl std::fmt::Display for RgbProofTransportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEndpoint => "RGB proof transport endpoint is invalid",
            Self::Unavailable => "RGB proof transport is unavailable",
            Self::InvalidResponse => "RGB proof transport returned invalid data",
        })
    }
}

impl std::error::Error for RgbProofTransportError {}

fn validate_endpoint(
    network: WalletNetwork,
    endpoint: &reqwest::Url,
    deterministic_test: bool,
) -> Result<(), RgbProofTransportError> {
    if endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        return Err(RgbProofTransportError::InvalidEndpoint);
    }
    if deterministic_test {
        return if endpoint.scheme() == "http"
            && matches!(endpoint.host_str(), Some("127.0.0.1" | "::1"))
            && endpoint.port().is_some()
            && endpoint.path() == "/json-rpc"
        {
            Ok(())
        } else {
            Err(RgbProofTransportError::InvalidEndpoint)
        };
    }
    let expected = fixed_rgb_proxy_endpoint(network)?;
    if endpoint.as_str() != expected {
        return Err(RgbProofTransportError::InvalidEndpoint);
    }
    match network {
        WalletNetwork::Regtest
            if endpoint.scheme() == "http"
                && endpoint.host_str() == Some("127.0.0.1")
                && endpoint.port() == Some(7777)
                && endpoint.path() == "/json-rpc" =>
        {
            Ok(())
        }
        WalletNetwork::Testnet4
            if endpoint.scheme() == "https"
                && rgb_endpoints().is_some_and(|e| endpoint.host_str() == Some(e.testnet4.proof_host))
                && endpoint.port().is_none()
                && endpoint.path() == "/0.2/json-rpc" =>
        {
            Ok(())
        }
        WalletNetwork::Mainnet if valid_mainnet_endpoint_shape(endpoint) => Ok(()),
        WalletNetwork::Regtest | WalletNetwork::Testnet4 | WalletNetwork::Mainnet | WalletNetwork::FractalMainnet => {
            Err(RgbProofTransportError::InvalidEndpoint)
        }
    }
}

fn valid_mainnet_endpoint_shape(endpoint: &reqwest::Url) -> bool {
    endpoint.as_str().len() <= 2_048
        && endpoint.scheme() == "https"
        && rgb_endpoints().is_some_and(|e| endpoint.host_str() == Some(e.mainnet.proof_host))
        && endpoint.port().is_none()
        && endpoint.path() == "/0.2/json-rpc"
        && endpoint.query().is_none()
        && endpoint.fragment().is_none()
        && endpoint.username().is_empty()
        && endpoint.password().is_none()
}

fn endpoint_commitment(network: WalletNetwork, endpoint: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENDPOINT_COMMITMENT_DOMAIN);
    hasher.update(network.as_str().as_bytes());
    hasher.update((endpoint.len() as u64).to_be_bytes());
    hasher.update(endpoint.as_bytes());
    hasher.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbProofUploadError {
    Unavailable,
    InvalidResponse,
    ConflictingProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbProofAckPostError {
    Unavailable,
    InvalidResponse,
    ConflictingAcknowledgement,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyEnvelope<T> {
    jsonrpc: Option<String>,
    id: Value,
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckGetEnvelope {
    jsonrpc: Option<String>,
    id: Value,
    result: Value,
    #[serde(default)]
    error: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyConsignment {
    consignment: String,
    txid: String,
    #[serde(default)]
    vout: Option<u32>,
}

fn parse_proxy_response(bytes: &[u8]) -> Result<Option<Vec<u8>>, RgbProofTransportError> {
    if bytes.is_empty() || bytes.len() > MAX_PROXY_RESPONSE_BYTES {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    let envelope: ProxyEnvelope<ProxyConsignment> =
        serde_json::from_slice(bytes).map_err(|_| RgbProofTransportError::InvalidResponse)?;
    if envelope.jsonrpc.as_deref() != Some(JSON_RPC_VERSION)
        || envelope.id != Value::String(JSON_RPC_ID.to_owned())
        || envelope.result.is_some() == envelope.error.is_some()
    {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    if let Some(error) = envelope.error {
        return if proxy_error_code(&error) == Some(CONSIGNMENT_NOT_FOUND) {
            Ok(None)
        } else {
            Err(RgbProofTransportError::InvalidResponse)
        };
    }
    let result = envelope
        .result
        .ok_or(RgbProofTransportError::InvalidResponse)?;
    if result.txid.len() != 64
        || !result.txid.bytes().all(|byte| byte.is_ascii_hexdigit())
        || result.consignment.is_empty()
        || result.consignment.len() > MAX_ENCODED_CONSIGNMENT_BYTES
    {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    let _ = result.vout;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(result.consignment.as_bytes())
        .map_err(|_| RgbProofTransportError::InvalidResponse)?;
    if decoded.is_empty() || decoded.len() > RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    Ok(Some(decoded))
}

fn parse_upload_response(bytes: &[u8]) -> Result<(), RgbProofUploadError> {
    if bytes.is_empty() || bytes.len() > MAX_UPLOAD_RESPONSE_BYTES {
        return Err(RgbProofUploadError::InvalidResponse);
    }
    let envelope: ProxyEnvelope<bool> =
        serde_json::from_slice(bytes).map_err(|_| RgbProofUploadError::InvalidResponse)?;
    if envelope.jsonrpc.as_deref() != Some(JSON_RPC_VERSION)
        || envelope.id != Value::String(JSON_RPC_ID.to_owned())
        || envelope.result.is_some() == envelope.error.is_some()
    {
        return Err(RgbProofUploadError::InvalidResponse);
    }
    if let Some(error) = envelope.error {
        return if proxy_error_code(&error) == Some(CONSIGNMENT_CONFLICT) {
            Err(RgbProofUploadError::ConflictingProof)
        } else {
            Err(RgbProofUploadError::InvalidResponse)
        };
    }
    envelope
        .result
        .map(|_| ())
        .ok_or(RgbProofUploadError::InvalidResponse)
}

fn parse_ack_get_response(bytes: &[u8]) -> Result<Option<bool>, RgbProofTransportError> {
    if bytes.is_empty() || bytes.len() > MAX_UPLOAD_RESPONSE_BYTES {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    let envelope: AckGetEnvelope =
        serde_json::from_slice(bytes).map_err(|_| RgbProofTransportError::InvalidResponse)?;
    if envelope.jsonrpc.as_deref() != Some(JSON_RPC_VERSION)
        || envelope.id != Value::String(JSON_RPC_ID.to_owned())
        || envelope.error.is_some()
    {
        return Err(RgbProofTransportError::InvalidResponse);
    }
    match envelope.result {
        Value::Null => Ok(None),
        Value::Bool(accepted) => Ok(Some(accepted)),
        _ => Err(RgbProofTransportError::InvalidResponse),
    }
}

fn parse_ack_post_response(bytes: &[u8]) -> Result<(), RgbProofAckPostError> {
    if bytes.is_empty() || bytes.len() > MAX_UPLOAD_RESPONSE_BYTES {
        return Err(RgbProofAckPostError::InvalidResponse);
    }
    let envelope: ProxyEnvelope<bool> =
        serde_json::from_slice(bytes).map_err(|_| RgbProofAckPostError::InvalidResponse)?;
    if envelope.jsonrpc.as_deref() != Some(JSON_RPC_VERSION)
        || envelope.id != Value::String(JSON_RPC_ID.to_owned())
        || envelope.result.is_some() == envelope.error.is_some()
    {
        return Err(RgbProofAckPostError::InvalidResponse);
    }
    if let Some(error) = envelope.error {
        return if proxy_error_code(&error) == Some(ACK_CONFLICT) {
            Err(RgbProofAckPostError::ConflictingAcknowledgement)
        } else {
            Err(RgbProofAckPostError::InvalidResponse)
        };
    }
    envelope
        .result
        .map(|_| ())
        .ok_or(RgbProofAckPostError::InvalidResponse)
}

fn validate_recipient_id(recipient_id: &str) -> Result<(), ()> {
    if recipient_id.len() == 64
        && recipient_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Ok(());
    }
    let auth = rgb::AuthToken::from_str(recipient_id).map_err(|_| ())?;
    if auth.to_string() != recipient_id || recipient_id.len() > 256 {
        return Err(());
    }
    Ok(())
}

fn validate_upload_identity(
    recipient_id: &str,
    transaction_id: &str,
    consignment: &[u8],
) -> Result<(), RgbProofUploadError> {
    if validate_recipient_id(recipient_id).is_err()
        || transaction_id.len() != 64
        || !transaction_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || consignment.is_empty()
        || consignment.len() > RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES
    {
        return Err(RgbProofUploadError::InvalidResponse);
    }
    Ok(())
}

pub(crate) fn ack_post_receipt_commitment(recipient_id: &str, accepted: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ACK_POST_RECEIPT_DOMAIN);
    hasher.update((recipient_id.len() as u64).to_be_bytes());
    hasher.update(recipient_id.as_bytes());
    hasher.update([u8::from(accepted)]);
    hasher.finalize().into()
}

pub(crate) fn upload_receipt_commitment(
    recipient_id: &str,
    transaction_id: &str,
    consignment: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(UPLOAD_RECEIPT_DOMAIN);
    hasher.update((recipient_id.len() as u64).to_be_bytes());
    hasher.update(recipient_id.as_bytes());
    hasher.update(transaction_id.as_bytes());
    hasher.update(Sha256::digest(consignment));
    hasher.finalize().into()
}

fn proxy_error_code(value: &Value) -> Option<i64> {
    match value {
        Value::Object(object) => object.get("code")?.as_i64(),
        Value::String(encoded) if encoded.len() <= 1_024 => serde_json::from_str::<Value>(encoded)
            .ok()
            .and_then(|parsed| parsed.get("code")?.as_i64()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn one_response_server(response_body: String) -> (String, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("test listener binds");
        let address = listener.local_addr().expect("test listener address");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one request arrives");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout configures");
            let mut request = Vec::new();
            let expected_length = loop {
                let mut chunk = [0_u8; 8_192];
                let read = stream.read(&mut chunk).expect("request reads");
                assert_ne!(read, 0, "request cannot end before its body");
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers =
                    std::str::from_utf8(&request[..header_end]).expect("HTTP headers are UTF-8");
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .expect("multipart request has a content length");
                break header_end + 4 + content_length;
            };
            while request.len() < expected_length {
                let mut chunk = [0_u8; 8_192];
                let read = stream.read(&mut chunk).expect("request body reads");
                assert_ne!(read, 0, "multipart body cannot be truncated");
                request.extend_from_slice(&chunk[..read]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(),
                response_body,
            );
            stream
                .write_all(response.as_bytes())
                .expect("response writes");
            request
        });
        (format!("http://{address}/json-rpc"), handle)
    }

    #[test]
    fn response_returns_only_bounded_consignment_bytes_and_ignores_txid_authority() {
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": JSON_RPC_ID,
            "result": {
                "consignment": "AQIDBA==",
                "txid": "a".repeat(64),
            },
        });
        assert_eq!(
            parse_proxy_response(response.to_string().as_bytes()),
            Ok(Some(vec![1, 2, 3, 4]))
        );
    }

    #[test]
    fn not_found_is_waiting_but_other_errors_and_malformed_base64_fail_closed() {
        for error in [
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": JSON_RPC_ID,
                "error": {"code": -400, "message": "not found"},
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": JSON_RPC_ID,
                "error": "{\"code\":-400,\"message\":\"not found\"}",
            }),
        ] {
            assert_eq!(parse_proxy_response(error.to_string().as_bytes()), Ok(None));
        }
        let invalid = serde_json::json!({
            "jsonrpc": "2.0",
            "id": JSON_RPC_ID,
            "result": {"consignment": "@@@", "txid": "b".repeat(64)},
        });
        assert_eq!(
            parse_proxy_response(invalid.to_string().as_bytes()),
            Err(RgbProofTransportError::InvalidResponse)
        );
        let wrong_id = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "other",
            "error": {"code": -400},
        });
        assert_eq!(
            parse_proxy_response(wrong_id.to_string().as_bytes()),
            Err(RgbProofTransportError::InvalidResponse)
        );
        let missing_version = serde_json::json!({
            "id": JSON_RPC_ID,
            "error": {"code": -400},
        });
        assert_eq!(
            parse_proxy_response(missing_version.to_string().as_bytes()),
            Err(RgbProofTransportError::InvalidResponse)
        );
    }

    #[test]
    fn oversized_response_is_rejected_before_json_or_base64_allocation() {
        let oversized = vec![b'x'; MAX_PROXY_RESPONSE_BYTES + 1];
        assert_eq!(
            parse_proxy_response(&oversized),
            Err(RgbProofTransportError::InvalidResponse)
        );
    }

    #[test]
    fn upload_accepts_new_and_idempotent_receipts_but_rejects_conflicts() {
        for result in [true, false] {
            let response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": JSON_RPC_ID,
                "result": result,
            });
            assert_eq!(
                parse_upload_response(response.to_string().as_bytes()),
                Ok(())
            );
        }
        let conflict = serde_json::json!({
            "jsonrpc": "2.0",
            "id": JSON_RPC_ID,
            "error": {"code": -101, "message": "conflict"},
        });
        assert_eq!(
            parse_upload_response(conflict.to_string().as_bytes()),
            Err(RgbProofUploadError::ConflictingProof)
        );
        let missing_result = serde_json::json!({
            "jsonrpc": "2.0",
            "id": JSON_RPC_ID,
        });
        assert_eq!(
            parse_upload_response(missing_result.to_string().as_bytes()),
            Err(RgbProofUploadError::InvalidResponse)
        );
    }

    #[test]
    fn ack_get_preserves_pending_acceptance_and_rejection() {
        for (result, expected) in [
            (Value::Null, None),
            (Value::Bool(true), Some(true)),
            (Value::Bool(false), Some(false)),
        ] {
            let response = serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "result": result,
            });
            assert_eq!(
                parse_ack_get_response(response.to_string().as_bytes()),
                Ok(expected)
            );
        }
        for invalid in [
            serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "result": 1,
            }),
            serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "error": {"code": -400},
            }),
        ] {
            assert_eq!(
                parse_ack_get_response(invalid.to_string().as_bytes()),
                Err(RgbProofTransportError::InvalidResponse)
            );
        }
    }

    #[test]
    fn ack_post_accepts_exact_idempotence_and_rejects_value_conflict() {
        for result in [true, false] {
            let response = serde_json::json!({
                "jsonrpc": JSON_RPC_VERSION,
                "id": JSON_RPC_ID,
                "result": result,
            });
            assert_eq!(
                parse_ack_post_response(response.to_string().as_bytes()),
                Ok(())
            );
        }
        let conflict = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION,
            "id": JSON_RPC_ID,
            "error": {"code": -100, "message": "cannot change ACK"},
        });
        assert_eq!(
            parse_ack_post_response(conflict.to_string().as_bytes()),
            Err(RgbProofAckPostError::ConflictingAcknowledgement)
        );
    }

    #[test]
    fn upload_identity_and_receipt_are_canonical_and_exact_byte_bound() {
        let recipient_id = rgb::AuthToken::from_byte_array([7_u8; 30]).to_string();
        let transaction_id = "ab".repeat(32);
        let consignment = [1_u8, 2, 3, 4];
        assert_eq!(
            validate_upload_identity(&recipient_id, &transaction_id, &consignment),
            Ok(())
        );
        assert_eq!(
            validate_upload_identity(&recipient_id, &transaction_id.to_uppercase(), &consignment),
            Err(RgbProofUploadError::InvalidResponse)
        );
        assert_eq!(
            validate_upload_identity("not-an-auth-token", &transaction_id, &consignment),
            Err(RgbProofUploadError::InvalidResponse)
        );
        let receipt = upload_receipt_commitment(&recipient_id, &transaction_id, &consignment);
        assert_ne!(receipt, [0_u8; 32]);
        assert_ne!(
            receipt,
            upload_receipt_commitment(&recipient_id, &transaction_id, &[1_u8, 2, 3, 5])
        );
        let transport = RgbProofTransport::new(WalletNetwork::Testnet4)
            .expect("fixed transport builds without network access");
        assert_eq!(
            transport.fetch_consignment("not-an-auth-token"),
            Err(RgbProofTransportError::InvalidResponse),
            "malformed capabilities fail before network access"
        );
    }

    #[test]
    fn deterministic_transport_override_remains_exact_loopback_only() {
        assert!(
            RgbProofTransport::for_deterministic_test_endpoint("http://127.0.0.1:49152/json-rpc")
                .is_ok()
        );
        for endpoint in [
            "https://127.0.0.1:49152/json-rpc",
            "http://localhost:49152/json-rpc",
            "http://192.0.2.1:49152/json-rpc",
            "http://127.0.0.1:49152/other",
            "http://127.0.0.1:49152/json-rpc?recipient=secret",
            "http://user@127.0.0.1:49152/json-rpc",
        ] {
            assert_eq!(
                RgbProofTransport::for_deterministic_test_endpoint(endpoint).map(|_| ()),
                Err(RgbProofTransportError::InvalidEndpoint),
                "override must reject {endpoint}"
            );
        }
    }

    #[test]
    fn production_transport_policy_is_network_typed_and_endpoint_bound() {
        let regtest =
            RgbProofTransport::new(WalletNetwork::Regtest).expect("fixed Regtest transport builds");
        let testnet4 = RgbProofTransport::new(WalletNetwork::Testnet4)
            .expect("fixed Testnet4 transport builds");
        assert_eq!(
            rgb_invoice_transport_endpoint(WalletNetwork::Regtest).as_deref(),
            Ok("http+json-rpc://127.0.0.1:7777/json-rpc")
        );
        assert_eq!(
            rgb_invoice_transport_endpoint(WalletNetwork::Testnet4).as_deref(),
            Ok("https+json-rpc://rgb-test.example/0.2/json-rpc")
        );
        assert_ne!(
            regtest.endpoint_commitment(),
            testnet4.endpoint_commitment()
        );
        assert_eq!(regtest.network(), WalletNetwork::Regtest);
        assert_eq!(testnet4.network(), WalletNetwork::Testnet4);
        assert!(regtest.endpoint.starts_with("http://127.0.0.1:7777/"));
        assert_eq!(
            testnet4.endpoint,
            "https://rgb-test.example/0.2/json-rpc"
        );
        assert_ne!(
            endpoint_commitment(
                WalletNetwork::Testnet4,
                "https://proxy.example.invalid/0.2/json-rpc",
            ),
            testnet4.endpoint_commitment(),
            "a production endpoint migration changes durable transport identity"
        );

        let mainnet_configured = rgb_endpoints().and_then(|e| e.mainnet.proof_url)
            .and_then(|endpoint| reqwest::Url::parse(endpoint).ok())
            .is_some_and(|endpoint| valid_mainnet_endpoint_shape(&endpoint));
        assert_eq!(
            RgbProofTransport::new(WalletNetwork::Mainnet).is_ok(),
            mainnet_configured,
            "Mainnet transport is constructible only with a valid build-time authority"
        );
        assert_eq!(
            rgb_invoice_transport_endpoint(WalletNetwork::Mainnet).is_ok(),
            mainnet_configured,
            "Mainnet invoice discovery uses the same validated build-time authority"
        );
        if let Ok(endpoint) = rgb_invoice_transport_endpoint(WalletNetwork::Mainnet) {
            assert!(endpoint.starts_with("https+json-rpc://"));
        }
    }

    #[test]
    fn mainnet_transport_policy_accepts_only_the_branded_authority() {
        let accepted = reqwest::Url::parse("https://rgb.example/0.2/json-rpc")
            .expect("owned branded URL parses");
        assert!(valid_mainnet_endpoint_shape(&accepted));
        assert_eq!(
            rgb_invoice_endpoint_from_http(&accepted).as_deref(),
            Ok("https+json-rpc://rgb.example/0.2/json-rpc")
        );

        for endpoint in [
            "https://rgb-test.example/0.2/json-rpc",
            "http://rgb.example/0.2/json-rpc",
            "https://user@rgb.example/0.2/json-rpc",
            "https://rgb.example:8443/0.2/json-rpc",
            "https://rgb.example/0.2/json-rpc/",
            "https://rgb.example/0.2/json-rpc?recipient=secret",
            "http://rgb-proxy.wallet.example/0.2/json-rpc",
            "https://proxy.other.example/0.2/json-rpc",
            "https://rgb-proxy.example/0.2/json-rpc",
            "https://placeholder.wallet.example/0.2/json-rpc",
            "https://127.0.0.1/0.2/json-rpc",
            "https://rgb-proxy.wallet.example:8443/0.2/json-rpc",
            "https://rgb-proxy.wallet.example/json-rpc",
            "https://abcdefghijklmnopqrst.gateway.example/functions/v1/rgb-proof",
            "https://abcdefghijklmnopqrst.gateway.example/functions/v1/rgb-proof/testnet4",
            "https://short.gateway.example/functions/v1/rgb-proof",
        ] {
            let endpoint = reqwest::Url::parse(endpoint).expect("candidate URL parses");
            assert!(
                !valid_mainnet_endpoint_shape(&endpoint)
                    || endpoint.query().is_some()
                    || endpoint.fragment().is_some()
                    || !endpoint.username().is_empty()
                    || endpoint.password().is_some(),
                "Mainnet policy must reject {endpoint}"
            );
        }
    }

    #[test]
    fn upload_posts_bounded_multipart_without_putting_proof_in_json() {
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": JSON_RPC_ID,
            "result": true,
        })
        .to_string();
        let (endpoint, server) = one_response_server(response);
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("test transport builds");
        let recipient_id = rgb::AuthToken::from_byte_array([19_u8; 30]).to_string();
        let transaction_id = "cd".repeat(32);
        let consignment = b"bounded-test-consignment";
        let receipt = transport
            .upload_consignment(&recipient_id, &transaction_id, consignment)
            .expect("proxy accepts the exact proof");
        assert_eq!(
            receipt.commitment(),
            upload_receipt_commitment(&recipient_id, &transaction_id, consignment)
        );
        let request = server.join().expect("test server exits");
        let request_text = String::from_utf8_lossy(&request);
        for expected in [
            "multipart/form-data; boundary=",
            "name=\"jsonrpc\"",
            "name=\"method\"",
            "consignment.post",
            "name=\"params\"",
            "name=\"file\"; filename=\"recipient-consignment.rgbc\"",
            "application/octet-stream",
            recipient_id.as_str(),
            transaction_id.as_str(),
            "bounded-test-consignment",
        ] {
            assert!(request_text.contains(expected), "missing multipart field");
        }
    }

    #[test]
    fn fetch_posts_the_recipient_capability_in_a_bounded_json_rpc_body() {
        let response = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION,
            "id": JSON_RPC_ID,
            "result": {
                "consignment": "AQIDBA==",
                "txid": "ef".repeat(32),
            },
        })
        .to_string();
        let (endpoint, server) = one_response_server(response);
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("test transport builds");
        let recipient_id = rgb::AuthToken::from_byte_array([29_u8; 30]).to_string();
        assert_eq!(
            transport
                .fetch_consignment(&recipient_id)
                .expect("proxy response is valid"),
            Some(vec![1, 2, 3, 4])
        );
        let request = server.join().expect("test server exits");
        let request_text = String::from_utf8_lossy(&request);
        assert!(request_text.starts_with("POST /json-rpc HTTP/1.1\r\n"));
        assert!(request_text.contains("content-type: application/json"));
        assert!(request_text.contains("\"method\":\"consignment.get\""));
        assert!(request_text.contains(&recipient_id));
        assert!(!request_text.contains("GET /json-rpc?"));
    }

    #[test]
    fn hash_mailbox_supports_proof_pickup_and_exact_ack_receipts() {
        let recipient = "abcdef0123456789".repeat(4);
        let response = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION,
            "id": JSON_RPC_ID,
            "result": { "consignment": "AQIDBA==", "txid": "ab".repeat(32) },
        });
        let (endpoint, server) = one_response_server(response.to_string());
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("loopback transport");
        assert_eq!(transport.fetch_consignment(&recipient).unwrap(), Some(vec![1, 2, 3, 4]));
        let request = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(request.contains(&recipient));

        let response = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION, "id": JSON_RPC_ID, "result": true,
        });
        let (endpoint, server) = one_response_server(response.to_string());
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("loopback transport");
        let receipt = transport.post_ack(&recipient, true).expect("hash mailbox accepts ACK");
        assert_eq!(receipt.commitment(), RgbProofAckPostReceipt::from_deterministic_test(&recipient).commitment());
        let request = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(request.contains(&recipient));
        assert!(request.contains("\"method\":\"ack.post\""));

        for invalid in [recipient.to_uppercase(), recipient[..63].to_owned(), format!("{recipient}\n")] {
            assert_eq!(transport.fetch_consignment(&invalid), Err(RgbProofTransportError::InvalidResponse));
        }
    }

    #[test]
    fn ack_get_posts_only_the_exact_capability_and_keeps_null_distinct() {
        let response = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION,
            "id": JSON_RPC_ID,
            "result": null,
        })
        .to_string();
        let (endpoint, server) = one_response_server(response);
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("test transport builds");
        let recipient_id = rgb::AuthToken::from_byte_array([31_u8; 30]).to_string();
        assert_eq!(
            transport
                .fetch_ack(&recipient_id)
                .expect("ACK response is valid"),
            None
        );
        let request =
            String::from_utf8_lossy(&server.join().expect("test server exits")).into_owned();
        assert!(request.contains("\"method\":\"ack.get\""));
        assert!(request.contains(&recipient_id));
        assert!(!request.contains("consignment.get"));
    }

    #[test]
    fn ack_post_binds_the_exact_immutable_value_in_its_receipt() {
        let response = serde_json::json!({
            "jsonrpc": JSON_RPC_VERSION,
            "id": JSON_RPC_ID,
            "result": true,
        })
        .to_string();
        let (endpoint, server) = one_response_server(response);
        let transport = RgbProofTransport::for_deterministic_test_endpoint(&endpoint)
            .expect("test transport builds");
        let recipient_id = rgb::AuthToken::from_byte_array([37_u8; 30]).to_string();
        let receipt = transport
            .post_ack(&recipient_id, true)
            .expect("ACK is accepted");
        assert_eq!(
            receipt.commitment(),
            ack_post_receipt_commitment(&recipient_id, true)
        );
        assert_ne!(
            receipt.commitment(),
            ack_post_receipt_commitment(&recipient_id, false)
        );
        let request =
            String::from_utf8_lossy(&server.join().expect("test server exits")).into_owned();
        assert!(request.contains("\"method\":\"ack.post\""));
        assert!(request.contains("\"ack\":true"));
        assert!(request.contains(&recipient_id));
    }
}
