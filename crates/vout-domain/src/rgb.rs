pub const MAINNET_RGB_MAX_FEE_RATE_SAT_VB: u64 = 50;
pub const RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RgbNetworkEndpoints {
    pub primary: &'static str,
    pub fallback: &'static str,
    pub wallet: &'static str,
    pub broadcast: &'static str,
    pub proof_host: &'static str,
    pub proof_url: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RgbEndpoints {
    pub mainnet: RgbNetworkEndpoints,
    pub testnet4: RgbNetworkEndpoints,
}
