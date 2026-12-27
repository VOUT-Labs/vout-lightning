use vout_domain::{RgbEndpoints, RgbNetworkEndpoints};

pub const FIXTURE: RgbEndpoints = RgbEndpoints {
    mainnet: RgbNetworkEndpoints {
        primary: "https://bitcoin.example/mainnet/esplora/primary/api",
        fallback: "https://bitcoin.example/mainnet/esplora/fallback/api",
        wallet: "https://bitcoin.example/mainnet/wallet",
        broadcast: "https://bitcoin.example/mainnet",
        proof_host: "rgb.example",
        proof_url: None,
    },
    testnet4: RgbNetworkEndpoints {
        primary: "https://bitcoin.example/testnet4/esplora/primary/api",
        fallback: "https://bitcoin.example/testnet4/esplora/fallback/api",
        wallet: "https://bitcoin.example/testnet4/wallet",
        broadcast: "https://bitcoin.example/testnet4",
        proof_host: "rgb-test.example",
        proof_url: Some("https://rgb-test.example/0.2/json-rpc"),
    },
};
