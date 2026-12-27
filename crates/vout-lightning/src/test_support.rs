
use super::{RgbChannelBinding, RgbCommitmentSource};
use lightning::ln::rgb::{RgbCommitmentRequest, RgbOutputAmount};

use std::sync::Mutex;

pub(crate) type Asked = (RgbChannelBinding, u64, bool, Vec<RgbOutputAmount>);

pub(crate) struct Recording {
    pub(crate) anchor: [u8; 32],
    pub(crate) seen: Mutex<Option<Asked>>,
}

impl Recording {
    pub(crate) fn new(anchor: [u8; 32]) -> Self {
        Self {
            anchor,
            seen: Mutex::new(None),
        }
    }

    pub(crate) fn taken(&self) -> Option<Asked> {
        self.seen.lock().unwrap().clone()
    }
}

impl RgbCommitmentSource for Recording {
    fn commitment_anchor(
        &self,
        binding: &RgbChannelBinding,
        request: &RgbCommitmentRequest<'_>,
    ) -> Option<[u8; 32]> {
        *self.seen.lock().unwrap() = Some((
            binding.clone(),
            request.commitment_number,
            request.for_counterparty,
            request.outputs.to_vec(),
        ));
        Some(self.anchor)
    }
}

pub(crate) fn binding() -> RgbChannelBinding {
    RgbChannelBinding {
        contract: "rgb:test-contract".into(),
        precision: 8,
        channel_amount: 1_000,
    }
}

pub(crate) fn commitment() -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
    }
}

pub(crate) struct NoNetwork;

impl crate::RawTransactionSink for NoNetwork {
    fn publish(&self, _raw: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

pub(crate) fn test_node(
    dir: &std::path::Path,
    seed: [u8; 32],
    user_config: lightning::util::config::UserConfig,
) -> (
    crate::NodeComponents<NoNetwork>,
    std::sync::Arc<crate::RgbChannelBindings>,
    std::sync::Arc<Recording>,
) {
    use std::sync::Arc;
    let bindings = Arc::new(crate::RgbChannelBindings::new());
    let rgb = Arc::new(Recording::new([0x5a; 32]));
    let components = crate::fresh_node(
        test_config(dir, seed, user_config),
        infrastructure(&bindings, &rgb),
    );
    (components, bindings, rgb)
}

pub(crate) fn test_config(
    dir: &std::path::Path,
    seed: [u8; 32],
    user_config: lightning::util::config::UserConfig,
) -> crate::NodeConfig {
    crate::NodeConfig {
        network: bitcoin::Network::Regtest,
        data_dir: dir.to_path_buf(),
        seed,
        now_secs: 1_700_000_000,
        now_nanos: 0,
        best_block: lightning::chain::BestBlock::from_network(bitcoin::Network::Regtest),
        user_config,
    }
}

pub(crate) fn infrastructure(
    bindings: &std::sync::Arc<crate::RgbChannelBindings>,
    rgb: &std::sync::Arc<Recording>,
) -> crate::NodeInfrastructure<NoNetwork> {
    use std::sync::Arc;
    crate::NodeInfrastructure {
        broadcaster: Arc::new(crate::UnattendedBroadcaster::new(NoNetwork)),
        fee_estimator: Arc::new(crate::SnapshotFeeEstimator::empty()),
        logger: Arc::new(crate::StderrLogger::new()),
        chain_filter: None,
        bindings: bindings.clone(),
        rgb: rgb.clone(),
        sweep_destination: None,
        shutdown_destination: None,
        justice_destination: None,
    }
}

pub(crate) struct Stop {
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    address: String,
}

impl Drop for Stop {
    fn drop(&mut self) {
        self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(&self.address);
    }
}

pub(crate) fn serve(
    route: impl Fn(&str) -> Option<Vec<u8>> + Send + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>, Stop) {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().expect("loopback address").to_string();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let flag = Arc::new(AtomicBool::new(false));
    {
        let (asked, flag) = (asked.clone(), flag.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let mut buffer = [0u8; 4096];
                let read = stream.read(&mut buffer).unwrap_or(0);
                let head = String::from_utf8_lossy(&buffer[..read]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                asked.lock().unwrap().push(path.clone());
                let (status, body) = match route(&path) {
                    Some(body) => ("200 OK", body),
                    None => ("404 Not Found", Vec::new()),
                };
                let headers = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(headers.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
    }
    (format!("http://{address}"), asked, Stop { flag, address })
}
