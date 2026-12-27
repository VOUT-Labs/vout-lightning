
use std::path::PathBuf;
use std::sync::Mutex;

use bitcoin::ScriptBuf;
use bitcoin::secp256k1::PublicKey;
use lightning::ln::channel_state::{AssetChannelDetails, ChannelDetails};
use lightning::ln::types::ChannelId;
use serde_json::Value;

use crate::phone::PrivateChannelPolicy;
use crate::rune_payments::RuneAmount;

pub const PHONE_CARRIER_SAT: u64 = 354;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetSettings {
    pub rune_source: String,
    pub rune_destination: ScriptBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invite {
    pub peer: PublicKey,
    pub sats: u64,
    pub runes: Option<RuneAmount>,
}

pub struct Invites {
    path: Option<PathBuf>,
    invites: Mutex<Vec<Invite>>,
}

impl Invites {
    pub fn in_memory() -> Self {
        Self { path: None, invites: Mutex::new(Vec::new()) }
    }

    pub fn load(data_dir: &std::path::Path) -> Result<Self, String> {
        let path = data_dir.join("asset_invites");
        let mut invites = Vec::new();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines().filter(|line| !line.is_empty()) {
                    invites.push(parse_invite(line).ok_or_else(|| format!("asset_invites: unreadable line {line:?}"))?);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("asset_invites: {error}")),
        }
        Ok(Self { path: Some(path), invites: Mutex::new(invites) })
    }

    pub fn add(&self, invite: Invite) -> Result<(), String> {
        let mut invites = self.invites.lock().map_err(|_| "invites poisoned")?;
        if invites.contains(&invite) {
            return Ok(());
        }
        let mut next = invites.clone();
        next.push(invite);
        if let (Some(path), Some(_)) = (&self.path, invite.runes) {
            let text: String = next.iter().filter(|invite| invite.runes.is_some()).map(invite_line).collect();
            let temporary = path.with_extension("tmp");
            std::fs::write(&temporary, text)
                .and_then(|()| std::fs::File::open(&temporary)?.sync_all())
                .and_then(|()| std::fs::rename(&temporary, path))
                .map_err(|error| format!("asset_invites: {error}"))?;
        }
        *invites = next;
        Ok(())
    }

    pub fn all(&self) -> Vec<Invite> {
        self.invites.lock().map(|invites| invites.clone()).unwrap_or_default()
    }
}

fn invite_line(invite: &Invite) -> String {
    let ((block, tx), amount) = invite.runes.unwrap_or(((0, 0), 0));
    format!("{} {} {block}:{tx} {amount}\n", invite.peer, invite.sats)
}

fn parse_invite(line: &str) -> Option<Invite> {
    let mut parts = line.split(' ');
    let peer = parts.next()?.parse().ok()?;
    let sats = parts.next()?.parse().ok()?;
    let (block, tx) = parts.next()?.split_once(':')?;
    let rune = (block.parse().ok()?, tx.parse().ok()?);
    let amount = parts.next()?.parse().ok()?;
    (parts.next().is_none() && amount > 0).then_some(Invite { peer, sats, runes: Some((rune, amount)) })
}

impl PrivateChannelPolicy for Invites {
    fn expects_channel(&self, from: &PublicKey, funding_sats: u64, asset: bool) -> bool {
        self.all().iter().any(|invite| invite.peer == *from && invite.sats == funding_sats && invite.runes.is_some() == asset)
    }
}

pub fn channels_breaking_terms(
    assets: &[AssetChannelDetails],
    channels: &[ChannelDetails],
    invites: &[Invite],
) -> Vec<(ChannelId, PublicKey, String)> {
    let mut breaking = Vec::new();
    for asset in assets.iter().filter(|asset| !asset.funding_verified) {
        let Some(channel) = channels.iter().find(|channel| channel.channel_id == asset.channel_id) else { continue };
        if channel.is_outbound {
            continue;
        }
        let terms = asset.asset_open;
        let Some(rune) = terms.rune_id() else {
            breaking.push((asset.channel_id, channel.counterparty.node_id, "not a Runes channel".to_owned()));
            continue;
        };
        let wanted = Invite {
            peer: channel.counterparty.node_id,
            sats: channel.channel_value_satoshis,
            runes: Some((rune, terms.funding_asset_amount)),
        };
        if terms.carrier_sat != PHONE_CARRIER_SAT {
            breaking.push((asset.channel_id, wanted.peer, format!("carrier {} sat", terms.carrier_sat)));
        } else if !invites.contains(&wanted) {
            breaking.push((asset.channel_id, wanted.peer, format!("no invite for {}:{} × {}", rune.0, rune.1, terms.funding_asset_amount)));
        }
    }
    breaking
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldState {
    Release,
    Wait,
    Candidate,
}

pub fn held_state(outspend: &Value) -> Result<HeldState, String> {
    match outspend.get("spent").and_then(Value::as_bool) {
        Some(false) => Ok(HeldState::Candidate),
        Some(true) => match outspend.get("status").and_then(|status| status.get("confirmed")).and_then(Value::as_bool) {
            Some(true) => Ok(HeldState::Release),
            Some(false) => Ok(HeldState::Wait),
            None => Err(format!("outspend without a status: {outspend}")),
        },
        None => Err(format!("outspend without `spent`: {outspend}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning::ln::channel_state::{ChannelCounterparty, ChannelShutdownState};
    use lightning::ln::msgs::AssetChannelOpen;
    use lightning::types::features::InitFeatures;

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    const RUNE: (u64, u32) = (161132, 6);

    #[allow(deprecated)]
    fn channel(id: u8, peer: PublicKey, sats: u64, outbound: bool) -> ChannelDetails {
        ChannelDetails {
            channel_id: ChannelId([id; 32]),
            channel_keys_id: [0; 32],
            counterparty: ChannelCounterparty {
                features: InitFeatures::empty(),
                node_id: peer,
                unspendable_punishment_reserve: 0,
                forwarding_info: None,
                outbound_htlc_minimum_msat: None,
                outbound_htlc_maximum_msat: None,
            },
            funding_txo: None,
            funding_redeem_script: None,
            channel_type: None,
            short_channel_id: None,
            outbound_scid_alias: None,
            inbound_scid_alias: None,
            channel_value_satoshis: sats,
            user_channel_id: 0,
            outbound_capacity_msat: 0,
            next_outbound_htlc_limit_msat: 0,
            next_outbound_htlc_minimum_msat: 0,
            inbound_capacity_msat: 0,
            unspendable_punishment_reserve: None,
            confirmations_required: None,
            confirmations: Some(1),
            force_close_spend_delay: None,
            is_outbound: outbound,
            is_channel_ready: false,
            is_usable: false,
            is_announced: false,
            inbound_htlc_minimum_msat: None,
            inbound_htlc_maximum_msat: None,
            config: None,
            feerate_sat_per_1000_weight: None,
            channel_shutdown_state: Some(ChannelShutdownState::NotShuttingDown),
            pending_inbound_htlcs: Vec::new(),
            pending_outbound_htlcs: Vec::new(),
        }
    }

    fn asset(id: u8, amount: u64, carrier: u64, verified: bool) -> AssetChannelDetails {
        AssetChannelDetails {
            channel_id: ChannelId([id; 32]),
            channel_keys_id: [0; 32],
            asset_open: AssetChannelOpen::runes(RUNE.0, RUNE.1, amount, carrier),
            funding_txo: None,
            funding_verified: verified,
            local_asset_amount: 0,
            pending_htlcs: Vec::new(),
        }
    }

    #[test]
    fn an_inbound_asset_channel_must_match_an_invite_exactly() {
        let peer = key(2);
        let invites = [Invite { peer, sats: 100_000, runes: Some((RUNE, 600_000)) }];
        let channels = [
            channel(1, peer, 100_000, false),
            channel(2, peer, 100_000, false),
            channel(3, peer, 100_000, false),
            channel(4, peer, 100_001, false),
            channel(5, peer, 100_000, true),
            channel(6, peer, 100_000, false),
        ];
        let assets = [
            asset(1, 600_000, PHONE_CARRIER_SAT, false),
            asset(2, 600_001, PHONE_CARRIER_SAT, false),
            asset(3, 600_000, 330, false),
            asset(4, 600_000, PHONE_CARRIER_SAT, false),
            asset(5, 1, PHONE_CARRIER_SAT, false),
            asset(6, 1, PHONE_CARRIER_SAT, true),
        ];
        let closed: Vec<_> = channels_breaking_terms(&assets, &channels, &invites).into_iter().map(|(id, ..)| id.0[0]).collect();
        assert_eq!(closed, vec![2, 3, 4]);
    }

    #[test]
    fn runes_invites_survive_a_restart_and_only_the_named_kind_is_expected() {
        let dir = tempfile::tempdir().unwrap();
        let (peer, other) = (key(2), key(3));
        let invites = Invites::load(dir.path()).unwrap();
        invites.add(Invite { peer, sats: 100_000, runes: Some((RUNE, 600_000)) }).unwrap();
        invites.add(Invite { peer: other, sats: 50_000, runes: None }).unwrap();
        assert!(invites.expects_channel(&peer, 100_000, true));
        assert!(!invites.expects_channel(&peer, 100_000, false), "a Runes invite is not a BTC one");
        assert!(invites.expects_channel(&other, 50_000, false));
        assert!(!invites.expects_channel(&other, 50_000, true));
        let invites = Invites::load(dir.path()).unwrap();
        assert_eq!(invites.all(), vec![Invite { peer, sats: 100_000, runes: Some((RUNE, 600_000)) }]);
        std::fs::write(dir.path().join("asset_invites"), "junk\n").unwrap();
        assert!(Invites::load(dir.path()).is_err(), "a damaged file is not read as no invites");
    }

    #[test]
    fn a_held_output_is_released_only_when_its_spend_confirmed() {
        let state = |value: Value| held_state(&value);
        assert_eq!(state(serde_json::json!({ "spent": false })), Ok(HeldState::Candidate));
        assert_eq!(state(serde_json::json!({ "spent": true, "status": { "confirmed": false } })), Ok(HeldState::Wait));
        assert_eq!(
            state(serde_json::json!({ "spent": true, "txid": "00", "status": { "confirmed": true, "block_height": 1 } })),
            Ok(HeldState::Release)
        );
        assert!(state(serde_json::json!({ "spent": true })).is_err());
        assert!(state(serde_json::json!({})).is_err());
    }
}
