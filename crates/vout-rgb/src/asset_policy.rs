use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use rgb::ContractId as ProtocolContractId;
use vout_domain::{ContractId, RgbAmount, WalletNetwork};

const MAINNET_RGB_ASSET_POLICY: Option<&str> = option_env!("VOUT_MAINNET_RGB_ASSET_POLICY");
pub const EXPLICIT_USER_INTENT_POLICY_V1: &str = "explicit-user-intent-v1";
const MAX_POLICY_BYTES: usize = 16 * 1024;
const MAX_POLICY_ENTRIES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainnetRgbAssetAction {
    Receive,
    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainnetRgbAssetPolicyError {
    ConfigurationUnavailable,
    InvalidConfiguration,
    ContractNotAllowed,
    ActionNotAllowed,
    AmountLimitExceeded,
}

impl fmt::Display for MainnetRgbAssetPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ConfigurationUnavailable => "Mainnet RGB asset policy is unavailable",
            Self::InvalidConfiguration => "Mainnet RGB asset policy is invalid",
            Self::ContractNotAllowed => "RGB contract is not allowed by Mainnet policy",
            Self::ActionNotAllowed => "RGB action is not allowed by Mainnet policy",
            Self::AmountLimitExceeded => "RGB amount exceeds the Mainnet asset policy limit",
        })
    }
}

impl std::error::Error for MainnetRgbAssetPolicyError {}

#[derive(Clone, PartialEq, Eq)]
struct MainnetRgbAssetRule {
    contract_id: ContractId,
    maximum_receive_base_units: u64,
    maximum_send_base_units: u64,
}

#[derive(Clone, PartialEq, Eq)]
enum MainnetRgbAssetPolicy {
    ExplicitUserIntent,
    ContractAllowlist(Vec<MainnetRgbAssetRule>),
}

pub fn enforce_mainnet_rgb_asset_policy(
    network: WalletNetwork,
    contract_id: &ContractId,
    amount: RgbAmount,
    action: MainnetRgbAssetAction,
) -> Result<(), MainnetRgbAssetPolicyError> {
    enforce_policy(
        network,
        MAINNET_RGB_ASSET_POLICY,
        contract_id,
        amount,
        action,
    )
}

#[must_use]
pub fn mainnet_rgb_asset_policy_configured() -> bool {
    parse_policy(MAINNET_RGB_ASSET_POLICY).is_ok()
}

fn enforce_policy(
    network: WalletNetwork,
    raw_policy: Option<&str>,
    contract_id: &ContractId,
    amount: RgbAmount,
    action: MainnetRgbAssetAction,
) -> Result<(), MainnetRgbAssetPolicyError> {
    if network != WalletNetwork::Mainnet {
        return Ok(());
    }
    let policy = parse_policy(raw_policy)?;
    if amount == RgbAmount::ZERO {
        return Err(MainnetRgbAssetPolicyError::AmountLimitExceeded);
    }
    if matches!(&policy, MainnetRgbAssetPolicy::ExplicitUserIntent) {
        let canonical = ProtocolContractId::from_str(contract_id.as_str())
            .map(|parsed| parsed.to_string() == contract_id.as_str())
            .unwrap_or(false);
        return canonical
            .then_some(())
            .ok_or(MainnetRgbAssetPolicyError::ContractNotAllowed);
    }
    let MainnetRgbAssetPolicy::ContractAllowlist(rules) = policy else {
        return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
    };
    let rule = rules
        .iter()
        .find(|rule| rule.contract_id == *contract_id)
        .ok_or(MainnetRgbAssetPolicyError::ContractNotAllowed)?;
    let maximum = match action {
        MainnetRgbAssetAction::Receive => rule.maximum_receive_base_units,
        MainnetRgbAssetAction::Send => rule.maximum_send_base_units,
    };
    if maximum == 0 {
        return Err(MainnetRgbAssetPolicyError::ActionNotAllowed);
    }
    if amount.base_units() > maximum {
        return Err(MainnetRgbAssetPolicyError::AmountLimitExceeded);
    }
    Ok(())
}

fn parse_policy(
    raw_policy: Option<&str>,
) -> Result<MainnetRgbAssetPolicy, MainnetRgbAssetPolicyError> {
    let raw_policy = raw_policy
        .filter(|value| !value.is_empty())
        .ok_or(MainnetRgbAssetPolicyError::ConfigurationUnavailable)?;
    if raw_policy.len() > MAX_POLICY_BYTES
        || raw_policy
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
    }
    if raw_policy == EXPLICIT_USER_INTENT_POLICY_V1 {
        return Ok(MainnetRgbAssetPolicy::ExplicitUserIntent);
    }

    let entries = raw_policy.split(';').collect::<Vec<_>>();
    if entries.is_empty() || entries.len() > MAX_POLICY_ENTRIES {
        return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
    }
    let mut seen = BTreeSet::new();
    let mut policy = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut fields = entry.split(',');
        let contract = fields
            .next()
            .ok_or(MainnetRgbAssetPolicyError::InvalidConfiguration)?;
        let maximum_receive = fields
            .next()
            .ok_or(MainnetRgbAssetPolicyError::InvalidConfiguration)?;
        let maximum_send = fields
            .next()
            .ok_or(MainnetRgbAssetPolicyError::InvalidConfiguration)?;
        if fields.next().is_some()
            || ProtocolContractId::from_str(contract)
                .map(|parsed| parsed.to_string() != contract)
                .unwrap_or(true)
        {
            return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
        }
        let contract_id = ContractId::new(contract)
            .map_err(|_| MainnetRgbAssetPolicyError::InvalidConfiguration)?;
        if !seen.insert(contract_id.clone()) {
            return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
        }
        let maximum_receive_base_units = parse_canonical_u64(maximum_receive)?;
        let maximum_send_base_units = parse_canonical_u64(maximum_send)?;
        if maximum_receive_base_units == 0 && maximum_send_base_units == 0 {
            return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
        }
        policy.push(MainnetRgbAssetRule {
            contract_id,
            maximum_receive_base_units,
            maximum_send_base_units,
        });
    }
    Ok(MainnetRgbAssetPolicy::ContractAllowlist(policy))
}

fn parse_canonical_u64(value: &str) -> Result<u64, MainnetRgbAssetPolicyError> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(MainnetRgbAssetPolicyError::InvalidConfiguration);
    }
    value
        .parse::<u64>()
        .map_err(|_| MainnetRgbAssetPolicyError::InvalidConfiguration)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTRACT: &str = "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw";

    fn contract_id() -> ContractId {
        ContractId::new(CONTRACT).expect("fixture contract ID is valid")
    }

    #[test]
    fn mainnet_policy_applies_action_specific_integer_limits() {
        let policy = Some(concat!(
            "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw,1000,25"
        ));
        assert_eq!(
            enforce_policy(
                WalletNetwork::Mainnet,
                policy,
                &contract_id(),
                RgbAmount::from_base_units(1_000),
                MainnetRgbAssetAction::Receive,
            ),
            Ok(())
        );
        assert_eq!(
            enforce_policy(
                WalletNetwork::Mainnet,
                policy,
                &contract_id(),
                RgbAmount::from_base_units(26),
                MainnetRgbAssetAction::Send,
            ),
            Err(MainnetRgbAssetPolicyError::AmountLimitExceeded)
        );
        assert_eq!(
            enforce_policy(
                WalletNetwork::Testnet4,
                None,
                &contract_id(),
                RgbAmount::from_base_units(u64::MAX),
                MainnetRgbAssetAction::Send,
            ),
            Ok(())
        );
    }

    #[test]
    fn explicit_user_intent_policy_accepts_canonical_assets_without_an_issuer_allowlist() {
        for action in [MainnetRgbAssetAction::Receive, MainnetRgbAssetAction::Send] {
            assert_eq!(
                enforce_policy(
                    WalletNetwork::Mainnet,
                    Some(EXPLICIT_USER_INTENT_POLICY_V1),
                    &contract_id(),
                    RgbAmount::from_base_units(u64::MAX),
                    action,
                ),
                Ok(())
            );
        }
        assert_eq!(
            enforce_policy(
                WalletNetwork::Mainnet,
                Some(EXPLICIT_USER_INTENT_POLICY_V1),
                &contract_id(),
                RgbAmount::ZERO,
                MainnetRgbAssetAction::Receive,
            ),
            Err(MainnetRgbAssetPolicyError::AmountLimitExceeded)
        );
    }

    #[test]
    fn zero_limit_disables_only_that_action() {
        let policy = Some(concat!(
            "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw,1000,0"
        ));
        assert_eq!(
            enforce_policy(
                WalletNetwork::Mainnet,
                policy,
                &contract_id(),
                RgbAmount::from_base_units(1),
                MainnetRgbAssetAction::Send,
            ),
            Err(MainnetRgbAssetPolicyError::ActionNotAllowed)
        );
        assert!(
            enforce_policy(
                WalletNetwork::Mainnet,
                policy,
                &contract_id(),
                RgbAmount::from_base_units(1),
                MainnetRgbAssetAction::Receive,
            )
            .is_ok()
        );
    }

    #[test]
    fn missing_unknown_duplicate_and_ambiguous_policy_fail_closed() {
        assert!(matches!(
            parse_policy(None),
            Err(MainnetRgbAssetPolicyError::ConfigurationUnavailable)
        ));
        for policy in [
            "",
            "contract:not-a-protocol-id,1,1",
            "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw,01,1",
            "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw,0,0",
            "contract:qKpMlzOe-Imn6ysZ-a8JjG2p-WHWvaFm-BWMiPi3-_LvnfRw,1,1,1",
        ] {
            assert!(parse_policy(Some(policy)).is_err(), "accepted {policy}");
        }
        let duplicate = format!("{CONTRACT},1,1;{CONTRACT},2,2");
        assert!(matches!(
            parse_policy(Some(&duplicate)),
            Err(MainnetRgbAssetPolicyError::InvalidConfiguration)
        ));
        let other = ContractId::new(ProtocolContractId::from([42_u8; 32]).to_string())
            .expect("other contract ID is valid");
        assert_eq!(
            enforce_policy(
                WalletNetwork::Mainnet,
                Some(&format!("{CONTRACT},1,1")),
                &other,
                RgbAmount::from_base_units(1),
                MainnetRgbAssetAction::Receive,
            ),
            Err(MainnetRgbAssetPolicyError::ContractNotAllowed)
        );
    }
}
