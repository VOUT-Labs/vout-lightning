use super::*;
use bpstd::Derive;
use rgbp::UtxoSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwpSdkKeyFamily {
    Rgb,
    SdkVanilla,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(descriptor: &RgbDescr, network: WalletNetwork, change: bool, index: u16) -> String {
        let keychain = if change {
            bpstd::Keychain::INNER
        } else {
            bpstd::Keychain::OUTER
        };
        let derived = descriptor
            .derive(keychain, bpstd::NormalIndex::normal(index))
            .next()
            .unwrap();
        bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::from_bytes(derived.to_script_pubkey().as_slice().to_vec()),
            if network == WalletNetwork::Mainnet {
                bitcoin::Network::Bitcoin
            } else {
                bitcoin::Network::Testnet4
            },
        )
        .unwrap()
        .to_string()
    }

    #[test]
    fn rwp_sdk_locations_require_persisted_revelation_and_do_not_write() {
        for network in [WalletNetwork::Mainnet, WalletNetwork::Testnet4] {
            for family in [RwpSdkKeyFamily::Rgb, RwpSdkKeyFamily::SdkVanilla] {
                let dir = tempfile::tempdir().unwrap();
                let mnemonic = bip39::Mnemonic::from_entropy(&[0x5a; 32]).unwrap();
                let (adapter, _) = PinnedRgbAdapter::create_public_sdk_wallet(
                    dir.path(),
                    &mnemonic.to_string(),
                    network,
                )
                .unwrap();
                drop(adapter);
                let descriptor = if family == RwpSdkKeyFamily::Rgb {
                    read_wallet_file::<RgbDescr>(dir.path(), "descriptor.toml").unwrap()
                } else {
                    let master = bpstd::XprivAccount::with_seed(
                        network != WalletNetwork::Mainnet,
                        &mnemonic.to_seed(""),
                    );
                    let coin = if network == WalletNetwork::Mainnet {
                        0
                    } else {
                        1
                    };
                    let account = master.derive(
                        [86_u32, coin, 0].map(|n| HardenedIndex::try_from_child_number(n).unwrap()),
                    );
                    let xpub = XpubDerivable::from(account.to_xpub_account());
                    let noise = xpub.xpub().chain_code().to_byte_array();
                    RgbDescr::key_only_unfunded(xpub, noise)
                };
                let wallet = dir.path().join(WALLET_SUBDIR);
                fs::write(
                    wallet.join("descriptor.toml"),
                    toml::to_string(&descriptor).unwrap(),
                )
                .unwrap();
                let mut utxos = MemUtxos::default();
                utxos.next_index(bpstd::Keychain::OUTER, true);
                utxos.next_index(bpstd::Keychain::INNER, true);
                fs::write(wallet.join("utxo.toml"), toml::to_string(&utxos).unwrap()).unwrap();
                let before = sdk_state_commitment(dir.path()).unwrap();
                for change in [false, true] {
                    let target = address(&descriptor, network, change, 0);
                    assert_eq!(
                        PinnedRgbAdapter::rwp_owned_address_location(dir.path(), network, &target)
                            .unwrap(),
                        Some(RwpSdkAddressLocation {
                            family,
                            is_change: change,
                            index: 0
                        })
                    );
                    let undisclosed = address(&descriptor, network, change, 1);
                    assert_eq!(
                        PinnedRgbAdapter::rwp_owned_address_location(
                            dir.path(),
                            network,
                            &undisclosed
                        )
                        .unwrap(),
                        None
                    );
                }
                let other = if network == WalletNetwork::Mainnet {
                    WalletNetwork::Testnet4
                } else {
                    WalletNetwork::Mainnet
                };
                assert!(
                    PinnedRgbAdapter::rwp_owned_address_location(
                        dir.path(),
                        other,
                        &address(&descriptor, other, false, 0)
                    )
                    .is_err()
                );
                assert_eq!(sdk_state_commitment(dir.path()).unwrap(), before);
            }
        }
    }

    #[test]
    fn rwp_sdk_discovery_rejects_corrupt_or_excessive_cursor_without_advancing() {
        let dir = tempfile::tempdir().unwrap();
        let network = WalletNetwork::Testnet4;
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x5b; 32]).unwrap();
        let (adapter, _) =
            PinnedRgbAdapter::create_public_sdk_wallet(dir.path(), &mnemonic.to_string(), network)
                .unwrap();
        drop(adapter);
        let descriptor = read_wallet_file::<RgbDescr>(dir.path(), "descriptor.toml").unwrap();
        let target = address(&descriptor, network, false, 0);
        let mut utxos = MemUtxos::default();
        for _ in 0..=MAX_DISCOVERY_ADDRESSES {
            utxos.next_index(bpstd::Keychain::OUTER, true);
        }
        let path = dir.path().join(WALLET_SUBDIR).join("utxo.toml");
        fs::write(&path, toml::to_string(&utxos).unwrap()).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(
            PinnedRgbAdapter::rwp_owned_address_location(dir.path(), network, &target).is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::write(&path, "invalid persisted wallet").unwrap();
        assert!(
            PinnedRgbAdapter::rwp_owned_address_location(dir.path(), network, &target).is_err()
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RwpSdkAddressLocation {
    pub family: RwpSdkKeyFamily,
    pub is_change: bool,
    pub index: u32,
}

const MAX_DISCOVERY_ADDRESSES: u32 = 65_536;

impl PinnedRgbAdapter {
    pub fn rwp_owned_address_location(
        data_directory: &Path,
        network: WalletNetwork,
        address: &str,
    ) -> Result<Option<RwpSdkAddressLocation>, RgbAdapterError> {
        let bitcoin_network = match network {
            WalletNetwork::Mainnet => bitcoin::Network::Bitcoin,
            WalletNetwork::Testnet4 => bitcoin::Network::Testnet4,
            _ => return Err(RgbAdapterError::InvalidRequest),
        };
        let target = bitcoin::Address::from_str(address)
            .map_err(|_| RgbAdapterError::InvalidRequest)?
            .require_network(bitcoin_network)
            .map_err(|_| RgbAdapterError::InvalidRequest)?
            .script_pubkey();
        if !target.is_p2tr() && !target.is_p2wpkh() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_public_network_binding(data_directory, network)?;
        let active = resolve_active_sdk_state(data_directory, network, false)?;
        let descriptor = read_wallet_file::<RgbDescr>(&active.data_dir, "descriptor.toml")
            .ok_or(RgbAdapterError::StateFailure)?;
        let utxos = read_wallet_file::<MemUtxos>(&active.data_dir, "utxo.toml")
            .ok_or(RgbAdapterError::StateFailure)?;
        if descriptor.class() != SpkClass::P2tr {
            return Err(RgbAdapterError::UnsafeSdkBuild);
        }
        let mut accounts = descriptor.xpubs();
        let account = accounts.next().ok_or(RgbAdapterError::UnsafeSdkBuild)?;
        if accounts.next().is_some() {
            return Err(RgbAdapterError::UnsafeSdkBuild);
        }
        let path: Vec<_> = account
            .derivation()
            .iter()
            .map(IdxBase::child_number)
            .collect();
        let rgb_coin = if network == WalletNetwork::Mainnet {
            827_166
        } else {
            827_167
        };
        let vanilla_coin = if network == WalletNetwork::Mainnet {
            0
        } else {
            1
        };
        let family = match path.as_slice() {
            [86, coin, _] if *coin == rgb_coin => RwpSdkKeyFamily::Rgb,
            [86, coin, _] if *coin == vanilla_coin => RwpSdkKeyFamily::SdkVanilla,
            _ => return Err(RgbAdapterError::UnsafeSdkBuild),
        };
        let mut count = 0_u32;
        let mut cursors = Vec::new();
        for keychain in descriptor.keychains() {
            if keychain != bpstd::Keychain::OUTER && keychain != bpstd::Keychain::INNER {
                return Err(RgbAdapterError::UnsafeSdkBuild);
            }
            let next = utxos.next_index_noshift(keychain).index();
            count = count
                .checked_add(next)
                .ok_or(RgbAdapterError::StateFailure)?;
            if count > MAX_DISCOVERY_ADDRESSES {
                return Err(RgbAdapterError::StateFailure);
            }
            cursors.push((keychain, next));
        }
        let mut found = None;
        'discovery: for (keychain, next) in cursors {
            for index in 0..next {
                let normal = bpstd::NormalIndex::try_from_index(index)
                    .map_err(|_| RgbAdapterError::StateFailure)?;
                if descriptor
                    .derive(keychain, normal)
                    .any(|derived| derived.to_script_pubkey().as_slice() == target.as_bytes())
                {
                    found = Some(RwpSdkAddressLocation {
                        family,
                        is_change: keychain == bpstd::Keychain::INNER,
                        index,
                    });
                    break 'discovery;
                }
            }
        }
        let after = resolve_active_sdk_state(data_directory, network, false)?;
        if active.data_dir != after.data_dir
            || active.state_commitment != after.state_commitment
            || active.marker_commitment != after.marker_commitment
        {
            return Err(RgbAdapterError::CanonicalSnapshotMismatch);
        }
        Ok(found)
    }
}
