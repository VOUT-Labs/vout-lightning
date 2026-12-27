use std::fmt;
use std::str::FromStr;

const MAX_IDENTIFIER_LENGTH: usize = 192;

macro_rules! opaque_identifier {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
                let value = value.into();
                validate_identifier(&value)?;
                Ok(Self(value))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdentifierError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }
    };
}

opaque_identifier!(WalletId);
opaque_identifier!(ContractId);
opaque_identifier!(TransferId);
opaque_identifier!(OperationId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalletNetwork {
    Regtest,
    Testnet4,
    Mainnet,
    FractalMainnet,
}

impl WalletNetwork {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::Testnet4 => "testnet4",
            Self::Mainnet => "mainnet",
            Self::FractalMainnet => "fractal-mainnet",
        }
    }

    #[must_use]
    pub const fn data_namespace(self) -> &'static str {
        match self {
            Self::Regtest => "regtest-v1",
            Self::Testnet4 => "testnet4-v1",
            Self::Mainnet => "mainnet-v1",
            Self::FractalMainnet => "fractal-mainnet-v1",
        }
    }

    #[must_use]
    pub const fn is_bitcoin_public(self) -> bool {
        matches!(self, Self::Testnet4 | Self::Mainnet)
    }

    #[must_use]
    pub const fn is_externally_connected(self) -> bool {
        matches!(self, Self::Testnet4 | Self::Mainnet | Self::FractalMainnet)
    }
}

impl fmt::Display for WalletNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for WalletNetwork {
    type Err = IdentifierError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "regtest" => Ok(Self::Regtest),
            "testnet4" => Ok(Self::Testnet4),
            "mainnet" => Ok(Self::Mainnet),
            "fractal-mainnet" => Ok(Self::FractalMainnet),
            _ => Err(IdentifierError::UnsupportedNetwork),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentifierError {
    Empty,
    TooLong { maximum: usize, found: usize },
    InvalidCharacter,
    UnsupportedNetwork,
}

impl fmt::Display for IdentifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("identifier is empty"),
            Self::TooLong { maximum, found } => {
                write!(
                    formatter,
                    "identifier length {found} exceeds maximum {maximum}"
                )
            }
            Self::InvalidCharacter => {
                formatter.write_str("identifier contains whitespace or control characters")
            }
            Self::UnsupportedNetwork => formatter.write_str("wallet network is unsupported"),
        }
    }
}

impl std::error::Error for IdentifierError {}

fn validate_identifier(value: &str) -> Result<(), IdentifierError> {
    if value.is_empty() {
        return Err(IdentifierError::Empty);
    }
    if value.len() > MAX_IDENTIFIER_LENGTH {
        return Err(IdentifierError::TooLong {
            maximum: MAX_IDENTIFIER_LENGTH,
            found: value.len(),
        });
    }
    if value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(IdentifierError::InvalidCharacter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_wallet_networks_are_explicit() {
        assert_eq!(
            "mainnet".parse::<WalletNetwork>(),
            Ok(WalletNetwork::Mainnet)
        );
        assert_eq!(
            "testnet".parse::<WalletNetwork>(),
            Err(IdentifierError::UnsupportedNetwork)
        );
        assert_eq!(
            "regtest".parse::<WalletNetwork>(),
            Ok(WalletNetwork::Regtest)
        );
        assert_eq!(
            "testnet4".parse::<WalletNetwork>(),
            Ok(WalletNetwork::Testnet4)
        );
    }

    #[test]
    fn network_namespaces_are_distinct() {
        assert_ne!(
            WalletNetwork::Regtest.data_namespace(),
            WalletNetwork::Testnet4.data_namespace()
        );
        assert_ne!(
            WalletNetwork::Testnet4.data_namespace(),
            WalletNetwork::Mainnet.data_namespace()
        );
        assert!(!WalletNetwork::Regtest.is_externally_connected());
        assert!(WalletNetwork::Testnet4.is_externally_connected());
        assert!(WalletNetwork::Mainnet.is_externally_connected());
        for disabled in ["bitcoin", "testnet3", "signet"] {
            assert!(disabled.parse::<WalletNetwork>().is_err());
        }
    }

    #[test]
    fn opaque_identifiers_reject_whitespace() {
        assert_eq!(
            ContractId::new("contract id"),
            Err(IdentifierError::InvalidCharacter)
        );
    }
}
