use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sats(u64);

impl Sats {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, other: Self) -> Result<Self, AmountParseError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(AmountParseError::Overflow)
    }
}

impl fmt::Display for Sats {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for Sats {
    type Err = AmountParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_unsigned_integer(value).map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RgbAmount(u64);

impl RgbAmount {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn from_base_units(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn base_units(self) -> u64 {
        self.0
    }

    pub fn parse_display(value: &str, precision: AssetPrecision) -> Result<Self, AmountParseError> {
        if value.is_empty() {
            return Err(AmountParseError::Empty);
        }
        if value.trim() != value || value.contains(',') {
            return Err(AmountParseError::AmbiguousFormat);
        }
        if value.starts_with(['-', '+']) {
            return Err(AmountParseError::SignedValue);
        }
        if value
            .chars()
            .any(|character| !character.is_ascii_digit() && character != '.')
        {
            return Err(AmountParseError::InvalidCharacter);
        }

        let mut components = value.split('.');
        let whole = components.next().ok_or(AmountParseError::Empty)?;
        let fractional = components.next();
        if components.next().is_some() || whole.is_empty() {
            return Err(AmountParseError::AmbiguousFormat);
        }

        let fractional = fractional.unwrap_or("");
        if value.contains('.') && fractional.is_empty() {
            return Err(AmountParseError::AmbiguousFormat);
        }
        if fractional.len() > usize::from(precision.value()) {
            return Err(AmountParseError::ExcessivePrecision {
                allowed: precision.value(),
                found: fractional.len(),
            });
        }

        let scale = 10_u64
            .checked_pow(u32::from(precision.value()))
            .ok_or(AmountParseError::Overflow)?;
        let whole_units = parse_unsigned_integer(whole)?
            .checked_mul(scale)
            .ok_or(AmountParseError::Overflow)?;

        let fractional_units = if fractional.is_empty() {
            0
        } else {
            let unscaled = parse_unsigned_integer(fractional)?;
            let padding = u32::from(precision.value())
                .checked_sub(
                    u32::try_from(fractional.len()).map_err(|_| AmountParseError::Overflow)?,
                )
                .ok_or(AmountParseError::Overflow)?;
            unscaled
                .checked_mul(
                    10_u64
                        .checked_pow(padding)
                        .ok_or(AmountParseError::Overflow)?,
                )
                .ok_or(AmountParseError::Overflow)?
        };

        whole_units
            .checked_add(fractional_units)
            .map(Self)
            .ok_or(AmountParseError::Overflow)
    }
}

impl fmt::Display for RgbAmount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetPrecision(u8);

impl AssetPrecision {
    pub const MAX: u8 = 18;

    pub fn new(value: u8) -> Result<Self, PrecisionError> {
        if value > Self::MAX {
            return Err(PrecisionError::OutOfRange {
                maximum: Self::MAX,
                found: value,
            });
        }
        Ok(Self(value))
    }

    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecisionError {
    OutOfRange { maximum: u8, found: u8 },
}

impl fmt::Display for PrecisionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { maximum, found } => {
                write!(formatter, "precision {found} exceeds maximum {maximum}")
            }
        }
    }
}

impl std::error::Error for PrecisionError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmountParseError {
    Empty,
    SignedValue,
    AmbiguousFormat,
    InvalidCharacter,
    ExcessivePrecision { allowed: u8, found: usize },
    Overflow,
}

impl fmt::Display for AmountParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("amount is empty"),
            Self::SignedValue => formatter.write_str("signed amounts are not accepted"),
            Self::AmbiguousFormat => formatter.write_str("amount format is ambiguous"),
            Self::InvalidCharacter => formatter.write_str("amount contains an invalid character"),
            Self::ExcessivePrecision { allowed, found } => {
                write!(
                    formatter,
                    "amount has {found} decimal places; at most {allowed} are allowed"
                )
            }
            Self::Overflow => formatter.write_str("amount exceeds the supported integer range"),
        }
    }
}

impl std::error::Error for AmountParseError {}

fn parse_unsigned_integer(value: &str) -> Result<u64, AmountParseError> {
    if value.is_empty() {
        return Err(AmountParseError::Empty);
    }
    if value.starts_with(['-', '+']) {
        return Err(AmountParseError::SignedValue);
    }
    if !value.chars().all(|character| character.is_ascii_digit()) {
        return Err(AmountParseError::InvalidCharacter);
    }
    value.parse::<u64>().map_err(|_| AmountParseError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_display_amount_without_floating_point() {
        let precision = AssetPrecision::new(8).expect("precision is valid");
        let amount = RgbAmount::parse_display("21.00000001", precision)
            .expect("integer conversion succeeds");
        assert_eq!(amount.base_units(), 2_100_000_001);
    }

    #[test]
    fn pads_fractional_base_units() {
        let precision = AssetPrecision::new(4).expect("precision is valid");
        let amount =
            RgbAmount::parse_display("3.2", precision).expect("integer conversion succeeds");
        assert_eq!(amount.base_units(), 32_000);
    }

    #[test]
    fn rejects_ambiguous_and_excessive_precision() {
        let precision = AssetPrecision::new(2).expect("precision is valid");
        for value in ["1,25", " 1.25", "1.", ".25", "1e2", "-1", "+1"] {
            assert!(
                RgbAmount::parse_display(value, precision).is_err(),
                "{value} must fail closed"
            );
        }
        assert_eq!(
            RgbAmount::parse_display("1.001", precision),
            Err(AmountParseError::ExcessivePrecision {
                allowed: 2,
                found: 3
            })
        );
    }

    #[test]
    fn rejects_overflow() {
        let precision = AssetPrecision::new(18).expect("precision is valid");
        assert_eq!(
            RgbAmount::parse_display("19", precision),
            Err(AmountParseError::Overflow)
        );
    }

    #[test]
    fn satoshi_parser_rejects_decimal_notation() {
        assert_eq!(
            "1.0".parse::<Sats>(),
            Err(AmountParseError::InvalidCharacter)
        );
    }
}
