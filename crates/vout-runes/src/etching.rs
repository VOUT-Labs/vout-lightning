
#[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
pub struct Rune(pub u128);

#[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
pub struct Terms {
    pub amount: Option<u128>,
    pub cap: Option<u128>,
    pub height: (Option<u64>, Option<u64>),
    pub offset: (Option<u64>, Option<u64>),
}

#[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
pub struct Etching {
    pub divisibility: Option<u8>,
    pub premine: Option<u128>,
    pub rune: Option<Rune>,
    pub spacers: Option<u32>,
    pub symbol: Option<char>,
    pub terms: Option<Terms>,
    pub turbo: bool,
}

impl Etching {
    pub const MAX_DIVISIBILITY: u8 = 38;
    pub const MAX_SPACERS: u32 = 0b00000111_11111111_11111111_11111111;

    pub fn supply(&self) -> Option<u128> {
        let premine = self.premine.unwrap_or_default();
        let cap = self.terms.and_then(|terms| terms.cap).unwrap_or_default();
        let amount = self
            .terms
            .and_then(|terms| terms.amount)
            .unwrap_or_default();
        premine.checked_add(cap.checked_mul(amount)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supply() {
        #[track_caller]
        fn case(premine: Option<u128>, terms: Option<Terms>, supply: Option<u128>) {
            assert_eq!(
                Etching {
                    premine,
                    terms,
                    ..Default::default()
                }
                .supply(),
                supply,
            );
        }

        fn terms(cap: Option<u128>, amount: Option<u128>) -> Option<Terms> {
            Some(Terms {
                cap,
                amount,
                ..Default::default()
            })
        }

        case(None, None, Some(0));
        case(Some(0), None, Some(0));
        case(Some(1), None, Some(1));
        case(Some(1), terms(None, None), Some(1));
        case(None, terms(None, None), Some(0));
        case(
            Some(u128::MAX / 2 + 1),
            terms(Some(u128::MAX / 2), Some(1)),
            Some(u128::MAX),
        );
        case(Some(1000), terms(Some(10), Some(100)), Some(2000));
        case(Some(u128::MAX), terms(Some(1), Some(1)), None);
        case(Some(0), terms(Some(1), Some(u128::MAX)), Some(u128::MAX));
    }
}
