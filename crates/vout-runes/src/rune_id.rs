use std::fmt;

#[derive(Debug, PartialEq, Eq, Copy, Clone, Hash, Ord, PartialOrd, Default)]
pub struct RuneId {
    pub block: u64,
    pub tx: u32,
}

impl RuneId {
    pub fn new(block: u64, tx: u32) -> Option<RuneId> {
        let id = RuneId { block, tx };

        if id.block == 0 && id.tx > 0 {
            return None;
        }

        Some(id)
    }

    pub fn delta(self, next: RuneId) -> Option<(u128, u128)> {
        let block = next.block.checked_sub(self.block)?;

        let tx = if block == 0 {
            next.tx.checked_sub(self.tx)?
        } else {
            next.tx
        };

        Some((block.into(), tx.into()))
    }

    pub fn next(self, block: u128, tx: u128) -> Option<RuneId> {
        RuneId::new(
            self.block.checked_add(block.try_into().ok()?)?,
            if block == 0 {
                self.tx.checked_add(tx.try_into().ok()?)?
            } else {
                tx.try_into().ok()?
            },
        )
    }
}

impl fmt::Display for RuneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.block, self.tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta() {
        let mut expected = [
            RuneId { block: 3, tx: 1 },
            RuneId { block: 4, tx: 2 },
            RuneId { block: 1, tx: 2 },
            RuneId { block: 1, tx: 1 },
            RuneId { block: 3, tx: 1 },
            RuneId { block: 2, tx: 0 },
        ];

        expected.sort();

        assert_eq!(
            expected,
            [
                RuneId { block: 1, tx: 1 },
                RuneId { block: 1, tx: 2 },
                RuneId { block: 2, tx: 0 },
                RuneId { block: 3, tx: 1 },
                RuneId { block: 3, tx: 1 },
                RuneId { block: 4, tx: 2 },
            ]
        );

        let mut previous = RuneId::default();
        let mut deltas = Vec::new();
        for id in expected {
            deltas.push(previous.delta(id).unwrap());
            previous = id;
        }

        assert_eq!(deltas, [(1, 1), (0, 1), (1, 0), (1, 1), (0, 0), (1, 2)]);

        let mut previous = RuneId::default();
        let mut actual = Vec::new();
        for (block, tx) in deltas {
            let next = previous.next(block, tx).unwrap();
            actual.push(next);
            previous = next;
        }

        assert_eq!(actual, expected);
    }

    #[test]
    fn display() {
        assert_eq!(RuneId { block: 1, tx: 2 }.to_string(), "1:2");
    }
}
