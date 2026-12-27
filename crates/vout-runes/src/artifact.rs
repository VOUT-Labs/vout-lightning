use crate::{Flaw, Rune, RuneId, Runestone};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Artifact {
    Cenotaph(Cenotaph),
    Runestone(Runestone),
}

impl Artifact {
    pub fn mint(&self) -> Option<RuneId> {
        match self {
            Self::Cenotaph(cenotaph) => cenotaph.mint,
            Self::Runestone(runestone) => runestone.mint,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct Cenotaph {
    pub etching: Option<Rune>,
    pub flaw: Option<Flaw>,
    pub mint: Option<RuneId>,
}
