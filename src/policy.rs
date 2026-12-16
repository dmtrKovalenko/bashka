pub use crate::config::Policy;
use crate::model::{Finding, FlagKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Critical,
    Clean,
    Yellow,
    Red,
    StrongGate,
}

impl Outcome {
    pub fn check_exit_code(self) -> i32 {
        match self {
            Self::Clean => 0,
            Self::Yellow => 1,
            Self::Red => 2,
            Self::StrongGate => 3,
            Self::Critical => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Score {
    pub deaths: u32,
    pub reds: u32,
    red_weight: u32,
    pub yellows: u32,
}

pub fn tally<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Score {
    findings.into_iter().fold(Score::default(), |mut s, f| {
        match f.kind {
            FlagKind::Dead => s.deaths += 1,
            FlagKind::Red => {
                s.reds += 1;
                s.red_weight += u32::from(f.weight);
            }
            FlagKind::Yellow => s.yellows += 1,
        }
        s
    })
}

impl Policy {
    pub fn judge(&self, score: Score) -> Outcome {
        if score.deaths > 0 {
            return Outcome::Critical;
        }
        match score.reds {
            0 if score.yellows == 0 => Outcome::Clean,
            0 => Outcome::Yellow,
            _ if score.red_weight >= self.strong_gate_reds => Outcome::StrongGate,
            _ => Outcome::Red,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Detail};

    fn f(kind: FlagKind) -> Finding {
        Finding {
            kind,
            rule_id: "t",
            category: Category::Exec,
            detail: Detail::new("t", "e"),
            weight: 1,
        }
    }

    #[test]
    fn thresholds() {
        let judge = |findings: &[Finding]| Policy::default().judge(tally(findings));
        assert_eq!(judge(&[]), Outcome::Clean);
        assert_eq!(judge(&[f(FlagKind::Yellow)]), Outcome::Yellow);
        assert_eq!(judge(&vec![f(FlagKind::Yellow); 10]), Outcome::Yellow);
        assert_eq!(
            judge(&[f(FlagKind::Red), f(FlagKind::Yellow)]),
            Outcome::Red
        );
        let heavy = Finding {
            weight: 2,
            ..f(FlagKind::Red)
        };
        assert_eq!(
            judge(&[heavy.clone(), f(FlagKind::Red)]),
            Outcome::StrongGate
        );
        assert_eq!(
            judge(&[heavy, f(FlagKind::Red), f(FlagKind::Dead)]),
            Outcome::Critical
        );
    }
}
