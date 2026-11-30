use serde::{Deserialize, Serialize};

/// How dangerous an action is. Ordered, so `max` picks the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Read,
    Recon,
    Active,
    Destructive,
}

impl std::fmt::Display for Class {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Class::Read => "read",
            Class::Recon => "recon",
            Class::Active => "active",
            Class::Destructive => "destructive",
        })
    }
}
