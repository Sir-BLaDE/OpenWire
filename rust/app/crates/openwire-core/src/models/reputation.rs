use serde::{Deserialize, Serialize};

use super::enums::ReputationState;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppReputation {
    pub state: ReputationState,
    pub malicious: i64,
    pub suspicious: i64,
    pub total: i64,
    pub sha256: String,
    pub detail: String,
}
