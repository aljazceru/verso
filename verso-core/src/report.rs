use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub warnings: Vec<Finding>,
    pub stats: Stats,
    pub summary: Summary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    pub transactions_analyzed: usize,
    pub addresses_derived: usize,
    pub total_utxos: usize,
    #[serde(default)]
    pub total_balance_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub findings: usize,
    pub warnings: usize,
    pub clean: bool,
    /// 0–100 privacy score derived from finding/warning severities.
    #[serde(default = "default_privacy_score")]
    pub privacy_score: u8,
}

fn default_privacy_score() -> u8 {
    100
}

impl Summary {
    pub fn from_findings(findings: &[Finding], warnings: &[Finding]) -> Self {
        Self {
            findings: findings.len(),
            warnings: warnings.len(),
            clean: findings.is_empty() && warnings.is_empty(),
            privacy_score: privacy_score(findings, warnings),
        }
    }
}

/// Compute a 0–100 privacy score. Critical findings cost the most.
pub fn privacy_score(findings: &[Finding], warnings: &[Finding]) -> u8 {
    let mut score: i32 = 100;
    for f in findings {
        score -= match f.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
        };
    }
    for w in warnings {
        score -= match w.severity {
            Severity::Critical => 10,
            Severity::High => 6,
            Severity::Medium => 3,
            Severity::Low => 1,
        };
    }
    score.clamp(0, 100) as u8
}

/// Sort findings so Critical appears first, then High, Medium, Low.
pub fn sort_by_severity(items: &mut [Finding]) {
    items.sort_by(|a, b| b.severity.cmp(&a.severity));
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    #[serde(rename = "type")]
    pub finding_type: FindingType,
    pub severity: Severity,
    pub description: String,
    pub details: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correction: Option<String>,
    #[serde(skip)]
    pub category: FindingCategory,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingType {
    AddressReuse,
    Cioh,
    Dust,
    DustSpending,
    ChangeDetection,
    Consolidation,
    ScriptTypeMixing,
    ClusterMerge,
    UtxoAgeSpread,
    DormantUtxos,
    ExchangeOrigin,
    TaintedUtxoMerge,
    DirectTaint,
    BehavioralFingerprint,
    ExposedPubkey,
    HistoricalExposedPubkey,
    IncompleteScan,
    PublicEsplora,
    AmbiguousDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FindingCategory {
    #[default]
    Finding,
    Warning,
}

pub fn warning(
    finding_type: FindingType,
    severity: Severity,
    description: impl Into<String>,
    details: serde_json::Value,
) -> Finding {
    Finding {
        finding_type,
        severity,
        description: description.into(),
        details,
        correction: None,
        category: FindingCategory::Warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_total_utxos_serialized() {
        let stats = Stats {
            transactions_analyzed: 1,
            addresses_derived: 2,
            total_utxos: 3,
            total_balance_sats: 42,
        };
        let json = serde_json::to_value(&stats).unwrap();
        assert_eq!(json["total_utxos"], 3);
        assert_eq!(json["total_balance_sats"], 42);
    }

    #[test]
    fn test_privacy_score_drops_with_severity() {
        let finding = Finding {
            finding_type: FindingType::ExposedPubkey,
            severity: Severity::Critical,
            description: "exposed".into(),
            details: serde_json::Value::Null,
            correction: None,
            category: FindingCategory::Finding,
        };
        assert_eq!(privacy_score(&[finding], &[]), 75);
    }
}
