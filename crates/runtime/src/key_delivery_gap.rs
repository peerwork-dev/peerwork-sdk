//! A signed, recipient-specific observation. Never infer authorization from
//! local absence, a historical key, or another recipient's delivery.
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDeliveryGap {
    NotRegistered,
    Expired,
    Pending,
    GrantMissing,
}

impl KeyDeliveryGap {
    pub(crate) fn parse(value: &Value, missing: &[String]) -> Option<Self> {
        let id = value["key_id"].as_str()?;
        if !missing.iter().any(|key| key == id) {
            return None;
        }
        match value["reason"].as_str()? {
            "NOT_REGISTERED" => Some(Self::NotRegistered),
            "EXPIRED" => Some(Self::Expired),
            "PENDING" => Some(Self::Pending),
            "GRANT_MISSING" => Some(Self::GrantMissing),
            _ => None,
        }
    }

    pub(crate) fn diagnostic(self) -> (&'static str, &'static str, Value) {
        let (code, message, recovery) = match self {
            Self::NotRegistered => (
                "CONTENT_KEY_FOLLOW_NOT_REGISTERED",
                "The selected recipient has no current grant or rotation registration.",
                "REQUEST_OWNER_KEY_AUTHORIZATION",
            ),
            Self::Expired => (
                "CONTENT_KEY_FOLLOW_EXPIRED",
                "The selected recipient's rotation authorization has expired.",
                "REQUEST_OWNER_KEY_AUTHORIZATION",
            ),
            Self::Pending => (
                "CONTENT_KEY_DELIVERY_PENDING",
                "Current key delivery is still in progress.",
                "WAIT_FOR_KEY_DELIVERY",
            ),
            Self::GrantMissing => (
                "CONTENT_KEY_GRANT_MISSING",
                "The registered recipient has no current grant and no active delivery job.",
                "REQUEST_OWNER_DELIVERY_REVIEW",
            ),
        };
        (code, message, json!({
            "retryable":self == Self::Pending,
            "recovery":recovery,
            "next_actor":if self == Self::Pending {"RUNTIME"} else {"OWNER"},
            "phase":"KEY_DELIVERY",
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_diagnose_a_selected_missing_key_from_a_known_service_reason() {
        let missing = vec!["current".to_string()];
        for value in [Value::Null, json!({"key_id":"other","reason":"NOT_REGISTERED"}),
                      json!({"key_id":"current","reason":"NEW_REASON"})] {
            assert_eq!(KeyDeliveryGap::parse(&value, &missing), None);
        }
        for (reason, expected, retry) in [
            ("NOT_REGISTERED", "CONTENT_KEY_FOLLOW_NOT_REGISTERED", false),
            ("EXPIRED", "CONTENT_KEY_FOLLOW_EXPIRED", false),
            ("PENDING", "CONTENT_KEY_DELIVERY_PENDING", true),
            ("GRANT_MISSING", "CONTENT_KEY_GRANT_MISSING", false),
        ] {
            let gap = KeyDeliveryGap::parse(&json!({"key_id":"current","reason":reason}), &missing).unwrap();
            let (code, _, details) = gap.diagnostic();
            assert_eq!(code, expected);
            assert_eq!(details["retryable"], retry);
            assert_eq!(details["next_actor"], if retry {"RUNTIME"} else {"OWNER"});
            assert_eq!(crate::host_recovery_policy::action(code), details["recovery"]);
        }
    }
}
