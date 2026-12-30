//! Google's attestation certificate status list
//! (<https://android.googleapis.com/attestation/status>), as input: the server fetches and caches
//! it (it changes rarely; Google asks for at most daily fetches) and passes it in. The verifier
//! never makes network calls.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

/// The serial numbers Google has revoked or suspended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "RawList")]
pub struct RevocationList {
    serials: HashSet<String>,
}

#[derive(Deserialize)]
struct RawList {
    #[serde(default)]
    entries: HashMap<String, RawEntry>,
}

#[derive(Deserialize)]
struct RawEntry {
    #[serde(default)]
    status: String,
}

impl From<RawList> for RevocationList {
    fn from(raw: RawList) -> Self {
        let serials = raw
            .entries
            .into_iter()
            // Both statuses mean "don't trust": SUSPENDED is a revocation that may be lifted.
            .filter(|(_, e)| matches!(e.status.as_str(), "REVOKED" | "SUSPENDED"))
            .map(|(serial, _)| normalise(&serial))
            .collect();
        Self { serials }
    }
}

impl RevocationList {
    /// Parses the list's JSON (`{"entries": {"<serial hex>": {"status": "REVOKED", ...}}}`).
    pub fn from_json(json: &str) -> crate::Result<Self> {
        serde_json::from_str(json).map_err(|e| {
            crate::Error::new(
                crate::ErrorCode::InvalidConfig,
                format!("revocation list: {e}"),
            )
        })
    }

    /// Whether the certificate with this serial number (lowercase hex, no leading zeros) is
    /// revoked or suspended.
    pub fn contains(&self, serial_hex: &str) -> bool {
        self.serials.contains(&normalise(serial_hex))
    }

    /// How many serial numbers are listed.
    pub fn len(&self) -> usize {
        self.serials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.serials.is_empty()
    }
}

fn normalise(serial: &str) -> String {
    let s = serial.trim().to_ascii_lowercase();
    let s = s.trim_start_matches('0');
    if s.is_empty() {
        "0".to_owned()
    } else {
        s.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_googles_format() {
        let list = RevocationList::from_json(
            r#"{"entries": {
                "0AbC": {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
                "cc66e9a93713b6e643b26c15879786f7": {"status": "SUSPENDED"},
                "1234": {"status": "SOMETHING_NEW"}
            }}"#,
        )
        .unwrap();
        assert!(list.contains("abc"));
        assert!(list.contains("cc66e9a93713b6e643b26c15879786f7"));
        assert!(!list.contains("1234"));
        assert_eq!(list.len(), 2);
    }
}
