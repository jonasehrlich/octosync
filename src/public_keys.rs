use crate::octosync::GITHUB_MAX_PER_PAGE;
use anyhow::Context as _;
use std::{fmt, str::FromStr};

/// A "Key Simple" entry returned by `GET /users/{username}/keys`
#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
struct UserKeyEntry {
    id: u64,
    key: String,
    created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    last_used: Option<chrono::DateTime<chrono::Utc>>,
}

/// An ordered set of validated SSH public keys. Keys with the same key data but different
/// comments count as the same key. The first one wins.
#[derive(Debug, Clone, Default)]
pub struct PublicKeys {
    keys: Vec<ssh_key::PublicKey>,
}

impl PublicKeys {
    /// Number of keys in the set
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set contains no keys
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Add a key to the set, ignoring it if a key with the same key data is already present
    fn insert(&mut self, key: ssh_key::PublicKey) {
        if !self.keys.iter().any(|k| k.key_data() == key.key_data()) {
            self.keys.push(key);
        }
    }

    /// Fetch the public keys of a GitHub user through an authenticated client.
    ///
    /// Uses `GET /users/{username}/keys`, which counts against the authenticated rate limit
    /// (5000 requests per hour) instead of the anonymous limit of `https://github.com/{username}.keys`
    /// (60 requests per hour per IP).
    #[tracing::instrument(name = "PublicKeys::fetch", skip(octocrab))]
    pub async fn fetch(octocrab: &octocrab::Octocrab, login: &str) -> anyhow::Result<Self> {
        let mut keys = Self::default();
        for page in 1u32.. {
            let entries: Vec<UserKeyEntry> = octocrab
                .get(
                    format!("/users/{}/keys", login),
                    Some(&[
                        ("per_page", GITHUB_MAX_PER_PAGE.to_string()),
                        ("page", page.to_string()),
                    ]),
                )
                .await
                .with_context(|| format!("Failed to fetch public keys for '{}'", login))?;
            let entry_count = entries.len();
            for entry in entries {
                match entry.key.parse::<ssh_key::PublicKey>() {
                    Ok(key) => keys.insert(key),
                    Err(e) => tracing::warn!(
                        "Failed to parse public key '{}' (id {}) of user '{}', skipping: {}",
                        entry.key,
                        entry.id,
                        login,
                        e
                    ),
                }
            }
            if entry_count < GITHUB_MAX_PER_PAGE as usize {
                break;
            }
        }
        Ok(keys)
    }
}

impl fmt::Display for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for key in &self.keys {
            if !first {
                f.write_str("\n")?;
            }
            first = false;
            f.write_str(&key.to_openssh().map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}

impl FromStr for PublicKeys {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut keys = Self::default();
        for line in s.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match line.parse::<ssh_key::PublicKey>() {
                Ok(key) => keys.insert(key),
                Err(e) => {
                    tracing::warn!(
                        "Failed to parse public key from line '{}', skipping: {}",
                        line,
                        e
                    )
                }
            }
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBV7RbtHsMgxdZoHYjAxh4myaRJ0ujTrHkww1YmbpY67 key1@host";
    const KEY2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF39Jis8OSS4JRN+T/Putk9u5ym85EMfRPKM8mFTlcsH key2@host";

    #[test]
    fn roundtrip_preserves_lines_and_order() {
        let input = format!("{KEY1}\n{KEY2}");
        let keys: PublicKeys = input.parse().expect("Failed to parse keys");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.to_string(), input);
    }

    #[test]
    fn parse_skips_invalid_lines() {
        let input = format!("{KEY1}\nnot a key\nssh-ed25519 %%%invalid-base64%%% x@y\n{KEY2}");
        let keys: PublicKeys = input.parse().expect("Failed to parse keys");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.to_string(), format!("{KEY1}\n{KEY2}"));
    }

    #[test]
    fn parse_skips_empty_lines() {
        let keys: PublicKeys = format!("{KEY1}\n\n{KEY2}\n")
            .parse()
            .expect("Failed to parse keys");
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn duplicate_key_data_is_deduplicated_ignoring_comment() {
        let same_key_other_comment = KEY1.replace("key1@host", "other-comment");
        let keys: PublicKeys = format!("{KEY1}\n{same_key_other_comment}\n{KEY2}")
            .parse()
            .expect("Failed to parse keys");
        assert_eq!(keys.len(), 2);
        // The first occurrence wins and keeps its comment
        assert_eq!(keys.to_string(), format!("{KEY1}\n{KEY2}"));
    }

    #[test]
    fn empty_input_is_empty() {
        let keys: PublicKeys = "".parse().expect("Failed to parse keys");
        assert!(keys.is_empty());
        assert_eq!(keys.to_string(), "");
    }

    /// Every public key algorithm GitHub accepts, plus legacy DSA
    #[test]
    fn parses_all_key_algorithms() {
        use ssh_key::{Algorithm, EcdsaCurve};

        let cases = [
            (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK7ophB1yWTZ8ydQa6h9N+mH+SU/yO2PIU+fg79aW9bd t",
                Algorithm::Ed25519,
            ),
            (
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC+dmdB3GG18bd5wsHHaUlVfH2PmKUvgvkWH/F608afEVLKOA/QRXfSVBEiqe1lQ0p6yKItFO1AtQ3nMV+J+M+IHJTabZst6pWjhM8SEqME9wl4Kn4U04GkSHlk1Md+TtaDl9/p6beWJ6QnvkTK8a2xF2viPCQWTrBqtMY9W5sJyBRZGlClg3xOaEc9R7yJ+KQ+e9J0IwSbDBEzjiiGUXEkVhKQnci6Supjf6a0FEj48DzZNXtXobQW5BnmiF++ztLZQzlOH8Ekz6k5DxP3cM+wdtLpMyuqVr5Ws7RELuBhfOK6sA1Z8rEEsPy5nSKbMQBLtwcGkF+Bxv/U7Izqxmk/Nvhl4YuVT7Hm5a+SP4DKBPt9gLsAUrRrftiX9I1ItPixInlEF4p6eavpGJMBMlij4jXdui8abhI9Um5/R7Tz7yT8E1eKq/3sX9Hd94rrgd+349HQLW9PtpU4B1Sxu+RED38EpYB5QPZkO0gqshHXUG8IVc1yp2lOVZaBdjJu/M8= t",
                Algorithm::Rsa { hash: None },
            ),
            (
                "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNbAa4iYX8oUhlHevn0Kf7WszGQbLrQONdS/5kdCW586LAPiL7uogJFmtMlKt8U4Pd75Un/wIwlCUUFmTlvuWsQ= t",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
            ),
            (
                "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLKvep57N+KvZaTEYorKqhvE8HyiPm61IYgN/ZnLPS5UcJ8BFOLdB4aOE8R7BCiUtdhUhUb7c8ObWEriibAi7NHyI9SwFQfsDL9X5ItEQOiwhSiO179xP1V3VhQIrPNK6A== t",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
            ),
            (
                "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAE3yG+37BqYDpeAliZ97K6h181JFGjhIFPBev8KjOc8D2bU0fA0Lxe40pHPN392bLm8q5Js18dzVxg/ZaeHI/Ya9gDkmWw6zTqnQSv1FWDYY00nYNXMiJ9IeP5xlrPJprP5ryTC4CRlNcykk0efERMrSICOzR5u/WXkW8XlRy0IWQq57Q== t",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521,
                },
            ),
            (
                "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK7ophB1yWTZ8ydQa6h9N+mH+SU/yO2PIU+fg79aW9bdAAAABHNzaDo= t",
                Algorithm::SkEd25519,
            ),
            (
                "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBNbAa4iYX8oUhlHevn0Kf7WszGQbLrQONdS/5kdCW586LAPiL7uogJFmtMlKt8U4Pd75Un/wIwlCUUFmTlvuWsQAAAAEc3NoOg== t",
                Algorithm::SkEcdsaSha2NistP256,
            ),
            (
                "ssh-dss AAAAB3NzaC1kc3MAAACBAPD1z1ULK9say+TAn5uQmsFgb/Qmarl/iY0KzZrt+jzI6M5DLHm0i3Zz4RooSlZ2n72Vdj8aDPmboDiFVoOYL4sMwVJBn1oJO2K6fgR6rvLsasm+7Z1S1h2ZpMM92YE9LSRiXx3ekI4hdrksco/Q3cAyKFc66fIO0fkvPOoW9X0HAAAAHQDpCCCDf0Adykxmy6efDUZmr0JIzuwvvRc1NTv7AAAAgBzCGOFgvSgEICGTsIxLVUFcBir6xpoZKOeeEUwvhE58iBDg5UdMU5k6/lXxYViv4B+q9xzUNgmpM6/JBhcMxCMgyHD58QWWQoFU5i4pi6AKEdXJtVHhfxgVxG2QTxfefLuVOqzRQugcVE+Hul0LKhwzVhihArG4zuiwhTi7gLw4AAAAgQCHtFIltxdvr3cRCdipXwPgLXo8NLAREmUKrKACbtXwP/lwYzQChgJqUyyQf29FZCWxK100ryTeFGCGpZJyZYYq78+vWHuFcYNTeZka9oW7xj53y2Oh1/i4h7YwdGptodIATxO1GEGDprT1jdtwF0GJJHN+6K7fwtVy3QJ9MNC6TA== t",
                Algorithm::Dsa,
            ),
        ];

        let input = cases
            .iter()
            .map(|(line, _)| *line)
            .collect::<Vec<_>>()
            .join("\n");
        let keys: PublicKeys = input.parse().expect("Failed to parse keys");
        let algorithms: Vec<_> = keys.keys.iter().map(|k| k.algorithm()).collect();
        assert_eq!(algorithms, cases.map(|(_, alg)| alg));
        assert_eq!(keys.to_string(), input);
    }
}
