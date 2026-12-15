//! Direction-separated HMAC proofs bound to the complete authentication transcript.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::protocol::{
    CREDENTIAL_VERSION, CredentialFile, CredentialKind, PROTOCOL_VERSION, WireRole,
};

type HmacSha256 = Hmac<Sha256>;

/// Generates 256 bits of credential secret material.
pub fn random_secret() -> [u8; 32] {
    rand::random()
}

/// Generates the requested number of random bytes as lowercase hexadecimal.
pub fn random_hex(bytes: usize) -> String {
    let mut value = vec![0_u8; bytes];
    rand::fill(value.as_mut_slice());
    hex::encode(value)
}

/// Creates an unenrolled credential with a fresh random secret.
pub fn make_credential(
    kind: CredentialKind,
    id: impl Into<String>,
    display_name: impl Into<String>,
) -> CredentialFile {
    CredentialFile {
        version: CREDENTIAL_VERSION,
        kind,
        id: id.into(),
        display_name: display_name.into(),
        secret: hex::encode(random_secret()),
    }
}

/// The complete v2 authentication transcript, with direction separation.
pub struct ProofContext<'a> {
    /// Fresh broker challenge included in both proof directions.
    pub server_nonce: &'a str,
    /// Fresh client challenge included in both proof directions.
    pub client_nonce: &'a str,
    /// Requested connection role, bound into the proof.
    pub role: WireRole,
    /// Enrolled credential identity, bound into the proof.
    pub credential_id: &'a str,
    /// Kernel peer UID, bound into the proof.
    pub uid: u32,
}

impl ProofContext<'_> {
    /// Version3 is a separate transcript; legacy v2 golden bytes stay intact.
    /// Only the broker direction appends the ordered capability names, each
    /// with the same u32 length framing as the other transcript fields.
    fn mac_v3(&self, secret: &[u8], direction: &str, capabilities: &[&str]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
        mac.update(b"enzui-center-v3\0");
        mac.update(&3_u32.to_be_bytes());
        for field in [
            direction,
            self.server_nonce,
            self.client_nonce,
            self.role.as_str(),
            self.credential_id,
        ] {
            mac.update(&(field.len() as u32).to_be_bytes());
            mac.update(field.as_bytes());
        }
        mac.update(&self.uid.to_be_bytes());
        if direction == "broker" {
            for field in capabilities {
                mac.update(&(field.len() as u32).to_be_bytes());
                mac.update(field.as_bytes());
            }
        }
        mac
    }

    /// Signs the version-3 transcript and broker capability advertisement.
    pub fn proof_v3(&self, secret: &[u8], direction: &str, capabilities: &[&str]) -> String {
        hex::encode(
            self.mac_v3(secret, direction, capabilities)
                .finalize()
                .into_bytes(),
        )
    }

    /// Checks a canonical hexadecimal proof against the version-3 transcript.
    pub fn verify_v3(
        &self,
        secret: &[u8],
        direction: &str,
        capabilities: &[&str],
        candidate: &str,
    ) -> bool {
        if candidate.len() != 64
            || !candidate
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        let Ok(candidate) = hex::decode(candidate) else {
            return false;
        };
        self.mac_v3(secret, direction, capabilities)
            .verify_slice(&candidate)
            .is_ok()
    }

    fn mac(&self, secret: &[u8], direction: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
        mac.update(b"enzui-center-v2\0");
        mac.update(&PROTOCOL_VERSION.to_be_bytes());
        for field in [
            direction,
            self.server_nonce,
            self.client_nonce,
            self.role.as_str(),
            self.credential_id,
        ] {
            mac.update(&(field.len() as u32).to_be_bytes());
            mac.update(field.as_bytes());
        }
        mac.update(&self.uid.to_be_bytes());
        mac
    }

    /// Signs the version-2 transcript with direction separation.
    pub fn proof(&self, secret: &[u8], direction: &str) -> String {
        hex::encode(self.mac(secret, direction).finalize().into_bytes())
    }

    /// Checks a canonical hexadecimal proof against the version-2 transcript.
    pub fn verify(&self, secret: &[u8], direction: &str, candidate: &str) -> bool {
        if candidate.len() != 64 {
            return false;
        }
        let Ok(candidate) = hex::decode(candidate) else {
            return false;
        };
        self.mac(secret, direction).verify_slice(&candidate).is_ok()
    }
}

/// Accepts only the fixed-length lowercase hexadecimal nonce encoding.
pub fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_golden_transcript_and_capability_binding_match_independent_python() {
        let context = ProofContext {
            server_nonce: &"00".repeat(32),
            client_nonce: &"11".repeat(32),
            role: WireRole::App,
            credential_id: "dev.enzim.Example",
            uid: 1000,
        };
        let caps = ["app_commit_reports_v1", "agent_commit_report_history_v1"];
        let client = context.proof_v3(&[7; 32], "client", &caps);
        let broker = context.proof_v3(&[7; 32], "broker", &caps);
        assert_eq!(
            client,
            "6a77e65a3061d9cb365bd5b5943617bdfd92126437b7b2bd7c57cdd8eead1dd0"
        );
        assert_eq!(
            broker,
            "79de196f73790f215eced688caec1b5d257226f53db2036dc5a0c21f1b13f46b"
        );
        assert!(context.verify_v3(&[7; 32], "broker", &caps, &broker));
        assert!(!context.verify_v3(&[7; 32], "broker", &[caps[1], caps[0]], &broker));
        assert!(!context.verify_v3(&[7; 32], "broker", &[caps[0]], &broker));
        assert!(!context.verify_v3(&[7; 32], "client", &caps, &broker));
        assert!(!context.verify(&[7; 32], "client", &client));
        assert!(!context.verify_v3(&[8; 32], "broker", &caps, &broker));
        assert!(!context.verify_v3(&[7; 32], "broker", &caps, &broker.to_uppercase()));
    }

    #[test]
    fn v2_golden_transcript_matches_independent_python_hmac() {
        let server_nonce = "00".repeat(32);
        let client_nonce = "11".repeat(32);
        let context = ProofContext {
            server_nonce: &server_nonce,
            client_nonce: &client_nonce,
            role: WireRole::App,
            credential_id: "dev.enzim.Example",
            uid: 1000,
        };
        assert_eq!(
            context.proof(&[7; 32], "client"),
            "1508d966e9c00e537d2c30bb4a93bbf29616e2354a0b016ff9f26e385ee6c16e"
        );
        assert_eq!(
            context.proof(&[7; 32], "broker"),
            "53b79c21ffb5c3b55021bd657b5fa52f874c0fa86cb19a0e9cd149afc445abfe"
        );
    }

    #[test]
    fn proof_is_bound_to_direction_nonces_role_identity_and_uid() {
        let secret = [7; 32];
        let mut context = ProofContext {
            server_nonce: "server",
            client_nonce: "client",
            role: WireRole::Agent,
            credential_id: "agent-a",
            uid: 1000,
        };
        let proof = context.proof(&secret, "client");
        assert!(context.verify(&secret, "client", &proof));
        assert!(!context.verify(&secret, "broker", &proof));
        context.role = WireRole::App;
        assert!(!context.verify(&secret, "client", &proof));
        context.role = WireRole::Agent;
        context.uid += 1;
        assert!(!context.verify(&secret, "client", &proof));
        context.uid -= 1;
        context.credential_id = "agent-b";
        assert!(!context.verify(&secret, "client", &proof));
        context.credential_id = "agent-a";
        context.client_nonce = "replayed";
        assert!(!context.verify(&secret, "client", &proof));
        context.client_nonce = "client";
        context.server_nonce = "replayed";
        assert!(!context.verify(&secret, "client", &proof));
    }
}
