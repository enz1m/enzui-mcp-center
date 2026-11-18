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
            credential_id: "org.enzui.Example",
            uid: 1000,
        };
        let caps = ["app_commit_reports_v1", "agent_commit_report_history_v1"];
        let client = context.proof_v3(&[7; 32], "client", &caps);
        let broker = context.proof_v3(&[7; 32], "broker", &caps);
        assert_eq!(
            client,
            "fa86a3c16574f210795952ec86714b303cc8b0680ce92ba81ba2b34bfe7693d8"
        );
        assert_eq!(
            broker,
            "00504b612b3258aa5110eea88480de461224790107e1d356193c28c8c2e798be"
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
            credential_id: "org.enzui.Example",
            uid: 1000,
        };
        assert_eq!(
            context.proof(&[7; 32], "client"),
            "c651a6fe86746ef8a6c5cfc6e00be3e8f73956bb6cb05142884f1126eef0733f"
        );
        assert_eq!(
            context.proof(&[7; 32], "broker"),
            "4f348f83c29d613455301ca64541e96c8783a1d2d55b792ff8f2890473f07511"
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
