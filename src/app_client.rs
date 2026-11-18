//! Authenticated app connections and invocation event delivery.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use nix::unistd::Uid;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::crypto::{ProofContext, random_hex, valid_nonce};
use crate::framing::{read_frame, write_frame};
use crate::protocol::{
    AppRegistration, AppToBroker, Authenticate, AuthenticationResult, BrokerToApp,
    CREDENTIAL_VERSION, Challenge, CredentialFile, CredentialKind, InvocationEvent,
    PROTOCOL_VERSION, WireRole,
};
use crate::store::read_credential;

#[derive(Clone, Debug)]
/// Paths used to enroll an app connection with the local broker.
pub struct AppClientConfig {
    /// Socket inside the broker's private runtime directory.
    pub socket_path: PathBuf,
    /// Private app credential issued by the broker control client.
    pub credential_path: PathBuf,
}

/// Connects and registers an app using its enrolled credential.
pub struct AppClient;

/// An authenticated app connection owning its broker event stream.
pub struct ConnectedApp {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
}

/// Receive half for a dedicated IPC reader task. Do not cancel `next` midway
/// through a frame and then reuse this reader; close it on cancellation instead.
pub struct AppReceiver {
    reader: OwnedReadHalf,
}

/// Send half for a dedicated IPC writer task. Mutable access serializes frames.
pub struct AppSender {
    writer: OwnedWriteHalf,
}

impl AppClient {
    /// Authenticates and registers the supplied application contract.
    ///
    /// # Errors
    /// Returns an error for invalid private paths, credentials, authentication, registration refusal or transport failure.
    pub async fn connect(
        config: &AppClientConfig,
        registration: AppRegistration,
    ) -> Result<ConnectedApp> {
        let credential = read_credential(&config.credential_path, CredentialKind::App)?;
        let stream = connect_authenticated(&config.socket_path, &credential, WireRole::App).await?;
        let (mut reader, mut writer) = stream.into_split();
        let registered = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            write_frame(&mut writer, &AppToBroker::Register { registration }).await?;
            read_frame::<_, BrokerToApp>(&mut reader).await
        })
        .await
        .context("registration timed out")??;
        match registered {
            BrokerToApp::Registered => Ok(ConnectedApp { reader, writer }),
            BrokerToApp::RegistrationRejected { message } => {
                bail!("broker rejected app registration: {message}")
            }
            BrokerToApp::Invoke { .. } | BrokerToApp::Cancel { .. } => {
                bail!("broker invoked app before registration completed")
            }
        }
    }
}

impl ConnectedApp {
    /// Separate reading from replies so long-running work can still receive
    /// cancellation. Run the receiver continuously and forward typed messages
    /// through a bounded queue rather than selecting away a partial frame read.
    pub fn split(self) -> (AppReceiver, AppSender) {
        (
            AppReceiver {
                reader: self.reader,
            },
            AppSender {
                writer: self.writer,
            },
        )
    }

    /// Receives the next invocation or cancellation message.
    ///
    /// # Errors
    /// Returns an error if the peer closes, sends an invalid frame or the transport fails.
    pub async fn next(&mut self) -> Result<BrokerToApp> {
        read_frame(&mut self.reader)
            .await
            .context("read broker app message")
    }

    /// Reports invocation progress or a terminal result to the broker.
    ///
    /// # Errors
    /// Returns an error if serialization, frame bounds or transport writes fail.
    pub async fn send_event(&mut self, event: InvocationEvent) -> Result<()> {
        write_frame(&mut self.writer, &AppToBroker::Event { event })
            .await
            .context("send app invocation event")
    }
}

impl AppReceiver {
    /// Receives the next invocation or cancellation message.
    ///
    /// # Errors
    /// Returns an error if the peer closes, sends an invalid frame or the transport fails.
    pub async fn next(&mut self) -> Result<BrokerToApp> {
        read_frame(&mut self.reader)
            .await
            .context("read broker app message")
    }
}

impl AppSender {
    /// Reports invocation progress or a terminal result to the broker.
    ///
    /// # Errors
    /// Returns an error if serialization, frame bounds or transport writes fail.
    pub async fn send_event(&mut self, event: InvocationEvent) -> Result<()> {
        write_frame(&mut self.writer, &AppToBroker::Event { event })
            .await
            .context("send app invocation event")
    }
}

/// Negotiate before sending any application/agent operation. A legacy broker's
/// EOF permits exactly one v2 reconnect inside the same five-second budget.
/// Malformed or unauthenticated v3 acceptance never triggers a downgrade.
/// # Errors
/// Returns an error for invalid private paths or credentials, a timeout, incompatible protocol or failed authentication.
pub async fn connect_negotiated(
    socket_path: &std::path::Path,
    credential: &CredentialFile,
    role: WireRole,
) -> Result<(UnixStream, u32)> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        if credential.version != CREDENTIAL_VERSION || credential.kind != role.credential_kind() {
            bail!("credential does not match requested broker role");
        }
        crate::config::validate_socket(socket_path)?;
        let mut stream = UnixStream::connect(socket_path).await?;
        if stream.peer_cred()?.uid() != Uid::effective().as_raw() {
            bail!("broker UID does not match client UID");
        }
        let challenge: Challenge = read_frame(&mut stream).await?;
        if challenge.version != PROTOCOL_VERSION || !valid_nonce(&challenge.nonce) {
            bail!("invalid broker challenge");
        }
        let secret = credential
            .secret_bytes()
            .map_err(|_| anyhow::anyhow!("invalid credential secret"))?;
        if secret.len() != 32 {
            bail!("credential secret must be32bytes");
        }
        let nonce = random_hex(32);
        let context = ProofContext {
            server_nonce: &challenge.nonce,
            client_nonce: &nonce,
            role,
            credential_id: &credential.id,
            uid: Uid::effective().as_raw(),
        };
        let proof = context.proof_v3(
            &secret,
            "client",
            &crate::commit_reports::COMMIT_CAPABILITIES,
        );
        write_frame(
            &mut stream,
            &Authenticate {
                version: 3,
                role,
                credential_id: credential.id.clone(),
                client_nonce: nonce.clone(),
                proof,
            },
        )
        .await?;
        // Only an entirely empty acceptance closure denotes the legacy path.
        // Once any header/payload byte arrives, truncation must fail closed.
        let mut first = [0_u8; 1];
        if stream.read(&mut first).await? == 0 {
            drop(stream);
            return authenticate(socket_path, credential, role)
                .await
                .map(|s| (s, 2));
        }
        let accepted: crate::commit_reports::AuthenticationAcceptedV3 =
            read_frame(&mut first.as_slice().chain(&mut stream)).await?;
        let capabilities = accepted
            .capabilities
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if accepted.wire_version != 3
            || capabilities != crate::commit_reports::COMMIT_CAPABILITIES
            || !context.verify_v3(&secret, "broker", &capabilities, &accepted.proof)
        {
            bail!("v3 broker acceptance proof/capabilities invalid");
        }
        Ok((stream, 3))
    })
    .await
    .context("broker negotiation timed out")?
}

/// Authenticates using the supported broker protocol.
///
/// # Errors
/// Returns an error for invalid private paths or credentials, a timeout or failed authentication.
pub async fn connect_authenticated(
    socket_path: &std::path::Path,
    credential: &CredentialFile,
    role: WireRole,
) -> Result<UnixStream> {
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        authenticate(socket_path, credential, role),
    )
    .await
    .context("broker authentication timed out")?
}

async fn authenticate(
    socket_path: &std::path::Path,
    credential: &CredentialFile,
    role: WireRole,
) -> Result<UnixStream> {
    if credential.version != CREDENTIAL_VERSION || credential.kind != role.credential_kind() {
        bail!("credential does not match requested broker role");
    }
    crate::config::validate_socket(socket_path)?;
    let mut stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("connect to broker {}", socket_path.display()))?;
    if stream.peer_cred()?.uid() != Uid::effective().as_raw() {
        bail!("broker UID does not match client UID");
    }
    let challenge: Challenge = read_frame(&mut stream).await?;
    if challenge.version != PROTOCOL_VERSION || !valid_nonce(&challenge.nonce) {
        bail!("broker uses unsupported protocol version");
    }
    let secret = credential
        .secret_bytes()
        .map_err(|_| anyhow::anyhow!("invalid credential secret"))?;
    if secret.len() != 32 {
        bail!("credential secret must be 32 bytes");
    }
    let client_nonce = random_hex(32);
    let context = ProofContext {
        server_nonce: &challenge.nonce,
        client_nonce: &client_nonce,
        role,
        credential_id: &credential.id,
        uid: Uid::effective().as_raw(),
    };
    let authenticate = Authenticate {
        version: PROTOCOL_VERSION,
        role,
        credential_id: credential.id.clone(),
        client_nonce: client_nonce.clone(),
        proof: context.proof(&secret, "client"),
    };
    write_frame(&mut stream, &authenticate).await?;
    match read_frame::<_, AuthenticationResult>(&mut stream).await? {
        AuthenticationResult::Accepted { proof, .. }
            if context.verify(&secret, "broker", &proof) =>
        {
            Ok(stream)
        }
        _ => {
            bail!("broker authentication failed")
        }
    }
}
