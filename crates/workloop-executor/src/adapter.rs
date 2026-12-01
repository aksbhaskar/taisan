//! The coordinator-side executor transport adapter: session-level
//! mutual authentication, the nonce-bound `hello` exchange that pins
//! the endpoint's incarnation and capability declaration, and framed
//! command/receipt issue for the six fixed operations.
//!
//! The adapter is a library surface, not a daemon: whatever runs it
//! holds one connected channel (the restricted-SSH helper's stdio in
//! the reference environment, a local socket in tests) and issues
//! operations against it. Receipts are verified against their command
//! before they leave this module — a foreign or stale receipt is a
//! protocol fault, never an answer.

use std::io::{Read, Write};

use workloop_core::executor::{
    ClockMeasurement, ExecutorCommandV1, ExecutorHelloReplyV1, ExecutorHelloV1, ExecutorIdentity,
    ExecutorReceiptV1, OperationKind, select_protocol_version, verify_receipt,
};

use crate::auth::{CredentialAck, CredentialDelivery, SessionAuth, fresh_nonce};
use crate::channel::{self, FrameClass, SessionError};
use crate::config::CoordinatorEndpoint;

/// Why an adapter call failed: the transport session broke, the peer
/// violated the protocol, or a receipt could not be verified against
/// its command. None of these are executor answers.
#[derive(Debug)]
pub enum AdapterError {
    Session(SessionError),
    /// A receipt arrived that does not verifiably answer the command
    /// issued — foreign or stale evidence. The violations name every
    /// broken echo field.
    ForeignReceipt(Vec<String>),
}

impl std::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(e) => write!(f, "session: {e}"),
            Self::ForeignReceipt(violations) => {
                write!(f, "receipt violates its command: {}", violations.join("; "))
            }
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<SessionError> for AdapterError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// What a connected adapter knows about the endpoint: the incarnation
/// bound for this session's lifetime, the honestly declared
/// capability set, and the clock measurement the coordinator's
/// deadline accounting needs (contract §8).
#[derive(Debug, Clone)]
pub struct EndpointView {
    /// The incarnation the hello-reply bound — commands issued over
    /// this adapter name it.
    pub bound_incarnation_id: String,
    /// The endpoint's declared capabilities, verbatim as bound by the
    /// capabilities digest.
    pub capabilities: Vec<String>,
    /// The protocol version selected for this binding.
    pub protocol_version: String,
    /// The handshake clock measurement: offset, uncertainty, and
    /// freshness timestamp.
    pub clock: ClockMeasurement,
}

/// The authenticated transport adapter for one configured endpoint.
/// Generic over the channel — the SSH forced-command's stdio or a
/// test's local socket both satisfy it.
pub struct RemoteExecutor<C> {
    channel: C,
    view: EndpointView,
    installation_id: String,
    endpoint_id: String,
    endpoint_identity_digest: String,
}

impl<C: Read + Write> RemoteExecutor<C> {
    /// Run the session-auth handshake, then `hello`: verify the
    /// endpoint's MAC and identity digest, echo-bind the nonce, and
    /// select the protocol version. A failed check is a refused
    /// session, never a degraded binding.
    pub fn connect(
        mut channel: C,
        binding: &CoordinatorEndpoint,
        now_unix_ms: i64,
    ) -> Result<Self, AdapterError> {
        binding
            .validate()
            .map_err(|e| AdapterError::Session(SessionError::Refused(e)))?;
        let auth: SessionAuth = channel::coordinator_handshake(
            &mut channel,
            &binding.installation_id,
            &binding.endpoint_id,
            &binding.endpoint_credential,
            &binding.coordinator_credential,
            &binding.expected_identity_digest,
            now_unix_ms,
        )?;
        let _ = auth;
        let hello = ExecutorHelloV1::new(
            &binding.installation_id,
            &binding.endpoint_id,
            fresh_nonce(),
            binding.allowed_protocols.clone(),
        );
        channel::write_frame(
            &mut channel,
            &hello.to_canonical_bytes(),
            FrameClass::Handshake,
        )?;
        let raw = channel::read_frame(&mut channel, FrameClass::Handshake)?;
        let reply = ExecutorHelloReplyV1::parse(&raw)
            .map_err(|e| AdapterError::Session(SessionError::Protocol(e.to_string())))?;
        let violations = reply.binding_violations(&hello, &binding.expected_identity_digest);
        if !violations.is_empty() {
            return Err(AdapterError::Session(SessionError::Protocol(format!(
                "hello-reply binding violations: {}",
                violations.join("; ")
            ))));
        }
        let Some(protocol_version) =
            select_protocol_version(&reply.supported_protocols, &binding.allowed_protocols)
        else {
            return Err(AdapterError::Session(SessionError::Refused(
                "protocol_unsupported".into(),
            )));
        };
        Ok(Self {
            view: EndpointView {
                bound_incarnation_id: reply.responder_incarnation_id,
                capabilities: reply.capabilities,
                protocol_version,
                clock: reply.clock,
            },
            installation_id: binding.installation_id.clone(),
            endpoint_id: binding.endpoint_id.clone(),
            endpoint_identity_digest: binding.expected_identity_digest.clone(),
            channel,
        })
    }

    /// The endpoint view this adapter's binding carries.
    pub fn view(&self) -> &EndpointView {
        &self.view
    }

    /// The incarnation this session bound at `hello` — the identity a
    /// reconcile pass compares against each binding's recorded
    /// `bound_incarnation_id` (contract §14 fencing).
    pub fn session_incarnation(&self) -> &str {
        &self.view.bound_incarnation_id
    }

    /// Issue a command the caller already committed to the durable
    /// operation ledger (contract §14 persist-before-send): the
    /// adapter sends the recorded canonical bytes verbatim — a
    /// restart replay and a first send travel the same path, and the
    /// receipt is verified against the recorded command before it is
    /// returned for durable attachment.
    pub fn issue_recorded(
        &mut self,
        command: &ExecutorCommandV1,
    ) -> Result<ExecutorReceiptV1, AdapterError> {
        let bytes = command
            .to_canonical_bytes()
            .map_err(|e| AdapterError::Session(SessionError::Protocol(e.to_string())))?;
        channel::write_frame(&mut self.channel, &bytes, FrameClass::Command)?;
        let raw = channel::read_frame(&mut self.channel, FrameClass::Receipt)?;
        verify_receipt(command, &raw).map_err(AdapterError::ForeignReceipt)
    }

    /// Issue one fixed operation. `operation_id` is the caller's
    /// durable idempotence key: re-issuing the same operation after a
    /// reconnect requires the identical id and payload so the
    /// endpoint's replay fence recognizes it.
    pub fn issue(
        &mut self,
        operation_id: &str,
        operation_kind: OperationKind,
        request_id: &str,
        invocation_id: &str,
        request_digest: &str,
        payload: serde_json::Value,
    ) -> Result<ExecutorReceiptV1, AdapterError> {
        let identity = ExecutorIdentity {
            installation_id: self.installation_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            endpoint_identity_digest: self.endpoint_identity_digest.clone(),
            bound_incarnation_id: self.view.bound_incarnation_id.clone(),
            request_id: request_id.into(),
            invocation_id: invocation_id.into(),
            request_digest: request_digest.into(),
        };
        let command = ExecutorCommandV1::new(identity, operation_id, operation_kind, payload)
            .map_err(|e| AdapterError::Session(SessionError::Protocol(e.to_string())))?;
        let bytes = command
            .to_canonical_bytes()
            .map_err(|e| AdapterError::Session(SessionError::Protocol(e.to_string())))?;
        channel::write_frame(&mut self.channel, &bytes, FrameClass::Command)?;
        let raw = channel::read_frame(&mut self.channel, FrameClass::Receipt)?;
        verify_receipt(&command, &raw).map_err(AdapterError::ForeignReceipt)
    }

    /// Deliver the one-Invocation runtime credential over the
    /// authenticated session (contract §7): a session message, never
    /// an executor operation, so the secret lands only in the
    /// endpoint's staged file — not in a receipt store.
    pub fn deliver_credential(
        &mut self,
        request_id: &str,
        invocation_id: &str,
        launch_config_digest: &str,
        secret: &[u8],
    ) -> Result<CredentialAck, AdapterError> {
        let delivery =
            CredentialDelivery::new(request_id, invocation_id, launch_config_digest, secret);
        channel::send_credential(&mut self.channel, &delivery).map_err(AdapterError::Session)
    }

    /// Release the underlying channel — the caller owns the
    /// transport's shutdown.
    pub fn into_inner(self) -> C {
        self.channel
    }
}

/// The adapter satisfies the reconcile seam (`contract §14, #378`):
/// `issue_recorded` sends the pre-persisted canonical command bytes
/// verbatim and verifies the receipt against them, so a coordinator
/// reconcile pass and a first send travel the identical path.
impl<C: Read + Write> workloop_exec::remote_reconcile::RemoteTransport for RemoteExecutor<C> {
    fn session_incarnation(&self) -> &str {
        RemoteExecutor::session_incarnation(self)
    }

    /// The protocol version `hello` selected — the verbatim session
    /// value the durable binding seals.
    fn protocol_version(&self) -> &str {
        &self.view.protocol_version
    }

    /// The capability set the hello-reply declared — verbatim, so the
    /// binding's `capabilities_digest` covers what was actually said.
    fn capabilities(&self) -> &[String] {
        &self.view.capabilities
    }

    fn issue_recorded(
        &mut self,
        command: &ExecutorCommandV1,
    ) -> Result<ExecutorReceiptV1, workloop_exec::remote_reconcile::TransportError> {
        RemoteExecutor::issue_recorded(self, command).map_err(|e| {
            workloop_exec::remote_reconcile::TransportError {
                detail: e.to_string(),
            }
        })
    }

    fn deliver_credential(
        &mut self,
        request_id: &str,
        invocation_id: &str,
        launch_config_digest: &str,
        secret: &[u8],
    ) -> Result<
        workloop_exec::remote_reconcile::CredentialDeliveryOutcome,
        workloop_exec::remote_reconcile::TransportError,
    > {
        RemoteExecutor::deliver_credential(
            self,
            request_id,
            invocation_id,
            launch_config_digest,
            secret,
        )
        .map(|ack| {
            if ack.status == "staged" {
                workloop_exec::remote_reconcile::CredentialDeliveryOutcome::Staged
            } else {
                workloop_exec::remote_reconcile::CredentialDeliveryOutcome::Refused {
                    reason: ack.reason.unwrap_or_else(|| "refused".into()),
                }
            }
        })
        .map_err(|e| workloop_exec::remote_reconcile::TransportError {
            detail: e.to_string(),
        })
    }
}

/// The framed channel over an `ssh` subprocess's stdio — the
/// reference transport's client half (`docs/remote-executor-endpoint.md`
/// §3): the endpoint's restricted-SSH forced command bridges stdio to
/// the durable service's unix socket, so this side is a plain
/// read/write stream. `-T` keeps ssh from requesting a pty and
/// `BatchMode` refuses interactive authentication — an unattended
/// coordinator never prompts. No remote command is supplied: the
/// forced command the endpoint's authorized_keys entry pins is the
/// only command a restricted session may run.
struct SshChannel {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
}

impl SshChannel {
    fn spawn(host: &str, port: u16) -> std::io::Result<Self> {
        let mut child = std::process::Command::new("ssh")
            .args(["-T", "-o", "BatchMode=yes", "-p", &port.to_string(), host])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // ssh diagnostics stay off the framed channel — stderr is
            // inherited so an operator sees them, never a frame read.
            .stderr(std::process::Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "ssh stdin not piped")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "ssh stdout not piped")
        })?;
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }
}

impl Read for SshChannel {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Write for SshChannel {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stdin.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stdin.flush()
    }
}

impl Drop for SshChannel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The production `RemoteSessionFactory`: resolve the bound
/// descriptor's credential references, dial the endpoint over the
/// configured transport (`ssh` is the only transport kind the
/// placement contract admits), and run the adapter's
/// handshake-plus-hello. Credential *values* exist only inside the
/// resolved `CoordinatorEndpoint` — never in a durable row, log, or
/// error string.
pub struct SshSessionFactory;

impl workloop_exec::remote_driver::RemoteSessionFactory for SshSessionFactory {
    fn open(
        &self,
        endpoint: &workloop_core::placement::BoundEndpoint,
        now_unix_ms: i64,
    ) -> Result<
        Box<dyn workloop_exec::remote_reconcile::RemoteTransport>,
        workloop_exec::remote_dispatch::RemoteDispatchError,
    > {
        let binding = CoordinatorEndpoint::resolve(endpoint).map_err(|detail| {
            workloop_exec::remote_dispatch::RemoteDispatchError::Unavailable { detail }
        })?;
        let channel = SshChannel::spawn(&endpoint.host, endpoint.port).map_err(|e| {
            workloop_exec::remote_dispatch::RemoteDispatchError::Fault(format!(
                "ssh session channel: {e}"
            ))
        })?;
        let executor = RemoteExecutor::connect(channel, &binding, now_unix_ms).map_err(|e| {
            workloop_exec::remote_dispatch::RemoteDispatchError::Unavailable {
                detail: e.to_string(),
            }
        })?;
        Ok(Box::new(executor))
    }
}
