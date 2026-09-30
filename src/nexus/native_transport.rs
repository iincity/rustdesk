#[cfg(feature = "nexus-native-tunnel")]
use hbb_common::sha2::{Digest, Sha256};
#[cfg(feature = "nexus-native-tunnel")]
use hbb_common::tokio::sync::oneshot;
#[cfg(feature = "nexus-native-tunnel")]
use serde::Deserialize;
#[cfg(feature = "nexus-native-tunnel")]
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    sync::Arc,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{channel, Receiver, Sender},
        Mutex, OnceLock,
    },
    thread,
};
#[cfg(feature = "nexus-native-tunnel")]
use uuid::Uuid;
/// Returns the optional registration metadata for the existing RustDesk
/// rendezvous message. The extension is advisory; the internal registration
/// token is never placed on the wire and the native registration path remains
/// authoritative.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn native_registration_extension(
) -> Option<hbb_common::rendezvous_proto::NexusRegistration> {
    static REGISTRATION: OnceLock<Option<hbb_common::rendezvous_proto::NexusRegistration>> =
        OnceLock::new();
    static REGISTRATION_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let mut registration = REGISTRATION
        .get_or_init(|| {
            let control_plane = std::env::var("NEXUS_CONTROL_PLANE_URL").ok()?;
            let registration_token = std::env::var("NEXUS_RUSTDESK_REGISTRATION_TOKEN").ok()?;
            if control_plane.trim().is_empty() || registration_token.trim().is_empty() {
                return None;
            }
            let capabilities = vec![
                "native-port-forward".to_owned(),
                "relay-admission-v2".to_owned(),
                "execution-grant-v1".to_owned(),
            ];
            let capability_digest =
                hbb_common::sha2::Sha256::digest(capabilities.join("\0").as_bytes());
            Some(hbb_common::rendezvous_proto::NexusRegistration {
                protocol_version: 1,
                capabilities,
                capability_digest: format_hex(&capability_digest),
                boot_id: format_hex(&hbb_common::get_uuid()),
                ..Default::default()
            })
        })
        .clone()?;
    // Keep boot_id stable for this process while advancing the registration
    // sequence on every RegisterPeer projection.
    registration.sequence = REGISTRATION_SEQUENCE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .ok()?
        .checked_add(1)?;
    Some(registration)
}

/// Builds an execution-scoped PortForward context from deployment-injected
/// short-lived values. A configured credential file is authoritative.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn native_port_forward_context(
    target: &(String, i32),
) -> Option<hbb_common::message_proto::NexusPortForwardContext> {
    let context = if let Some(context) = execution_port_forward_contexts()
        .lock()
        .ok()
        .and_then(|contexts| contexts.get(target).cloned())
    {
        Some(context)
    } else if let Some(path) = std::env::var_os("NEXUS_TUNNEL_CREDENTIAL_FILE") {
        read_port_forward_credential(Path::new(&path), target)
    } else {
        read_port_forward_context_from_environment(target)
    };
    context.filter(|context| !native_port_forward_context_is_revoked(context))
}

/// Applies the signed persistent revoke snapshot. It controls only Nexus
/// PortForward admission and never changes legacy PortForward or Remote paths.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn apply_desired_state_revocation(
    revocation: &nexus_client::desired_state::DesiredStateRevocation,
) {
    let mut state = revocation_state().lock().expect("revocation state lock");
    if revocation.version <= state.version {
        return;
    }
    state.version = revocation.version;
    // Revocation is monotonic at the client boundary. A newer snapshot may
    // be incomplete during recovery, so never let it resurrect an older
    // grant/session by replacing the local deny sets.
    state
        .grant_ids
        .extend(revocation.revoked_grant_ids.iter().cloned());
    state
        .session_ids
        .extend(revocation.revoked_session_ids.iter().cloned());
    cancel_active_tunnel_sessions(&state.grant_ids, &state.session_ids);
}

#[cfg(feature = "nexus-native-tunnel")]
fn cancel_active_tunnel_sessions(grant_ids: &HashSet<String>, session_ids: &HashSet<String>) {
    let mut sessions = active_tunnel_sessions()
        .lock()
        .expect("active tunnel session lock");
    let revoked = sessions
        .entries
        .iter()
        .filter_map(|(id, entry)| {
            (grant_ids.contains(&entry.grant_id) || session_ids.contains(&entry.session_id))
                .then_some(*id)
        })
        .collect::<Vec<_>>();
    for id in revoked {
        if let Some(entry) = sessions.entries.remove(&id) {
            let _ = entry.cancel.send(());
        }
    }
}

#[cfg(not(feature = "nexus-native-tunnel"))]
pub(crate) fn apply_desired_state_revocation(
    _revocation: &nexus_client::desired_state::DesiredStateRevocation,
) {
}

#[cfg(feature = "nexus-native-tunnel")]
fn read_port_forward_context_from_environment(
    target: &(String, i32),
) -> Option<hbb_common::message_proto::NexusPortForwardContext> {
    // Deployment environment variables remain a migration-only compatibility
    // path. A configured credential file always wins and disables this path.
    let grant_id = std::env::var("NEXUS_TUNNEL_GRANT_ID").ok()?;
    let session_id = std::env::var("NEXUS_TUNNEL_SESSION_ID").ok()?;
    let target_digest_value = std::env::var("NEXUS_TUNNEL_TARGET_DIGEST").ok()?;
    let proof_hex = std::env::var("NEXUS_TUNNEL_ADMISSION_PROOF_HEX").ok()?;
    let expires_at = std::env::var("NEXUS_TUNNEL_EXPIRES_AT")
        .ok()?
        .parse()
        .ok()?;
    if grant_id.trim().is_empty()
        || session_id.trim().is_empty()
        || target_digest_value.trim().is_empty()
        || target_digest_value != target_digest(target)
        || expires_at <= hbb_common::get_time()
    {
        return None;
    }
    let admission_proof = decode_hex(&proof_hex)?;
    let nonce = decode_hex(&std::env::var("NEXUS_TUNNEL_NONCE_HEX").unwrap_or_default())?;
    (!admission_proof.is_empty() && !nonce.is_empty()).then_some(
        hbb_common::message_proto::NexusPortForwardContext {
            grant_id,
            session_id,
            admission_proof: admission_proof.into(),
            target_digest: target_digest_value,
            protocol_version: 1,
            expires_at,
            nonce: nonce.into(),
            ..Default::default()
        },
    )
}

#[cfg(feature = "nexus-native-tunnel")]
fn has_execution_port_forward_context(target: &(String, i32)) -> bool {
    execution_port_forward_contexts()
        .lock()
        .ok()
        .is_some_and(|contexts| contexts.contains_key(target))
}

#[cfg(feature = "nexus-native-tunnel")]
fn execution_port_forward_contexts(
) -> &'static Mutex<HashMap<(String, i32), hbb_common::message_proto::NexusPortForwardContext>> {
    static CONTEXTS: OnceLock<
        Mutex<HashMap<(String, i32), hbb_common::message_proto::NexusPortForwardContext>>,
    > = OnceLock::new();
    CONTEXTS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(feature = "nexus-native-tunnel")]
#[derive(Default)]
struct RevocationState {
    version: u64,
    grant_ids: HashSet<String>,
    session_ids: HashSet<String>,
}

#[cfg(feature = "nexus-native-tunnel")]
fn revocation_state() -> &'static Mutex<RevocationState> {
    static STATE: OnceLock<Mutex<RevocationState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(RevocationState::default()))
}

#[cfg(feature = "nexus-native-tunnel")]
fn native_port_forward_context_is_revoked(
    context: &hbb_common::message_proto::NexusPortForwardContext,
) -> bool {
    revocation_state().lock().ok().is_some_and(|state| {
        state.grant_ids.contains(&context.grant_id)
            || state.session_ids.contains(&context.session_id)
    })
}

/// A direct/KCP PortForward task holds this cancellation guard only when its
/// connection carries a Nexus context. Dropping it deregisters the task and
/// never touches Remote or legacy PortForward ownership.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) struct NativeTunnelSessionCancellation {
    id: u64,
    cancel: oneshot::Receiver<()>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    context: hbb_common::message_proto::NexusPortForwardContext,
    reporter: Arc<NativeSessionReporter>,
}

#[cfg(feature = "nexus-native-tunnel")]
impl NativeTunnelSessionCancellation {
    pub(crate) async fn cancelled(&mut self) {
        let _ = (&mut self.cancel).await;
    }
}

#[cfg(feature = "nexus-native-tunnel")]
impl Drop for NativeTunnelSessionCancellation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.reporter
            .report("close", &self.context, &self.context.source_device_uid);
        if let Ok(mut sessions) = active_tunnel_sessions().lock() {
            sessions.entries.remove(&self.id);
        }
    }
}

#[cfg(feature = "nexus-native-tunnel")]
struct ActiveTunnelSession {
    grant_id: String,
    session_id: String,
    cancel: oneshot::Sender<()>,
}

#[cfg(feature = "nexus-native-tunnel")]
struct NativeSessionEvent {
    path: String,
    context: hbb_common::message_proto::NexusPortForwardContext,
    device_uid: String,
    boot_id: String,
    sequence: u64,
}

#[cfg(feature = "nexus-native-tunnel")]
struct NativeSessionReporter {
    sender: Sender<NativeSessionEvent>,
    boot_id: String,
    next_sequence: AtomicU64,
}

#[cfg(feature = "nexus-native-tunnel")]
impl NativeSessionReporter {
    fn new(boot_id: String) -> Arc<Self> {
        let (sender, receiver) = channel();
        thread::spawn(move || report_native_session_events(receiver));
        Arc::new(Self {
            sender,
            boot_id,
            next_sequence: AtomicU64::new(0),
        })
    }

    fn report(
        &self,
        path: &str,
        context: &hbb_common::message_proto::NexusPortForwardContext,
        device_uid: &str,
    ) -> u64 {
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
        if self
            .sender
            .send(NativeSessionEvent {
                path: path.to_owned(),
                context: context.clone(),
                device_uid: device_uid.to_owned(),
                boot_id: self.boot_id.clone(),
                sequence,
            })
            .is_err()
        {
            hbb_common::log::warn!("Native session report queue disconnected; sequence={sequence}");
        }
        sequence
    }
}

#[cfg(feature = "nexus-native-tunnel")]
#[derive(Default)]
struct ActiveTunnelSessions {
    next_id: u64,
    entries: HashMap<u64, ActiveTunnelSession>,
}

#[cfg(feature = "nexus-native-tunnel")]
fn report_native_session_events(receiver: Receiver<NativeSessionEvent>) {
    for event in receiver {
        report_native_session_event(
            &event.path,
            &event.context,
            &event.device_uid,
            &event.boot_id,
            event.sequence,
        );
    }
}

#[cfg(feature = "nexus-native-tunnel")]
fn report_native_session_event(
    path: &str,
    context: &hbb_common::message_proto::NexusPortForwardContext,
    device_uid: &str,
    boot_id: &str,
    sequence: u64,
) {
    let (Ok(base_url), Ok(token), Ok(signing_key)) = (
        std::env::var("NEXUS_CONTROL_PLANE_URL"),
        std::env::var("NEXUS_RUSTDESK_REGISTRATION_TOKEN"),
        std::env::var("NEXUS_RUSTDESK_REGISTRATION_SIGNING_KEY"),
    ) else {
        hbb_common::log::warn!("Native session report skipped: configuration missing");
        return;
    };
    if base_url.trim().is_empty() || token.trim().is_empty() || signing_key.trim().is_empty() {
        hbb_common::log::warn!("Native session report skipped: configuration empty");
        return;
    }
    let body = serde_json::json!({
        "sessionId": context.session_id,
        "tenantId": context.tenant_ref,
        "sourceDeviceUid": context.source_device_uid,
        "targetDeviceUid": context.publishing_device_uid,
        "deviceUid": device_uid,
        "transport": "unknown",
        "relayNodeId": context.relay_node_id,
        "externalSessionId": context.session_id,
        "bootId": boot_id,
        "version": crate::VERSION,
        "observedAt": (hbb_common::get_time() as i64) * 1000,
        "eventId": format!("client-{path}-{}", Uuid::new_v4()),
        "sequence": sequence,
        "source": "client",
        "payloadDigest": "native-client-v1"
    });
    let endpoint = format!(
        "{}/v1/internal/rustdesk/sessions/{path}",
        base_url.trim_end_matches('/')
    );
    let Ok(body) = serde_json::to_vec(&body) else {
        hbb_common::log::warn!("Native session report serialization failed; sequence={sequence}");
        return;
    };
    let Ok(client) = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(2))
        .build()
    else {
        hbb_common::log::warn!("Native session report client initialization failed");
        return;
    };
    // Retries reuse the event identity; fresh nonces preserve replay protection.
    for attempt in 1..=3 {
        let timestamp = (hbb_common::get_time() as i64) * 1000;
        let nonce = Uuid::new_v4().simple().to_string();
        let signature = session_hmac(signing_key.as_bytes(), timestamp, &nonce, &body);
        let response = client
            .post(&endpoint)
            .header("x-nexus-presence-token", &token)
            .header("x-nexus-registration-timestamp", timestamp)
            .header("x-nexus-registration-nonce", nonce)
            .header("x-nexus-registration-signature", signature)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
            .send();
        let status = response.as_ref().ok().map(|response| response.status());
        if status.is_some_and(|status| status.is_success()) {
            return;
        }
        let retryable = match response {
            Ok(response) => {
                response.status().as_u16() == 429 || response.status().is_server_error()
            }
            Err(error) => {
                error.is_timeout() || error.is_connect() || error.is_request() || error.is_body()
            }
        };
        // Never log response bodies, URLs or reqwest errors containing credentials.
        hbb_common::log::warn!("Native session report failed; sequence={sequence} attempt={attempt} status={:?} retryable={retryable}", status.map(|status| status.as_u16()));
        if !retryable || attempt == 3 {
            return;
        }
        thread::sleep(std::time::Duration::from_millis(250 * attempt));
    }
}

#[cfg(feature = "nexus-native-tunnel")]
fn session_hmac(key: &[u8], timestamp: i64, nonce: &str, body: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for index in 0..64 {
        inner_pad[index] ^= key_block[index];
        outer_pad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(b"nexusflow-rustdesk-session-v1");
    inner.update(timestamp.to_le_bytes());
    inner.update(nonce.as_bytes());
    inner.update(body);
    let mut digest = Sha256::new();
    digest.update(outer_pad);
    digest.update(inner.finalize());
    hex::encode(digest.finalize())
}

#[cfg(feature = "nexus-native-tunnel")]
fn active_tunnel_sessions() -> &'static Mutex<ActiveTunnelSessions> {
    static SESSIONS: OnceLock<Mutex<ActiveTunnelSessions>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(ActiveTunnelSessions::default()))
}

/// Registers only an already-admitted Nexus context. A revoke arriving before
/// registration keeps the normal admission path fail-closed instead.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn register_native_tunnel_session(
    target: &(String, i32),
) -> Option<NativeTunnelSessionCancellation> {
    register_admitted_nexus_tunnel_session(&native_port_forward_context(target)?)
}

/// Registers a Host-admitted Nexus context without consulting the local
/// credential store. The Host has already verified its signature and target;
/// this only gives its live raw session the same precise revoke handling as a
/// Client-initiated direct/KCP session.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn register_admitted_nexus_tunnel_session(
    context: &hbb_common::message_proto::NexusPortForwardContext,
) -> Option<NativeTunnelSessionCancellation> {
    // Keep the revoke check and insertion under the same lock order as
    // apply_desired_state_revocation, so a revoked grant cannot race back into
    // the active-session registry after its cancellation pass.
    let state = revocation_state().lock().ok()?;
    if state.grant_ids.contains(&context.grant_id)
        || state.session_ids.contains(&context.session_id)
    {
        return None;
    }
    let (cancel_tx, cancel) = oneshot::channel();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reporter = NativeSessionReporter::new(format_hex(&hbb_common::get_uuid()));
    reporter.report("open", context, &context.source_device_uid);
    reporter.report("active", context, &context.source_device_uid);
    let heartbeat_stop = Arc::clone(&stop);
    let heartbeat_context = context.clone();
    let heartbeat_reporter = Arc::clone(&reporter);
    thread::spawn(move || {
        while !heartbeat_stop.load(std::sync::atomic::Ordering::Acquire) {
            thread::sleep(std::time::Duration::from_secs(30));
            if heartbeat_stop.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            heartbeat_reporter.report(
                "heartbeat",
                &heartbeat_context,
                &heartbeat_context.source_device_uid,
            );
        }
    });
    let mut sessions = active_tunnel_sessions().lock().ok()?;
    sessions.next_id = sessions.next_id.wrapping_add(1);
    let id = sessions.next_id;
    sessions.entries.insert(
        id,
        ActiveTunnelSession {
            grant_id: context.grant_id.clone(),
            session_id: context.session_id.clone(),
            cancel: cancel_tx,
        },
    );
    Some(NativeTunnelSessionCancellation {
        id,
        cancel,
        stop,
        context: context.clone(),
        reporter,
    })
}

#[cfg(not(feature = "nexus-native-tunnel"))]
pub(crate) struct NativeTunnelSessionCancellation;

#[cfg(not(feature = "nexus-native-tunnel"))]
impl NativeTunnelSessionCancellation {
    pub(crate) async fn cancelled(&mut self) {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(feature = "nexus-native-tunnel"))]
pub(crate) fn register_native_tunnel_session(
    _target: &(String, i32),
) -> Option<NativeTunnelSessionCancellation> {
    None
}

#[cfg(not(feature = "nexus-native-tunnel"))]
pub(crate) fn register_admitted_nexus_tunnel_session(
    _context: &hbb_common::message_proto::NexusPortForwardContext,
) -> Option<NativeTunnelSessionCancellation> {
    None
}

/// Installs a Host-verified execution credential without changing process
/// environment. The native Client lookup remains keyed by its exact target.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn install_execution_port_forward_credential(path: &Path) -> Option<(String, i32)> {
    let target = native_port_forward_credential_target(path)?;
    let context = read_port_forward_credential(path, &target)?;
    execution_port_forward_contexts()
        .lock()
        .ok()?
        .insert(target.clone(), context);
    Some(target)
}

#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn remove_execution_port_forward_context(target: &(String, i32)) {
    if let Ok(mut contexts) = execution_port_forward_contexts().lock() {
        contexts.remove(target);
    }
}

#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn native_port_forward_credential_configured() -> bool {
    std::env::var_os("NEXUS_TUNNEL_CREDENTIAL_FILE").is_some()
}

/// Reads the Host-only target included in a verified credential. The same
/// digest check used for the native Login context prevents a credential file
/// from selecting a different private endpoint.
#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn native_port_forward_credential_target(path: &Path) -> Option<(String, i32)> {
    let credential: PortForwardCredential =
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    let target = (credential.target_host, credential.target_port);
    (target.1 > 0 && target.1 <= u16::MAX as i32)
        .then_some(())
        .and_then(|()| read_port_forward_credential(path, &target).map(|_| target))
}

pub(crate) fn native_port_forward_revoked(target: &(String, i32)) -> bool {
    #[cfg(feature = "nexus-native-tunnel")]
    {
        return (native_port_forward_credential_configured()
            || has_execution_port_forward_context(target))
            && native_port_forward_context(target).is_none();
    }
    #[cfg(not(feature = "nexus-native-tunnel"))]
    {
        let _ = target;
        false
    }
}

#[cfg(feature = "nexus-native-tunnel")]
pub(crate) fn native_port_forward_context_required(target: &(String, i32)) -> bool {
    native_port_forward_credential_configured() || has_execution_port_forward_context(target)
}

#[cfg(feature = "nexus-native-tunnel")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortForwardCredential {
    grant_id: String,
    session_id: String,
    admission_proof_hex: String,
    target_digest: String,
    expires_at: i64,
    nonce_hex: String,
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    source_device_uid: String,
    #[serde(default)]
    publishing_device_uid: String,
    #[serde(default)]
    tenant_ref: String,
    #[serde(default)]
    relay_pool_id: String,
    #[serde(default)]
    relay_node_id: String,
    #[serde(default)]
    publishing_rustdesk_id: String,
    #[serde(default)]
    target_host: String,
    #[serde(default)]
    target_port: i32,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    protocol_version: u32,
}

#[cfg(feature = "nexus-native-tunnel")]
fn read_port_forward_credential(
    path: &Path,
    target: &(String, i32),
) -> Option<hbb_common::message_proto::NexusPortForwardContext> {
    let credential: PortForwardCredential =
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    let now = hbb_common::get_time();
    let protocol_version = credential.protocol_version;
    let nonce = decode_hex(&credential.nonce_hex)?;
    let admission_proof = decode_hex(&credential.admission_proof_hex)?;
    let expected_digest = target_digest(target);
    if credential.revoked
        || credential.grant_id.trim().is_empty()
        || credential.session_id.trim().is_empty()
        || credential.key_id.trim().is_empty()
        || credential.source_device_uid.trim().is_empty()
        || credential.publishing_device_uid.trim().is_empty()
        || credential.tenant_ref.trim().is_empty()
        || credential.relay_pool_id.trim().is_empty()
        || credential.relay_node_id.trim().is_empty()
        || admission_proof.is_empty()
        || nonce.is_empty()
        || protocol_version != 2
        || credential.expires_at <= now
        || credential.target_digest != expected_digest
    {
        return None;
    }
    Some(hbb_common::message_proto::NexusPortForwardContext {
        grant_id: credential.grant_id,
        session_id: credential.session_id,
        admission_proof: admission_proof.into(),
        target_digest: credential.target_digest,
        protocol_version,
        expires_at: credential.expires_at,
        nonce: nonce.into(),
        key_id: credential.key_id,
        source_device_uid: credential.source_device_uid,
        publishing_device_uid: credential.publishing_device_uid,
        tenant_ref: credential.tenant_ref,
        relay_pool_id: credential.relay_pool_id,
        relay_node_id: credential.relay_node_id,
        ..Default::default()
    })
}

#[cfg(feature = "nexus-native-tunnel")]
fn target_digest(target: &(String, i32)) -> String {
    let addr = format!("{}:{}", target.0.trim(), target.1);
    format_hex(&hbb_common::sha2::Sha256::digest(
        format!("nexus-port-forward-target-v1\0{addr}").as_bytes(),
    ))
}

#[cfg(feature = "nexus-native-tunnel")]
fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                HEX[(byte >> 4) as usize] as char,
                HEX[(byte & 0xf) as usize] as char,
            ]
        })
        .collect()
}

#[cfg(feature = "nexus-native-tunnel")]
fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}

#[cfg(all(test, feature = "nexus-native-tunnel"))]
mod tests {
    use super::{
        active_tunnel_sessions, apply_desired_state_revocation, cancel_active_tunnel_sessions,
        decode_hex, execution_port_forward_contexts, install_execution_port_forward_credential,
        native_port_forward_context, native_registration_extension, read_port_forward_credential,
        register_admitted_nexus_tunnel_session, register_native_tunnel_session,
        remove_execution_port_forward_context, report_native_session_event, session_hmac,
        target_digest, NativeSessionReporter,
    };
    use hbb_common::{
        message_proto::NexusPortForwardContext,
        tokio::{runtime::Runtime, time::timeout},
    };
    use std::{
        collections::HashSet,
        fs,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn malformed_admission_proof_is_not_accepted() {
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex("00abff"), Some(vec![0, 0xab, 0xff]));
    }

    #[test]
    fn target_digest_is_deterministic_and_bound_to_port() {
        assert_eq!(
            target_digest(&("127.0.0.1".into(), 8080)),
            target_digest(&("127.0.0.1".into(), 8080))
        );
        assert_ne!(
            target_digest(&("127.0.0.1".into(), 8080)),
            target_digest(&("127.0.0.1".into(), 8081))
        );
    }

    #[test]
    fn credential_store_rejects_revoked_and_allows_reuse_before_authoritative_validation() {
        let target = ("127.0.0.1".to_owned(), 8082);
        let path = std::env::temp_dir().join(format!(
            "nexus-credential-{}.json",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let digest = target_digest(&target);
        let json = format!(
            r#"{{"grantId":"g","sessionId":"s","admissionProofHex":"01","targetDigest":"{digest}","expiresAt":{},"nonceHex":"a1b2","keyId":"key","sourceDeviceUid":"source","publishingDeviceUid":"publisher","tenantRef":"tenant","relayPoolId":"relay","relayNodeId":"relay","protocolVersion":2}}"#,
            hbb_common::get_time() + 600
        );
        fs::write(&path, json).unwrap();
        assert!(read_port_forward_credential(&path, &target).is_some());
        assert!(read_port_forward_credential(&path, &target).is_some());
        fs::write(&path, format!(r#"{{"grantId":"g","sessionId":"s","admissionProofHex":"01","targetDigest":"{digest}","expiresAt":{},"nonceHex":"c3d4","revoked":true}}"#, hbb_common::get_time() + 600)).unwrap();
        assert!(read_port_forward_credential(&path, &target).is_none());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn execution_credential_is_scoped_in_memory_without_environment_mutation() {
        let target = ("127.0.0.1".to_owned(), 8083);
        let path = std::env::temp_dir().join(format!(
            "nexus-execution-credential-{}.json",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let digest = target_digest(&target);
        fs::write(
            &path,
            format!(
                r#"{{"grantId":"g","sessionId":"s","admissionProofHex":"01","targetDigest":"{digest}","expiresAt":{},"nonceHex":"a1b2","keyId":"key","sourceDeviceUid":"source","publishingDeviceUid":"publisher","tenantRef":"tenant","relayPoolId":"relay","relayNodeId":"relay","protocolVersion":2,"targetHost":"127.0.0.1","targetPort":8083}}"#,
                hbb_common::get_time() + 600
            ),
        )
        .unwrap();
        assert_eq!(
            install_execution_port_forward_credential(&path),
            Some(target.clone())
        );
        assert_eq!(native_port_forward_context(&target).unwrap().grant_id, "g");
        remove_execution_port_forward_context(&target);
        assert!(native_port_forward_context(&target).is_none());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn signed_revocation_snapshot_disables_a_matching_execution_context() {
        let target = ("127.0.0.1".to_owned(), 8084);
        let path = std::env::temp_dir().join(format!(
            "nexus-revoked-execution-credential-{}.json",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let digest = target_digest(&target);
        fs::write(
            &path,
            format!(
                r#"{{"grantId":"grant-revoked","sessionId":"session-live","admissionProofHex":"01","targetDigest":"{digest}","expiresAt":{},"nonceHex":"a1b2","keyId":"key","sourceDeviceUid":"source","publishingDeviceUid":"publisher","tenantRef":"tenant","relayPoolId":"relay","relayNodeId":"relay","protocolVersion":2,"targetHost":"127.0.0.1","targetPort":8084}}"#,
                hbb_common::get_time() + 600
            ),
        )
        .unwrap();
        install_execution_port_forward_credential(&path).unwrap();
        assert!(native_port_forward_context(&target).is_some());
        apply_desired_state_revocation(&nexus_client::desired_state::DesiredStateRevocation {
            version: u64::MAX - 1,
            revoked_grant_ids: vec!["grant-revoked".into()],
            revoked_session_ids: Vec::new(),
        });
        assert!(native_port_forward_context(&target).is_none());

        // A newer but partial snapshot must not resurrect an older revoke.
        apply_desired_state_revocation(&nexus_client::desired_state::DesiredStateRevocation {
            version: u64::MAX,
            revoked_grant_ids: Vec::new(),
            revoked_session_ids: vec!["another-session".into()],
        });
        assert!(native_port_forward_context(&target).is_none());
        remove_execution_port_forward_context(&target);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn active_native_tunnel_sessions_close_only_for_matching_revocations() {
        let by_grant = ("127.0.0.1".to_owned(), 8085);
        let by_session = ("127.0.0.1".to_owned(), 8086);
        let unaffected = ("127.0.0.1".to_owned(), 8087);
        {
            let mut contexts = execution_port_forward_contexts().lock().unwrap();
            contexts.insert(
                by_grant.clone(),
                NexusPortForwardContext {
                    grant_id: "active-registry-grant".into(),
                    session_id: "active-registry-session-live".into(),
                    ..Default::default()
                },
            );
            contexts.insert(
                by_session.clone(),
                NexusPortForwardContext {
                    grant_id: "active-registry-grant-live".into(),
                    session_id: "active-registry-session".into(),
                    ..Default::default()
                },
            );
            contexts.insert(
                unaffected.clone(),
                NexusPortForwardContext {
                    grant_id: "active-registry-grant-live".into(),
                    session_id: "active-registry-session-live".into(),
                    ..Default::default()
                },
            );
        }
        let mut cancelled_by_grant = register_native_tunnel_session(&by_grant).unwrap();
        let mut cancelled_by_session = register_native_tunnel_session(&by_session).unwrap();
        let mut still_live = register_native_tunnel_session(&unaffected).unwrap();

        cancel_active_tunnel_sessions(
            &HashSet::from(["active-registry-grant".to_owned()]),
            &HashSet::from(["active-registry-session".to_owned()]),
        );

        Runtime::new().unwrap().block_on(async {
            assert!(
                timeout(Duration::from_millis(100), cancelled_by_grant.cancelled())
                    .await
                    .is_ok()
            );
            assert!(
                timeout(Duration::from_millis(100), cancelled_by_session.cancelled())
                    .await
                    .is_ok()
            );
            assert!(timeout(Duration::from_millis(10), still_live.cancelled())
                .await
                .is_err());
        });
        assert_eq!(active_tunnel_sessions().lock().unwrap().entries.len(), 1);
        drop(cancelled_by_grant);
        drop(cancelled_by_session);
        drop(still_live);
        assert!(active_tunnel_sessions().lock().unwrap().entries.is_empty());
        let mut contexts = execution_port_forward_contexts().lock().unwrap();
        contexts.remove(&by_grant);
        contexts.remove(&by_session);
        contexts.remove(&unaffected);
    }

    #[test]
    fn host_admitted_session_is_revoked_without_a_local_credential() {
        let context = NexusPortForwardContext {
            grant_id: "host-only-grant".into(),
            session_id: "host-only-session".into(),
            ..Default::default()
        };
        let unrelated = NexusPortForwardContext {
            grant_id: "legacy-port-forward-grant".into(),
            session_id: "remote-session".into(),
            ..Default::default()
        };
        let mut host_session = register_admitted_nexus_tunnel_session(&context).unwrap();
        let mut unaffected = register_admitted_nexus_tunnel_session(&unrelated).unwrap();

        cancel_active_tunnel_sessions(
            &HashSet::from(["host-only-grant".to_owned()]),
            &HashSet::new(),
        );

        Runtime::new().unwrap().block_on(async {
            assert!(
                timeout(Duration::from_millis(100), host_session.cancelled())
                    .await
                    .is_ok()
            );
            assert!(timeout(Duration::from_millis(10), unaffected.cancelled())
                .await
                .is_err());
        });
        drop(host_session);
        drop(unaffected);
    }

    #[test]
    fn native_session_reporter_uses_one_boot_and_monotonic_sequences() {
        let reporter = NativeSessionReporter::new("boot-fixed".into());
        let context = NexusPortForwardContext::default();
        assert_eq!(reporter.boot_id, "boot-fixed");
        assert_eq!(reporter.report("open", &context, "source"), 1);
        assert_eq!(reporter.report("active", &context, "source"), 2);
        assert_eq!(reporter.report("close", &context, "source"), 3);
    }

    #[test]
    fn native_session_reporter_preserves_events_when_sender_outpaces_network() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let reporter = NativeSessionReporter {
            sender,
            boot_id: "boot-fixed".into(),
            next_sequence: std::sync::atomic::AtomicU64::new(0),
        };
        let context = NexusPortForwardContext::default();
        for sequence in 1..=20 {
            assert_eq!(reporter.report("heartbeat", &context, "source"), sequence);
        }
        assert_eq!(receiver.try_iter().count(), 20);
    }

    #[test]
    fn native_session_reporting_retries_transient_failures_without_changing_identity() {
        for statuses in [
            vec![Some(503), Some(429), Some(204)],
            vec![None, Some(201)],
            vec![Some(400)],
            vec![Some(503), Some(503), Some(503)],
        ] {
            let requests = native_session_reporting_requests(&statuses);
            assert_eq!(requests.len(), statuses.len());
            let mut nonces = HashSet::new();
            for (headers, body) in &requests {
                assert_eq!(body, &requests[0].1);
                let timestamp = headers["x-nexus-registration-timestamp"].parse().unwrap();
                let nonce = &headers["x-nexus-registration-nonce"];
                assert!(nonces.insert(nonce));
                assert_eq!(
                    headers["x-nexus-registration-signature"],
                    session_hmac(b"test-key", timestamp, nonce, body)
                );
                let event: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert_eq!(event["sequence"], 7);
                assert_eq!(event["bootId"], "test-boot");
                assert_eq!(event["transport"], "unknown");
                assert!(event["eventId"]
                    .as_str()
                    .unwrap()
                    .starts_with("client-open-"));
            }
        }
    }

    fn native_session_reporting_requests(
        statuses: &[Option<u16>],
    ) -> Vec<(std::collections::HashMap<String, String>, Vec<u8>)> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let statuses = statuses.to_vec();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            for status in statuses {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return requests;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("loopback accept: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("POST /v1/internal/rustdesk/sessions/open "));
                let mut headers = std::collections::HashMap::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
                let mut body = vec![0; headers["content-length"].parse::<usize>().unwrap()];
                reader.read_exact(&mut body).unwrap();
                requests.push((headers, body));
                if let Some(status) = status {
                    write!(
                        stream,
                        "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                }
            }
            requests
        });
        let config = [
            ("NEXUS_CONTROL_PLANE_URL", endpoint.as_str()),
            ("NEXUS_RUSTDESK_REGISTRATION_TOKEN", "test-token"),
            ("NEXUS_RUSTDESK_REGISTRATION_SIGNING_KEY", "test-key"),
        ];
        let previous: Vec<_> = config
            .iter()
            .map(|(name, _)| std::env::var_os(name))
            .collect();
        for (name, value) in config {
            std::env::set_var(name, value);
        }
        report_native_session_event(
            "open",
            &NexusPortForwardContext::default(),
            "source",
            "test-boot",
            7,
        );
        for ((name, _), value) in config.into_iter().zip(previous) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        server.join().unwrap()
    }

    #[test]
    fn native_registration_extension_uses_the_existing_register_peer_metadata() {
        let previous_url = std::env::var_os("NEXUS_CONTROL_PLANE_URL");
        let previous_token = std::env::var_os("NEXUS_RUSTDESK_REGISTRATION_TOKEN");
        std::env::set_var("NEXUS_CONTROL_PLANE_URL", "https://control-plane.invalid");
        std::env::set_var("NEXUS_RUSTDESK_REGISTRATION_TOKEN", "test-token");
        let registration = native_registration_extension().expect("native extension");
        assert_eq!(registration.protocol_version, 1);
        assert_eq!(
            registration.capabilities,
            vec![
                "native-port-forward",
                "relay-admission-v2",
                "execution-grant-v1",
            ]
        );
        assert_eq!(registration.capability_digest.len(), 64);
        assert!(!registration.boot_id.is_empty());
        let next = native_registration_extension().expect("native extension");
        assert_eq!(next.boot_id, registration.boot_id);
        assert!(next.sequence > registration.sequence);
        match previous_url {
            Some(value) => std::env::set_var("NEXUS_CONTROL_PLANE_URL", value),
            None => std::env::remove_var("NEXUS_CONTROL_PLANE_URL"),
        }
        match previous_token {
            Some(value) => std::env::set_var("NEXUS_RUSTDESK_REGISTRATION_TOKEN", value),
            None => std::env::remove_var("NEXUS_RUSTDESK_REGISTRATION_TOKEN"),
        }
    }
}
