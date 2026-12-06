//! Shellumi Server v1 HTTP client implementation.

use crate::server::error::ServerError;
use crate::server::types::*;
use crate::sync::{HttpRequest, HttpTransport, SystemHttpTransport};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

/// Client for communicating with a remote Shellumi Server v1 instance.
#[derive(Clone, Debug)]
pub struct ShellumiServerClient<T: HttpTransport = SystemHttpTransport> {
    base_url: String,
    token: Option<String>,
    device_id: Option<Uuid>,
    transport: T,
}

impl ShellumiServerClient<SystemHttpTransport> {
    /// Creates a new client targeting the specified server base URL with the default system transport.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_transport(base_url, SystemHttpTransport::default())
    }
}

impl<T: HttpTransport> ShellumiServerClient<T> {
    /// Creates a new client targeting the specified base URL using a custom or mock `HttpTransport`.
    pub fn with_transport(base_url: impl Into<String>, transport: T) -> Self {
        let base = base_url.into().trim_end_matches('/').to_string();
        Self {
            base_url: base,
            token: None,
            device_id: None,
            transport,
        }
    }

    /// Sets the Bearer authentication token for subsequent requests.
    pub fn set_token(&mut self, token: impl Into<String>) {
        self.token = Some(token.into());
    }

    /// Shared-key operations require an HTTPS origin with no URI credentials or query.
    pub fn valid_shared_team_server_url(value: &str) -> bool {
        if !value.starts_with("https://")
            || value.trim() != value
            || value
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, 92 | b'{' | b'}'))
        {
            return false;
        }
        url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
    }

    /// Fetch the installation identity and require both guarded team-key and edit capabilities.
    pub fn require_shared_team_setup(&self) -> Result<CapabilitiesResponse, ServerError> {
        if !Self::valid_shared_team_server_url(&self.base_url) {
            return Err(Self::record_format_mismatch(
                "New shared vaults require a valid HTTPS server URL.",
            ));
        }
        let caps = self.capabilities()?;
        if caps.server_instance_id.is_nil()
            || caps.protocol_version < 1
            || caps.min_protocol_version > 1
            || [
                VAULT_RECORD_FORMAT_FENCE_CAPABILITY,
                VAULT_HEAD_CAS_CAPABILITY,
                STABLE_TEAM_KEY_BOOTSTRAP_CAPABILITY,
            ]
            .into_iter()
            .any(|needed| !caps.supported_features.iter().any(|name| name == needed))
        {
            return Err(Self::record_format_mismatch(
                "This Shellumi Server does not support safe shared team vault setup.",
            ));
        }
        Ok(caps)
    }

    /// Clears the authentication token.
    pub fn clear_token(&mut self) {
        self.token = None;
    }

    /// Returns the currently configured Bearer authentication token.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Sets the local device UUID used for device-authenticated operations.
    pub fn set_device_id(&mut self, device_id: Uuid) {
        self.device_id = Some(device_id);
    }

    /// Clears the local device identity without clearing the authenticated session.
    pub fn clear_device_id(&mut self) {
        self.device_id = None;
    }

    /// Returns the configured local device UUID.
    pub fn device_id(&self) -> Option<Uuid> {
        self.device_id
    }

    /// Returns the target server base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Formats a complete URL from a relative path.
    fn url(&self, path: &str) -> String {
        let path = path.trim_start_matches('/');
        format!("{}/{}", self.base_url, path)
    }

    /// Prepares and sends an HTTP request, attaching auth and device headers, and parsing JSON responses.
    fn send_request<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, ServerError> {
        self.send_request_with_record_format(method, path, body, VaultRecordFormat::LegacyV1)
    }

    fn send_request_with_record_format<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
        format: VaultRecordFormat,
    ) -> Result<R, ServerError> {
        if !format.is_legacy()
            && (self.token.as_deref().is_none_or(str::is_empty)
                || self.device_id.is_none_or(|device| device.is_nil()))
        {
            return Err(ServerError::Unauthorized);
        }
        let url = self.url(path);
        let body_bytes = match body {
            Some(b) => {
                serde_json::to_vec(b).map_err(|e| ServerError::Serialization(e.to_string()))?
            }
            None => Vec::new(),
        };

        let mut req = match method {
            "GET" => HttpRequest::get(url),
            "POST" => HttpRequest::post(url, body_bytes),
            "PATCH" => HttpRequest::patch(url, body_bytes),
            "DELETE" => HttpRequest::delete(url),
            m => {
                return Err(ServerError::Network(format!(
                    "unsupported HTTP method: {m}"
                )))
            }
        };

        req = req.with_header("Accept", "application/json");

        if body.is_some() {
            req = req.with_header("Content-Type", "application/json");
        }

        if let Some(token) = &self.token {
            req = req.with_header("Authorization", format!("Bearer {token}"));
        }

        if let Some(dev_id) = &self.device_id {
            req = req.with_header("X-Device-Id", dev_id.to_string());
        }

        if let Some(value) = format.header_value() {
            req = req.with_header("X-Shellumi-Record-Format", value);
        }

        let resp = self.transport.send(req)?;

        if resp.status_code >= 300 {
            return Err(ServerError::from_http_status_and_body(
                resp.status_code,
                &resp.body,
            ));
        }

        serde_json::from_slice::<R>(&resp.body)
            .map_err(|e| ServerError::Deserialization(e.to_string()))
    }

    /// Sends a request where no JSON body is expected in response (e.g. 200 OK or 204 No Content).
    fn send_empty_response<B: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<(), ServerError> {
        let url = self.url(path);
        let body_bytes = match body {
            Some(b) => {
                serde_json::to_vec(b).map_err(|e| ServerError::Serialization(e.to_string()))?
            }
            None => Vec::new(),
        };

        let mut req = match method {
            "GET" => HttpRequest::get(url),
            "POST" => HttpRequest::post(url, body_bytes),
            "PATCH" => HttpRequest::patch(url, body_bytes),
            "DELETE" => HttpRequest::delete(url),
            m => {
                return Err(ServerError::Network(format!(
                    "unsupported HTTP method: {m}"
                )))
            }
        };

        req = req.with_header("Accept", "application/json");

        if body.is_some() {
            req = req.with_header("Content-Type", "application/json");
        }

        if let Some(token) = &self.token {
            req = req.with_header("Authorization", format!("Bearer {token}"));
        }

        if let Some(dev_id) = &self.device_id {
            req = req.with_header("X-Device-Id", dev_id.to_string());
        }

        let resp = self.transport.send(req)?;

        if resp.status_code >= 300 {
            return Err(ServerError::from_http_status_and_body(
                resp.status_code,
                &resp.body,
            ));
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // System & Health Endpoints
    // -----------------------------------------------------------------------

    /// Checks the server liveness probe (`GET /health/live`).
    pub fn health_live(&self) -> Result<HealthResponse, ServerError> {
        self.send_request::<(), _>("GET", "health/live", None)
    }

    /// Checks the server readiness probe (`GET /health/ready`).
    pub fn health_ready(&self) -> Result<HealthResponse, ServerError> {
        self.send_request::<(), _>("GET", "health/ready", None)
    }

    /// Fetches server capabilities, wire protocol version, and limits (`GET /api/v1/capabilities`).
    pub fn capabilities(&self) -> Result<CapabilitiesResponse, ServerError> {
        self.send_request::<(), _>("GET", "api/v1/capabilities", None)
    }

    // -----------------------------------------------------------------------
    // Bootstrap & Authentication Endpoints
    // -----------------------------------------------------------------------

    /// Performs first-run initial admin bootstrap (`POST /api/v1/bootstrap`).
    pub fn bootstrap(&mut self, req: &BootstrapRequest) -> Result<BootstrapResponse, ServerError> {
        let resp: BootstrapResponse = self.send_request("POST", "api/v1/bootstrap", Some(req))?;
        self.set_token(resp.access_token.clone());
        Ok(resp)
    }

    /// Authenticates with username/email and password (`POST /api/v1/auth/login`).
    pub fn login(&mut self, req: &LoginRequest) -> Result<LoginResponse, ServerError> {
        let resp: LoginResponse = self.send_request("POST", "api/v1/auth/login", Some(req))?;
        self.set_token(resp.access_token.clone());
        Ok(resp)
    }

    /// Refreshes expired access tokens using a valid refresh token (`POST /api/v1/auth/refresh`).
    pub fn refresh_token(
        &mut self,
        req: &RefreshTokenRequest,
    ) -> Result<RefreshTokenResponse, ServerError> {
        let resp: RefreshTokenResponse =
            self.send_request("POST", "api/v1/auth/refresh", Some(req))?;
        self.set_token(resp.access_token.clone());
        Ok(resp)
    }

    /// Logs out and invalidates the session / refresh token (`POST /api/v1/auth/logout`).
    pub fn logout(&mut self, req: &LogoutRequest) -> Result<(), ServerError> {
        self.send_empty_response("POST", "api/v1/auth/logout", Some(req))?;
        self.clear_token();
        Ok(())
    }

    /// Retrieves current user profile and organization memberships (`GET /api/v1/me`).
    pub fn me(&self) -> Result<MeResponse, ServerError> {
        self.send_request::<(), _>("GET", "api/v1/me", None)
    }

    // -----------------------------------------------------------------------
    // Device Management Endpoints
    // -----------------------------------------------------------------------

    /// Requests a cryptographic enrollment challenge nonce (`POST /api/v1/devices/challenge`).
    pub fn device_challenge(
        &self,
        req: &DeviceChallengeRequest,
    ) -> Result<DeviceChallengeResponse, ServerError> {
        self.send_request("POST", "api/v1/devices/challenge", Some(req))
    }

    /// Lists all registered devices for the current user (`GET /api/v1/devices`).
    pub fn list_devices(&self) -> Result<Vec<DeviceResponse>, ServerError> {
        self.send_request::<(), _>("GET", "api/v1/devices", None)
    }

    /// Registers a new client device and its cryptographic public keys (`POST /api/v1/devices`).
    pub fn register_device(
        &mut self,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceResponse, ServerError> {
        let resp = self.submit_device_registration(req)?;
        self.set_device_id(resp.device_id);
        Ok(resp)
    }

    /// Submits registration without changing the active device identity.
    pub fn submit_device_registration(
        &self,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceResponse, ServerError> {
        self.send_request("POST", "api/v1/devices", Some(req))
    }

    /// Revokes a registered device (`DELETE /api/v1/devices/{device_id}`).
    pub fn revoke_device(&self, device_id: Uuid) -> Result<(), ServerError> {
        self.send_empty_response::<()>("DELETE", &format!("api/v1/devices/{device_id}"), None)
    }

    // -----------------------------------------------------------------------
    // Vault Management Endpoints
    // -----------------------------------------------------------------------

    /// Lists all vaults accessible to the authenticated user (`GET /api/v1/vaults`).
    pub fn list_vaults(&self) -> Result<VaultListResponse, ServerError> {
        self.send_request::<(), _>("GET", "api/v1/vaults", None)
    }

    /// Creates a new vault (`POST /api/v1/vaults`).
    pub fn create_vault(&self, req: &CreateVaultRequest) -> Result<VaultResponse, ServerError> {
        let response = self.send_request("POST", "api/v1/vaults", Some(req))?;
        Self::verify_created_vault_format(response, VaultRecordFormat::LegacyV1)
    }

    /// Explicitly create a new vault using a non-legacy record contract.
    /// Never retry by silently creating a legacy vault.
    pub fn create_vault_with_record_format(
        &self,
        request: &CreateVaultRequest,
        record_format: VaultRecordFormat,
    ) -> Result<VaultResponse, ServerError> {
        if record_format.is_legacy() {
            return self.create_vault(request);
        }
        let capabilities = self.capabilities()?;
        if capabilities.min_protocol_version > 1
            || capabilities.protocol_version < 1
            || !capabilities
                .supported_features
                .iter()
                .any(|feature| feature == VAULT_RECORD_FORMAT_FENCE_CAPABILITY)
        {
            return Err(Self::record_format_mismatch(
                "This Shellumi Server does not advertise support for the requested vault format.",
            ));
        }

        #[derive(Serialize)]
        struct CreateWithFormat<'a> {
            #[serde(flatten)]
            request: &'a CreateVaultRequest,
            record_format: VaultRecordFormat,
        }
        let response = self.send_request(
            "POST",
            "api/v1/vaults",
            Some(&CreateWithFormat {
                request,
                record_format,
            }),
        )?;
        Self::verify_created_vault_format(response, record_format)
    }

    fn verify_created_vault_format(
        response: VaultResponse,
        expected: VaultRecordFormat,
    ) -> Result<VaultResponse, ServerError> {
        if response.record_format != expected {
            return Err(Self::record_format_mismatch(
                "The server response did not confirm the selected record format. No records were sent.",
            ));
        }
        Ok(response)
    }

    fn record_format_mismatch(message: &str) -> ServerError {
        ServerError::Api(
            409,
            ErrorResponse {
                error_code: "VAULT_RECORD_FORMAT_MISMATCH".into(),
                message: message.into(),
                request_id: None,
            },
        )
    }

    /// Retrieves metadata and sync state for a vault (`GET /api/v1/vaults/{vault_id}`).
    pub fn get_vault(&self, vault_id: Uuid) -> Result<VaultResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/vaults/{vault_id}"), None)
    }

    /// Updates vault metadata (e.g. encrypted name) (`PATCH /api/v1/vaults/{vault_id}`).
    pub fn update_vault(
        &self,
        vault_id: Uuid,
        req: &UpdateVaultRequest,
    ) -> Result<VaultResponse, ServerError> {
        self.send_request("PATCH", &format!("api/v1/vaults/{vault_id}"), Some(req))
    }

    /// Deletes a vault permanently (`DELETE /api/v1/vaults/{vault_id}`).
    pub fn delete_vault(&self, vault_id: Uuid) -> Result<(), ServerError> {
        self.send_empty_response::<()>("DELETE", &format!("api/v1/vaults/{vault_id}"), None)
    }

    // -----------------------------------------------------------------------
    // Synchronization & Commits Endpoints
    // -----------------------------------------------------------------------

    /// Commits a batch of mutations to a vault (`POST /api/v1/vaults/{vault_id}/commits`).
    pub fn commit(
        &self,
        vault_id: Uuid,
        batch: &CommitBatchRequest,
    ) -> Result<CommitBatchResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/vaults/{vault_id}/commits"),
            Some(batch),
        )
    }

    /// Commit using the exact record contract reported for this vault.
    pub fn commit_for_vault(
        &self,
        vault: &VaultResponse,
        batch: &CommitBatchRequest,
    ) -> Result<CommitBatchResponse, ServerError> {
        if batch.vault_id != vault.vault_id {
            return Err(Self::record_format_mismatch(
                "The commit does not belong to the selected vault.",
            ));
        }
        self.send_request_with_record_format(
            "POST",
            &format!("api/v1/vaults/{}/commits", vault.vault_id),
            Some(batch),
            vault.record_format,
        )
    }

    /// Fetches delta changes since a sequence number or cursor (`GET /api/v1/vaults/{vault_id}/changes`).
    pub fn fetch_changes(
        &self,
        vault_id: Uuid,
        since: Option<u64>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<ChangeFeedResponse, ServerError> {
        self.fetch_changes_with_format(vault_id, since, cursor, limit, VaultRecordFormat::LegacyV1)
    }

    /// Read changes using the exact record contract reported for this vault.
    pub fn fetch_changes_for_vault(
        &self,
        vault: &VaultResponse,
        since: Option<u64>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<ChangeFeedResponse, ServerError> {
        self.fetch_changes_with_format(vault.vault_id, since, cursor, limit, vault.record_format)
    }

    fn fetch_changes_with_format(
        &self,
        vault_id: Uuid,
        since: Option<u64>,
        cursor: Option<&str>,
        limit: Option<usize>,
        format: VaultRecordFormat,
    ) -> Result<ChangeFeedResponse, ServerError> {
        let mut params = Vec::new();
        if let Some(s) = since {
            params.push(format!("since={s}"));
        }
        if let Some(c) = cursor {
            params.push(format!("cursor={c}"));
        }
        if let Some(l) = limit {
            params.push(format!("limit={l}"));
        }

        let query_string = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };

        let path = format!("api/v1/vaults/{vault_id}/changes{query_string}");
        self.send_request_with_record_format::<(), _>("GET", &path, None, format)
    }

    /// Fetches a full recovery snapshot for a vault revision (`GET /api/v1/vaults/{vault_id}/snapshots/{revision}`).
    pub fn fetch_snapshot(
        &self,
        vault_id: Uuid,
        revision: u64,
    ) -> Result<SnapshotResponse, ServerError> {
        self.send_request::<(), _>(
            "GET",
            &format!("api/v1/vaults/{vault_id}/snapshots/{revision}"),
            None,
        )
    }

    /// Fetches the latest full recovery snapshot for a vault (`GET /api/v1/vaults/{vault_id}/snapshots`).
    pub fn fetch_latest_snapshot(&self, vault_id: Uuid) -> Result<SnapshotResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/vaults/{vault_id}/snapshots"), None)
    }

    /// Read a recovery snapshot using the exact record contract reported
    /// for this vault. With no revision, fetch the current snapshot.
    pub fn fetch_snapshot_for_vault(
        &self,
        vault: &VaultResponse,
        revision: Option<u64>,
    ) -> Result<SnapshotResponse, ServerError> {
        let mut path = format!("api/v1/vaults/{}/snapshots", vault.vault_id);
        if let Some(revision) = revision {
            path.push('/');
            path.push_str(&revision.to_string());
        }
        self.send_request_with_record_format::<(), _>("GET", &path, None, vault.record_format)
    }

    // -----------------------------------------------------------------------
    // Team Vault Members & Invites Endpoints
    // -----------------------------------------------------------------------

    /// Lists all members and roles in a vault (`GET /api/v1/vaults/{vault_id}/members`).
    pub fn list_members(&self, vault_id: Uuid) -> Result<VaultMemberListResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/vaults/{vault_id}/members"), None)
    }

    /// Adds or updates a vault member's role (`POST /api/v1/vaults/{vault_id}/members`).
    pub fn add_member(
        &self,
        vault_id: Uuid,
        req: &AddVaultMemberRequest,
    ) -> Result<VaultMemberResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/vaults/{vault_id}/members"),
            Some(req),
        )
    }

    /// Removes a member from a vault (`DELETE /api/v1/vaults/{vault_id}/members/{user_id}`).
    pub fn remove_member(&self, vault_id: Uuid, user_id: Uuid) -> Result<(), ServerError> {
        self.send_empty_response::<()>(
            "DELETE",
            &format!("api/v1/vaults/{vault_id}/members/{user_id}"),
            None,
        )
    }

    /// Creates a one-time invitation to a vault (`POST /api/v1/vaults/{vault_id}/invites`).
    pub fn create_invite(
        &self,
        vault_id: Uuid,
        req: &CreateInviteRequest,
    ) -> Result<InviteResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/vaults/{vault_id}/invites"),
            Some(req),
        )
    }

    /// Lists active invitations for a vault (`GET /api/v1/vaults/{vault_id}/invites`).
    pub fn list_invites(&self, vault_id: Uuid) -> Result<InviteListResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/vaults/{vault_id}/invites"), None)
    }

    /// Accepts an invitation token to join a vault (`POST /api/v1/invites/accept`).
    pub fn accept_invite(
        &self,
        req: &AcceptInviteRequest,
    ) -> Result<AcceptInviteResponse, ServerError> {
        self.send_request("POST", "api/v1/invites/accept", Some(req))
    }

    // -----------------------------------------------------------------------
    // Key Envelopes Endpoints
    // -----------------------------------------------------------------------

    /// Lists authorized recipient member devices for a vault (`GET /api/v1/vaults/{vault_id}/recipient-devices`).
    pub fn list_recipient_devices(
        &self,
        vault_id: Uuid,
    ) -> Result<RecipientDevicesResponse, ServerError> {
        self.send_request::<(), _>(
            "GET",
            &format!("api/v1/vaults/{vault_id}/recipient-devices"),
            None,
        )
    }

    /// Publish a device-signed member envelope on the negotiated stable team route.
    pub fn publish_team_member_envelope(
        &self,
        vault: Uuid,
        request: &TeamMemberEnvelopeRequest,
    ) -> Result<(), ServerError> {
        if !Self::valid_shared_team_server_url(&self.base_url)
            || vault.is_nil()
            || request.recipient_device_id.is_nil()
            || request.epoch == 0
            || self.device_id() == Some(request.recipient_device_id)
        {
            return Err(Self::record_format_mismatch(
                "Invalid HTTPS member key delivery scope.",
            ));
        }
        let ack: TeamMemberEnvelopeResponse = self.send_request_with_record_format(
            "POST",
            &format!("api/v1/vaults/{vault}/keys/member-envelope"),
            Some(request),
            VaultRecordFormat::StableGroupGraphV1,
        )?;
        if ack.vault_id != vault
            || ack.epoch != request.epoch
            || ack.recipient_device_id != request.recipient_device_id
        {
            return Err(Self::record_format_mismatch(
                "Server acknowledgement did not match the authorized device and key epoch.",
            ));
        }
        Ok(())
    }

    /// Fetches wrapped key envelopes for the current device in a vault (`GET /api/v1/vaults/{vault_id}/keys/envelopes`).
    pub fn list_key_envelopes(
        &self,
        vault_id: Uuid,
    ) -> Result<KeyEnvelopeListResponse, ServerError> {
        self.send_request::<(), _>(
            "GET",
            &format!("api/v1/vaults/{vault_id}/keys/envelopes"),
            None,
        )
    }

    /// Initialize the first stable team vault key and check the exact acknowledgement.
    pub fn initialize_team_vault_key(
        &self,
        vault: Uuid,
        req: &InitializeTeamVaultKeyRequest,
    ) -> Result<(), ServerError> {
        if vault.is_nil() || !Self::valid_shared_team_server_url(&self.base_url) {
            return Err(Self::record_format_mismatch(
                "Invalid HTTPS shared vault setup scope.",
            ));
        }
        let remote: InitializeTeamVaultKeyResponse = self.send_request_with_record_format(
            "POST",
            &format!("api/v1/vaults/{vault}/keys/initialize"),
            Some(req),
            VaultRecordFormat::StableGroupGraphV1,
        )?;
        if remote.vault_id != vault || remote.epoch != 1 {
            return Err(Self::record_format_mismatch(
                "The server did not confirm the selected vault key epoch.",
            ));
        }
        Ok(())
    }

    /// Read the exact initial epoch from the authorized device-scoped endpoint.
    pub fn list_initial_team_key_envelopes(
        &self,
        vault: Uuid,
    ) -> Result<KeyEnvelopeListResponse, ServerError> {
        if vault.is_nil() || !Self::valid_shared_team_server_url(&self.base_url) {
            return Err(Self::record_format_mismatch(
                "Invalid HTTPS shared key readback scope.",
            ));
        }
        self.send_request_with_record_format::<(), _>(
            "GET",
            &format!("api/v1/vaults/{vault}/keys/envelopes?epoch=1"),
            None,
            VaultRecordFormat::StableGroupGraphV1,
        )
    }

    /// Publishes wrapped key envelopes for recipient devices (`POST /api/v1/vaults/{vault_id}/keys/envelopes`).
    pub fn publish_key_envelopes(
        &self,
        vault_id: Uuid,
        req: &PublishKeyEnvelopesRequest,
    ) -> Result<(), ServerError> {
        self.send_empty_response(
            "POST",
            &format!("api/v1/vaults/{vault_id}/keys/envelopes"),
            Some(req),
        )
    }

    /// Rotates the key epoch and publishes newly wrapped envelopes (`POST /api/v1/vaults/{vault_id}/keys/epochs`).
    pub fn rotate_key_epoch(
        &self,
        vault_id: Uuid,
        req: &RotateKeyEpochRequest,
    ) -> Result<RotateKeyEpochResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/vaults/{vault_id}/keys/epochs"),
            Some(req),
        )
    }

    // -----------------------------------------------------------------------
    // Live Terminal Collaboration Endpoints
    // -----------------------------------------------------------------------

    /// Creates a new collaboration session (`POST /api/v1/collab/sessions`).
    pub fn create_collab_session(
        &self,
        req: &CreateCollabSessionRequest,
    ) -> Result<CollabSessionResponse, ServerError> {
        self.send_request("POST", "api/v1/collab/sessions", Some(req))
    }

    /// Lists active collaboration sessions (`GET /api/v1/collab/sessions`).
    pub fn list_collab_sessions(&self) -> Result<CollabSessionListResponse, ServerError> {
        self.send_request::<(), _>("GET", "api/v1/collab/sessions", None)
    }

    /// Gets details of a collaboration session (`GET /api/v1/collab/sessions/{session_id}`).
    pub fn get_collab_session(
        &self,
        session_id: Uuid,
    ) -> Result<CollabSessionResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/collab/sessions/{session_id}"), None)
    }

    /// Enrolls or joins a participant in a collaboration session (`POST /api/v1/collab/sessions/{session_id}/participants`).
    pub fn enroll_collab_participant(
        &self,
        session_id: Uuid,
        req: &EnrollParticipantRequest,
    ) -> Result<CollabParticipantResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/collab/sessions/{session_id}/participants"),
            Some(req),
        )
    }

    /// Lists participants enrolled in a collaboration session (`GET /api/v1/collab/sessions/{session_id}/participants`).
    pub fn list_collab_participants(
        &self,
        session_id: Uuid,
    ) -> Result<CollabParticipantListResponse, ServerError> {
        self.send_request::<(), _>(
            "GET",
            &format!("api/v1/collab/sessions/{session_id}/participants"),
            None,
        )
    }

    /// Grants terminal write control to a participant (`POST /api/v1/collab/sessions/{session_id}/control/grant`).
    pub fn grant_collab_control(
        &self,
        session_id: Uuid,
        req: &GrantControlRequest,
    ) -> Result<CollabSessionResponse, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/collab/sessions/{session_id}/control/grant"),
            Some(req),
        )
    }

    /// Revokes terminal write control back to host (`POST /api/v1/collab/sessions/{session_id}/control/revoke`).
    pub fn revoke_collab_control(
        &self,
        session_id: Uuid,
    ) -> Result<CollabSessionResponse, ServerError> {
        self.send_request::<(), _>(
            "POST",
            &format!("api/v1/collab/sessions/{session_id}/control/revoke"),
            None,
        )
    }

    /// Emergency terminates the collaboration session (`POST /api/v1/collab/sessions/{session_id}/terminate`).
    pub fn terminate_collab_session(&self, session_id: Uuid) -> Result<(), ServerError> {
        self.send_empty_response::<()>(
            "POST",
            &format!("api/v1/collab/sessions/{session_id}/terminate"),
            None,
        )
    }

    /// Submits a collaboration frame to the relay (`POST /api/v1/collab/sessions/{session_id}/frames`).
    pub fn send_collab_frame(
        &self,
        session_id: Uuid,
        req: &SendCollabFrameRequest,
    ) -> Result<CollabFrame, ServerError> {
        self.send_request(
            "POST",
            &format!("api/v1/collab/sessions/{session_id}/frames"),
            Some(req),
        )
    }

    /// Polls collaboration frames since sequence (`GET /api/v1/collab/sessions/{session_id}/poll`).
    pub fn poll_collab_frames(
        &self,
        session_id: Uuid,
        query: &CollabPollQuery,
    ) -> Result<CollabPollResponse, ServerError> {
        let mut params = Vec::new();
        if let Some(s) = query.since_sequence {
            params.push(format!("since_sequence={s}"));
        }
        if let Some(l) = query.limit {
            params.push(format!("limit={l}"));
        }

        let query_string = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };

        let path = format!("api/v1/collab/sessions/{session_id}/poll{query_string}");
        self.send_request::<(), _>("GET", &path, None)
    }

    // -----------------------------------------------------------------------
    // Audit Log Endpoints
    // -----------------------------------------------------------------------

    /// Fetches the immutable hash-chained audit log for a vault (`GET /api/v1/vaults/{vault_id}/audit`).
    pub fn get_audit_log(&self, vault_id: Uuid) -> Result<AuditLogResponse, ServerError> {
        self.send_request::<(), _>("GET", &format!("api/v1/vaults/{vault_id}/audit"), None)
    }
}
