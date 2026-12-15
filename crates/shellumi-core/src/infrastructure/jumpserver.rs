//! JumpServer v3.10 LTS / v4.10 LTS / v5 discovery. List calls never request account secrets.
use crate::{ConnectionProtocol, SecretString, SshDestination};
use reqwest::{
    header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE},
    Client, StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

const PAGE: usize = 200;
const MAX_RECORDS: usize = 10_000;
const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    V3,
    V4,
    V5,
}

impl Release {
    pub const SUPPORTED: [Self; 3] = [Self::V3, Self::V4, Self::V5];

    pub fn label(self) -> &'static str {
        match self {
            Self::V3 => "3.10 LTS",
            Self::V4 => "4.10 LTS",
            Self::V5 => "5.x",
        }
    }
}

/// A same-origin password sign-in may require a second, user-entered factor.
pub enum SignIn {
    Authorized(Box<Source>),
    NeedOtp(Box<LoginChallenge>),
}

struct LoginEndpoint {
    origin: Url,
    org: Option<Uuid>,
    client: Client,
}

pub struct LoginChallenge {
    endpoint: LoginEndpoint,
    cookie: HeaderValue,
}

#[derive(Deserialize)]
struct LoginReply {
    #[serde(default, deserialize_with = "decode_token")]
    token: Option<Zeroizing<String>>,
    keyword: Option<String>,
    error: Option<String>,
    data: Option<LoginMethods>,
}

fn decode_token<'de, D: serde::Deserializer<'de>>(
    data: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(data).map(|value| value.map(Zeroizing::new))
}

#[derive(Deserialize)]
struct LoginMethods {
    choices: Vec<String>,
}

#[derive(Deserialize)]
struct VerifyReply {
    msg: Option<String>,
    error: Option<String>,
}

impl LoginEndpoint {
    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        payload: impl serde::Serialize,
        session: Option<&HeaderValue>,
    ) -> Result<(StatusCode, T, Option<HeaderValue>), String> {
        let target = self
            .origin
            .join(path)
            .map_err(|_| "Invalid JumpServer sign-in endpoint.")?;
        let payload =
            serde_json::to_vec(&payload).map_err(|_| "Could not prepare JumpServer sign-in.")?;
        let mut request = self
            .client
            .post(target)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .body(payload);
        if let Some(cookie) = session {
            request = request.header(COOKIE, cookie.clone());
        }
        let mut response = request.send().await.map_err(|_| {
            "Could not reach JumpServer over verified HTTPS. Check the address and its certificate."
        })?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err("JumpServer rate-limited sign-in. Wait before trying again.".into());
        }
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Err("This JumpServer does not expose the password sign-in API. Use a supported deployment or the API token option.".into());
        }
        if !status.is_success() {
            tracing::debug!(status = status.as_u16(), "JumpServer sign-in or OTP denied");
            return Err("JumpServer rejected sign-in or the authenticator code. Check your account and sign-in policy.".into());
        }
        let mut cookies = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(session_cookie);
        let cookie = cookies.next();
        if cookies.next().is_some() {
            return Err("JumpServer returned ambiguous sign-in session cookies.".into());
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "Could not read the JumpServer sign-in reply.")?
        {
            if body.len() + chunk.len() > 256 * 1024 {
                return Err("JumpServer sign-in reply was too large.".into());
            }
            body.extend_from_slice(&chunk);
        }
        let data = serde_json::from_slice(&body)
            .map_err(|_| "JumpServer returned an unexpected sign-in reply. Browser-only login is not supported here.")?;
        Ok((status, data, cookie))
    }

    async fn finish(
        self,
        payload: impl serde::Serialize,
        cookie: Option<&HeaderValue>,
    ) -> Result<SignIn, String> {
        let (status, response, returned_cookie) = self
            .post::<LoginReply>("api/v1/authentication/auth/", payload, cookie)
            .await?;
        if status == StatusCode::CREATED
            && response.error.is_none()
            && response.keyword.as_deref() == Some("Bearer")
        {
            let token = response
                .token
                .ok_or("JumpServer did not return a sign-in token.")?;
            let authority = bearer_header(&token, false)?;
            tracing::debug!("JumpServer password sign-in succeeded");
            // A sign-in session is not authorization to read stored account passwords.
            return Ok(SignIn::Authorized(Box::new(Source {
                origin: self.origin,
                org: self.org,
                client: self.client,
                authority,
                skip_tls: false,
                session: None,
            })));
        }
        if status == StatusCode::OK && response.error.as_deref() == Some("mfa_required") {
            if !response
                .data
                .is_some_and(|info| info.choices.iter().any(|method| method == "otp"))
            {
                return Err("This account requires a sign-in method other than an authenticator code. Use the API token option if your administrator permits it.".into());
            }
            let cookie =
                returned_cookie.ok_or("JumpServer did not return a usable sign-in session.")?;
            return Ok(SignIn::NeedOtp(Box::new(LoginChallenge {
                endpoint: self,
                cookie,
            })));
        }
        Err("JumpServer requires a login step Shellumi cannot perform, or denied API sign-in. Check the server’s sign-in policy.".into())
    }
}

impl LoginChallenge {
    pub async fn complete(self, otp: &SecretString) -> Result<Box<Source>, String> {
        let code = otp.expose_secret();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Enter a six-digit JumpServer authenticator code.".into());
        }
        let (_status, result, rotated) = self
            .endpoint
            .post::<VerifyReply>(
                "api/v1/authentication/mfa/verify/",
                serde_json::json!({"type": "otp", "code": code}),
                Some(&self.cookie),
            )
            .await?;
        if result.error.is_some() || result.msg.as_deref() != Some("ok") {
            return Err("JumpServer did not accept the sign-in code.".into());
        }
        let session = rotated.unwrap_or(self.cookie);
        // The supported release lines accept an empty auth request after MFA, using
        // the verified password identity in this same server-held session.
        match self
            .endpoint
            .finish(serde_json::json!({}), Some(&session))
            .await?
        {
            SignIn::Authorized(source) => Ok(source),
            SignIn::NeedOtp(_) => {
                Err("JumpServer requested sign-in verification again. Start a new sign-in.".into())
            }
        }
    }
}

fn origin_and_org(endpoint: &str, organization: &str) -> Result<(Url, Option<Uuid>), String> {
    let key = super::managed_discovery::https_origin_key(endpoint, 443)
        .ok_or("Enter a JumpServer HTTPS origin without a path or username.")?;
    let origin =
        Url::parse(&format!("https://{key}/")).map_err(|_| "Invalid JumpServer origin.")?;
    let org = if organization.trim().is_empty() {
        None
    } else {
        Some(
            Uuid::parse_str(organization.trim())
                .map_err(|_| "Enter a valid JumpServer organization UUID.")?,
        )
    };
    Ok((origin, org))
}

fn https_client(skip_tls: bool) -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .danger_accept_invalid_certs(skip_tls)
        .build()
        .map_err(|_| "Could not initialize the JumpServer HTTPS client.".into())
}

fn bearer_header(token: &str, private_token: bool) -> Result<HeaderValue, String> {
    if token.is_empty() || token.len() > 4096 || token.bytes().any(|ch| !ch.is_ascii_graphic()) {
        return Err("Enter a valid JumpServer REST API token.".into());
    }
    let prefix = if private_token { "Token" } else { "Bearer" };
    let value = Zeroizing::new(format!("{prefix} {token}"));
    let mut authority =
        HeaderValue::from_str(&value).map_err(|_| "Invalid JumpServer REST API token.")?;
    authority.set_sensitive(true);
    Ok(authority)
}

/// The public password route cannot be configured with unverified TLS.
pub async fn sign_in(
    endpoint: &str,
    organization: &str,
    username: &str,
    password: &SecretString,
) -> Result<SignIn, String> {
    let username = username.trim();
    let password = password.expose_secret();
    if username.is_empty()
        || username.len() > 320
        || username.chars().any(char::is_control)
        || password.is_empty()
        || password.len() > 4096
    {
        return Err("Enter a valid JumpServer username and password.".into());
    }
    let (origin, org) = origin_and_org(endpoint, organization)?;
    #[derive(serde::Serialize)]
    struct Credentials<'a> {
        username: &'a str,
        password: &'a str,
    }
    LoginEndpoint {
        origin,
        org,
        client: https_client(false)?,
    }
    .finish(Credentials { username, password }, None)
    .await
}

#[derive(Clone)]
pub struct Source {
    origin: Url,
    org: Option<Uuid>,
    client: Client,
    authority: HeaderValue,
    skip_tls: bool,
    session: Option<HeaderValue>,
}

impl Source {
    pub fn new(
        endpoint: &str,
        organization: &str,
        token: &SecretString,
        private_token: bool,
        skip_tls: bool,
    ) -> Result<Self, String> {
        let (origin, org) = origin_and_org(endpoint, organization)?;
        let authority = bearer_header(token.expose_secret(), private_token)?;
        let client = https_client(skip_tls)?;
        Ok(Self {
            origin,
            org,
            client,
            authority,
            skip_tls,
            session: None,
        })
    }

    pub fn key(&self) -> String {
        format!(
            "{}|{}",
            self.origin,
            self.org.map(|id| id.to_string()).unwrap_or_default()
        )
    }

    async fn read<T: DeserializeOwned>(
        &self,
        path: &str,
        offset: Option<usize>,
    ) -> Result<T, ReadError> {
        self.read_api(path, offset, true).await
    }

    async fn read_api<T: DeserializeOwned>(
        &self,
        path: &str,
        offset: Option<usize>,
        authenticated: bool,
    ) -> Result<T, ReadError> {
        let resource = match path {
            "api/health/" => "release health probe",
            "api/v1/settings/public/open/" => "open release settings",
            "api/v1/settings/public/" => "authenticated release settings",
            "api/v1/settings/client/compatibility/" => "release compatibility settings",
            "api/v1/assets/assets/" => "assets",
            "api/v1/accounts/accounts/" => "accounts",
            "api/v1/authentication/confirm/?confirm_type=mfa" => "account OTP options",
            _ => "selected account password",
        };
        let mut url = self.origin.join(path).map_err(|_| ReadError::Shape)?;
        if let Some(offset) = offset {
            url.query_pairs_mut()
                .append_pair("limit", &PAGE.to_string())
                .append_pair("offset", &offset.to_string())
                .append_pair("order", "id");
        }
        tracing::trace!(resource, offset, "Requesting JumpServer API data");
        let request = if authenticated {
            self.request(reqwest::Method::GET, url)
        } else {
            self.client.get(url).header(ACCEPT, "application/json")
        };
        let request = if path.starts_with("api/v1/settings/") || path == "api/health/" {
            request.timeout(Duration::from_secs(4))
        } else {
            request
        };
        let mut response = request
            .send()
            .await
            .map_err(|error| trace_read_transport(resource, offset, "request", &error))?;
        let status = response.status();
        let content_kind = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| {
                let mime = value.split(';').next().unwrap_or("").trim();
                if mime == "application/json" || mime.ends_with("+json") {
                    "json"
                } else if mime == "text/html" {
                    "html"
                } else {
                    "other"
                }
            });
        tracing::trace!(
            resource,
            offset,
            status = status.as_u16(),
            content_kind,
            "JumpServer API response received"
        );
        if !status.is_success() {
            tracing::debug!(
                resource,
                offset,
                status = status.as_u16(),
                "JumpServer rejected an API read"
            );
            return Err(ReadError::Http(status));
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| trace_read_transport(resource, offset, "response body", &error))?
        {
            if body.len() + chunk.len() > MAX_BODY {
                tracing::debug!(
                    resource,
                    offset,
                    limit_bytes = MAX_BODY,
                    "JumpServer API response exceeded the size limit"
                );
                return Err(ReadError::Limit);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|error| {
            // serde errors can include server-supplied values; log only structural metadata.
            tracing::debug!(resource, offset, category = ?error.classify(), line = error.line(), column = error.column(), "Could not decode JumpServer API response");
            ReadError::Shape
        })
    }

    fn request(&self, method: reqwest::Method, url: Url) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method, url)
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.authority.clone());
        if let Some(org) = self.org {
            request = request.header("X-JMS-ORG", org.to_string());
        }
        if let Some(cookie) = &self.session {
            request = request.header(COOKIE, cookie.clone());
        }
        request
    }

    pub fn can_request_passwords(&self) -> bool {
        !self.skip_tls
    }

    async fn offers_otp(&self) -> bool {
        if self.skip_tls {
            return false;
        }
        self.read::<ConfirmationOptions>("api/v1/authentication/confirm/?confirm_type=mfa", None)
            .await
            .is_ok_and(|value| {
                value.confirm_type == "mfa"
                    && value
                        .content
                        .iter()
                        .any(|method| method.name == "otp" && !method.disabled)
            })
    }

    /// Submit only the code the operator entered, using JumpServer's confirmation API.
    /// Keep only its same-origin session cookie for this import attempt.
    pub async fn confirm_otp(&mut self, otp: &SecretString) -> Result<(), CopyError> {
        let code = otp.expose_secret();
        if self.skip_tls || code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CopyError::OtpRejected(
                "Enter a six-digit JumpServer authenticator code over verified TLS.",
            ));
        }
        let target = self
            .origin
            .join("api/v1/authentication/confirm/")
            .map_err(|_| CopyError::OtpRejected("Invalid confirmation endpoint."))?;
        let request = serde_json::to_vec(&serde_json::json!({
            "confirm_type": "mfa", "mfa_type": "otp", "secret_key": code,
        }))
        .map_err(|_| CopyError::OtpRejected("Could not prepare OTP confirmation."))?;
        let response = self
            .request(reqwest::Method::POST, target)
            .header(CONTENT_TYPE, "application/json")
            .body(request)
            .send()
            .await
            .map_err(|_| {
                CopyError::OtpRejected("Could not reach JumpServer to verify the code.")
            })?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(CopyError::OtpRejected(
                "JumpServer rate-limited confirmation attempts. Wait before trying again.",
            ));
        }
        if status != StatusCode::OK {
            tracing::debug!(
                status = status.as_u16(),
                "JumpServer OTP confirmation not accepted"
            );
            return Err(CopyError::OtpRejected("JumpServer rejected the code or the token cannot confirm MFA. Try a fresh code or enter the credential manually."));
        }
        let mut cookies = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(session_cookie);
        let cookie =
            cookies
                .next()
                .filter(|_| cookies.next().is_none())
                .ok_or(CopyError::OtpRejected(
                    "JumpServer did not return a usable confirmation session.",
                ))?;
        self.session = Some(cookie);
        let check = self
            .read::<String>(
                "api/v1/authentication/confirm/check/?confirm_type=mfa",
                None,
            )
            .await;
        if !check.is_ok_and(|answer| answer == "ok") {
            self.session = None;
            return Err(CopyError::OtpRejected(
                "JumpServer did not verify the confirmation session.",
            ));
        }
        tracing::debug!("JumpServer OTP confirmation accepted");
        Ok(())
    }

    async fn paged<T: DeserializeOwned>(
        &self,
        resource: &'static str,
        path: &'static str,
    ) -> Result<Vec<T>, ReadError> {
        let mut all = Vec::new();
        loop {
            let offset = all.len();
            let page = self.read(path, Some(offset)).await?;
            let next_offset = checked_page_end(resource, offset, &page)?;
            let has_next = page.next.is_some();
            all.extend(page.results);
            tracing::trace!(
                resource,
                offset,
                received = next_offset - offset,
                total = page.count,
                has_next,
                "Read JumpServer inventory page"
            );
            // Never follow pagination URLs or forward a token off the configured origin.
            if !has_next {
                return Ok(all);
            }
        }
    }

    /// Called only after the discovery sign-in completes (including MFA).
    pub async fn release(&self) -> Result<Option<Release>, String> {
        // Settings expose product metadata, not the REST namespace. Public
        // probes send no bearer token, organization header or login cookie.
        let probes = [
            ("api/v1/settings/public/open/", false),
            ("api/v1/settings/client/compatibility/", false),
            ("api/v1/settings/public/", true),
            ("api/health/", false),
        ];
        for (path, authenticated) in probes {
            if authenticated && self.skip_tls {
                continue;
            }
            let started = std::time::Instant::now();
            let probe = self
                .read_api::<VersionProbe>(path, None, authenticated)
                .await;
            let elapsed_ms = started.elapsed().as_millis() as u64;
            match probe {
                Ok(metadata) => {
                    let version = if path == "api/v1/settings/client/compatibility/" {
                        metadata
                            .core_version
                            .as_deref()
                            .and_then(parse_product_version)
                    } else {
                        metadata.product_version()
                    };
                    let Some(version) = version else {
                        tracing::trace!(path, elapsed_ms, "JumpServer version metadata absent");
                        continue;
                    };
                    let release = release_from(&version);
                    tracing::debug!(
                        path,
                        elapsed_ms,
                        major = version.major,
                        minor = version.minor,
                        patch = version.patch,
                        supported = release.is_some(),
                        "Detected JumpServer product version"
                    );
                    return release.map(Some).ok_or_else(|| {
                        "This JumpServer release is unsupported. Use 3.10 LTS, 4.10 LTS or 5.x."
                            .into()
                    });
                }
                Err(ReadError::Http(StatusCode::TOO_MANY_REQUESTS)) => {
                    tracing::warn!(
                        path,
                        elapsed_ms,
                        "JumpServer rate-limited version detection"
                    );
                    return Err(
                        "JumpServer rate-limited version detection. Wait before trying again."
                            .into(),
                    );
                }
                Err(error) => {
                    tracing::debug!(path, elapsed_ms, reason = ?error, "JumpServer version probe did not identify this release");
                }
            }
        }
        tracing::debug!("JumpServer product version is unavailable; manual choice required");
        Ok(None)
    }

    pub async fn discover(&self, release: Release) -> Result<Inventory, String> {
        // All supported release lines publish these resources under /api/v1/.
        let mut phase = "assets";
        let result = tokio::time::timeout(Duration::from_secs(60), async {
            let assets = self
                .paged::<AssetWire>("assets", "api/v1/assets/assets/")
                .await?;
            phase = "accounts";
            let accounts = self
                .paged::<AccountWire>("accounts", "api/v1/accounts/accounts/")
                .await?;
            Ok::<_, ReadError>(build_inventory(assets, accounts))
        })
        .await;
        match result {
            Ok(Ok(inventory)) => {
                tracing::debug!(
                    release = release.label(),
                    assets = inventory.assets.len(),
                    credentials = inventory.credentials.len(),
                    "Completed JumpServer inventory read"
                );
                Ok(inventory)
            }
            Ok(Err(error)) => {
                tracing::warn!(release = release.label(), phase, reason = ?error, "JumpServer inventory failed");
                Err(format!("{phase}: {}", error.message()))
            }
            Err(_) => {
                tracing::warn!(
                    release = release.label(),
                    phase,
                    reason = "deadline",
                    "JumpServer inventory timed out"
                );
                Err(format!(
                    "JumpServer inventory timed out while reading {phase}."
                ))
            }
        }
    }

    /// Compare discovered password accounts after an explicit review action.
    /// No password is returned to the UI or stored. The same server-side
    /// authorization, response binding, and MFA rules apply as at import.
    pub async fn compare_discovered_passwords(
        &self,
        accounts: Vec<Account>,
    ) -> Result<PasswordComparison, CopyError> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        if self.skip_tls || accounts.len() > MAX_RECORDS {
            return Err(CopyError::Failed(
                "Password comparison requires verified TLS and an in-limit inventory.".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        let accounts = accounts
            .into_iter()
            .filter(|account| account.password && seen.insert(account.id))
            .collect::<Vec<_>>();
        let requested = accounts.len();
        let verified: Vec<Option<(Account, SecretString)>> = tokio::time::timeout(
            Duration::from_secs(120),
            stream::iter(accounts)
                .map(|account| async move {
                    match self.password(&account).await {
                        Ok(password) => Ok(Some((account, password))),
                        Err(CopyError::Failed(_)) => Ok(None),
                        Err(error) => Err(error),
                    }
                })
                .buffer_unordered(4)
                .try_collect(),
        ).await.map_err(|_| CopyError::Failed(
            "JumpServer password comparison timed out. Narrow the organization scope and try again.".into(),
        ))??;
        let groups = summarize_password_matches(verified.into_iter().flatten().collect());
        let compared = groups.iter().map(|group| group.account_count).sum();
        let unavailable = requested - compared;
        tracing::debug!(
            requested,
            compared,
            unavailable,
            groups = groups.len(),
            "Compared JumpServer passwords without retaining them"
        );
        Ok(PasswordComparison {
            groups,
            compared,
            unavailable,
        })
    }

    /// Resolve passwords only for explicitly selected, authorized credentials.
    pub async fn prepare_passwords(
        &self,
        rows: Vec<(ImportHost, Option<Account>)>,
    ) -> Result<Vec<ImportHost>, CopyError> {
        use futures_util::{stream, StreamExt, TryStreamExt};
        tokio::time::timeout(
            Duration::from_secs(120),
            stream::iter(rows)
                .map(|(mut row, account)| async move {
                    if let Some(account) = account {
                        row.password =
                            Some(self.password(&account).await.map_err(|error| match error {
                                CopyError::Failed(reason) => CopyError::Failed(format!(
                                    "{} · {}: {reason}",
                                    row.name, account.name
                                )),
                                other => other,
                            })?);
                    }
                    Ok::<_, CopyError>(row)
                })
                .buffered(4)
                .try_collect(),
        )
        .await
        .map_err(|_| {
            CopyError::Failed(
                "JumpServer password retrieval timed out. No hosts were saved.".into(),
            )
        })?
    }

    /// Called only for a selected account after the user explicitly requests a copy.
    /// The server still enforces its own secret-view permission and MFA.
    async fn password(&self, account: &Account) -> Result<SecretString, CopyError> {
        if !account.password || self.skip_tls {
            return Err(CopyError::Failed("Enter this credential yourself. Automatic password retrieval requires verified TLS and a password account.".into()));
        }
        let result = self
            .read::<PasswordWire>(
                &format!("api/v1/accounts/account-secrets/{}/", account.id),
                None,
            )
            .await;
        let reply = match result {
            Ok(reply) => reply,
            Err(ReadError::Http(StatusCode::PRECONDITION_FAILED)) if self.offers_otp().await => return Err(CopyError::OtpRequired),
            Err(ReadError::Http(StatusCode::UNAUTHORIZED)) => return Err(CopyError::Reauthenticate),
            Err(ReadError::Http(StatusCode::TOO_MANY_REQUESTS)) => return Err(CopyError::RateLimited),
            Err(ReadError::Transport) => return Err(CopyError::Unavailable),
            Err(ReadError::Http(status)) if status.is_server_error() => return Err(CopyError::Unavailable),
            Err(_) => return Err(CopyError::Failed("JumpServer did not release this password. Enter it yourself or import with Ask when connecting.".into())),
        };
        if reply.id != account.id
            || reply.asset.id() != account.asset
            || reply.username != account.username
            || reply.secret_type.value() != "password"
            || reply.secret.is_empty()
            || reply.secret.as_str() == "<REDACTED>"
            || reply.secret.len() > 4096
            || !crate::connection::is_askpass_secret_supported(&reply.secret)
        {
            return Err(CopyError::Failed("JumpServer returned no usable matching password. Enter it yourself or use Ask when connecting.".into()));
        }
        Ok(SecretString::new(reply.secret.to_string()))
    }
}

#[derive(Debug)]
pub enum CopyError {
    OtpRequired,
    OtpRejected(&'static str),
    Reauthenticate,
    RateLimited,
    Unavailable,
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct PasswordComparison {
    pub groups: Vec<VerifiedPasswordGroup>,
    pub compared: usize,
    pub unavailable: usize,
}

#[derive(Clone, Debug)]
pub struct VerifiedPasswordGroup {
    /// Public account references only; no password or password-derived digest.
    pub accounts: Vec<Uuid>,
    pub username: String,
    pub assets: Vec<Uuid>,
    pub account_count: usize,
}

fn summarize_password_matches(
    mut rows: Vec<(Account, SecretString)>,
) -> Vec<VerifiedPasswordGroup> {
    rows.sort_unstable_by(|(a, a_password), (b, b_password)| {
        a.username
            .cmp(&b.username)
            .then_with(|| a_password.expose_secret().cmp(b_password.expose_secret()))
            .then_with(|| a.asset.cmp(&b.asset))
    });
    let mut groups = rows
        .chunk_by(|(a, a_password), (b, b_password)| {
            a.username == b.username && a_password == b_password
        })
        .map(|group| {
            let mut assets = group
                .iter()
                .map(|(account, _)| account.asset)
                .collect::<Vec<_>>();
            assets.dedup();
            let mut accounts: Vec<_> = group.iter().map(|(account, _)| account.id).collect();
            accounts.sort_unstable();
            VerifiedPasswordGroup {
                accounts,
                username: group[0].0.username.clone(),
                assets,
                account_count: group.len(),
            }
        })
        .collect::<Vec<_>>();
    // Compare using public fields after classification; no password-dependent
    // order is exposed when collections happen to contain the same username.
    groups.sort_by(|a, b| {
        b.assets
            .len()
            .cmp(&a.assets.len())
            .then_with(|| a.username.cmp(&b.username))
            .then_with(|| a.assets.cmp(&b.assets))
            .then_with(|| a.account_count.cmp(&b.account_count))
            .then_with(|| a.accounts.cmp(&b.accounts))
    });
    groups
}

#[derive(Deserialize)]
struct ConfirmationOptions {
    confirm_type: String,
    content: Vec<ConfirmationMethod>,
}

#[derive(Deserialize)]
struct ConfirmationMethod {
    name: String,
    disabled: bool,
}

fn session_cookie(header: &HeaderValue) -> Option<HeaderValue> {
    let pair = header.to_str().ok()?.split(';').next()?.trim();
    let (name, value) = pair.split_once('=')?;
    if !name.ends_with("sessionid")
        || name.len() > 128
        || value.is_empty()
        || value.len() > 256
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    let mut cookie = HeaderValue::from_str(pair).ok()?;
    cookie.set_sensitive(true);
    Some(cookie)
}

fn trace_read_transport(
    resource: &'static str,
    offset: Option<usize>,
    stage: &'static str,
    error: &reqwest::Error,
) -> ReadError {
    // The error itself can contain a URL; never format it or its source chain.
    let reason = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection or TLS"
    } else if error.is_body() {
        "body read"
    } else {
        "transport"
    };
    tracing::debug!(
        resource,
        offset,
        stage,
        reason,
        "JumpServer API transport failed"
    );
    ReadError::Transport
}

#[derive(Debug)]
enum ReadError {
    Transport,
    Http(StatusCode),
    Limit,
    Shape,
}
impl ReadError {
    fn message(self) -> String {
        match self {
            Self::Transport => "Could not reach the JumpServer HTTPS API. Check the address and certificate trust.".into(),
            Self::Http(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => "JumpServer denied inventory access. Check the token, organization, and asset/account read permissions.".into(),
            Self::Http(_) => "JumpServer did not accept the inventory request. Check the API availability and release.".into(),
            Self::Limit => "JumpServer inventory exceeds the import limit. Use a more narrowly scoped account or organization.".into(),
            Self::Shape => "JumpServer returned an unexpected or incomplete inventory response.".into(),
        }
    }
}
#[derive(Deserialize)]
struct VersionProbe {
    #[serde(rename = "INTERFACE")]
    interface: Option<InterfaceVersion>,
    jumpserver_version: Option<String>,
    core_version: Option<String>,
}

#[derive(Deserialize)]
struct InterfaceVersion {
    version: Option<String>,
}

impl VersionProbe {
    fn product_version(&self) -> Option<semver::Version> {
        self.interface
            .as_ref()
            .and_then(|interface| interface.version.as_deref())
            .and_then(parse_product_version)
            .or_else(|| {
                self.jumpserver_version
                    .as_deref()
                    .and_then(parse_product_version)
            })
    }
}

fn parse_product_version(raw: &str) -> Option<semver::Version> {
    let raw = raw.trim();
    if raw.len() > 80 {
        return None;
    }
    semver::Version::parse(raw.trim_start_matches(['v', 'V'])).ok()
}

fn release_from(version: &semver::Version) -> Option<Release> {
    match (version.major, version.minor) {
        (3, 10) => Some(Release::V3),
        (4, 10) => Some(Release::V4),
        (5, _) => Some(Release::V5),
        _ => None,
    }
}
#[derive(Deserialize)]
struct Page<T> {
    count: usize,
    next: Option<String>,
    results: Vec<T>,
}

fn checked_page_end<T>(
    resource: &'static str,
    offset: usize,
    page: &Page<T>,
) -> Result<usize, ReadError> {
    let end = offset.saturating_add(page.results.len());
    let has_next = page.next.is_some();
    let reason = if page.count > MAX_RECORDS || end > MAX_RECORDS {
        "record limit"
    } else if has_next && page.results.is_empty() {
        "empty page with continuation"
    } else if has_next && end >= page.count {
        "unexpected continuation"
    } else if !has_next && end != page.count {
        "final count mismatch"
    } else {
        return Ok(end);
    };
    tracing::debug!(
        resource,
        offset,
        total = page.count,
        received = page.results.len(),
        has_next,
        reason,
        "JumpServer inventory pagination rejected"
    );
    Err(if reason == "record limit" {
        ReadError::Limit
    } else {
        ReadError::Shape
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Value {
    Text(String),
    Labeled { value: String },
}
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        self.value() == other.value()
    }
}
impl Value {
    fn value(&self) -> &str {
        match self {
            Self::Text(value) | Self::Labeled { value } => value,
        }
    }
}
#[derive(Deserialize)]
#[serde(untagged)]
enum AssetRef {
    Id(Uuid),
    Object { id: Uuid },
}
impl PartialEq for AssetRef {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}
impl AssetRef {
    fn id(&self) -> Uuid {
        match self {
            Self::Id(id) | Self::Object { id } => *id,
        }
    }
}

#[derive(Deserialize)]
struct PasswordWire {
    id: Uuid,
    asset: AssetRef,
    username: String,
    secret_type: Value,
    #[serde(deserialize_with = "zeroizing_string")]
    secret: Zeroizing<String>,
}

fn zeroizing_string<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(value).map(Zeroizing::new)
}

#[derive(Deserialize, PartialEq)]
struct ProtocolWire {
    name: Value,
    port: u16,
}
#[derive(Deserialize, PartialEq)]
struct AssetWire {
    id: Uuid,
    name: String,
    address: String,
    #[serde(default)]
    protocols: Vec<ProtocolWire>,
    #[serde(default = "yes")]
    is_active: bool,
    #[serde(rename = "type")]
    kind: Option<Value>,
}
fn yes() -> bool {
    true
}
#[derive(Deserialize, PartialEq)]
struct AccountWire {
    id: Uuid,
    asset: AssetRef,
    name: String,
    username: String,
    secret_type: Value,
    source: Option<Value>,
    source_id: Option<String>,
    #[serde(default = "yes")]
    is_active: bool,
}

#[derive(Clone, Debug)]
pub struct Account {
    pub id: Uuid,
    pub asset: Uuid,
    pub name: String,
    pub username: String,
    pub password: bool,
    pub credential_key: String,
}

#[derive(Clone, Debug)]
pub struct Asset {
    pub id: Uuid,
    pub name: String,
    pub address: String,
    pub profiles: Vec<(ConnectionProtocol, u16)>,
    pub accounts: Vec<Account>,
    pub icon: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Credential {
    pub key: String,
    pub label: String,
    pub username: String,
    pub password: bool,
    pub usage: usize,
}

#[derive(Clone, Debug)]
pub struct Inventory {
    pub assets: Vec<Asset>,
    pub credentials: Vec<Credential>,
    pub asset_repeats: RepeatedRows,
    pub account_repeats: RepeatedRows,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepeatedRows {
    /// Identical extra rows coalesced without increasing usage.
    pub identical: usize,
    /// Distinct IDs with conflicting data; every version of the row was withheld.
    pub conflicting: usize,
}

impl RepeatedRows {
    pub fn were_found(self) -> bool {
        self.identical != 0 || self.conflicting != 0
    }
}

fn safe_label(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= 255
        && !value.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub fn usable_address(address: &str) -> bool {
    use std::net::IpAddr;
    if let Ok(ip) = address.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        return !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && match ip {
                IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
                IpAddr::V6(ip) => ip.segments()[0] & 0xffc0 != 0xfe80,
            };
    }
    matches!(url::Host::parse(address), Ok(url::Host::Domain(_)))
        && !address.eq_ignore_ascii_case("localhost.localdomain")
        && !address.eq_ignore_ascii_case("localhost")
        && !address
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .ends_with(".localhost")
        && !address.eq_ignore_ascii_case("localhost.")
        && (1..=253).contains(&address.len())
        && address.trim_end_matches('.').split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !address.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn unique_rows<T: PartialEq>(
    rows: Vec<T>,
    id: impl Fn(&T) -> Uuid,
) -> (impl Iterator<Item = T>, RepeatedRows) {
    use std::collections::btree_map::Entry;
    let mut by_id = BTreeMap::<Uuid, Option<T>>::new();
    let mut repeats = RepeatedRows::default();
    for row in rows {
        match by_id.entry(id(&row)) {
            Entry::Vacant(slot) => {
                slot.insert(Some(row));
            }
            Entry::Occupied(mut slot) => match slot.get() {
                Some(first) if first == &row => repeats.identical += 1,
                Some(_) => {
                    // A later matching copy does not make an ambiguous ID trustworthy.
                    slot.insert(None);
                    repeats.conflicting += 1;
                }
                None => {}
            },
        }
    }
    (by_id.into_values().flatten(), repeats)
}

fn build_inventory(assets: Vec<AssetWire>, accounts: Vec<AccountWire>) -> Inventory {
    let (assets, asset_repeats) = unique_rows(assets, |row| row.id);
    let (accounts, account_repeats) = unique_rows(accounts, |row| row.id);
    if asset_repeats.were_found() || account_repeats.were_found() {
        tracing::warn!(
            repeated_assets = asset_repeats.identical,
            conflicting_asset_ids = asset_repeats.conflicting,
            repeated_accounts = account_repeats.identical,
            conflicting_account_ids = account_repeats.conflicting,
            "JumpServer inventory contained repeated IDs; conflicting records were excluded"
        );
    }
    let mut by_asset = BTreeMap::new();
    for row in assets {
        if !row.is_active || !safe_label(&row.name) || !usable_address(&row.address) {
            continue;
        }
        let mut profiles = Vec::new();
        for protocol in row.protocols {
            let kind = match protocol.name.value() {
                "ssh" => ConnectionProtocol::Ssh,
                "rdp" => ConnectionProtocol::Rdp,
                _ => continue,
            };
            if protocol.port != 0 && !profiles.contains(&(kind, protocol.port)) {
                profiles.push((kind, protocol.port));
            }
        }
        if profiles.is_empty() {
            continue;
        }
        let icon = row
            .kind
            .as_ref()
            .and_then(|v| super::managed_discovery::provider_os_icon(v.value()))
            .map(str::to_owned);
        by_asset.insert(
            row.id,
            Asset {
                id: row.id,
                name: row.name,
                address: row.address,
                profiles,
                accounts: Vec::new(),
                icon,
            },
        );
    }
    let mut credentials = BTreeMap::<String, (Credential, BTreeSet<Uuid>)>::new();
    for row in accounts {
        let Some(asset) = by_asset.get_mut(&row.asset.id()) else {
            continue;
        };
        if !row.is_active
            || !safe_label(&row.name)
            || !safe_label(&row.username)
            || SshDestination::new(&asset.address, &row.username, 22).is_err()
            || row.username.trim() != row.username
            || row.username.starts_with('-')
        {
            continue;
        }
        let password = row.secret_type.value() == "password";
        let template = row
            .source
            .filter(|v| v.value() == "template")
            .and(row.source_id)
            .and_then(|value| Uuid::parse_str(&value).ok());
        // Accounts tied to one template form a review bucket, not proof that passwords match.
        let key = template.map_or_else(
            || row.id.to_string(),
            |template| format!("{template}:{}:{}", row.username, row.secret_type.value()),
        );
        let (credential, usage) = credentials.entry(key.clone()).or_insert_with(|| {
            (
                Credential {
                    key: key.clone(),
                    label: row.name.clone(),
                    username: row.username.clone(),
                    password,
                    usage: 0,
                },
                BTreeSet::new(),
            )
        });
        usage.insert(asset.id);
        credential.usage = usage.len();
        asset.accounts.push(Account {
            id: row.id,
            asset: asset.id,
            name: row.name,
            username: row.username,
            password,
            credential_key: key,
        });
    }
    let mut assets = by_asset.into_values().collect::<Vec<_>>();
    assets.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    let mut credentials = credentials
        .into_values()
        .map(|(credential, _)| credential)
        .collect::<Vec<_>>();
    credentials.sort_by(|a, b| {
        b.usage
            .cmp(&a.usage)
            .then(a.label.cmp(&b.label))
            .then(a.key.cmp(&b.key))
    });
    Inventory {
        assets,
        credentials,
        asset_repeats,
        account_repeats,
    }
}

/// Immutable reviewed host row plus any password provided or explicitly retrieved for it.
pub struct ImportHost {
    pub asset: Uuid,
    pub name: String,
    pub address: String,
    pub protocol: ConnectionProtocol,
    pub port: u16,
    pub icon: Option<String>,
    pub username: String,
    pub password: Option<SecretString>,
    /// The reviewed reusable identity bucket; validated against actual password equality.
    pub shared_credential: Option<String>,
}

/// Group only authorized passwords already present in the selected import.
/// Never derive persisted group identifiers from a password.
pub fn group_matching_passwords(rows: &mut [ImportHost]) -> usize {
    let mut order: Vec<_> = (0..rows.len())
        .filter(|&i| rows[i].password.is_some())
        .collect();
    order.sort_unstable_by(|&a, &b| {
        let a = &rows[a];
        let b = &rows[b];
        a.protocol
            .as_str()
            .cmp(b.protocol.as_str())
            .then_with(|| a.username.cmp(&b.username))
            .then_with(|| {
                a.password
                    .as_ref()
                    .map(SecretString::expose_secret)
                    .cmp(&b.password.as_ref().map(SecretString::expose_secret))
            })
            .then_with(|| a.asset.cmp(&b.asset))
            .then_with(|| a.port.cmp(&b.port))
    });
    for row in rows.iter_mut() {
        row.shared_credential = None;
    }
    let mut count = 0;
    let mut remaining = order.as_slice();
    while let Some((&anchor, rest)) = remaining.split_first() {
        let first = &rows[anchor];
        let len = 1 + rest
            .iter()
            .take_while(|&&i| {
                let other = &rows[i];
                first.protocol == other.protocol
                    && first.username == other.username
                    && first.password == other.password
            })
            .count();
        let (run, next) = remaining.split_at(len);
        remaining = next;
        if rows[run[len - 1]].asset == first.asset {
            continue;
        }
        let bucket = format!("matching-password-v1:{}:{}", first.asset, first.port);
        for &index in run {
            rows[index].shared_credential = Some(bucket.clone());
        }
        count += 1;
    }
    tracing::debug!(
        matching_groups = count,
        "Grouped matching JumpServer import credentials"
    );
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_pagination_rejects_missing_rows_and_nonadvancing_pages() {
        let mut page = Page {
            count: 2,
            next: Some("never followed".into()),
            results: vec![()],
        };
        assert_eq!(checked_page_end("assets", 0, &page).unwrap(), 1);
        assert!(matches!(
            checked_page_end("assets", 1, &page),
            Err(ReadError::Shape)
        ));
        page.next = None;
        assert!(matches!(
            checked_page_end("assets", 0, &page),
            Err(ReadError::Shape)
        ));
        assert_eq!(checked_page_end("assets", 1, &page).unwrap(), 2);
        page.count = MAX_RECORDS + 1;
        assert!(matches!(
            checked_page_end("assets", 0, &page),
            Err(ReadError::Limit)
        ));
        page.count = 2;
        page.next = Some("never followed".into());
        page.results.clear();
        assert!(matches!(
            checked_page_end("assets", 0, &page),
            Err(ReadError::Shape)
        ));
    }

    #[tokio::test]
    async fn login_otp_exchanges_session_without_resending_password_or_using_session_for_secrets() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = LoginEndpoint {
            origin: Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap(),
            org: None,
            client: https_client(false).unwrap(),
        };
        let fake = std::thread::spawn(move || {
            for step in 0..8 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    let (key, value) = line.split_once(':').unwrap();
                    headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
                }
                let mut body = vec![
                    0;
                    headers
                        .get("content-length")
                        .map_or(0, |length| length.parse().unwrap())
                ];
                reader.read_exact(&mut body).unwrap();
                let body = if body.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_slice(&body).unwrap()
                };
                let cookie = headers.get("cookie").map(String::as_str);
                let authorization = headers.get("authorization").map(String::as_str);
                if step <= 4 {
                    assert_eq!(authorization, None);
                } else {
                    assert_eq!(authorization, Some("Bearer issued-token"));
                }
                if step >= 3 {
                    assert_eq!(cookie, None);
                    assert!(body.is_null());
                }
                let (status, cookie_header, response) = match step {
                    0 => {
                        assert!(first.starts_with("POST /api/v1/authentication/auth/ "));
                        assert_eq!(cookie, None);
                        assert_eq!(
                            body,
                            serde_json::json!({"username":"operator","password":"disposable"})
                        );
                        (
                            "200 OK",
                            "Set-Cookie: jms_sessionid=login-start; Secure; HttpOnly; Path=/\r\n",
                            r#"{"error":"mfa_required","data":{"choices":["otp"],"url":"https://other.example/"}}"#,
                        )
                    }
                    1 => {
                        assert!(first.starts_with("POST /api/v1/authentication/mfa/verify/ "));
                        assert_eq!(cookie, Some("jms_sessionid=login-start"));
                        assert_eq!(body, serde_json::json!({"type":"otp","code":"123456"}));
                        (
                            "200 OK",
                            "Set-Cookie: jms_sessionid=login-rotated; Secure; HttpOnly; Path=/\r\n",
                            r#"{"msg":"ok"}"#,
                        )
                    }
                    2 => {
                        assert!(first.starts_with("POST /api/v1/authentication/auth/ "));
                        assert_eq!(cookie, Some("jms_sessionid=login-rotated"));
                        assert_eq!(body, serde_json::json!({}));
                        (
                            "201 Created",
                            "",
                            r#"{"token":"issued-token","keyword":"Bearer"}"#,
                        )
                    }
                    3 => {
                        assert!(first.starts_with("GET /api/v1/settings/public/open/ "));
                        (
                            "200 OK",
                            "",
                            r#"{"INTERFACE":{"login_title":"test"},"version":"1.0.0"}"#,
                        )
                    }
                    4 => {
                        assert!(first.starts_with("GET /api/v1/settings/client/compatibility/ "));
                        ("404 Not Found", "", "{}")
                    }
                    5 => {
                        assert!(first.starts_with("GET /api/v1/settings/public/ "));
                        ("200 OK", "", r#"{"INTERFACE":{"version":"v3.10.24-lts"}}"#)
                    }
                    6 => {
                        assert!(first.starts_with("GET /api/v1/assets/assets/?limit="));
                        (
                            "200 OK",
                            "",
                            r#"{"count":1,"next":null,"results":[{"id":"00000000-0000-0000-0000-000000000011","name":"Lab","address":"lab.example","protocols":[{"name":"ssh","port":2222}]}]}"#,
                        )
                    }
                    _ => {
                        assert!(first.starts_with("GET /api/v1/accounts/accounts/?limit="));
                        (
                            "200 OK",
                            "",
                            r#"{"count":1,"next":null,"results":[{"id":"00000000-0000-0000-0000-000000000021","asset":{"id":"00000000-0000-0000-0000-000000000011","name":"Lab","address":"lab.example"},"name":"operator","username":"operator","secret_type":{"value":"password","label":"Password"}}]}"#,
                        )
                    }
                };
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cookie_header}Content-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            }
        });
        let SignIn::NeedOtp(challenge) = endpoint
            .finish(
                serde_json::json!({"username":"operator","password":"disposable"}),
                None,
            )
            .await
            .unwrap()
        else {
            panic!("fixture must require a second sign-in factor")
        };
        let source = challenge
            .complete(&SecretString::new("123456".into()))
            .await
            .unwrap();
        assert_eq!(source.authority, "Bearer issued-token");
        assert!(source.authority.is_sensitive());
        assert!(source.session.is_none());
        assert!(source.can_request_passwords());
        let release = source
            .release()
            .await
            .unwrap()
            .expect("authenticated settings identify the v3 server");
        assert_eq!(release, Release::V3);
        let inventory = source.discover(release).await.unwrap();
        assert_eq!(inventory.assets.len(), 1);
        assert_eq!(
            inventory.assets[0].profiles,
            [(ConnectionProtocol::Ssh, 2222)]
        );
        assert_eq!(inventory.assets[0].accounts.len(), 1);
        assert_eq!(inventory.credentials.len(), 1);
        fake.join().unwrap();
    }

    #[tokio::test]
    async fn version_detection_uses_public_settings_or_leaves_version_unknown() {
        use std::io::{BufRead, BufReader, Write};
        type ProbeStep = (&'static str, &'static str, &'static str, &'static str);
        let cases: [(&'static [ProbeStep], Option<Release>); 3] = [
            (
                &[(
                    "/api/v1/settings/public/open/",
                    "200 OK",
                    "application/json",
                    r#"{"INTERFACE":{"version":"v4.10.22-ce"}}"#,
                )],
                Some(Release::V4),
            ),
            (
                &[
                    (
                        "/api/v1/settings/public/open/",
                        "200 OK",
                        "application/json",
                        "{}",
                    ),
                    (
                        "/api/v1/settings/client/compatibility/",
                        "200 OK",
                        "application/json",
                        r#"{"schema_version":1,"core_version":"v5.2.1","min_client_version":"v4.0.0"}"#,
                    ),
                ],
                Some(Release::V5),
            ),
            (
                &[
                    (
                        "/api/v1/settings/public/open/",
                        "200 OK",
                        "text/html",
                        "<html>Sign in</html>",
                    ),
                    (
                        "/api/v1/settings/client/compatibility/",
                        "404 Not Found",
                        "application/json",
                        "{}",
                    ),
                    (
                        "/api/v1/settings/public/",
                        "403 Forbidden",
                        "application/json",
                        "{}",
                    ),
                    (
                        "/api/health/",
                        "200 OK",
                        "application/json",
                        r#"{"version":"5.2.1"}"#,
                    ),
                ],
                None,
            ),
        ];
        for (steps, expected) in cases {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = std::thread::spawn(move || {
                for (path, status, content_type, response) in steps {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    loop {
                        let mut line = String::new();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        request.push_str(&line);
                    }
                    assert!(request.starts_with(&format!("GET {path} ")));
                    assert_eq!(
                        request
                            .to_ascii_lowercase()
                            .contains("authorization: bearer scoped-token"),
                        *path == "/api/v1/settings/public/"
                    );
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                }
            });
            let source = Source {
                origin,
                org: None,
                authority: bearer_header("scoped-token", false).unwrap(),
                client: https_client(false).unwrap(),
                skip_tls: false,
                session: None,
            };
            assert_eq!(source.release().await.unwrap(), expected);
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn otp_confirmation_retries_only_the_selected_account_with_the_same_session() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let account_id = Uuid::from_u128(21);
        let asset_id = Uuid::from_u128(22);
        let selected_account = format!("/api/v1/accounts/account-secrets/{account_id}/");
        let server = std::thread::spawn(move || {
            for step in 0..5 {
                let deadline = std::time::Instant::now() + Duration::from_secs(4);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("Missing mock request at step {step}: {error}"),
                    }
                };
                // Windows accepted sockets may inherit the listener's nonblocking mode.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut first_line = String::new();
                reader.read_line(&mut first_line).unwrap();
                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some("Bearer test-only-token")
                );
                let mut body = vec![
                    0;
                    headers
                        .get("content-length")
                        .map_or(0, |v| v.parse::<usize>().unwrap())
                ];
                reader.read_exact(&mut body).unwrap();
                let (status, cookie, response) = match step {
                    0 => {
                        assert!(first_line.starts_with(&format!("GET {selected_account} ")));
                        assert!(!headers.contains_key("cookie"));
                        ("412 Precondition Failed", "", r#"{"code":"mfa"}"#.into())
                    }
                    1 => {
                        assert!(first_line
                            .starts_with("GET /api/v1/authentication/confirm/?confirm_type=mfa "));
                        (
                            "200 OK",
                            "",
                            r#"{"confirm_type":"mfa","content":[{"name":"otp","disabled":false}]}"#
                                .into(),
                        )
                    }
                    2 => {
                        assert!(first_line.starts_with("POST /api/v1/authentication/confirm/ "));
                        assert_eq!(
                            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                            serde_json::json!({"confirm_type":"mfa","mfa_type":"otp","secret_key":"123456"})
                        );
                        (
                            "200 OK",
                            "Set-Cookie: jms_sessionid=fictional123; Path=/; Secure; HttpOnly\r\n",
                            r#""ok""#.into(),
                        )
                    }
                    3 => {
                        assert!(first_line.starts_with(
                            "GET /api/v1/authentication/confirm/check/?confirm_type=mfa "
                        ));
                        assert_eq!(
                            headers.get("cookie").map(String::as_str),
                            Some("jms_sessionid=fictional123")
                        );
                        ("200 OK", "", r#""ok""#.into())
                    }
                    _ => {
                        assert!(first_line.starts_with(&format!("GET {selected_account} ")));
                        assert_eq!(
                            headers.get("cookie").map(String::as_str),
                            Some("jms_sessionid=fictional123")
                        );
                        ("200 OK", "", serde_json::json!({"id":account_id,"asset":{"id":asset_id},
                         "username":"operator","secret_type":"password","secret":"test-only-password"}).to_string())
                    }
                };
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            }
        });
        let mut source = Source::new(
            "https://127.0.0.1",
            "",
            &SecretString::new("test-only-token".into()),
            false,
            false,
        )
        .unwrap();
        // The public constructor is HTTPS-only. This test changes the private transport
        // to a disposable loopback fixture, without contacting a JumpServer deployment.
        source.origin = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let account = Account {
            id: account_id,
            asset: asset_id,
            name: "reviewed account".into(),
            username: "operator".into(),
            password: true,
            credential_key: account_id.to_string(),
        };
        assert!(matches!(
            source.password(&account).await,
            Err(CopyError::OtpRequired)
        ));
        source
            .confirm_otp(&SecretString::new("123456".into()))
            .await
            .unwrap();
        assert_eq!(
            source.password(&account).await.unwrap().expose_secret(),
            "test-only-password"
        );
        server.join().unwrap();
    }

    #[test]
    fn confirmation_cookie_is_sensitive_and_never_forwards_attributes() {
        let response =
            HeaderValue::from_static("jms_sessionid=fictional123; Path=/; Secure; HttpOnly");
        let result = session_cookie(&response).unwrap();
        assert_eq!(result.to_str().unwrap(), "jms_sessionid=fictional123");
        assert!(result.is_sensitive());
        assert!(session_cookie(&HeaderValue::from_static("csrftoken=sample; Path=/")).is_none());
        assert!(session_cookie(&HeaderValue::from_static("jms_sessionid=; Max-Age=0")).is_none());
        assert!(session_cookie(&HeaderValue::from_static("jms_sessionid=bad space")).is_none());
    }

    #[test]
    fn maintained_release_lines_do_not_guess_from_swagger_version() {
        let release = |raw| parse_product_version(raw).as_ref().and_then(release_from);
        assert_eq!(release("v3.10.24-lts"), Some(Release::V3));
        assert_eq!(release("v4.10.22-ee"), Some(Release::V4));
        assert_eq!(release("5.2.1"), Some(Release::V5));
        assert_eq!(release("v1"), None);
        assert_eq!(release("3.9.9"), None);
        let metadata: VersionProbe = serde_json::from_str(r#"{"version":"5.2.1"}"#).unwrap();
        assert!(metadata.product_version().is_none());
        let metadata: VersionProbe = serde_json::from_str(
            r#"{"INTERFACE":{"version":"v3.10.24-lts"},"jumpserver_version":"5.2.1"}"#,
        )
        .unwrap();
        assert_eq!(
            metadata.product_version().as_ref().and_then(release_from),
            Some(Release::V3)
        );
    }

    #[test]
    fn import_rejects_local_or_option_like_addresses() {
        for value in [
            "localhost.",
            "local.localhost",
            "-oProxyCommand",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "https://test",
            "user@server",
            "fe80::1",
        ] {
            assert!(!usable_address(value), "{value}");
        }
        for value in ["example.org", "192.0.2.50", "2001:db8::1"] {
            assert!(usable_address(value), "{value}");
        }
    }

    #[tokio::test]
    async fn password_comparison_respects_denied_and_non_password_accounts() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let mut observed = BTreeSet::new();
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let path = first
                    .split_whitespace()
                    .nth(1)
                    .expect("fixture request path");
                let id = Uuid::parse_str(
                    path.strip_prefix("/api/v1/accounts/account-secrets/")
                        .unwrap()
                        .trim_end_matches('/'),
                )
                .unwrap();
                let index = id.as_u128();
                assert!((1..=3).contains(&index) && observed.insert(index));
                let mut bearer = false;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    bearer |= line
                        .eq_ignore_ascii_case("authorization: Bearer comparison-test-token\r\n");
                }
                assert!(bearer);
                let (status, body) =
                    if index == 3 {
                        ("403 Forbidden", "{}".to_owned())
                    } else {
                        ("200 OK", serde_json::json!({
                        "id": id, "asset": Uuid::from_u128(10 + index), "username": "operator",
                        "secret_type": "password", "secret": "comparison-only-value",
                    }).to_string())
                    };
                write!(socket, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let source = Source {
            origin,
            org: None,
            authority: bearer_header("comparison-test-token", false).unwrap(),
            client: https_client(false).unwrap(),
            skip_tls: false,
            session: None,
        };
        let accounts = (1..=4)
            .map(|id| Account {
                id: Uuid::from_u128(id),
                asset: Uuid::from_u128(10 + id),
                name: format!("Account {id}"),
                username: "operator".into(),
                password: id != 4,
                credential_key: id.to_string(),
            })
            .collect();
        let comparison = source.compare_discovered_passwords(accounts).await.unwrap();
        server.join().unwrap();
        assert_eq!((comparison.compared, comparison.unavailable), (2, 1));
        assert_eq!(comparison.groups.len(), 1);
        assert_eq!(
            comparison.groups[0].assets,
            [Uuid::from_u128(11), Uuid::from_u128(12)]
        );
        assert!(!format!("{comparison:?}").contains("comparison-only-value"));
    }

    #[test]
    fn compared_password_groups_return_only_public_metadata() {
        let row = |id, asset, username: &str, password: &str| {
            (
                Account {
                    id: Uuid::from_u128(id),
                    asset: Uuid::from_u128(asset),
                    name: "Account".into(),
                    username: username.into(),
                    password: true,
                    credential_key: id.to_string(),
                },
                SecretString::new(password.into()),
            )
        };
        let groups = summarize_password_matches(vec![
            row(1, 1, "operator", "example-alpha-secret"),
            row(2, 1, "operator", "example-alpha-secret"),
            row(3, 2, "operator", "example-alpha-secret"),
            row(4, 3, "operator", "example-beta-secret"),
            row(5, 3, "Operator", "example-alpha-secret"),
        ]);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].assets, [Uuid::from_u128(1), Uuid::from_u128(2)]);
        assert_eq!(groups[0].account_count, 3);
        assert!(!format!("{groups:?}").contains("-secret"));
    }

    #[test]
    fn exact_password_grouping_uses_selected_values_and_never_guesses() {
        let row = |id, username: &str, password: Option<&str>, protocol| ImportHost {
            asset: Uuid::from_u128(id),
            name: format!("asset-{id}"),
            address: format!("asset-{id}.example"),
            protocol,
            port: 22,
            icon: None,
            username: username.into(),
            password: password.map(|value| SecretString::new(value.into())),
            shared_credential: Some("previously suggested".into()),
        };
        use ConnectionProtocol::{Rdp, Ssh};
        let mut rows = vec![
            row(9, "operator", Some("dummy-same"), Ssh),
            row(1, "operator", Some("dummy-same"), Ssh),
            row(2, "operator", Some("dummy-different"), Ssh),
            row(3, "Operator", Some("dummy-same"), Ssh),
            row(4, "operator", None, Ssh),
            row(5, "operator", Some("dummy-same"), Rdp),
            row(6, "operator", Some("dummy-same"), Rdp),
        ];
        assert_eq!(group_matching_passwords(&mut rows), 2);
        let ssh = rows[0].shared_credential.clone().unwrap();
        assert_eq!(rows[1].shared_credential.as_deref(), Some(ssh.as_str()));
        assert!(rows[2..5].iter().all(|row| row.shared_credential.is_none()));
        assert_eq!(rows[5].shared_credential, rows[6].shared_credential);
        assert_ne!(rows[5].shared_credential.as_deref(), Some(ssh.as_str()));
        assert!(!ssh.contains("dummy") && !ssh.contains("operator"));
        rows.reverse();
        assert_eq!(group_matching_passwords(&mut rows), 2);
        assert_eq!(rows[5].shared_credential.as_deref(), Some(ssh.as_str()));
    }

    #[test]
    fn inventory_merges_repeated_rows_and_excludes_conflicting_ids() {
        let asset_id = Uuid::from_u128(1);
        let ambiguous_asset = Uuid::from_u128(2);
        let same_account = Uuid::from_u128(10);
        let ambiguous_account = Uuid::from_u128(11);
        let other_asset_account = Uuid::from_u128(12);
        let asset = |id, address| serde_json::json!({"id":id,"name":"host","address":address,"protocols":[{"name":"ssh","port":22}]});
        let account = |id, asset, username| serde_json::json!({"id":id,"asset":asset,"name":"account","username":username,"secret_type":"password"});
        let assets = serde_json::from_value(serde_json::json!([
            asset(asset_id, "a.example"),
            asset(asset_id, "a.example"),
            asset(ambiguous_asset, "b.example"),
            asset(ambiguous_asset, "c.example"),
            asset(ambiguous_asset, "b.example"),
        ]))
        .unwrap();
        let accounts = serde_json::from_value(serde_json::json!([
            account(same_account, serde_json::json!(asset_id), "operator"),
            account(same_account, serde_json::json!({"id":asset_id}), "operator"),
            account(ambiguous_account, serde_json::json!(asset_id), "operator"),
            account(
                ambiguous_account,
                serde_json::json!(ambiguous_asset),
                "operator"
            ),
            account(ambiguous_account, serde_json::json!(asset_id), "operator"),
            account(
                other_asset_account,
                serde_json::json!(ambiguous_asset),
                "operator"
            ),
        ]))
        .unwrap();
        let view = build_inventory(assets, accounts);
        let expected = RepeatedRows {
            identical: 1,
            conflicting: 1,
        };
        assert_eq!(view.asset_repeats, expected);
        assert_eq!(view.account_repeats, expected);
        assert_eq!(view.assets.len(), 1);
        assert_eq!(view.assets[0].address, "a.example");
        assert_eq!(view.assets[0].accounts.len(), 1);
        assert_eq!(view.assets[0].accounts[0].id, same_account);
        assert_eq!(view.credentials.len(), 1);
        assert_eq!(view.credentials[0].usage, 1);
    }

    #[test]
    fn v4_v5_account_shapes_keep_template_usage_distinct_from_username() {
        let a = "00000000-0000-0000-0000-000000000011";
        let b = "00000000-0000-0000-0000-000000000012";
        let template = "00000000-0000-0000-0000-000000000013";
        let assets = serde_json::from_value(serde_json::json!([
            {"id":a,"name":"first","address":"a.example","protocols":[{"name":"ssh","port":2222}]},
            {"id":b,"name":"second","address":"b.example","protocols":[{"name":{"value":"rdp"},"port":3390}]}
        ])).unwrap();
        let accounts = serde_json::from_value(serde_json::json!([
            {"id":"00000000-0000-0000-0000-000000000021","asset":a,"name":"root","username":"root","secret_type":"password","source":"template","source_id":template},
            {"id":"00000000-0000-0000-0000-000000000022","asset":{"id":b},"name":"root","username":"root","secret_type":{"value":"password"},"source":{"value":"template"},"source_id":template},
            {"id":"00000000-0000-0000-0000-000000000023","asset":{"id":b},"name":"other","username":"root","secret_type":{"value":"password"}}
        ])).unwrap();
        let view = build_inventory(assets, accounts);
        assert_eq!(view.credentials.len(), 2);
        assert_eq!(view.credentials[0].usage, 2);
        assert_eq!(view.assets[0].profiles, [(ConnectionProtocol::Ssh, 2222)]);
        assert_eq!(view.assets[1].accounts.len(), 2);
    }
}
