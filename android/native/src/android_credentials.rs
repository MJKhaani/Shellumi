use jni::{
    objects::{GlobalRef, JByteArray, JObject, JValue},
    JNIEnv, JavaVM,
};
use shellumi_core::{CredentialError, CredentialStore, SecretString};
use zeroize::Zeroizing;

pub(crate) struct AndroidCredentials {
    vm: JavaVM,
    backend: GlobalRef,
}

fn unavailable() -> CredentialError {
    CredentialError::Storage("Android credential backend unavailable".into())
}

impl AndroidCredentials {
    pub(crate) fn new(env: &mut JNIEnv, backend: JObject) -> Result<Self, CredentialError> {
        if backend.is_null() {
            return Err(unavailable());
        }
        Ok(Self {
            vm: env.get_java_vm().map_err(|_| unavailable())?,
            backend: env.new_global_ref(backend).map_err(|_| unavailable())?,
        })
    }

    fn call<T>(
        &self,
        f: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
    ) -> Result<T, CredentialError> {
        let mut env = self.vm.attach_current_thread().map_err(|_| unavailable())?;
        let result = env.with_local_frame(16, |env| f(env, self.backend.as_obj()));
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return Err(unavailable());
        }
        result.map_err(|_| unavailable())
    }
}

impl CredentialStore for AndroidCredentials {
    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &str,
    ) -> Result<(), CredentialError> {
        if secret.is_empty() || secret.len() > 8192 || secret.contains('\0') {
            return Err(CredentialError::InvalidSecret("invalid password size"));
        }
        self.call(|env, backend| {
            let service = env.new_string(service)?;
            let account = env.new_string(account)?;
            let bytes = env.byte_array_from_slice(secret.as_bytes())?;
            let result = env.call_method(
                backend,
                "setSecret",
                "(Ljava/lang/String;Ljava/lang/String;[B)V",
                &[
                    JValue::Object(service.as_ref()),
                    JValue::Object(account.as_ref()),
                    JValue::Object(bytes.as_ref()),
                ],
            );
            // Java also wipes the array, including on exception.
            let _ = env.set_byte_array_region(&bytes, 0, &vec![0; secret.len()]);
            result?.v()
        })
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretString>, CredentialError> {
        let bytes = self.call(|env, backend| {
            let service = env.new_string(service)?;
            let account = env.new_string(account)?;
            let value = env
                .call_method(
                    backend,
                    "getSecret",
                    "(Ljava/lang/String;Ljava/lang/String;)[B",
                    &[
                        JValue::Object(service.as_ref()),
                        JValue::Object(account.as_ref()),
                    ],
                )?
                .l()?;
            if value.is_null() {
                return Ok(None);
            }
            let array = JByteArray::from(value);
            let bytes = Zeroizing::new(env.convert_byte_array(&array)?);
            let _ = env.set_byte_array_region(&array, 0, &vec![0; bytes.len()]);
            Ok(Some(bytes))
        })?;
        bytes
            .map(|bytes| {
                std::str::from_utf8(&bytes)
                    .map(|s| SecretString::new(s.to_owned()))
                    .map_err(|_| unavailable())
            })
            .transpose()
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, CredentialError> {
        self.call(|env, backend| {
            let service = env.new_string(service)?;
            let account = env.new_string(account)?;
            env.call_method(
                backend,
                "deleteSecret",
                "(Ljava/lang/String;Ljava/lang/String;)Z",
                &[
                    JValue::Object(service.as_ref()),
                    JValue::Object(account.as_ref()),
                ],
            )?
            .z()
        })
    }
}

use shellumi_core::sync::{HttpRequest, HttpResponse, HttpTransport, SyncError};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct DriveReadTransport<'a> {
    backend: &'a AndroidCredentials,
    history: Option<String>,
    requests: AtomicUsize,
    received: AtomicUsize,
}

pub(crate) fn backup_code(name: &str) -> Option<&str> {
    let code = name
        .strip_prefix("shellumi_recovery_v3_")?
        .strip_suffix(".json")?;
    (code.len() == 64
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(code)
}

pub(crate) fn lineage_name(name: &str) -> bool {
    let Some(id) = name
        .strip_prefix("shellumi_default_")
        .and_then(|s| s.strip_suffix(".json"))
    else {
        return false;
    };
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

impl<'a> DriveReadTransport<'a> {
    pub(crate) fn new(backend: &'a AndroidCredentials, history: Option<String>) -> Self {
        Self {
            backend,
            history,
            requests: AtomicUsize::new(0),
            received: AtomicUsize::new(0),
        }
    }
}

fn drive_error() -> SyncError {
    SyncError::Network("Google Drive read failed or exceeded safe restore limits".into())
}

impl HttpTransport for DriveReadTransport<'_> {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, SyncError> {
        if request.method != "GET"
            || !request.body.is_empty()
            || self.requests.fetch_add(1, Ordering::Relaxed) >= 256
        {
            return Err(drive_error());
        }
        let token = request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("Authorization"))
            .and_then(|(_, value)| value.strip_prefix("Bearer "))
            .filter(|token| !token.is_empty() && token.len() <= 8192)
            .ok_or_else(drive_error)?;
        let bytes = self
            .backend
            .call(|env, backend| {
                let url = env.new_string(&request.url)?;
                let bearer = env.byte_array_from_slice(token.as_bytes())?;
                let result = env.call_method(
                    backend,
                    "driveGet",
                    "(Ljava/lang/String;[B)[B",
                    &[
                        JValue::Object(url.as_ref()),
                        JValue::Object(bearer.as_ref()),
                    ],
                );
                let _ = env.set_byte_array_region(&bearer, 0, &vec![0; token.len()]);
                let array = JByteArray::from(result?.l()?);
                env.convert_byte_array(array)
            })
            .map_err(|_| drive_error())?;
        if bytes.len() < 2
            || self.received.fetch_add(bytes.len(), Ordering::Relaxed) + bytes.len()
                > 128 * 1024 * 1024
        {
            return Err(drive_error());
        }
        let status = u16::from_be_bytes([bytes[0], bytes[1]]);
        let mut body = bytes[2..].to_vec();
        // The older shared core understands the legacy default filename.
        // Scope an explicitly selected newer lineage to that logical name
        // only for read-only history validation. Never combine histories.
        if status == 200
            && request
                .url
                .starts_with("https://www.googleapis.com/drive/v3/files?")
        {
            if let Some(history) = &self.history {
                let mut page: serde_json::Value =
                    serde_json::from_slice(&body).map_err(|_| drive_error())?;
                if let Some(files) = page.get_mut("files").and_then(|f| f.as_array_mut()) {
                    files.retain(|file| {
                        let name = file["name"].as_str().unwrap_or_default();
                        if history == "legacy" {
                            matches!(
                                name,
                                "shellumi_vault.json" | "shellumi_vault_legacy-local.json"
                            )
                        } else {
                            name == history
                        }
                    });
                    if lineage_name(history) {
                        for file in files {
                            file["name"] = serde_json::Value::String(
                                "shellumi_vault_legacy-local.json".into(),
                            );
                        }
                    }
                }
                body = serde_json::to_vec(&page).map_err(|_| drive_error())?;
            }
        }
        Ok(HttpResponse::new(status, body))
    }
}
