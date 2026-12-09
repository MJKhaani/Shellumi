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
