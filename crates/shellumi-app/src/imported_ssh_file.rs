//! Owner-private, per-session custody for still-encrypted OpenSSH containers.
//! No passphrase or decrypted private key is written, even on a failed launch.
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

const DIRECTORY_PREFIX: &str = "shellumi-ssh-";
const KEY_NAME: &str = "identity";

pub(crate) struct ImportedKeyFile {
    directory: PathBuf,
    key: PathBuf,
    directory_guard: Option<platform::DirectoryGuard>,
}

impl ImportedKeyFile {
    pub(crate) fn stage(
        bytes: &[u8],
    ) -> Result<(Self, Option<shellumi_core::SecretString>), String> {
        let (encrypted, passphrase) = shellumi_core::vault_ssh_key::prepare_portable_ssh_key(bytes)
            .map_err(|_| {
                tracing::warn!("Could not prepare an encrypted SSH session copy");
                "Could not prepare the vault key for OpenSSH.".to_string()
            })?;
        Ok((Self::stage_encrypted(&encrypted)?, passphrase))
    }

    fn stage_encrypted(bytes: &[u8]) -> Result<Self, String> {
        shellumi_core::vault_ssh_key::inspect_encrypted_ssh_key(bytes)
            .map_err(|_| "The vault did not provide a supported encrypted SSH key.".to_string())?;
        Self::stage_in(&std::env::temp_dir(), bytes).map_err(|error| {
            tracing::warn!(kind = ?error.kind(), "Could not stage an owner-private encrypted SSH key");
            "Could not secure the temporary SSH identity file. No connection was started.".into()
        })
    }

    fn stage_in(parent: &Path, bytes: &[u8]) -> io::Result<Self> {
        let directory = parent.join(format!(
            "{DIRECTORY_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut create = platform::PrivateCreate::new()?;
        let directory_guard = Some(create.create_dir(&directory)?);
        let key = directory.join(KEY_NAME);
        let custody = Self {
            directory,
            key,
            directory_guard,
        };
        let mut file = create.create_file(&custody.key)?;
        file.write_all(bytes)?;
        file.flush()?;
        tracing::debug!("Staged an owner-private encrypted SSH container");
        Ok(custody)
    }

    pub(crate) fn ssh_path(&self) -> Result<String, String> {
        self.key
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| "The temporary SSH identity path is not representable.".into())
    }
}

impl Drop for ImportedKeyFile {
    fn drop(&mut self) {
        let deleted_key = fs::remove_file(&self.key);
        let _ = self.directory_guard.take();
        for result in [deleted_key, fs::remove_dir(&self.directory)] {
            if let Err(error) = result {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(kind = ?error.kind(), "Could not remove encrypted SSH session staging");
                }
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    pub(super) struct PrivateCreate;
    pub(super) struct DirectoryGuard;

    impl PrivateCreate {
        pub(super) fn new() -> io::Result<Self> {
            Ok(Self)
        }

        pub(super) fn create_dir(&mut self, path: &Path) -> io::Result<DirectoryGuard> {
            let parent = path
                .parent()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let parent_mode = fs::metadata(parent)?.permissions().mode();
            if parent_mode & 0o022 != 0 && parent_mode & 0o1000 == 0 {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            fs::DirBuilder::new().mode(0o700).create(path)?;
            if let Err(error) = fs::symlink_metadata(path).and_then(|meta| {
                if meta.is_dir() && meta.permissions().mode() & 0o777 == 0o700 {
                    Ok(())
                } else {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                }
            }) {
                if let Err(cleanup) = fs::remove_dir(path) {
                    tracing::warn!(kind = ?cleanup.kind(), "Could not remove rejected SSH staging directory");
                }
                return Err(error);
            }
            Ok(DirectoryGuard)
        }

        pub(super) fn create_file(&mut self, path: &Path) -> io::Result<File> {
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(file)
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        ffi::c_void,
        mem::{size_of, MaybeUninit},
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{LocalFree, ERROR_INSUFFICIENT_BUFFER, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, TokenUser,
            ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID,
            SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    // Win32 allocator used by the SDDL and security-descriptor APIs.
    struct LocalAllocation(*mut c_void);
    impl Drop for LocalAllocation {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: this pointer comes from a Win32 API documenting LocalFree.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    pub(super) type DirectoryGuard = File;

    pub(super) struct PrivateCreate {
        descriptor: LocalAllocation,
        // GetTokenInformation's TOKEN_USER.Sid points inside this aligned buffer.
        _token_user: Vec<MaybeUninit<usize>>,
        sid: PSID,
    }

    fn denied() -> io::Error {
        io::Error::from(io::ErrorKind::PermissionDenied)
    }

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut value: Vec<_> = path.as_os_str().encode_wide().collect();
        if value.contains(&0) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        value.push(0);
        Ok(value)
    }

    impl PrivateCreate {
        pub(super) fn new() -> io::Result<Self> {
            // SAFETY: handles and descriptors are checked before use and wrapped
            // with their matching deallocators. Token storage stays in the struct.
            unsafe {
                let mut raw = null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let token = OwnedHandle::from_raw_handle(raw);
                let mut required = 0;
                if GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    null_mut(),
                    0,
                    &mut required,
                ) != 0
                    || io::Error::last_os_error().raw_os_error()
                        != Some(ERROR_INSUFFICIENT_BUFFER as i32)
                    || !(size_of::<TOKEN_USER>() as u32..=4096).contains(&required)
                {
                    return Err(denied());
                }
                let mut buffer: Vec<MaybeUninit<usize>> =
                    vec![MaybeUninit::uninit(); (required as usize).div_ceil(size_of::<usize>())];
                let data = buffer.as_mut_ptr().cast::<c_void>();
                if GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    data,
                    required,
                    &mut required,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                let sid = (*data.cast::<TOKEN_USER>()).User.Sid;
                let mut wide_sid = null_mut();
                if ConvertSidToStringSidW(sid, &mut wide_sid) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let _sid_allocation = LocalAllocation(wide_sid.cast());
                // A SID returned in SDDL notation is NUL-terminated and bounded.
                let end = (0..256)
                    .find(|index| *wide_sid.add(*index) == 0)
                    .ok_or_else(denied)?;
                let sid_string = String::from_utf16(std::slice::from_raw_parts(wide_sid, end))
                    .map_err(|_| denied())?;
                // Explicit owner and one allow ACE, with inheritance blocked.
                let sddl: Vec<_> = format!("O:{sid_string}D:P(A;;FA;;;{sid_string})\0")
                    .encode_utf16()
                    .collect();
                let mut descriptor = null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self {
                    descriptor: LocalAllocation(descriptor),
                    _token_user: buffer,
                    sid,
                })
            }
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.descriptor.0,
                bInheritHandle: 0,
            }
        }

        pub(super) fn create_dir(&mut self, path: &Path) -> io::Result<DirectoryGuard> {
            let name = wide(path)?;
            // SAFETY: name is NUL-terminated; security descriptor lives through the call.
            if unsafe { CreateDirectoryW(name.as_ptr(), &self.attributes()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            match self.verify_and_lock_directory(&name) {
                Ok(directory) => Ok(directory),
                Err(error) => {
                    if let Err(cleanup) = fs::remove_dir(path) {
                        tracing::warn!(kind = ?cleanup.kind(), "Could not remove rejected SSH staging directory");
                    }
                    Err(error)
                }
            }
        }

        fn verify_and_lock_directory(&self, name: &[u16]) -> io::Result<File> {
            // SAFETY: caller provides a checked NUL-terminated path. No reparse
            // points are followed, and no new handle can rename this directory
            // while the returned handle is held (no FILE_SHARE_DELETE).
            unsafe {
                let handle = CreateFileW(
                    name.as_ptr(),
                    READ_CONTROL | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                );
                if handle == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                let directory = File::from_raw_handle(handle);
                let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
                if GetFileInformationByHandle(handle, info.as_mut_ptr()) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let attributes = info.assume_init().dwFileAttributes;
                if attributes & FILE_ATTRIBUTE_DIRECTORY == 0
                    || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(denied());
                }
                self.verify(&directory)?;
                Ok(directory)
            }
        }

        pub(super) fn create_file(&mut self, path: &Path) -> io::Result<File> {
            let name = wide(path)?;
            // SAFETY: create-new semantics, no inheritance, and valid descriptor.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_WRITE | READ_CONTROL,
                    0,
                    &self.attributes(),
                    CREATE_NEW,
                    FILE_ATTRIBUTE_TEMPORARY,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: successful CreateFileW returns a uniquely owned file handle.
            let file = unsafe { File::from_raw_handle(handle) };
            self.verify(&file)?;
            Ok(file)
        }

        fn verify(&self, file: &File) -> io::Result<()> {
            // Some filesystems ignore security attributes. Verify the opened file,
            // not a later lookup by path, before writing even encrypted bytes.
            unsafe {
                let mut descriptor = null_mut();
                let mut dacl: *mut ACL = null_mut();
                let mut owner = null_mut();
                let status = GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    &mut dacl,
                    null_mut(),
                    &mut descriptor,
                );
                let _descriptor = LocalAllocation(descriptor);
                if status != 0
                    || descriptor.is_null()
                    || dacl.is_null()
                    || owner.is_null()
                    || EqualSid(owner, self.sid) == 0
                    || (*dacl).AceCount != 1
                {
                    return Err(denied());
                }
                let mut control = 0;
                let mut revision = 0;
                if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
                    || control & SE_DACL_PROTECTED == 0
                {
                    return Err(denied());
                }
                let mut ace = null_mut();
                if GetAce(dacl, 0, &mut ace) == 0 || ace.is_null() {
                    return Err(denied());
                }
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                // ACCESS_ALLOWED_ACE_TYPE = 0; never interpret an unrelated ACE layout.
                if (*allowed).Header.AceType != 0
                    || (*allowed).Header.AceFlags != 0
                    || usize::from((*allowed).Header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
                    || EqualSid((&raw mut (*allowed).SidStart).cast(), self.sid) == 0
                {
                    return Err(denied());
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_ssh_file_custody_is_private_and_removes_itself() {
        let parent = tempfile::tempdir().unwrap();
        let lease = ImportedKeyFile::stage_in(parent.path(), b"private-mode fixture").unwrap();
        let file = PathBuf::from(lease.ssh_path().unwrap());
        assert_eq!(fs::read(&file).unwrap(), b"private-mode fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(
                file.parent()
                    .unwrap()
                    .metadata()
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        drop(lease);
        assert!(!file.parent().unwrap().exists());
        assert!(ImportedKeyFile::stage(b"unencrypted content").is_err());
    }
}
