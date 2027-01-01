//! Windows host operations that cannot be expressed by std::fs::Permissions
//! (only the read-only bit) or by path metadata (no stable file ID).
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null_mut, addr_of_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SHARING_VIOLATION, LocalFree},
    Security::{*, Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE}},
    Storage::FileSystem::*,
    System::{SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION}, Threading::{GetCurrentProcess, OpenProcessToken}},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
};

pub const NO_REPARSE: u32 = FILE_FLAG_OPEN_REPARSE_POINT;

fn pipe_name(root: &Path) -> io::Result<String> {
    private_directory(root)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, root.as_os_str().as_encoded_bytes());
    let id = u128::from_le_bytes(digest.as_ref()[..16].try_into().unwrap());
    Ok(format!(r"\\.\pipe\Arbalest-{id:032x}"))
}

pub fn listen(root: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let name = pipe_name(root)?;
    with_user_security(0, |attrs| {
        // SAFETY: the descriptor and ACL live through both synchronous creates.
        let mut create = || unsafe {
            ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true)
                .create_with_security_attributes_raw(&name, std::ptr::from_mut(attrs).cast())
        };
        let server = create()?;
        if first {
            // A successful first-instance request by itself is not proof the
            // runtime enforces it. Retain the original instance during the probe.
            match create() {
                Err(error) if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32) => (),
                Err(error) => return Err(error),
                Ok(_) => return Err(io::Error::other("Exclusive local hub administration is unavailable.")),
            }
        }
        Ok(server)
    })
}

pub fn require_lock_contention(path: &Path) -> io::Result<()> {
    // Use an independent open, not a duplicate of the held handle.
    let contender = OpenOptions::new().read(true).write(true).custom_flags(NO_REPARSE).open(path)?;
    match contender.try_lock() {
        Err(fs::TryLockError::WouldBlock) => Ok(()),
        Err(fs::TryLockError::Error(error)) => Err(error),
        Ok(()) => Err(io::Error::other("The local hub lock did not exclude a second writer.")),
    }
}

pub async fn connect(root: &Path) -> io::Result<NamedPipeClient> {
    let name = pipe_name(root)?;
    loop {
        match ClientOptions::new().open(&name) {
            Ok(pipe) => {
                // A public pipe name cannot authenticate the server.
                // Query the connected kernel object, not a filesystem entry.
                access(&pipe, SE_KERNEL_OBJECT, None)?;
                return Ok(pipe);
            }
            Err(error) if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32) =>
                tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            Err(error) => return Err(error),
        }
    }
}

// Named pipes have no half-close. Frame a single bounded JSON message each way.
pub async fn send(pipe: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    pipe.write_u32(bytes.len().try_into().map_err(|_| io::ErrorKind::InvalidInput)?).await?;
    pipe.write_all(bytes).await
}

pub async fn receive(pipe: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let len = pipe.read_u32().await? as usize;
    if len > limit { return Err(io::ErrorKind::InvalidData.into()); }
    let mut bytes = vec![0; len];
    pipe.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn request(root: &Path, command: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut pipe = connect(root).await?;
        send(&mut pipe, command).await?;
        receive(&mut pipe, limit).await
    }).await?
}

fn denied() -> io::Error { io::ErrorKind::PermissionDenied.into() }
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// Keep the SID's backing buffer pinned until the operation returns.
fn with_user<T>(operation: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let mut token = null_mut();
    let mut storage = [0usize; 32];
    let mut len = 0;
    // SAFETY: TokenUser and the largest Windows SID fit in storage, aligned for a pointer.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        let user = storage.as_mut_ptr().cast::<TOKEN_USER>();
        check(GetTokenInformation(token.as_raw_handle(), TokenUser, user.cast(), size_of_val(&storage) as u32, &mut len))?;
        operation((*user).User.Sid)
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this self-relative descriptor.
        unsafe { LocalFree(self.0); }
    }
}

/// Require a private owner and grants limited to this account, SYSTEM and
/// Administrators. Do not infer privacy from a path,
/// the read-only flag, a null DACL, or an ACE we cannot interpret.
pub fn private(handle: &impl AsRawHandle) -> io::Result<()> {
    access(handle, SE_FILE_OBJECT, None)
}

pub fn access_fingerprint(handle: &impl AsRawHandle) -> io::Result<[u8; 32]> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    access(handle, SE_FILE_OBJECT, Some(&mut hash))?;
    Ok(hash.finish().as_ref().try_into().unwrap())
}

fn access(handle: &impl AsRawHandle, kind: SE_OBJECT_TYPE, digest: Option<&mut ring::digest::Context>) -> io::Result<()> {
    check_access(handle, kind, digest, false)
}

fn check_access(handle: &impl AsRawHandle, kind: SE_OBJECT_TYPE, mut digest: Option<&mut ring::digest::Context>, preparing_empty_dir: bool) -> io::Result<()> {
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    // SAFETY: pointers returned by GetSecurityInfo live until Descriptor drops.
    unsafe {
        let error = GetSecurityInfo(handle.as_raw_handle(), kind,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner,
            null_mut(), &mut acl, null_mut(), &mut descriptor);
        if error != 0 { return Err(io::Error::from_raw_os_error(error as i32)); }
        let _descriptor = Descriptor(descriptor);
        if owner.is_null() || acl.is_null() { return Err(denied()); }
        with_user(|user| {
            // On Maeve, ordinary create_dir_all and file creation under an
            // elevated token assign BUILTIN\Administrators as owner. Accept
            // that filesystem default only with a full grant to this user.
            // Named pipes still require the exact user as owner.
            let user_owned = EqualSid(user, owner) != 0;
            if !user_owned && (kind != SE_FILE_OBJECT || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0) {
                return Err(denied());
            }
            let mut user_access = false;
            for index in 0..(*acl).AceCount {
                let mut ace = null_mut();
                check(GetAce(acl, u32::from(index), &mut ace))?;
                if let Some(hash) = &mut digest {
                    let len = usize::from((*ace.cast::<ACE_HEADER>()).AceSize);
                    hash.update(std::slice::from_raw_parts(ace.cast::<u8>(), len));
                }
                match u32::from((*ace.cast::<ACE_HEADER>()).AceType) {
                    ACCESS_DENIED_ACE_TYPE => continue,
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let grant = ace.cast::<ACCESS_ALLOWED_ACE>();
                        if preparing_empty_dir && u32::from((*grant).Header.AceFlags) & INHERITED_ACE != 0
                            && (*grant).Mask & !(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE) == 0 {
                            continue;
                        }
                        let sid = addr_of_mut!((*grant).SidStart).cast();
                        if EqualSid(user, sid) != 0 {
                            user_access |= u32::from((*grant).Header.AceFlags) & INHERIT_ONLY_ACE == 0
                                && (*grant).Mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS;
                        } else if IsWellKnownSid(sid, WinLocalSystemSid) == 0
                            && IsWellKnownSid(sid, WinBuiltinAdministratorsSid) == 0 {
                            return Err(denied());
                        }
                    }
                    _ => return Err(denied()),
                }
            }
            if !user_owned && !user_access { return Err(denied()); }
            Ok(())
        })
    }
}

// The named pipe gets a non-inheritable grant. A private setup directory
// must also grant the owner access to its children.
fn with_user_security<T>(flags: ACE_FLAGS, create: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> io::Result<T>) -> io::Result<T> {
    with_user(|sid| {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let mut storage = [0u32; 32];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        let ptr = addr_of_mut!(descriptor).cast();
        // SAFETY: all components live until the synchronous create call returns.
        unsafe {
            check(InitializeSecurityDescriptor(ptr, SECURITY_DESCRIPTOR_REVISION))?;
            check(InitializeAcl(acl, size_of_val(&storage) as u32, ACL_REVISION))?;
            check(AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS, sid))?;
            check(SetSecurityDescriptorOwner(ptr, sid, 0))?;
            check(SetSecurityDescriptorDacl(ptr, 1, acl, 0))?;
            if flags != 0 {
                check(SetSecurityDescriptorControl(ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED))?;
            }
        }
        create(&mut SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr, bInheritHandle: 0 })
    })
}

/// Keep DOS drive paths in the managed protocol, as Bun's realpath does.
/// Never reinterpret a UNC share, device namespace or alternate data stream.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let resolved = fs::canonicalize(path)?;
    let mut parts = resolved.components();
    let Some(Component::Prefix(prefix)) = parts.next() else { return Err(denied()); };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else { return Err(denied()); };
    let mut normal = PathBuf::from(format!("{}:\\", char::from(drive)));
    for part in parts {
        match part {
            Component::RootDir => (),
            Component::Normal(name) if name.to_str().is_some_and(|s| !s.contains(':') && !s.ends_with([' ', '.'])) => normal.push(name),
            _ => return Err(denied()),
        }
    }
    Ok(normal)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub id: (u64, u64),
    pub links: u32,
    pub len: u64,
    pub modified: i64,
    pub changed: i64,
    pub attributes: u32,
}

impl Info {
    pub fn revision(self) -> String {
        format!("{}:{}:{}:{}:{}", self.id.0, self.id.1, self.len, self.modified, self.changed)
    }
}

pub fn info(handle: &impl AsRawHandle) -> io::Result<Info> {
    let mut stat = BY_HANDLE_FILE_INFORMATION::default();
    let mut times = FILE_BASIC_INFO::default();
    // SAFETY: the borrowed handle stays open for both fixed-size queries.
    unsafe {
        check(GetFileInformationByHandle(handle.as_raw_handle(), &mut stat))?;
        check(GetFileInformationByHandleEx(handle.as_raw_handle(), FileBasicInfo,
            addr_of_mut!(times).cast(), size_of::<FILE_BASIC_INFO>() as u32))?;
    }
    let number = |hi: u32, lo: u32| (u64::from(hi) << 32) | u64::from(lo);
    let index = number(stat.nFileIndexHigh, stat.nFileIndexLow);
    if times.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || index == 0 { return Err(denied()); }
    Ok(Info { id: (stat.dwVolumeSerialNumber.into(), index), links: stat.nNumberOfLinks,
        len: number(stat.nFileSizeHigh, stat.nFileSizeLow), modified: times.LastWriteTime,
        changed: times.ChangeTime, attributes: times.FileAttributes })
}

pub fn inspect(path: &Path, directory: bool, confidential: bool) -> io::Result<Info> {
    if canonicalize(path)?.as_os_str() != path.as_os_str() { return Err(denied()); }
    let file = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let stat = info(&file)?;
    if (stat.attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory || (!directory && stat.links != 1) {
        return Err(denied());
    }
    if confidential { private(&file)?; }
    Ok(stat)
}

pub fn private_directory(path: &Path) -> io::Result<()> { inspect(path, true, true).map(drop) }

pub struct DirectoryGuard<'a> {
    path: &'a Path,
    id: (u64, u64),
    _directories: Vec<File>,
}

impl DirectoryGuard<'_> {
    pub fn check(&self) -> io::Result<()> {
        if inspect(self.path, true, false)?.id != self.id {
            return Err(denied());
        }
        Ok(())
    }
}

/// Pin a canonical directory name during a path-based launch. Open component
/// by component without following reparse points or sharing writes or deletes.
/// A handle on the leaf alone would not prevent a parent from being replaced.
pub fn guard_directory<'a>(path: &'a Path, opened: &File) -> io::Result<DirectoryGuard<'a>> {
    if canonicalize(path)?.as_os_str() != path.as_os_str() { return Err(denied()); }
    let id = info(opened)?.id;
    let mut directories = Vec::new();
    let mut name = PathBuf::new();
    for component in path.components() {
        name.push(component.as_os_str());
        // The drive root has no parent directory entry to replace.
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        let mut options = OpenOptions::new();
        // An attributes-only open does not participate in access sharing.
        options
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | NO_REPARSE);
        let dir = options.share_mode(FILE_SHARE_READ).open(&name)?;
        let stat = info(&dir)?;
        if stat.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || (name == path && stat.id != id) {
            return Err(denied());
        }
        // Verify the filesystem enforces sharing without trying to modify the
        // directory. This second handle would deny the first handle's read.
        match options.share_mode(0).open(&name) {
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => (),
            Err(error) => return Err(error),
            Ok(_) => return Err(denied()),
        }
        directories.push(dir);
    }
    if directories.is_empty() {
        return Err(denied());
    }
    let guard = DirectoryGuard {
        path,
        id,
        _directories: directories,
    };
    guard.check()?;
    Ok(guard)
}

/// On Windows Server 2025, DirBuilder inherited (OI)(CI)(RX) for ALL
/// APPLICATION PACKAGES; std permissions only change the read-only bit.
/// Protect the empty setup leaf before the first file, including an empty
/// leaf left by a failed preview. Never repair an existing store or a
/// directory another user could write to. Normal opens still check the DACL.
pub fn prepare_setup_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    if private_directory(path).is_ok() { return Ok(()); }
    let dir = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if info(&dir)?.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || canonicalize(path)?.as_os_str() != path.as_os_str() {
        return Err(denied());
    }
    check_access(&dir, SE_FILE_OBJECT, None, true)?;
    if fs::read_dir(path)?.next().is_some() { return Err(denied()); }
    with_user_security(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, |attrs| {
        // SAFETY: the descriptor and directory handle live through the call.
        unsafe {
            check(SetKernelObjectSecurity(dir.as_raw_handle(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                attrs.lpSecurityDescriptor))
        }
    })?;
    private(&dir)
}

pub fn private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let stat = info(&file)?;
    if stat.links != 1 || stat.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 { return Err(denied()); }
    private(&file)?;
    Ok(file)
}

/// Publish a complete private record under an already private directory.
pub fn publish_private_file(
    root: &Path,
    name: &str,
    replace: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    private_directory(root)?;
    let mut temp = tempfile::NamedTempFile::new_in(root)?;
    private(temp.as_file())?;
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    // Keep clears FILE_ATTRIBUTE_TEMPORARY; close before the write-through move.
    let (_, path) = temp.keep().map_err(|error| error.error)?;
    let result = publish_write_through(&path, &root.join(name), replace);
    if result.is_err() {
        let _ = fs::remove_file(&path);
    }
    result
}

/// Publish flushed state within a private directory without a pinned destination.
/// Request write-through because std has no Windows directory fsync. For a pinned
/// destination use the directory's rename operation instead, not MoveFileExW.
pub fn publish_write_through(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    fn wide(path: &OsStr) -> io::Result<Vec<u16>> {
        let mut value: Vec<_> = path.encode_wide().collect();
        if value.contains(&0) { return Err(io::ErrorKind::InvalidInput.into()); }
        value.push(0);
        Ok(value)
    }
    let from = wide(from.as_os_str())?;
    let to = wide(to.as_os_str())?;
    let flags = MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 };
    // SAFETY: both names are NUL terminated for the duration of MoveFileExW.
    check(unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) })
}
