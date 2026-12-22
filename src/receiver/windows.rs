//! Windows local path policy and native platform helpers.
//!
//! Windows profile paths are resolved from the current process token instead
//! of environment overrides, must be local fixed-drive absolute paths, and
//! must not traverse reparse points except an exact Gentle Shell alias of the
//! already verified Pi profile. Writes use same-directory temporary files with
//! inherited user ACLs.

use super::Reason;

/// Normalize an absolute local Windows drive path.
///
/// Strict profile inputs reject `.`/`..`, trailing separators, and empty
/// components. Alias targets allow lexical `.`/`..` resolution while still
/// rejecting remote, device, relative, and malformed paths.
pub(crate) fn normalize_local_absolute_text(text: &str, allow_parent: bool) -> Option<String> {
    if text.is_empty() || text.len() > 32_767 || text.contains('\0') {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return None;
    }
    let rest_full = &text[3..];
    let rest = if allow_parent {
        rest_full.trim_end_matches(['\\', '/'])
    } else {
        rest_full
    };
    if rest.is_empty() || rest.contains(':') {
        return None;
    }
    let mut components: Vec<&str> = Vec::new();
    for component in rest.split(['\\', '/']) {
        if component.is_empty() {
            return None;
        }
        if component == "." {
            if allow_parent {
                continue;
            }
            return None;
        }
        if component == ".." {
            if allow_parent {
                components.pop()?;
                continue;
            }
            return None;
        }
        if component.ends_with(' ') || component.ends_with('.') {
            return None;
        }
        if component.chars().any(|character| {
            let code = character as u32;
            code < 0x20 || matches!(character, '<' | '>' | '"' | '|' | '?' | '*')
        }) {
            return None;
        }
        let base = component.split('.').next().unwrap_or(component);
        let upper = base.to_ascii_uppercase();
        let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.len() == 4
                && (upper.starts_with("COM") || upper.starts_with("LPT"))
                && matches!(upper.as_bytes()[3], b'1'..=b'9'));
        if reserved {
            return None;
        }
        components.push(component);
    }
    if components.is_empty() {
        return None;
    }
    let drive = text[..1].to_ascii_uppercase();
    Some(format!("{drive}:\\{}", components.join("\\")))
}

/// Validate that a Windows path is an absolute local drive path.
pub(crate) fn validate_local_absolute_syntax(text: &str) -> Result<(), Reason> {
    if normalize_local_absolute_text(text, false).is_some() {
        Ok(())
    } else {
        Err(Reason::SymlinkRefused)
    }
}

/// Return true when Windows file attributes mark a reparse point.
pub(crate) fn is_reparse_attributes(attributes: u32) -> bool {
    (attributes & 0x400) != 0
}

/// Compare a resolved alias target with the already verified Pi target.
pub(crate) fn alias_target_matches(resolved: &str, target: &str) -> bool {
    let Some(resolved) = normalize_local_absolute_text(resolved, false) else {
        return false;
    };
    let Some(target) = normalize_local_absolute_text(target, false) else {
        return false;
    };
    resolved.eq_ignore_ascii_case(&target)
}

#[cfg(windows)]
mod native {
    use super::{
        alias_target_matches, is_reparse_attributes, normalize_local_absolute_text,
        validate_local_absolute_syntax,
    };
    use crate::receiver::Reason;
    use std::ffi::{c_void, OsString};
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::ErrorKind;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

    const DRIVE_FIXED: u32 = 3;

    fn wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path_from_wide(buffer: &[u16]) -> PathBuf {
        let end = buffer
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(buffer.len());
        PathBuf::from(OsString::from_wide(&buffer[..end]))
    }

    fn validate_drive(text: &str) -> Result<(), Reason> {
        let root = format!("{}\\", &text[..2]);
        let wide = wide_nul(&root);
        let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if kind == DRIVE_FIXED {
            Ok(())
        } else {
            Err(Reason::SymlinkRefused)
        }
    }

    fn validate_local_path(path: &Path) -> Result<String, Reason> {
        let text = path.to_str().ok_or(Reason::SymlinkRefused)?;
        validate_local_absolute_syntax(text)?;
        validate_drive(text)?;
        Ok(text.to_string())
    }

    fn lstat_no_follow(path: &Path) -> Result<Option<Metadata>, Reason> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                    || matches!(error.raw_os_error(), Some(2 | 3 | 267)) =>
            {
                Ok(None)
            }
            Err(_) => Err(Reason::ReadFailed),
        }
    }

    pub(crate) fn is_reparse_metadata(metadata: &Metadata) -> bool {
        is_reparse_attributes(metadata.file_attributes())
    }

    fn components(text: &str) -> impl Iterator<Item = &str> {
        text[3..].split(['\\', '/'])
    }

    fn walk_local_dir(path: &Path) -> Result<bool, Reason> {
        let text = validate_local_path(path)?;
        let mut current = PathBuf::from(format!("{}\\", &text[..2]));
        for part in components(&text) {
            current.push(part);
            let Some(metadata) = lstat_no_follow(&current)? else {
                return Ok(false);
            };
            if is_reparse_metadata(&metadata) {
                return Err(Reason::SymlinkRefused);
            }
            if !metadata.file_type().is_dir() {
                return Err(Reason::NotADirectory);
            }
        }
        Ok(true)
    }

    pub(crate) fn check_root_dir(path: &Path) -> Result<(), Reason> {
        walk_local_dir(path).map(|_| ())
    }

    pub(crate) fn safe_absolute_dir_exists(path: &Path) -> Result<bool, Reason> {
        walk_local_dir(path)
    }

    pub(crate) fn validate_local_path_for_override(path: &Path) -> Result<(), Reason> {
        validate_local_path(path).map(|_| ())
    }

    pub(crate) fn open_read_no_follow(path: &Path) -> Result<Option<File>, Reason> {
        let Some(metadata) = lstat_no_follow(path)? else {
            return Ok(None);
        };
        if is_reparse_metadata(&metadata) {
            return Err(Reason::SymlinkRefused);
        }
        if !metadata.file_type().is_file() {
            return Err(Reason::NotRegularFile);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path);
        let file = match file {
            Ok(file) => file,
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                    || matches!(error.raw_os_error(), Some(2 | 3 | 267)) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(Reason::ReadFailed),
        };
        let metadata = file.metadata().map_err(|_| Reason::ReadFailed)?;
        if is_reparse_metadata(&metadata) {
            return Err(Reason::SymlinkRefused);
        }
        if !metadata.file_type().is_file() {
            return Err(Reason::NotRegularFile);
        }
        Ok(Some(file))
    }

    pub(crate) fn current_profile_dir() -> Option<PathBuf> {
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 {
            return None;
        }
        let result = (|| {
            let mut size: u32 = 0;
            unsafe {
                GetUserProfileDirectoryW(token, std::ptr::null_mut(), &mut size);
            }
            if size == 0 {
                return None;
            }
            let mut buffer = vec![0u16; size as usize];
            let ok = unsafe { GetUserProfileDirectoryW(token, buffer.as_mut_ptr(), &mut size) };
            if ok == 0 {
                return None;
            }
            let path = path_from_wide(&buffer);
            if path.as_os_str().is_empty() {
                None
            } else if let Some(normalized) = path
                .to_str()
                .and_then(|text| normalize_local_absolute_text(text, true))
            {
                Some(PathBuf::from(normalized))
            } else {
                Some(path)
            }
        })();
        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn path_has_safe_existing_components(text: &str) -> bool {
        let mut current = PathBuf::from(format!("{}\\", &text[..2]));
        for part in components(text) {
            current.push(part);
            match lstat_no_follow(&current) {
                Ok(Some(metadata)) if !is_reparse_metadata(&metadata) => {}
                _ => return false,
            }
        }
        true
    }

    fn append_components(mut path: String, parts: &[&str]) -> Option<String> {
        for part in parts {
            path.push('\\');
            path.push_str(part);
        }
        if normalize_local_absolute_text(&path, false).is_some() {
            Some(path)
        } else {
            None
        }
    }

    pub(crate) fn is_safe_alias(path: &Path, target: &Path) -> bool {
        let Some(path_text) = path.to_str() else {
            return false;
        };
        let Some(target_text) = target.to_str() else {
            return false;
        };
        if validate_local_absolute_syntax(path_text).is_err()
            || validate_local_absolute_syntax(target_text).is_err()
            || validate_drive(path_text).is_err()
            || validate_drive(target_text).is_err()
        {
            return false;
        }
        let Some(target_normalized) = normalize_local_absolute_text(target_text, false) else {
            return false;
        };
        if !path_has_safe_existing_components(target_text) {
            return false;
        }
        let parts: Vec<&str> = components(path_text).collect();
        let mut current = PathBuf::from(format!("{}\\", &path_text[..2]));
        for (index, part) in parts.iter().enumerate() {
            current.push(part);
            let Ok(Some(metadata)) = lstat_no_follow(&current) else {
                return false;
            };
            if is_reparse_metadata(&metadata) {
                let Ok(link_target) = fs::read_link(&current) else {
                    return false;
                };
                let Some(mut link_text) = link_target.to_str() else {
                    return false;
                };
                if let Some(rest) = link_text.strip_prefix(r"\\?\") {
                    if rest.as_bytes().get(1) == Some(&b':') {
                        link_text = rest;
                    }
                }
                let combined = if link_target.is_absolute() {
                    link_text.to_string()
                } else {
                    let Some(parent) = current.parent().and_then(|parent| parent.to_str()) else {
                        return false;
                    };
                    format!("{}\\{}", parent.trim_end_matches(['\\', '/']), link_text)
                };
                let Some(resolved) = normalize_local_absolute_text(&combined, true) else {
                    return false;
                };
                let Some(resolved) = append_components(resolved, &parts[index + 1..]) else {
                    return false;
                };
                let Some(resolved) = normalize_local_absolute_text(&resolved, false) else {
                    return false;
                };
                return alias_target_matches(&resolved, &target_normalized);
            }
            if !metadata.file_type().is_dir() && index + 1 < parts.len() {
                return false;
            }
        }
        false
    }
    type Sid = [u64; 9];
    fn sid_ptr(sid: &Sid) -> PSID {
        sid.as_ptr() as PSID
    }
    fn require(ok: bool) -> Option<()> {
        ok.then_some(())
    }
    fn token_sid(token: HANDLE) -> Option<Sid> {
        let mut user = [0u64; 16];
        let mut needed = 0u32;
        let length = std::mem::size_of_val(&user) as u32;
        let ptr = user.as_mut_ptr().cast();
        let ok = unsafe { GetTokenInformation(token, TokenUser, ptr, length, &mut needed) };
        require(ok != 0 && needed <= length)?;
        let sid = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        require(!sid.is_null() && unsafe { IsValidSid(sid) } != 0)?;
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        require(sid_len > 0 && sid_len <= SECURITY_MAX_SID_SIZE as usize)?;
        let mut data: Sid = [0; 9];
        unsafe {
            std::ptr::copy_nonoverlapping(sid.cast::<u8>(), data.as_mut_ptr().cast(), sid_len);
        }
        Some(data)
    }
    fn current_user_sid() -> Option<Sid> {
        let mut token: HANDLE = null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        require(opened != 0)?;
        let sid = token_sid(token);
        unsafe { CloseHandle(token) };
        sid
    }
    fn trusted(sid: PSID, user: PSID) -> bool {
        (unsafe { EqualSid(sid, user) != 0 })
            || unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 }
            || unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 }
    }
    fn file_sd(handle: HANDLE) -> Option<Vec<u64>> {
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed = 0u32;
        let first = unsafe { GetKernelObjectSecurity(handle, info, null_mut(), 0, &mut needed) };
        require(first == 0 && needed > 0 && needed <= 65536)?;
        let mut storage = vec![0u64; (needed as usize).div_ceil(8)];
        let length = (storage.len() * 8) as u32;
        let ptr = storage.as_mut_ptr().cast();
        let ok = unsafe { GetKernelObjectSecurity(handle, info, ptr, length, &mut needed) };
        require(ok != 0 && needed <= length)?;
        Some(storage)
    }
    fn file_handle_is_private(handle: HANDLE) -> Option<bool> {
        let user = current_user_sid()?;
        let storage = file_sd(handle)?;
        let user = sid_ptr(&user);
        let sd = storage.as_ptr() as PSECURITY_DESCRIPTOR;
        require(unsafe { IsValidSecurityDescriptor(sd) } != 0)?;
        let mut owner: PSID = null_mut();
        let mut defaulted = 0i32;
        let ok = unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) };
        require(ok != 0)?;
        require(!owner.is_null() && unsafe { IsValidSid(owner) } != 0)?;
        require(unsafe { EqualSid(owner, user) } != 0)?;
        let mut present = 0i32;
        let mut dacl: *mut ACL = null_mut();
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        require(ok != 0 && present != 0 && !dacl.is_null())?;
        require(unsafe { IsValidAcl(dacl) } != 0)?;
        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        let info_len = std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32;
        let info_ptr = (&mut info as *mut ACL_SIZE_INFORMATION).cast();
        require(unsafe { GetAclInformation(dacl, info_ptr, info_len, AclSizeInformation) } != 0)?;
        let mut user_allowed = false;
        for index in 0..info.AceCount {
            let mut raw: *mut c_void = null_mut();
            require(unsafe { GetAce(dacl, index, &mut raw) } != 0 && !raw.is_null())?;
            let header = raw.cast::<ACE_HEADER>();
            let (kind, size) = unsafe { ((*header).AceType, (*header).AceSize as usize) };
            require(kind == 0 && size >= 16 && size <= info.AclBytesInUse as usize)?;
            let sid = unsafe { raw.cast::<u8>().add(8).cast::<c_void>() };
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            require(sid_len > 0 && sid_len + 8 <= size && unsafe { IsValidSid(sid) } != 0)?;
            require(trusted(sid, user))?;
            if unsafe { EqualSid(sid, user) } != 0 {
                user_allowed = true;
            }
        }
        Some(user_allowed)
    }
    pub(crate) fn handle_is_private(file: &File) -> bool {
        file_handle_is_private(file.as_raw_handle() as HANDLE).unwrap_or(false)
    }
    fn process_sid(pid: u32) -> Option<Sid> {
        require(pid != 0)?;
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        require(!process.is_null())?;
        let mut token: HANDLE = null_mut();
        let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        unsafe { CloseHandle(process) };
        require(opened != 0)?;
        let sid = token_sid(token);
        unsafe { CloseHandle(token) };
        sid
    }
    pub(crate) fn process_has_current_user(pid: u32) -> bool {
        process_sid(pid)
            .zip(current_user_sid())
            .is_some_and(|(peer, current)| unsafe {
                EqualSid(sid_ptr(&peer), sid_ptr(&current)) != 0
            })
    }
    fn private_security(user: &Sid) -> Option<(SECURITY_DESCRIPTOR, Vec<u64>)> {
        let sid = sid_ptr(user);
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        require(sid_len > 0 && sid_len <= SECURITY_MAX_SID_SIZE as usize)?;
        let ace_prefix = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
        let acl_size = std::mem::size_of::<ACL>() + ace_prefix + sid_len;
        let mut acl = vec![0u64; acl_size.div_ceil(8)];
        let mut sd = SECURITY_DESCRIPTOR::default();
        let sdp = &mut sd as *mut _ as PSECURITY_DESCRIPTOR;
        let acl_ptr: *mut ACL = acl.as_mut_ptr().cast();
        unsafe {
            require(InitializeAcl(acl_ptr, acl_size as u32, ACL_REVISION) != 0)?;
            require(AddAccessAllowedAce(acl_ptr, ACL_REVISION, 0x001f01ff, sid) != 0)?;
            require(InitializeSecurityDescriptor(sdp, 1) != 0)?;
            require(SetSecurityDescriptorOwner(sdp, sid, 0) != 0)?;
            require(SetSecurityDescriptorDacl(sdp, 1, acl_ptr, 0) != 0)?;
            require(SetSecurityDescriptorControl(sdp, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0)?;
        }
        Some((sd, acl))
    }

    pub(crate) fn create_private_temp(parent: &Path) -> Result<tempfile::NamedTempFile, Reason> {
        let user = current_user_sid().ok_or(Reason::WriteFailed)?;
        let (sd, _acl) = private_security(&user).ok_or(Reason::WriteFailed)?;
        let temp = tempfile::Builder::new()
            .prefix(".tmp-")
            .make_in(parent, |path| {
                let attrs = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: &sd as *const _ as *mut c_void,
                    bInheritHandle: 0,
                };
                let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        &attrs,
                        CREATE_NEW,
                        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT,
                        null_mut(),
                    )
                };
                if handle == INVALID_HANDLE_VALUE {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
            })
            .map_err(|_| Reason::WriteFailed)?;
        require(handle_is_private(temp.as_file())).ok_or(Reason::WriteFailed)?;
        Ok(temp)
    }
}

#[cfg(windows)]
pub(crate) use self::native::{
    check_root_dir, create_private_temp, current_profile_dir, handle_is_private,
    is_reparse_metadata, is_safe_alias, open_read_no_follow, process_has_current_user,
    safe_absolute_dir_exists, validate_local_path_for_override,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_absolute_path_policy_accepts_normal_drive_paths() {
        for path in [
            r"C:\Users\Example",
            r"c:\Users\Example\Profile",
            "D:/Profiles/Name With Space",
            r"C:\Users\Ejemplo\Documents\opencode",
        ] {
            assert_eq!(validate_local_absolute_syntax(path), Ok(()), "{path}");
        }
    }

    #[test]
    fn local_absolute_path_policy_rejects_remote_device_relative_and_traversal_paths() {
        for path in [
            "",
            r"\\server\share",
            r"\\server\share\home",
            r"//server/share/home",
            r"\\?\UNC\server\share\home",
            r"\\?\C:\Users\Example",
            r"\\.\pipe\ogs",
            r"\\.\NUL",
            r"\Users\Example",
            "/Users/Example",
            r"C:Users\Example",
            r"C:\Users\..\Other",
            r"C:\Users\Example\:stream",
            r"C:\Users\Example:stream",
            r"C:\Users\CON",
            r"C:\Users\Example.",
            r"C:\Users\Example ",
            r"C:\Users\Example\\Profile",
            "C:\\",
        ] {
            assert_eq!(
                validate_local_absolute_syntax(path),
                Err(Reason::SymlinkRefused),
                "{path}"
            );
        }
    }

    #[test]
    fn reparse_attribute_bit_is_recognized() {
        assert!(is_reparse_attributes(0x400));
        assert!(is_reparse_attributes(0x410));
        assert!(!is_reparse_attributes(0x10));
        assert!(!is_reparse_attributes(0));
    }

    #[test]
    fn alias_target_comparison_is_exact_and_case_insensitive() {
        assert!(alias_target_matches(
            r"C:\Users\Example\.pi\agent",
            r"c:/users/example/.pi/agent"
        ));
        assert!(!alias_target_matches(
            r"C:\Users\Example\.pi\agent\other",
            r"C:\Users\Example\.pi\agent"
        ));
        assert!(!alias_target_matches(
            r"\\server\share\pi",
            r"C:\Users\Example\.pi\agent"
        ));
    }

    #[test]
    fn alias_normalization_resolves_parents_only_for_alias_targets() {
        assert_eq!(
            normalize_local_absolute_text(r"C:\Users\Example\.pi\agent", false),
            Some(r"C:\Users\Example\.pi\agent".to_string())
        );
        assert_eq!(
            normalize_local_absolute_text(r"C:\Users\Example\.gentle-shell\..\.pi\agent", true),
            Some(r"C:\Users\Example\.pi\agent".to_string())
        );
        assert_eq!(
            normalize_local_absolute_text(r"\\server\share\.pi\agent", true),
            None
        );
        assert_eq!(normalize_local_absolute_text(r"C:\..\Other", true), None);
    }
}
