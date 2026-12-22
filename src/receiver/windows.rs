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
    use std::ffi::OsString;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_FLAG_OPEN_REPARSE_POINT};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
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
}

#[cfg(windows)]
pub(crate) use self::native::{
    check_root_dir, current_profile_dir, is_reparse_metadata, is_safe_alias, open_read_no_follow,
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
