//! Where this Windows is installed. It does not have to be `C:\Windows`.

use std::sync::OnceLock;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

/// The Windows folder without a backslash at the end, for example `C:\Windows`.
pub fn windows_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return "C:\\Windows".to_string();
        }
        String::from_utf16_lossy(&buf[..n]).trim_end_matches('\\').to_string()
    })
}

/// Path of a file in System32.
pub fn system32(file: &str) -> String {
    format!("{}\\System32\\{}", windows_dir(), file)
}

/// Path of a file in SysWOW64, the 32-bit system files.
pub fn syswow64(file: &str) -> String {
    format!("{}\\SysWOW64\\{}", windows_dir(), file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_files_are_found() {
        assert!(!windows_dir().ends_with('\\'));
        assert!(std::path::Path::new(&system32("ntdll.dll")).is_file());
        assert!(std::path::Path::new(&syswow64("ntdll.dll")).is_file());
    }
}
