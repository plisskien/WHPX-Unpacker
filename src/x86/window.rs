//! Windows of a 32-bit program behind its entry point (`--run-original`).
//!
//! The guest has no desktop, so user32 cannot make a window there. These functions are answered here instead: a dialog
//! exists and its procedure gets WM_INITDIALOG, but nothing is drawn and no user input ever arrives. A message loop
//! gets WM_NULL again and again, and other threads run in between. Message boxes are logged and answered with OK.

/// Handle of every window and control.
pub const WINDOW: u32 = 0x0001_0010;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Answer {
    /// Return this value.
    Value(u32),
    /// Call the dialog procedure (argument number) with WM_INITDIALOG and its parameter (argument number), then return
    /// the window or, for a modal dialog, 1.
    Dialog { procedure: usize, parameter: usize, value: u32 },
    /// Let other threads run, write WM_NULL to the first argument and return 1.
    Message,
    /// Let other threads run (as Sleep(1) does), then return this value. A wait that finds nothing ready.
    Wait(u32),
}

/// Number of arguments (stdcall) and the answer. None = the DLL answers itself.
pub fn answer(function: &str) -> Option<(u32, Answer)> {
    use Answer::*;
    let name = function.strip_prefix("user32.dll!")?;
    let name = name.strip_suffix(['A', 'W']).unwrap_or(name);
    Some(match name {
        "CreateDialogParam" => (5, Dialog { procedure: 3, parameter: 4, value: WINDOW }),
        "DialogBoxParam" => (5, Dialog { procedure: 3, parameter: 4, value: 1 }),
        "GetMessage" => (4, Message),
        "PeekMessage" => (5, Value(0)),
        "MessageBox" => (4, Value(1)),
        "MessageBoxEx" => (5, Value(1)),
        "CreateWindowEx" => (12, Value(WINDOW)),
        "RegisterClassEx" | "RegisterClass" => (1, Value(0xC001)),
        "DispatchMessage" => (1, Value(0)),
        "TranslateMessage" => (1, Value(0)),
        "IsDialogMessage" => (2, Value(0)),
        "GetDlgItem" => (2, Value(WINDOW)),
        "GetDesktopWindow" => (0, Value(WINDOW)),
        "GetParent" => (1, Value(0)),
        "IsWindow" | "IsWindowVisible" => (1, Value(1)),
        "FindWindow" => (2, Value(0)),
        "SendMessage" => (4, Value(0)),
        "SendDlgItemMessage" => (5, Value(0)),
        "PostMessage" | "PostThreadMessage" => (4, Value(1)),
        "ShowWindow" | "EnableWindow" => (2, Value(0)),
        "SetWindowText" => (2, Value(1)),
        "SetDlgItemText" => (3, Value(1)),
        "SetWindowPos" => (7, Value(1)),
        "MoveWindow" => (6, Value(1)),
        "UpdateWindow" | "SetForegroundWindow" | "DestroyWindow" | "BringWindowToTop" => (1, Value(1)),
        "InvalidateRect" => (3, Value(1)),
        "SetTimer" => (4, Value(1)),
        "KillTimer" | "EndDialog" => (2, Value(1)),
        "LoadIcon" | "LoadCursor" => (2, Value(0x0001_0020)),
        "LoadImage" => (6, Value(0x0001_0020)),
        "SetWindowLong" => (3, Value(0)),
        "GetWindowLong" => (2, Value(0)),
        "GetWindowRect" | "GetClientRect" => (2, Value(1)),
        "PostQuitMessage" => (1, Value(0)),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_spellings_are_known() {
        assert_eq!(answer("user32.dll!MessageBoxW"), Some((4, Answer::Value(1))));
        assert_eq!(answer("user32.dll!MessageBoxA"), answer("user32.dll!MessageBoxW"));
        assert_eq!(answer("user32.dll!GetDlgItem"), Some((2, Answer::Value(WINDOW))));
        assert_eq!(answer("kernel32.dll!MessageBoxW"), None);
        assert_eq!(answer("user32.dll!CharUpperW"), None);
    }
}
