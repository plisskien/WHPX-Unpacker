//! The helper process: a clean notepad.exe that is started without a window, copied into the guest and closed. It never
//! gets the sample.

pub mod process;

pub use process::ShadowProcess;
