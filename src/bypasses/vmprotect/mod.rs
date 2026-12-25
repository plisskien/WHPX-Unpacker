//! VMProtect templates, one per distinguishable version (two versions that behave the same share one and the
//! file name lists both). Each template is self-contained: the shared environment set-up is inlined at the bottom
//! of every file. No general fall-back profile: a file that fits no template is reported as not unpacked.
pub mod vmp3_8_1_and_3_8_4;
pub mod vmp3_9_4_and_3_10_4;
pub mod vmp3_12_0;

pub use vmp3_12_0::Vmp3120;
pub use vmp3_8_1_and_3_8_4::Vmp38;
pub use vmp3_9_4_and_3_10_4::Vmp3910;
