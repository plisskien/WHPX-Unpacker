//! Writes the image in guest memory to disk, with section headers that analysis tools can open.

pub mod pe_dump;

pub use pe_dump::PeDumper;
