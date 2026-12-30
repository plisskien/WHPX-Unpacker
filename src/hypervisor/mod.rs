//! The guest machine on top of the Windows Hypervisor Platform: the partition, its one CPU, page tables, GDT and IDT.

pub mod partition;
pub mod vcpu;
pub mod paging;
pub mod gdt;
pub mod idt;

pub use partition::Partition;
pub use vcpu::Vcpu;
pub use paging::GuestMemoryManager;
pub use gdt::GdtBuilder;
pub use idt::IdtBuilder;
