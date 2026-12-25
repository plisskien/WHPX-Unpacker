use windows_sys::Win32::System::Hypervisor::*;

/// Maximum number of MSR accesses that are logged individually (the rest are only counted).
const MAX_LOGGED: u64 = 200;

fn msr_name(msr: u32) -> &'static str {
    match msr {
        0x0000_001B => "IA32_APIC_BASE",
        0x0000_003A => "IA32_FEATURE_CONTROL",
        0x0000_0174 => "IA32_SYSENTER_CS",
        0x0000_0175 => "IA32_SYSENTER_ESP",
        0x0000_0176 => "IA32_SYSENTER_EIP",
        0x0000_01D9 => "IA32_DEBUGCTL",
        0x0000_0277 => "IA32_PAT",
        0x0000_0480..=0x0000_0491 => "IA32_VMX_*",
        0x4000_0000..=0x4000_00FF => "HV_X64_MSR_* (Hyper-V synthetic)",
        0xC000_0080 => "IA32_EFER",
        0xC000_0081 => "IA32_STAR",
        0xC000_0082 => "IA32_LSTAR",
        0xC000_0083 => "IA32_CSTAR",
        0xC000_0084 => "IA32_FMASK",
        0xC000_0100 => "IA32_FS_BASE",
        0xC000_0101 => "IA32_GS_BASE",
        0xC000_0102 => "IA32_KERNEL_GS_BASE",
        0xC000_0103 => "IA32_TSC_AUX",
        _ => "?",
    }
}

/// Handles an RDMSR / WRMSR VM-exit for an MSR the hypervisor does not service itself.
///
/// Reads return 0 (logged, so the access is visible); writes are discarded. The Hyper-V
/// synthetic range is logged distinctly because probing it is a hypervisor-presence check.
pub fn handle_msr(
    vcpu: &crate::hypervisor::Vcpu,
    exit_ctx: &WHV_RUN_VP_EXIT_CONTEXT,
    seq: u64,
) -> Result<(), i32> {
    let msr_access = unsafe { exit_ctx.Anonymous.MsrAccess };
    let msr = msr_access.MsrNumber;
    let is_write = unsafe { msr_access.AccessInfo.AsUINT32 } & 1 != 0;

    let mut rip_val = unsafe { std::mem::zeroed() };
    vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val))?;
    let rip = unsafe { rip_val.Reg64 };

    if seq <= MAX_LOGGED {
        if is_write {
            let value = (msr_access.Rdx << 32) | (msr_access.Rax & 0xFFFF_FFFF);
            eprintln!("[MSR] WRMSR {:#x} ({}) <- {:#x} @ RIP {:#x}", msr, msr_name(msr), value, rip);
        } else {
            eprintln!("[MSR] RDMSR {:#x} ({}) @ RIP {:#x}", msr, msr_name(msr), rip);
        }
    }

    let insn_len = (exit_ctx.VpContext._bitfield & 0x0F) as u64;
    if is_write {
        vcpu.set_registers(&[WHvX64RegisterRip], &[WHV_REGISTER_VALUE { Reg64: rip + insn_len }])
    } else {
        vcpu.set_registers(
            &[WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRip],
            &[
                WHV_REGISTER_VALUE { Reg64: 0 },
                WHV_REGISTER_VALUE { Reg64: 0 },
                WHV_REGISTER_VALUE { Reg64: rip + insn_len },
            ],
        )
    }
}
