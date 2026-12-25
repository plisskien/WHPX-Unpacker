use windows_sys::Win32::System::Hypervisor::*;

pub fn handle_cpuid(
    vcpu: &crate::hypervisor::Vcpu,
    exit_ctx: &WHV_RUN_VP_EXIT_CONTEXT,
) -> Result<(), i32> {
    let cpuid_access = unsafe { exit_ctx.Anonymous.CpuidAccess };
    let leaf = cpuid_access.Rax;

    let mut rax = cpuid_access.DefaultResultRax;
    let mut rbx = cpuid_access.DefaultResultRbx;
    let mut rcx = cpuid_access.DefaultResultRcx;
    let mut rdx = cpuid_access.DefaultResultRdx;

    if leaf == 1 {
        // Clear Hypervisor Present bit (ECX[31])
        if crate::wrong::is("cpuid-hypervisor") || crate::wrong::is("cpuid-vendor") { rcx |= 1 << 31; } else { rcx &= !(1 << 31); }
        eprintln!("[CPUID Leaf 1] Stripped Hypervisor Present bit (ECX[31]=0)");
    } else if leaf >= 0x4000_0000 && leaf <= 0x4000_0006 {
        // Wipe Hypervisor vendor signature completely
        eprintln!("[CPUID Leaf {:#x}] Wiped Hypervisor signature", leaf);
        rax = 0;
        rbx = 0;
        rcx = 0;
        rdx = 0;
        if leaf == 0x4000_0000 && crate::wrong::is("cpuid-vendor") {
            (rax, rbx, rcx, rdx) = (0x4000_0010, 0x6177_4D56, 0x4D56_6572, 0x6572_6177); // "VMwareVMware"
        }
    }

    let insn_len = (exit_ctx.VpContext._bitfield & 0x0F) as u64;
    let mut rip_val = unsafe { std::mem::zeroed() };
    vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val))?;
    let next_rip = unsafe { rip_val.Reg64 } + insn_len;

    let reg_names = [
        WHvX64RegisterRax,
        WHvX64RegisterRbx,
        WHvX64RegisterRcx,
        WHvX64RegisterRdx,
        WHvX64RegisterRip,
    ];

    let reg_vals = [
        WHV_REGISTER_VALUE { Reg64: rax },
        WHV_REGISTER_VALUE { Reg64: rbx },
        WHV_REGISTER_VALUE { Reg64: rcx },
        WHV_REGISTER_VALUE { Reg64: rdx },
        WHV_REGISTER_VALUE { Reg64: next_rip },
    ];

    vcpu.set_registers(&reg_names, &reg_vals)
}
