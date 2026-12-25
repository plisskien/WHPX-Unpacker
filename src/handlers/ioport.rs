use windows_sys::Win32::System::Hypervisor::*;

pub fn handle_io_port(
    vcpu: &crate::hypervisor::Vcpu,
    exit_ctx: &WHV_RUN_VP_EXIT_CONTEXT,
) -> Result<(), i32> {
    let io_access = unsafe { exit_ctx.Anonymous.IoPortAccess };
    let port = io_access.PortNumber;

    let mut rax_val = unsafe { std::mem::zeroed() };
    vcpu.get_registers(&[WHvX64RegisterRax], std::slice::from_mut(&mut rax_val))?;

    // Port 0x5658: VMware backdoor I/O probe
    if port == 0x5658 {
        rax_val = WHV_REGISTER_VALUE { Reg64: 0 };
    }

    let insn_len = (exit_ctx.VpContext._bitfield & 0x0F) as u64;
    let mut rip_val = unsafe { std::mem::zeroed() };
    vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val))?;
    let next_rip = unsafe { rip_val.Reg64 } + insn_len;

    let reg_names = [WHvX64RegisterRax, WHvX64RegisterRip];
    let reg_vals = [rax_val, WHV_REGISTER_VALUE { Reg64: next_rip }];

    vcpu.set_registers(&reg_names, &reg_vals)
}
