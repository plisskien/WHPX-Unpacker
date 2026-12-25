use windows_sys::Win32::System::Hypervisor::*;

pub struct Partition {
    pub handle: WHV_PARTITION_HANDLE,
}

impl Partition {
    pub fn new() -> Result<Self, i32> {
        let mut handle: WHV_PARTITION_HANDLE = 0;
        let hr = unsafe { WHvCreatePartition(&mut handle) };
        if hr != 0 {
            return Err(hr);
        }

        let cpu_count = 1u32;
        let hr = unsafe {
            WHvSetPartitionProperty(
                handle,
                WHvPartitionPropertyCodeProcessorCount,
                &cpu_count as *const _ as *const _,
                std::mem::size_of::<u32>() as u32,
            )
        };
        if hr != 0 {
            unsafe { WHvDeletePartition(handle) };
            return Err(hr);
        }

        let cpuid_exits: [u32; 8] = [
            1,
            0x4000_0000,
            0x4000_0001,
            0x4000_0002,
            0x4000_0003,
            0x4000_0004,
            0x4000_0005,
            0x4000_0006,
        ];
        let hr = unsafe {
            WHvSetPartitionProperty(
                handle,
                WHvPartitionPropertyCodeCpuidExitList,
                cpuid_exits.as_ptr() as *const _,
                (cpuid_exits.len() * std::mem::size_of::<u32>()) as u32,
            )
        };
        if hr != 0 {
            eprintln!("[-] Warning: Failed to set CpuidExitList: {:#x}", hr);
        }

        // Enable Extended VM Exits: X64CpuidExit (bit 0) and X64MsrExit (bit 1) so that
        // CPUID and every MSR access not serviced by the hypervisor itself reaches the emulator.
        let extended_exits = (1u64 << 0) | (1u64 << 1);
        let hr = unsafe {
            WHvSetPartitionProperty(
                handle,
                WHvPartitionPropertyCodeExtendedVmExits,
                &extended_exits as *const _ as *const _,
                std::mem::size_of::<u64>() as u32,
            )
        };
        if hr != 0 {
            eprintln!("[-] Warning: Failed to set ExtendedVmExits: {:#x}", hr);
        }

        let hr = unsafe { WHvSetupPartition(handle) };
        if hr != 0 {
            unsafe { WHvDeletePartition(handle) };
            return Err(hr);
        }

        Ok(Self { handle })
    }

    pub fn map_memory(&self, gpa: u64, host_ptr: *const u8, size: usize, flags: WHV_MAP_GPA_RANGE_FLAGS) -> Result<(), i32> {
        let hr = unsafe {
            WHvMapGpaRange(
                self.handle,
                host_ptr as *const _,
                gpa,
                size as u64,
                flags,
            )
        };
        if hr != 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe { WHvDeletePartition(self.handle) };
            self.handle = 0;
        }
    }
}
