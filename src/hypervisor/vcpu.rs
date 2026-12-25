use windows_sys::Win32::System::Hypervisor::*;

pub struct Vcpu<'a> {
    pub partition: &'a super::partition::Partition,
    pub vp_index: u32,
}

impl<'a> Vcpu<'a> {
    pub fn new(partition: &'a super::partition::Partition, vp_index: u32) -> Result<Self, i32> {
        let hr = unsafe { WHvCreateVirtualProcessor(partition.handle, vp_index, 0) };
        if hr != 0 {
            return Err(hr);
        }
        Ok(Self {
            partition,
            vp_index,
        })
    }

    pub fn get_registers(&self, names: &[WHV_REGISTER_NAME], values: &mut [WHV_REGISTER_VALUE]) -> Result<(), i32> {
        let hr = unsafe {
            WHvGetVirtualProcessorRegisters(
                self.partition.handle,
                self.vp_index,
                names.as_ptr(),
                names.len() as u32,
                values.as_mut_ptr(),
            )
        };
        if hr != 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }

    pub fn set_registers(&self, names: &[WHV_REGISTER_NAME], values: &[WHV_REGISTER_VALUE]) -> Result<(), i32> {
        let hr = unsafe {
            WHvSetVirtualProcessorRegisters(
                self.partition.handle,
                self.vp_index,
                names.as_ptr(),
                names.len() as u32,
                values.as_ptr(),
            )
        };
        if hr != 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }

    pub fn run(&self) -> Result<WHV_RUN_VP_EXIT_CONTEXT, i32> {
        let mut exit_context: WHV_RUN_VP_EXIT_CONTEXT = unsafe { std::mem::zeroed() };
        let hr = unsafe {
            WHvRunVirtualProcessor(
                self.partition.handle,
                self.vp_index,
                &mut exit_context as *mut _ as *mut _,
                std::mem::size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
            )
        };
        if hr != 0 {
            Err(hr)
        } else {
            Ok(exit_context)
        }
    }
}

impl<'a> Drop for Vcpu<'a> {
    fn drop(&mut self) {
        unsafe { WHvDeleteVirtualProcessor(self.partition.handle, self.vp_index) };
    }
}
