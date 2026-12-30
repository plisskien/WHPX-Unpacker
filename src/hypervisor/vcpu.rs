use windows_sys::Win32::System::Hypervisor::*;

/// The WHPX functions use SSE moves on register values, so these must lie on a 16-byte border. The type of windows-sys only
/// asks for 8, and a value on the stack crashed now and then.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Aligned<T>(T);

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
        assert!(values.len() >= names.len());
        let mut aligned = vec![Aligned(unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }); names.len()];
        let hr = unsafe {
            WHvGetVirtualProcessorRegisters(
                self.partition.handle,
                self.vp_index,
                names.as_ptr(),
                names.len() as u32,
                aligned.as_mut_ptr() as *mut WHV_REGISTER_VALUE,
            )
        };
        for (to, from) in values.iter_mut().zip(&aligned) {
            *to = from.0;
        }
        if hr != 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }

    pub fn set_registers(&self, names: &[WHV_REGISTER_NAME], values: &[WHV_REGISTER_VALUE]) -> Result<(), i32> {
        assert!(values.len() >= names.len());
        let aligned: Vec<_> = values.iter().map(|v| Aligned(*v)).collect();
        let hr = unsafe {
            WHvSetVirtualProcessorRegisters(
                self.partition.handle,
                self.vp_index,
                names.as_ptr(),
                names.len() as u32,
                aligned.as_ptr() as *const WHV_REGISTER_VALUE,
            )
        };
        if hr != 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }

    pub fn run(&self) -> Result<WHV_RUN_VP_EXIT_CONTEXT, i32> {
        let mut exit_context = Aligned(unsafe { std::mem::zeroed::<WHV_RUN_VP_EXIT_CONTEXT>() });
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
            Ok(exit_context.0)
        }
    }
}

impl<'a> Drop for Vcpu<'a> {
    fn drop(&mut self) {
        unsafe { WHvDeleteVirtualProcessor(self.partition.handle, self.vp_index) };
    }
}
