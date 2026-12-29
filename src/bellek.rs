// SPDX-License-Identifier: GPL-3.0-or-later
//! PIN'in bellekte iz bırakmaması ve sürecin öteki programlara kapatılması.
use std::alloc::{GlobalAlloc, Layout, System};

/// Boşalan her bellek alanını sıfırlar: PIN'in ağ, TLS ve JSON katmanlarındaki kopyaları da silinir.
pub struct Wiping;

// SAFETY: ayırma işletim sistemininkidir; bırakılan alan yalnızca geri verilmeden önce sıfırlanır.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe {
            block.write_bytes(0, layout.size());
            // Derleyici, az sonra bırakılacak alana yazmayı gereksiz sayıp atmasın.
            zeroize::optimization_barrier(&*block);
            System.dealloc(block, layout)
        }
    }
}

/// Program başlarken bir kez çağrılır. Bir önlem uygulanamazsa ötekilerle devam edilir.
#[cfg(windows)]
pub fn harden() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
    use windows_sys::Win32::System::Threading::{
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
    };
    // SAFETY: yalnızca bu sürecin ayarlarıdır; ilke yapıları 32 bitlik birer bayrak alanıdır.
    unsafe {
        // Çökme raporuna bellek içeriği girmesin.
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        // Eski tür kancalar ve giriş yöntemleriyle sürece kitaplık yüklenmesin.
        let extension_points = 1u32;
        SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, (&raw const extension_points).cast(), 4);
        // Ağdan ve düşük güvenilirlikli yerden kitaplık yüklenmesin, System32 öne alınsın.
        let images = 0b111u32;
        SetProcessMitigationPolicy(ProcessImageLoadPolicy, (&raw const images).cast(), 4);
        restrict();
    }
}

/// Aynı hesaptaki programlar süreci yalnızca tanıyabilir ve kapatabilir; belleğini okuyamaz, bu izni değiştiremez.
#[cfg(windows)]
unsafe fn restrict() {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let Some(user) = crate::karsi::own_user() else { return };
    // SY: sistem, BA: yöneticiler, OW: nesnenin sahibi. 0x101401: bilgi alma, bekleme, kapatma (taskkill hepsini ister).
    let rule: Vec<u16> =
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101401;;;{user})(A;;RC;;;OW)").encode_utf16().chain([0]).collect();
    // SAFETY: metin NUL ile biter; ayrılan tanım kullanıldıktan sonra bırakılır.
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rule.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) != 0
        {
            SetKernelObjectSecurity(
                GetCurrentProcess(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            );
            LocalFree(descriptor);
        }
    }
}

/// Program başlarken bir kez çağrılır. Bir önlem uygulanamazsa ötekilerle devam edilir.
#[cfg(unix)]
pub fn harden() {
    // SAFETY: yalnızca bu sürecin ayarlarıdır.
    unsafe {
        // Çökme dökümü diske yazılmasın.
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        // Aynı hesaptaki programlar belleği okuyamasın, sürece bağlanamasın.
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}
