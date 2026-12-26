use std::ffi::CString;
use std::sync::OnceLock;

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_print(
        prio: libc::c_int,
        tag: *const libc::c_char,
        fmt: *const libc::c_char,
        ...
    ) -> libc::c_int;
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
}

const DEBUG_PROP: &[u8] = b"persist.vendor.fod.debug\0";

pub fn debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        #[cfg(target_os = "android")]
        {
            let mut val = [0u8; 92];
            let len = unsafe {
                __system_property_get(
                    DEBUG_PROP.as_ptr() as *const libc::c_char,
                    val.as_mut_ptr() as *mut libc::c_char,
                )
            };
            if len > 0 {
                let s = String::from_utf8_lossy(&val[..len as usize]);
                return matches!(s.trim(), "1" | "true" | "yes");
            }
            false
        }
        #[cfg(not(target_os = "android"))]
        {
            false
        }
    })
}

#[allow(unused_variables)]
pub fn android_log(prio: libc::c_int, msg: &str) {
    #[cfg(target_os = "android")]
    {
        const TAG: &[u8] = b"fod_aidl_transsion\0";
        const FMT: &[u8] = b"%s\0";
        if let Ok(c_msg) = CString::new(msg) {
            unsafe {
                __android_log_print(
                    prio,
                    TAG.as_ptr() as *const libc::c_char,
                    FMT.as_ptr() as *const libc::c_char,
                    c_msg.as_ptr(),
                );
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        eprintln!("[fod_aidl_transsion] {msg}");
    }
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::log::debug_enabled() {
            $crate::log::android_log(3, &format!($($arg)*))
        }
    };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::log::android_log(4, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::log::android_log(5, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::log::android_log(6, &format!($($arg)*))
    };
}
