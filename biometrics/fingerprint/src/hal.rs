#![allow(non_camel_case_types)]

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use parking_lot::{Condvar, Mutex};
use rsbinder::Strong;

use crate::android::hardware::biometrics::fingerprint::AcquiredInfo::AcquiredInfo;
use crate::android::hardware::biometrics::fingerprint::Error::Error;
use crate::android::hardware::biometrics::fingerprint::ISessionCallback::ISessionCallback;
use crate::android::hardware::keymaster::HardwareAuthToken::HardwareAuthToken;
use crate::android::hardware::keymaster::Timestamp::Timestamp;
use crate::{log_debug, log_info, log_warn};

const AUTO_SESSION_GRACE_MS: u128 = 2_000;
const HARDWARE_MODULE_TAG: u32 = 0x48574D54; // 'HWMT'

const FINGERPRINT_ERROR: i32 = -1;
const FINGERPRINT_ACQUIRED: i32 = 1;
const FINGERPRINT_TEMPLATE_ENROLLING: i32 = 3;
const FINGERPRINT_TEMPLATE_REMOVED: i32 = 4;
const FINGERPRINT_AUTHENTICATED: i32 = 5;
const FINGERPRINT_TEMPLATE_ENUMERATING: i32 = 6;

const FINGERPRINT_ERROR_HW_UNAVAILABLE: i32 = 1;
const FINGERPRINT_ERROR_UNABLE_TO_PROCESS: i32 = 2;
const FINGERPRINT_ERROR_TIMEOUT: i32 = 3;
const FINGERPRINT_ERROR_NO_SPACE: i32 = 4;
const FINGERPRINT_ERROR_CANCELED: i32 = 5;
const FINGERPRINT_ERROR_UNABLE_TO_REMOVE: i32 = 6;
const FINGERPRINT_ERROR_LOCKOUT: i32 = 7;

const FINGERPRINT_ACQUIRED_GOOD: i32 = 0;
const FINGERPRINT_ACQUIRED_PARTIAL: i32 = 1;
const FINGERPRINT_ACQUIRED_INSUFFICIENT: i32 = 2;
const FINGERPRINT_ACQUIRED_IMAGER_DIRTY: i32 = 3;
const FINGERPRINT_ACQUIRED_TOO_SLOW: i32 = 4;
const FINGERPRINT_ACQUIRED_TOO_FAST: i32 = 5;
const FINGERPRINT_ACQUIRED_VENDOR: i32 = 6;

#[repr(C)]
struct hw_module_t {
    tag: u32,
    module_api_version: u16,
    hal_api_version: u16,
    id: *const libc::c_char,
    name: *const libc::c_char,
    author: *const libc::c_char,
    methods: *const hw_module_methods_t,
    dso: *mut libc::c_void,
    reserved: [u64; 32],
}

#[repr(C)]
struct hw_module_methods_t {
    open: Option<
        unsafe extern "C" fn(
            module: *const hw_module_t,
            id: *const libc::c_char,
            device: *mut *mut hw_device_t,
        ) -> libc::c_int,
    >,
}

#[repr(C)]
struct hw_device_t {
    tag: u32,
    version: u32,
    module: *const hw_module_t,
    reserved: [u64; 12],
    close: Option<unsafe extern "C" fn(device: *mut hw_device_t) -> libc::c_int>,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug)]
pub struct hw_auth_token_t {
    pub version: u8,
    pub challenge: u64,
    pub user_id: u64,
    pub authenticator_id: u64,
    pub authenticator_type: u32,
    pub timestamp: u64,
    pub hmac: [u8; 32],
}

impl hw_auth_token_t {
    pub fn from_aidl(hat: &HardwareAuthToken) -> Self {
        let mut raw = Self {
            version: 0,
            challenge: hat.challenge as u64,
            user_id: hat.userId as u64,
            authenticator_id: hat.authenticatorId as u64,
            authenticator_type: (hat.authenticatorType as u32).to_be(),
            timestamp: (hat.timestamp.milliSeconds as u64).to_be(),
            hmac: [0u8; 32],
        };
        let len = hat.mac.len().min(32);
        raw.hmac[..len].copy_from_slice(&hat.mac[..len]);
        raw
    }

    pub fn to_aidl(&self) -> HardwareAuthToken {
        HardwareAuthToken {
            challenge: self.challenge as i64,
            userId: self.user_id as i64,
            authenticatorId: self.authenticator_id as i64,
            authenticatorType: u32::from_be(self.authenticator_type) as i32,
            timestamp: Timestamp {
                milliSeconds: u64::from_be(self.timestamp) as i64,
            },
            mac: self.hmac.to_vec(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct fingerprint_finger_id_t {
    gid: u32,
    fid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct fingerprint_enroll_t {
    finger: fingerprint_finger_id_t,
    samples_remaining: u32,
    msg: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct fingerprint_removed_t {
    finger: fingerprint_finger_id_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct fingerprint_acquired_t {
    acquired_info: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct fingerprint_authenticated_t {
    finger: fingerprint_finger_id_t,
    hat: hw_auth_token_t,
}

#[repr(C, align(8))]
struct fingerprint_msg_t {
    r#type: i32,
    _pad: u32,
    data: [u8; 96],
}

const _: () = {
    assert!(std::mem::offset_of!(fingerprint_msg_t, data) == 8);
    assert!(std::mem::size_of::<fingerprint_msg_t>() == 104);
};

type fingerprint_notify_t = unsafe extern "C" fn(msg: *const fingerprint_msg_t);

#[repr(C)]
struct fingerprint_device_t {
    common: hw_device_t,
    notify: Option<fingerprint_notify_t>,
    set_notify: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, notify: fingerprint_notify_t) -> libc::c_int>,
    pre_enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> u64>,
    enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, hat: *const hw_auth_token_t, gid: u32, timeout_sec: u32) -> libc::c_int>,
    post_enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    get_authenticator_id: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> u64>,
    cancel: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    enumerate: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    remove: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, gid: u32, fid: u32) -> libc::c_int>,
    set_active_group: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, gid: u32, store_path: *const libc::c_char) -> libc::c_int>,
    authenticate: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, operation_id: u64, gid: u32) -> libc::c_int>,
    reserved: [usize; 4],
}

const _: () = {
    assert!(std::mem::offset_of!(fingerprint_device_t, notify) == 0x78);
    assert!(std::mem::offset_of!(fingerprint_device_t, get_authenticator_id) == 0xa0);
    assert!(std::mem::size_of::<fingerprint_device_t>() == 0xf0);
};

#[repr(C)]
struct goodix_fingerprint_device_t {
    common: hw_device_t,
    notify: Option<fingerprint_notify_t>,
    set_notify: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, notify: fingerprint_notify_t) -> libc::c_int>,
    pre_enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> u64>,
    post_enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, challenge: u64) -> libc::c_int>,
    enroll: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, hat: *const hw_auth_token_t, gid: u32, timeout_sec: u32) -> libc::c_int>,
    get_authenticator_id: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> u64>,
    invalidate_authenticator_id: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> u64>,
    cancel: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    enumerate: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    remove: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, fids: *const u32, count: u32) -> libc::c_int>,
    set_active_group: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, gid: u32, store_path: *const libc::c_char) -> libc::c_int>,
    authenticate: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, operation_id: u64, gid: u32) -> libc::c_int>,
    vendor_event_2: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    vendor_event_4: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t) -> libc::c_int>,
    reserved: [usize; 5],
    send_custom_cmd: Option<unsafe extern "C" fn(dev: *mut fingerprint_device_t, cmd: u32, arg: u32) -> libc::c_int>,
    reserved2: [usize; 3],
}

const _: () = {
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, notify) == 0x78);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, post_enroll) == 0x90);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, enroll) == 0x98);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, get_authenticator_id) == 0xa0);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, invalidate_authenticator_id) == 0xa8);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, cancel) == 0xb0);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, enumerate) == 0xb8);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, remove) == 0xc0);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, set_active_group) == 0xc8);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, authenticate) == 0xd0);
    assert!(std::mem::offset_of!(goodix_fingerprint_device_t, send_custom_cmd) == 0x110);
    assert!(std::mem::size_of::<goodix_fingerprint_device_t>() == 0x130);
};

type FnGoodixCustCmd = unsafe extern "C" fn(dev: *mut fingerprint_device_t, cmd: u32, arg: u32) -> libc::c_int;

// X6886 gf_fingerprint.default.so emits enumerate & remove callbacks as a
// zero-padded 5-element u32 array at message offset 8.
fn goodix_template_ids(data: &[u8]) -> Vec<i32> {
    let mut ids = Vec::new();
    for bytes in data.chunks_exact(4).take(5) {
        let id = i32::from_ne_bytes(bytes.try_into().unwrap());
        if id != 0 && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

#[derive(Default)]
struct EnrollmentEnumeration {
    pending: bool,
    complete: bool,
    ids: Vec<i32>,
}

impl EnrollmentEnumeration {
    fn start(&mut self) {
        self.pending = true;
        self.complete = false;
        self.ids.clear();
    }

    fn accept(&mut self, ids: &[i32], complete: bool) {
        if !self.pending || self.complete {
            return;
        }
        for &id in ids {
            if id != 0 && !self.ids.contains(&id) {
                self.ids.push(id);
            }
        }
        self.complete = complete;
    }

    fn finish(&mut self, vendor_ret: i32) -> Option<Vec<i32>> {
        self.pending = false;
        if vendor_ret == 0 && self.complete {
            Some(self.ids.clone())
        } else {
            None
        }
    }
}

unsafe fn read_authenticator_id(device: *mut fingerprint_device_t, goodix: bool, invalidate: bool) -> u64 {
    let func = if goodix {
        let dev = &*(device as *const goodix_fingerprint_device_t);
        if invalidate { dev.invalidate_authenticator_id } else { dev.get_authenticator_id }
    } else {
        (*device).get_authenticator_id
    };
    func.map_or(0, |f| f(device))
}

pub struct FingerprintHal {
    device: *mut fingerprint_device_t,
    is_goodix: bool,
    current_callback: Mutex<Option<Strong<dyn ISessionCallback>>>,
    is_active: AtomicBool,
    auto_session: AtomicBool,
    auto_session_at: Mutex<Option<Instant>>,
    is_finger_down: AtomicBool,
    finger_held: AtomicBool,
    current_user_id: AtomicI32,
    enumeration: Mutex<EnrollmentEnumeration>,
    enumeration_changed: Condvar,
    remove_pending: AtomicBool,
    fn_goodix_cmd: Option<FnGoodixCustCmd>,
    saved_enroll_fid: AtomicI32,
    step_captured: AtomicBool,
    rearm_gen: AtomicU32,
}

unsafe impl Send for FingerprintHal {}
unsafe impl Sync for FingerprintHal {}

static GLOBAL_HAL: OnceLock<Arc<FingerprintHal>> = OnceLock::new();
static INIT_MUTEX: Mutex<()> = Mutex::new(());

unsafe extern "C" fn hal_notify_trampoline(msg: *const fingerprint_msg_t) {
    if !msg.is_null() {
        if let Some(hal) = GLOBAL_HAL.get() {
            hal.on_notify(&*msg);
        }
    }
}

impl FingerprintHal {
    pub fn get_instance() -> anyhow::Result<Arc<FingerprintHal>> {
        if let Some(instance) = GLOBAL_HAL.get() {
            return Ok(instance.clone());
        }
        let _guard = INIT_MUTEX.lock();
        if let Some(instance) = GLOBAL_HAL.get() {
            return Ok(instance.clone());
        }

        let mut last_err = String::from("unknown");
        for attempt in 1..=20 {
            match Self::open() {
                Ok(h) => {
                    log_info!("FingerprintHal initialized on attempt {}", attempt);
                    return Ok(h);
                }
                Err(e) => {
                    last_err = e.to_string();
                    log_warn!("FingerprintHal::open attempt {}/20 failed: {}", attempt, last_err);
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        anyhow::bail!("FingerprintHal failed after 20 attempts: {last_err}")
    }

    fn open() -> anyhow::Result<Arc<Self>> {
        // Preload patched libgf_hal.so from /data/local/tmp (runtime test) or /odm/lib64 (installed).
        let mut goodix_impl_handle: *mut libc::c_void = std::ptr::null_mut();
        for path in ["/data/local/tmp/libgf_hal.so", "/odm/lib64/libgf_hal.so"] {
            let c_path = CString::new(path).unwrap();
            goodix_impl_handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
            if !goodix_impl_handle.is_null() {
                log_info!("Preloaded Goodix libgf_hal from {}", path);
                break;
            }
        }

        let candidate_libs = [
            "/odm/lib64/hw/gf_fingerprint.default.so",
            "/vendor/lib64/hw/gf_fingerprint.default.so",
            "/odm/lib64/hw/fingerprint.default.so",
        ];

        let mut handle: *mut libc::c_void = std::ptr::null_mut();
        let mut loaded_path = "";
        for path in candidate_libs {
            let c_path = CString::new(path).unwrap();
            handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW) };
            if !handle.is_null() {
                loaded_path = path;
                log_info!("Loaded fingerprint module from {}", path);
                break;
            }
        }

        if handle.is_null() {
            let err = unsafe {
                let p = libc::dlerror();
                if p.is_null() { "unknown dlopen error".to_string() } else { CStr::from_ptr(p).to_string_lossy().into_owned() }
            };
            anyhow::bail!("failed to dlopen fingerprint HAL: {err}");
        }

        let hmi_sym = CString::new("HMI").unwrap();
        let hmi_ptr = unsafe { libc::dlsym(handle, hmi_sym.as_ptr()) as *const hw_module_t };
        if hmi_ptr.is_null() {
            anyhow::bail!("symbol 'HMI' not found in {loaded_path}");
        }

        let module = unsafe { &*hmi_ptr };
        if module.tag != HARDWARE_MODULE_TAG {
            anyhow::bail!("invalid module tag 0x{:x}", module.tag);
        }

        let open_fn = unsafe { module.methods.as_ref() }
            .and_then(|m| m.open)
            .ok_or_else(|| anyhow::anyhow!("module open() is null"))?;

        let mut dev_ptr: *mut hw_device_t = std::ptr::null_mut();
        let id_fp = CString::new("fingerprint").unwrap();
        let ret = unsafe { open_fn(hmi_ptr, id_fp.as_ptr(), &mut dev_ptr) };
        if ret != 0 || dev_ptr.is_null() {
            anyhow::bail!("open fingerprint device failed: ret={ret}");
        }

        let fp_dev = dev_ptr as *mut fingerprint_device_t;
        let is_goodix = loaded_path.contains("gf_fingerprint") || !goodix_impl_handle.is_null();

        let goodix_sym = CString::new("_Z19fingerprint_commandP18fingerprint_devicejj").unwrap();
        let mut fn_goodix_cmd: Option<FnGoodixCustCmd> = unsafe {
            let sym = libc::dlsym(handle, goodix_sym.as_ptr());
            if !sym.is_null() { Some(std::mem::transmute(sym)) } else { None }
        };
        if fn_goodix_cmd.is_none() && is_goodix {
            fn_goodix_cmd = unsafe { (*(dev_ptr as *const goodix_fingerprint_device_t)).send_custom_cmd };
        }

        let hal = Arc::new(Self {
            device: fp_dev,
            is_goodix,
            current_callback: Mutex::new(None),
            is_active: AtomicBool::new(false),
            auto_session: AtomicBool::new(false),
            auto_session_at: Mutex::new(None),
            is_finger_down: AtomicBool::new(false),
            finger_held: AtomicBool::new(false),
            current_user_id: AtomicI32::new(0),
            enumeration: Mutex::new(EnrollmentEnumeration::default()),
            enumeration_changed: Condvar::new(),
            remove_pending: AtomicBool::new(false),
            fn_goodix_cmd,
            saved_enroll_fid: AtomicI32::new(0),
            step_captured: AtomicBool::new(false),
            rearm_gen: AtomicU32::new(0),
        });

        let set_notify = if is_goodix {
            unsafe { (*(dev_ptr as *const goodix_fingerprint_device_t)).set_notify }
        } else {
            unsafe { (*fp_dev).set_notify }
        };
        if let Some(f) = set_notify {
            let n_ret = unsafe { f(fp_dev, hal_notify_trampoline) };
            log_debug!("set_notify returned {}", n_ret);
        }

        let _ = GLOBAL_HAL.set(hal.clone());
        crate::input::start_touch_monitor(hal.clone());
        Self::start_hbm_idle_guard(hal.clone());
        Ok(hal)
    }

    fn start_hbm_idle_guard(hal: Arc<Self>) {
        let _ = std::thread::Builder::new().name("fod_hbm_guard".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_millis(1_500));
            if crate::hbm::is_enabled() && !hal.is_active() && !hal.is_finger_down() {
                log_warn!("HBM on with no active session/finger -> forcing off");
                crate::hbm::set_hbm(false);
            }
        });
    }

    pub fn is_active(&self) -> bool {
        self.is_active.load(Ordering::SeqCst)
    }

    pub fn is_finger_down(&self) -> bool {
        self.is_finger_down.load(Ordering::SeqCst)
    }

    pub fn is_finger_held(&self) -> bool {
        self.finger_held.load(Ordering::SeqCst)
    }

    pub fn is_screen_on(&self) -> bool {
        if let Ok(s) = std::fs::read_to_string("/sys/class/input/event4/device/device/fts_gesture_mode") {
            if let Some(line) = s.lines().find(|l| l.contains("Reg(0xD0)")) {
                return !line.contains('1');
            }
        }
        match std::fs::read_to_string("/sys/class/drm/card0-DSI-1/dpms") {
            Ok(s) => s.trim().eq_ignore_ascii_case("on"),
            Err(_) => true,
        }
    }

    pub fn set_callback(&self, cb: Option<Strong<dyn ISessionCallback>>) {
        *self.current_callback.lock() = cb;
    }

    pub fn set_active_user(&self, user_id: i32, store_path: &str) {
        self.current_user_id.store(user_id, Ordering::SeqCst);
        let c_path = CString::new(store_path).unwrap_or_default();
        let func = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).set_active_group }
        } else {
            unsafe { (*self.device).set_active_group }
        };
        if let Some(f) = func {
            let ret = unsafe { f(self.device, user_id as u32, c_path.as_ptr()) };
            log_debug!("set_active_group({}, '{}') -> {}", user_id, store_path, ret);
        }
    }

    pub fn check_and_clear_remove_pending(&self) -> bool {
        self.remove_pending.swap(false, Ordering::SeqCst)
    }

    pub fn pre_enroll(&self) -> anyhow::Result<u64> {
        self.step_captured.store(false, Ordering::SeqCst);
        self.saved_enroll_fid.store(0, Ordering::SeqCst);
        let func = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).pre_enroll }
        } else {
            unsafe { (*self.device).pre_enroll }
        };
        let f = func.ok_or_else(|| anyhow::anyhow!("pre_enroll is null"))?;
        Ok(unsafe { f(self.device) })
    }

    pub fn post_enroll(&self, challenge: u64) {
        crate::refresh_rate::end();
        crate::hbm::set_hbm(false);
        self.is_finger_down.store(false, Ordering::SeqCst);
        self.finger_held.store(false, Ordering::SeqCst);
        if self.is_goodix {
            if let Some(f) = unsafe { (*(self.device as *const goodix_fingerprint_device_t)).post_enroll } {
                unsafe { f(self.device, challenge); }
            }
        } else if let Some(f) = unsafe { (*self.device).post_enroll } {
            unsafe { f(self.device); }
        }
    }

    pub fn enroll(&self, hat: &hw_auth_token_t, timeout_sec: u32) -> i32 {
        self.auto_session.store(false, Ordering::SeqCst);
        self.step_captured.store(false, Ordering::SeqCst);
        self.saved_enroll_fid.store(0, Ordering::SeqCst);
        crate::hbm::set_hbm(false);
        self.is_finger_down.store(false, Ordering::SeqCst);

        let func = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).enroll }
        } else {
            unsafe { (*self.device).enroll }
        };
        let Some(f) = func else { return -1 };
        self.is_active.store(true, Ordering::SeqCst);
        let user_id = self.current_user_id.load(Ordering::SeqCst);
        crate::refresh_rate::begin(user_id);
        let ret = unsafe { f(self.device, hat as *const hw_auth_token_t, user_id as u32, timeout_sec) };
        if ret != 0 {
            crate::refresh_rate::end();
        }
        ret
    }

    fn start_auto_authenticate(&self) -> i32 {
        let ret = self.authenticate(0);
        *self.auto_session_at.lock() = Some(Instant::now());
        self.auto_session.store(true, Ordering::SeqCst);
        ret
    }

    fn auto_session_stale(&self) -> bool {
        self.auto_session.load(Ordering::SeqCst)
            && self
                .auto_session_at
                .lock()
                .map_or(true, |t| t.elapsed().as_millis() >= AUTO_SESSION_GRACE_MS)
    }

    pub fn authenticate(&self, operation_id: u64) -> i32 {
        self.auto_session.store(false, Ordering::SeqCst);
        let func = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).authenticate }
        } else {
            unsafe { (*self.device).authenticate }
        };
        let Some(f) = func else { return -1 };
        self.is_active.store(true, Ordering::SeqCst);
        let user_id = self.current_user_id.load(Ordering::SeqCst);
        crate::refresh_rate::begin(user_id);
        let ret = unsafe { f(self.device, operation_id, user_id as u32) };
        if ret != 0 {
            crate::refresh_rate::end();
        }
        ret
    }

    fn send_goodix_cmd(&self, cmd: u32, arg: u32) {
        if let Some(f) = self.fn_goodix_cmd {
            unsafe { let _ = f(self.device, cmd, arg); }
        }
    }

    pub fn cancel(&self) {
        crate::refresh_rate::end();
        self.is_finger_down.store(false, Ordering::SeqCst);
        self.finger_held.store(false, Ordering::SeqCst);
        self.rearm_gen.fetch_add(1, Ordering::SeqCst);
        self.step_captured.store(false, Ordering::SeqCst);
        crate::hbm::set_hbm(false);
        self.send_goodix_cmd(0x10001, 0);

        let func = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).cancel }
        } else {
            unsafe { (*self.device).cancel }
        };
        if let Some(f) = func {
            unsafe { f(self.device); }
        }
        self.is_active.store(false, Ordering::SeqCst);
        self.auto_session.store(false, Ordering::SeqCst);
    }

    pub fn enumerate(&self) {
        self.enumeration.lock().start();
        let ret = if self.is_goodix {
            unsafe { (*(self.device as *const goodix_fingerprint_device_t)).enumerate }
                .map_or(-1, |f| unsafe { f(self.device) })
        } else {
            unsafe { (*self.device).enumerate }
                .map_or(-1, |f| unsafe { f(self.device) })
        };

        let mut state = self.enumeration.lock();
        if ret == 0 {
            self.enumeration_changed.wait_while_for(
                &mut state,
                |s| !s.complete,
                Duration::from_secs(2),
            );
        }
        let result = state.finish(ret);
        drop(state);

        if let Some(cb) = self.current_callback.lock().clone() {
            match result {
                Some(ids) => {
                    log_info!("Enumeration complete: {:?}", ids);
                    let _ = cb.onEnrollmentsEnumerated(&ids);
                }
                None => {
                    log_warn!("Enumeration failed/incomplete (ret={ret})");
                    let err = if ret == 0 { Error::TIMEOUT } else { Error::HW_UNAVAILABLE };
                    let _ = cb.onError(err, 0);
                }
            }
        }
    }

    pub fn remove_enrollments(&self, ids: &[i32]) {
        if ids.is_empty() {
            if let Some(cb) = self.current_callback.lock().clone() {
                let _ = cb.onEnrollmentsRemoved(&[]);
            }
            return;
        }
        if ids.contains(&0) || (self.is_goodix && ids.len() > 5) {
            if let Some(cb) = self.current_callback.lock().clone() {
                let _ = cb.onError(Error::UNABLE_TO_REMOVE, 0);
            }
            return;
        }
        self.remove_pending.store(true, Ordering::SeqCst);
        if self.is_goodix {
            let ret = unsafe { (*(self.device as *const goodix_fingerprint_device_t)).remove }
                .map_or(-1, |f| unsafe { f(self.device, ids.as_ptr().cast(), ids.len() as u32) });
            if ret != 0 && self.remove_pending.swap(false, Ordering::SeqCst) {
                if let Some(cb) = self.current_callback.lock().clone() {
                    let _ = cb.onError(Error::UNABLE_TO_REMOVE, 0);
                }
            }
            return;
        }
        let gid = self.current_user_id.load(Ordering::SeqCst) as u32;
        if let Some(f) = unsafe { (*self.device).remove } {
            for &id in ids {
                unsafe { f(self.device, gid, id as u32); }
            }
        }
    }

    pub fn get_authenticator_id(&self) -> u64 {
        unsafe { read_authenticator_id(self.device, self.is_goodix, false) }
    }

    pub fn invalidate_authenticator_id(&self) -> u64 {
        unsafe { read_authenticator_id(self.device, self.is_goodix, true) }
    }

    pub fn on_pointer_down(self: &Arc<Self>, x: i32, y: i32) {
        if (x != 0 || y != 0) && !crate::input::is_inside_fod_area(x, y) {
            return;
        }

        let screen_on = self.is_screen_on();
        if self.is_active() && screen_on && self.auto_session_stale() {
            if self.auto_session.swap(false, Ordering::SeqCst) {
                self.cancel();
            }
            return;
        }

        if !self.is_active() {
            if screen_on {
                return;
            }
            self.start_auto_authenticate();
        }

        self.finger_held.store(true, Ordering::SeqCst);
        if self.is_finger_down.swap(true, Ordering::SeqCst) {
            return;
        }

        let generation = self.rearm_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.step_captured.store(false, Ordering::SeqCst);
        log_debug!("on_pointer_down({}, {}) screen_on={}", x, y, screen_on);

        if let Some(cb) = self.current_callback.lock().as_ref() {
            let _ = cb.onAcquired(AcquiredInfo::START, 0);
        }

        if !screen_on {
            crate::input::acquire_wakelock();
            // On AOSP (screenState=OFF), the OLED panel is powered off and cannot
            // illuminate the optical sensor until woken. Wake the display pipeline,
            // wait asynchronously for panel readiness, then enable HBM & capture.
            crate::input::wake_display_pipeline();
            let hal = Arc::clone(self);
            if let Err(e) = std::thread::Builder::new()
                .name("sofod_capture".into())
                .spawn(move || {
                    let started = Instant::now();
                    while !hal.is_screen_on() {
                        if !hal.capture_is_current(generation) {
                            return;
                        }
                        if started.elapsed() >= Duration::from_millis(600) {
                            log_warn!("SOFOD panel did not wake within 600ms");
                            if hal.capture_is_current(generation) {
                                hal.on_pointer_up();
                            }
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    // Give SystemUI a brief moment to draw the white FOD illumination circle.
                    std::thread::sleep(Duration::from_millis(25));
                    if !hal.capture_is_current(generation) {
                        return;
                    }
                    log_info!("SOFOD panel ready after {}ms", started.elapsed().as_millis());
                    hal.start_optical_capture(generation);
                })
            {
                log_warn!("Failed to spawn sofod_capture worker: {e}");
                self.on_pointer_up();
            }
            return;
        }
        self.start_optical_capture(generation);
    }

    pub(crate) fn capture_generation(&self) -> u32 {
        self.rearm_gen.load(Ordering::SeqCst)
    }

    pub(crate) fn capture_is_current(&self, generation: u32) -> bool {
        self.rearm_gen.load(Ordering::SeqCst) == generation
            && self.is_active()
            && self.is_finger_down.load(Ordering::SeqCst)
            && self.finger_held.load(Ordering::SeqCst)
    }

    fn start_optical_capture(&self, generation: u32) {
        if !self.capture_is_current(generation) {
            return;
        }
        crate::hbm::set_hbm(true);
        std::thread::sleep(Duration::from_millis(5));
        if !self.capture_is_current(generation) {
            crate::hbm::set_hbm(false);
            return;
        }
        self.send_goodix_cmd(0x10001, 1);
    }

    pub fn on_pointer_up(&self) {
        self.is_finger_down.store(false, Ordering::SeqCst);
        self.finger_held.store(false, Ordering::SeqCst);
        self.rearm_gen.fetch_add(1, Ordering::SeqCst);
        self.step_captured.store(false, Ordering::SeqCst);
        crate::hbm::set_hbm(false);
        self.send_goodix_cmd(0x10001, 0);
        crate::input::release_wakelock();
    }

    pub fn on_ui_ready(&self) {
        self.send_goodix_cmd(0x10001, 1);
    }

    fn on_notify(&self, msg: &fingerprint_msg_t) {
        let Some(cb) = self.current_callback.lock().clone() else {
            log_warn!("on_notify dropped: no ISessionCallback");
            return;
        };

        match msg.r#type {
            FINGERPRINT_AUTHENTICATED => {
                let (fid, hat) = if self.is_goodix {
                    let p = msg.data.as_ptr();
                    let fid = unsafe { *(p as *const u32) } as i32;
                    let hat = unsafe { &*(p.add(4) as *const hw_auth_token_t) };
                    (fid, hat.to_aidl())
                } else {
                    let auth = unsafe { &*(msg.data.as_ptr() as *const fingerprint_authenticated_t) };
                    (auth.finger.fid as i32, auth.hat.to_aidl())
                };

                self.send_goodix_cmd(0x10001, 0);
                crate::hbm::set_hbm(false);
                self.is_finger_down.store(false, Ordering::SeqCst);

                if fid != 0 {
                    crate::refresh_rate::end();
                    self.is_active.store(false, Ordering::SeqCst);
                    self.auto_session.store(false, Ordering::SeqCst);
                    self.rearm_gen.fetch_add(1, Ordering::SeqCst);
                    log_info!("Authentication SUCCEEDED (fid={})", fid);
                    let _ = cb.onAuthenticationSucceeded(fid, &hat);
                    if !self.is_screen_on() {
                        crate::input::wake_display_pipeline();
                    }
                } else {
                    log_info!("Authentication FAILED");
                    let _ = cb.onAuthenticationFailed();
                }
            }
            FINGERPRINT_ACQUIRED => {
                let acq = unsafe { &*(msg.data.as_ptr() as *const fingerprint_acquired_t) };
                let (info, vendor_code) = match acq.acquired_info {
                    FINGERPRINT_ACQUIRED_GOOD => (AcquiredInfo::GOOD, 0),
                    FINGERPRINT_ACQUIRED_PARTIAL => (AcquiredInfo::PARTIAL, 0),
                    FINGERPRINT_ACQUIRED_INSUFFICIENT => (AcquiredInfo::INSUFFICIENT, 0),
                    FINGERPRINT_ACQUIRED_IMAGER_DIRTY => (AcquiredInfo::SENSOR_DIRTY, 0),
                    FINGERPRINT_ACQUIRED_TOO_SLOW => (AcquiredInfo::TOO_SLOW, 0),
                    FINGERPRINT_ACQUIRED_TOO_FAST => (AcquiredInfo::TOO_FAST, 0),
                    FINGERPRINT_ACQUIRED_VENDOR => (AcquiredInfo::VENDOR, 0),
                    1001 | 1002 | 1020 => return,
                    other => (AcquiredInfo::VENDOR, other),
                };
                let _ = cb.onAcquired(info, vendor_code);
            }
            FINGERPRINT_TEMPLATE_ENROLLING => {
                let (raw_fid, remaining) = if self.is_goodix {
                    let p = msg.data.as_ptr() as *const u32;
                    (unsafe { *p } as i32, unsafe { *p.add(1) } as i32)
                } else {
                    let e = unsafe { &*(msg.data.as_ptr() as *const fingerprint_enroll_t) };
                    (e.finger.fid as i32, e.samples_remaining as i32)
                };

                if !self.is_goodix && self.step_captured.swap(true, Ordering::SeqCst) {
                    crate::hbm::set_hbm(false);
                    self.is_finger_down.store(false, Ordering::SeqCst);
                    return;
                }

                if raw_fid != 0 {
                    self.saved_enroll_fid.store(raw_fid, Ordering::SeqCst);
                }

                self.send_goodix_cmd(0x10001, 0);
                crate::hbm::set_hbm(false);
                self.is_finger_down.store(false, Ordering::SeqCst);

                let fid = if remaining == 0 {
                    let saved = self.saved_enroll_fid.load(Ordering::SeqCst);
                    if saved != 0 { saved } else if raw_fid != 0 { raw_fid } else { 1 }
                } else {
                    raw_fid
                };

                log_info!("Enrollment progress: fid={}, remaining={}", fid, remaining);
                let _ = cb.onEnrollmentProgress(fid, remaining);
                self.rearm_gen.fetch_add(1, Ordering::SeqCst);

                if remaining == 0 {
                    crate::refresh_rate::end();
                    self.is_active.store(false, Ordering::SeqCst);
                    self.auto_session.store(false, Ordering::SeqCst);
                }
            }
            FINGERPRINT_TEMPLATE_REMOVED => {
                if self.is_goodix {
                    let ids = goodix_template_ids(&msg.data);
                    if self.remove_pending.swap(false, Ordering::SeqCst) {
                        log_info!("Removal confirmed: {:?}", ids);
                        let _ = cb.onEnrollmentsRemoved(&ids);
                    }
                    return;
                }
                let rem = unsafe { &*(msg.data.as_ptr() as *const fingerprint_removed_t) };
                self.remove_pending.store(false, Ordering::SeqCst);
                if rem.finger.fid != 0 {
                    let _ = cb.onEnrollmentsRemoved(&[rem.finger.fid as i32]);
                }
            }
            FINGERPRINT_TEMPLATE_ENUMERATING => {
                let mut state = self.enumeration.lock();
                if self.is_goodix {
                    state.accept(&goodix_template_ids(&msg.data), true);
                } else {
                    let e = unsafe { &*(msg.data.as_ptr() as *const fingerprint_enroll_t) };
                    state.accept(&[e.finger.fid as i32], e.samples_remaining == 0);
                }
                if state.complete {
                    self.enumeration_changed.notify_one();
                }
            }
            FINGERPRINT_ERROR => {
                crate::refresh_rate::end();
                let err_code = unsafe { *(msg.data.as_ptr() as *const i32) };
                self.is_finger_down.store(false, Ordering::SeqCst);
                crate::hbm::set_hbm(false);
                self.is_active.store(false, Ordering::SeqCst);
                self.auto_session.store(false, Ordering::SeqCst);
                self.send_goodix_cmd(0x10001, 0);

                let (err, vendor_code) = match err_code {
                    FINGERPRINT_ERROR_HW_UNAVAILABLE => (Error::HW_UNAVAILABLE, 0),
                    FINGERPRINT_ERROR_UNABLE_TO_PROCESS => (Error::UNABLE_TO_PROCESS, 0),
                    FINGERPRINT_ERROR_TIMEOUT => (Error::TIMEOUT, 0),
                    FINGERPRINT_ERROR_NO_SPACE => (Error::NO_SPACE, 0),
                    FINGERPRINT_ERROR_CANCELED => (Error::CANCELED, 0),
                    FINGERPRINT_ERROR_UNABLE_TO_REMOVE => (Error::UNABLE_TO_REMOVE, 0),
                    FINGERPRINT_ERROR_LOCKOUT => (Error::VENDOR, 7),
                    other => (Error::VENDOR, other),
                };
                log_warn!("Fingerprint error: {:?} (vendor={})", err, vendor_code);
                let _ = cb.onError(err, vendor_code);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(ids: &[i32]) -> [u8; 96] {
        let mut data = [0; 96];
        for (i, id) in ids.iter().enumerate() {
            data[i * 4..i * 4 + 4].copy_from_slice(&id.to_ne_bytes());
        }
        data
    }

    #[test]
    fn goodix_enumeration_preserves_both_enrollments() {
        let data = payload(&[1630225287, 847322901]);
        let mut state = EnrollmentEnumeration::default();
        state.start();
        state.accept(&goodix_template_ids(&data), true);
        assert_eq!(state.finish(0), Some(vec![1630225287, 847322901]));
    }

    #[test]
    fn goodix_batch_handles_five_ids_and_zero_padding() {
        assert_eq!(goodix_template_ids(&payload(&[11, 22, 33, 44, 55, 66])), vec![11, 22, 33, 44, 55]);
        assert_eq!(goodix_template_ids(&payload(&[11, 0, 22, 11])), vec![11, 22]);
        assert!(goodix_template_ids(&payload(&[])).is_empty());
    }

    #[test]
    fn incomplete_enumeration_never_reports_partial_list() {
        let mut state = EnrollmentEnumeration::default();
        state.start();
        state.accept(&[11], false);
        assert_eq!(state.finish(0), None);
        state.accept(&[22], true);
        assert_eq!(state.ids, vec![11]);
        assert!(!state.complete);
    }

    #[test]
    fn vendor_failure_does_not_report_empty_list() {
        let mut state = EnrollmentEnumeration::default();
        state.start();
        state.accept(&[], true);
        assert_eq!(state.finish(-1), None);
        state.start();
        state.accept(&[], true);
        assert_eq!(state.finish(0), Some(vec![]));
    }

    unsafe extern "C" fn get_id(_device: *mut fingerprint_device_t) -> u64 {
        0x123456789abcdef0
    }
    unsafe extern "C" fn invalidate_id(_device: *mut fingerprint_device_t) -> u64 {
        0xfedcba9876543210
    }

    #[test]
    fn authenticator_id_uses_goodix_vtable_offsets() {
        let mut device: goodix_fingerprint_device_t = unsafe { std::mem::zeroed() };
        device.get_authenticator_id = Some(get_id);
        device.invalidate_authenticator_id = Some(invalidate_id);
        let ptr = &mut device as *mut _ as *mut fingerprint_device_t;
        unsafe {
            assert_eq!(read_authenticator_id(ptr, true, false), 0x123456789abcdef0);
            assert_eq!(read_authenticator_id(ptr, true, true), 0xfedcba9876543210);
        }
    }
}
