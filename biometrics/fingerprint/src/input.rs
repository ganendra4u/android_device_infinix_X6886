use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use parking_lot::Mutex;
use crate::{log_debug, log_info, log_warn};

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_ABS: u16 = 0x03;
const FOD_KEYCODE: u16 = 195; // 0x00c3 FocalTech FOD key
const KEY_GESTURE_38: u16 = 38;
const KEY_F20: u16 = 190;
const KEY_F13: u16 = 183;
const KEY_POWER: u16 = 116;
const KEY_WAKEUP: u16 = 143;
const BTN_TOUCH: u16 = 330;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
const SYN_REPORT: u16 = 0;

const FTS_GESTURE_MODE: &str = "/sys/class/input/event4/device/device/fts_gesture_mode";
const FTS_GESTURE_BUF: &str = "/sys/class/input/event4/device/device/fts_gesture_buf";
const WAKELOCK_NAME: &str = "fod_aidl_wake";

const SOFOD_DELAY_MS: u64 = 10;
const SOFOD_HOLD_LIMIT_MS: u64 = 1_500;

pub const FOD_CENTER_X: i32 = 540;
pub const FOD_CENTER_Y: i32 = 2186;
pub const FOD_TOUCH_RADIUS: i32 = 140;
const FOD_TOUCH_RADIUS_SQ: i32 = FOD_TOUCH_RADIUS * FOD_TOUCH_RADIUS;

#[inline]
pub fn is_inside_fod_area(x: i32, y: i32) -> bool {
    if x < 0 || y < 0 {
        return false;
    }
    let dx = x - FOD_CENTER_X;
    let dy = y - FOD_CENTER_Y;
    (dx * dx + dy * dy) <= FOD_TOUCH_RADIUS_SQ
}

const KEY_CNT: usize = 768;
const ULONG_BITS: usize = 8 * std::mem::size_of::<libc::c_ulong>();
const KEY_WORDS: usize = (KEY_CNT + ULONG_BITS - 1) / ULONG_BITS;

#[cfg(target_os = "android")]
type IoctlReq = libc::c_int;
#[cfg(not(target_os = "android"))]
type IoctlReq = libc::c_ulong;

const EVIOCGNAME_128: IoctlReq = 0x80804506u32 as IoctlReq;
const EVIOCGBIT_KEY: IoctlReq = 0x80684521u32 as IoctlReq;

#[repr(C)]
#[derive(Debug, Copy, Clone, Default)]
struct InputEvent {
    time: libc::timeval,
    type_: u16,
    code: u16,
    value: i32,
}

impl InputEvent {
    fn new(type_: u16, code: u16, value: i32) -> Self {
        Self {
            time: libc::timeval { tv_sec: 0, tv_usec: 0 },
            type_,
            code,
            value,
        }
    }
}

fn write_input_events(dev: &mut File, events: &[InputEvent]) -> std::io::Result<()> {
    let sz = std::mem::size_of_val(events);
    let bytes = unsafe { std::slice::from_raw_parts(events.as_ptr() as *const u8, sz) };
    dev.write_all(bytes)
}

pub fn acquire_wakelock() {
    let _ = std::fs::write("/sys/power/wake_lock", WAKELOCK_NAME.as_bytes());
}

pub fn release_wakelock() {
    let _ = std::fs::write("/sys/power/wake_unlock", WAKELOCK_NAME.as_bytes());
}

static GESTURE_INITIAL_LOG: AtomicBool = AtomicBool::new(false);

pub fn ensure_gesture_fod_enabled() {
    let first = !GESTURE_INITIAL_LOG.swap(true, Ordering::SeqCst);
    if let Err(e) = std::fs::write("/proc/fingerprint_status", b"1") {
        if first {
            log_warn!("Failed to write /proc/fingerprint_status: {e}");
        }
    }
    if let Err(e) = std::fs::write("/proc/gesture_function", b"fp1") {
        if first {
            log_warn!("Failed to write /proc/gesture_function: {e}");
        }
    }
    if std::path::Path::new(FTS_GESTURE_MODE).exists() {
        if let Err(e) = std::fs::write(FTS_GESTURE_MODE, b"1") {
            if first {
                log_warn!("Failed to write {}: {e}", FTS_GESTURE_MODE);
            }
        }
    }
}

fn get_fts_gesture_point() -> Option<(i32, i32)> {
    let content = std::fs::read_to_string(FTS_GESTURE_BUF).ok()?;
    let start = content.find("0(")?;
    let slice = &content[start + 2..];
    let end = slice.find(')')?;
    let mut parts = slice[..end].split(',');
    let x: i32 = parts.next()?.trim().parse().ok()?;
    let y: i32 = parts.next()?.trim().parse().ok()?;
    Some((x, y))
}

fn test_bit(bit: usize, arr: &[libc::c_ulong]) -> bool {
    let word = bit / ULONG_BITS;
    let offset = bit % ULONG_BITS;
    word < arr.len() && ((arr[word] >> offset) & 1) != 0
}

fn get_device_name(fd: libc::c_int) -> String {
    let mut name_buf = [0u8; 128];
    let res = unsafe { libc::ioctl(fd, EVIOCGNAME_128, name_buf.as_mut_ptr()) };
    if res >= 0 {
        CStr::from_bytes_until_nul(&name_buf)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    }
}

fn get_key_bits(fd: libc::c_int) -> [libc::c_ulong; KEY_WORDS] {
    let mut key_bits = [0 as libc::c_ulong; KEY_WORDS];
    unsafe {
        libc::ioctl(fd, EVIOCGBIT_KEY, key_bits.as_mut_ptr());
    }
    key_bits
}

fn find_fod_touch_device() -> Option<(File, String)> {
    let dir = std::fs::read_dir("/dev/input").ok()?;
    for entry in dir.flatten() {
        let path = entry.path();
        if !path.file_name()?.to_string_lossy().starts_with("event") {
            continue;
        }
        let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(&path) else {
            continue;
        };
        let fd = file.as_raw_fd();
        let name = get_device_name(fd);
        let bits = get_key_bits(fd);

        if test_bit(FOD_KEYCODE as usize, &bits)
            || test_bit(KEY_GESTURE_38 as usize, &bits)
            || test_bit(KEY_F20 as usize, &bits)
            || test_bit(KEY_F13 as usize, &bits)
            || name == "mtk-tpd"
        {
            return Some((file, path.to_string_lossy().into_owned()));
        }
    }
    None
}

fn find_touchscreen_path() -> Option<String> {
    let dir = std::fs::read_dir("/dev/input").ok()?;
    for entry in dir.flatten() {
        let path = entry.path();
        if !path.file_name()?.to_string_lossy().starts_with("event") {
            continue;
        }
        if let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(&path) {
            if get_device_name(file.as_raw_fd()) == "mtk-tpd" {
                return Some(path.to_string_lossy().into_owned());
            }
        }
    }
    None
}

static LAST_WAKE_TIME: Mutex<Option<Instant>> = Mutex::new(None);

fn find_wake_key_device() -> Option<(File, u16)> {
    let dir = std::fs::read_dir("/dev/input").ok()?;
    let mut power_fallback = None;

    for entry in dir.flatten() {
        let path = entry.path();
        if !path.file_name()?.to_string_lossy().starts_with("event") {
            continue;
        }
        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&path)
        else {
            continue;
        };
        let fd = file.as_raw_fd();
        let name = get_device_name(fd);
        let bits = get_key_bits(fd);

        if name.contains("tran-keys") || test_bit(KEY_WAKEUP as usize, &bits) {
            let code = if test_bit(KEY_WAKEUP as usize, &bits) { KEY_WAKEUP } else { KEY_POWER };
            return Some((file, code));
        }
        if power_fallback.is_none() && (name.contains("pmic-keys") || (test_bit(KEY_POWER as usize, &bits) && !name.contains("tpd"))) {
            power_fallback = Some((file, KEY_POWER));
        }
    }
    power_fallback
}

pub fn wake_display_pipeline() {
    let mut last_wake = LAST_WAKE_TIME.lock();
    if let Some(t) = *last_wake {
        if t.elapsed() < Duration::from_millis(600) {
            return;
        }
    }
    *last_wake = Some(Instant::now());

    let Some((mut dev, code)) = find_wake_key_device() else {
        log_warn!("wake_display_pipeline: no wake/power key device found");
        return;
    };

    let down = [InputEvent::new(EV_KEY, code, 1), InputEvent::new(EV_SYN, SYN_REPORT, 0)];
    let up = [InputEvent::new(EV_KEY, code, 0), InputEvent::new(EV_SYN, SYN_REPORT, 0)];
    let _ = write_input_events(&mut dev, &down);
    std::thread::sleep(Duration::from_millis(15));
    let _ = write_input_events(&mut dev, &up);
    log_debug!("wake_display_pipeline: injected KEY {}", code);
}

static SOFOD_REFIRE_BUSY: AtomicBool = AtomicBool::new(false);
static SOFOD_REFIRE_CANCEL: AtomicBool = AtomicBool::new(false);
static INJECT_QUIET: Mutex<Option<Instant>> = Mutex::new(None);

fn cancel_sofod_refire() {
    SOFOD_REFIRE_CANCEL.store(true, Ordering::SeqCst);
}

fn mark_fod_key_injection() {
    *INJECT_QUIET.lock() = Some(Instant::now() + Duration::from_millis(200));
}

fn fod_key_injection_quiet() -> bool {
    INJECT_QUIET.lock().map_or(false, |t| Instant::now() < t)
}

fn refire_sofod_touch(hal: Arc<crate::hal::FingerprintHal>, default_path: &str) {
    if SOFOD_REFIRE_BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    SOFOD_REFIRE_CANCEL.store(false, Ordering::SeqCst);
    let generation = hal.capture_generation();
    let dev_path = find_touchscreen_path().unwrap_or_else(|| default_path.to_string());

    if let Err(e) = std::thread::Builder::new().name("sofod_refire".into()).spawn(move || {
        let cancelled = || {
            SOFOD_REFIRE_CANCEL.load(Ordering::SeqCst) || !hal.capture_is_current(generation)
        };
        let Ok(mut dev) = OpenOptions::new().write(true).open(&dev_path) else {
            SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
            return;
        };

        let waiting = Instant::now();
        while !crate::hbm::is_enabled() {
            if cancelled() || waiting.elapsed() >= Duration::from_millis(700) {
                SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        std::thread::sleep(Duration::from_millis(SOFOD_DELAY_MS));
        if cancelled() {
            SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
            return;
        }

        let key_up = [InputEvent::new(EV_KEY, FOD_KEYCODE, 0), InputEvent::new(EV_SYN, SYN_REPORT, 0)];
        let key_down = [InputEvent::new(EV_KEY, FOD_KEYCODE, 1), InputEvent::new(EV_SYN, SYN_REPORT, 0)];

        mark_fod_key_injection();
        let _ = write_input_events(&mut dev, &key_up);
        std::thread::sleep(Duration::from_millis(10));
        if cancelled() {
            SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
            return;
        }

        mark_fod_key_injection();
        if write_input_events(&mut dev, &key_down).is_err() {
            mark_fod_key_injection();
            let _ = write_input_events(&mut dev, &key_up);
            SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
            return;
        }

        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(SOFOD_HOLD_LIMIT_MS) && !cancelled() {
            std::thread::sleep(Duration::from_millis(10));
        }

        mark_fod_key_injection();
        let _ = write_input_events(&mut dev, &key_up);
        if hal.capture_is_current(generation) {
            hal.on_pointer_up();
        }
        SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
    }) {
        SOFOD_REFIRE_BUSY.store(false, Ordering::SeqCst);
        log_warn!("SOFOD refire spawn failed: {e}");
    }
}

pub fn start_touch_monitor(hal: Arc<crate::hal::FingerprintHal>) {
    ensure_gesture_fod_enabled();

    if let Err(e) = std::thread::Builder::new().name("fod_touch_monitor".into()).spawn(move || loop {
        ensure_gesture_fod_enabled();

        let Some((file, path)) = find_fod_touch_device() else {
            log_warn!("Waiting for FOD touch device (/dev/input/event*)...");
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };

        log_info!("FOD touch monitor active on {}", path);
        let fd = file.as_raw_fd();
        let mut is_down = false;
        let mut last_down_time = Instant::now();
        let mut last_rearm_time = Instant::now();
        let mut cur_x: i32 = -1;
        let mut cur_y: i32 = -1;
        let mut touch_active = false;

        let event_size = std::mem::size_of::<InputEvent>();
        let mut buf = vec![0u8; event_size * 16];

        loop {
            if last_rearm_time.elapsed() >= Duration::from_secs(3) {
                last_rearm_time = Instant::now();
                if !hal.is_screen_on() {
                    ensure_gesture_fod_enabled();
                }
            }

            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let ret = unsafe { libc::poll(&mut pfd, 1, 30) };

            if ret > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut f_ref = &file;
                match f_ref.read(&mut buf) {
                    Ok(bytes_read) if bytes_read >= event_size => {
                        for chunk in buf[..bytes_read].chunks_exact(event_size) {
                            let event: InputEvent =
                                unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const InputEvent) };

                            if event.type_ == EV_KEY && event.code == FOD_KEYCODE && fod_key_injection_quiet() {
                                continue;
                            }

                            match event.type_ {
                                EV_ABS => match event.code {
                                    ABS_MT_POSITION_X => {
                                        cur_x = if event.value > 1080 { event.value / 16 } else { event.value };
                                    }
                                    ABS_MT_POSITION_Y => {
                                        cur_y = if event.value > 2436 { event.value / 16 } else { event.value };
                                    }
                                    ABS_MT_TRACKING_ID => {
                                        if event.value == -1 {
                                            cancel_sofod_refire();
                                            touch_active = false;
                                            cur_x = -1;
                                            cur_y = -1;
                                            if is_down {
                                                is_down = false;
                                                hal.on_pointer_up();
                                                release_wakelock();
                                            }
                                        } else {
                                            touch_active = true;
                                        }
                                    }
                                    _ => {}
                                },
                                EV_KEY => match event.code {
                                    FOD_KEYCODE | KEY_GESTURE_38 | KEY_F20 | KEY_F13 if event.value == 1 => {
                                        let screen_on = hal.is_screen_on();
                                        if screen_on && !hal.is_active() {
                                            continue;
                                        }
                                        let target = if cur_x >= 0 && cur_y >= 0 {
                                            Some((cur_x, cur_y))
                                        } else {
                                            get_fts_gesture_point()
                                        };
                                        if let Some((tx, ty)) = target {
                                            if is_inside_fod_area(tx, ty) {
                                                if !screen_on {
                                                    acquire_wakelock();
                                                }
                                                is_down = true;
                                                last_down_time = Instant::now();
                                                hal.on_pointer_down(tx, ty);
                                                if !screen_on {
                                                    refire_sofod_touch(hal.clone(), &path);
                                                }
                                            }
                                        }
                                    }
                                    BTN_TOUCH => {
                                        if event.value == 1 {
                                            touch_active = true;
                                        } else if event.value == 0 {
                                            cancel_sofod_refire();
                                            touch_active = false;
                                            cur_x = -1;
                                            cur_y = -1;
                                            if is_down {
                                                is_down = false;
                                                hal.on_pointer_up();
                                                release_wakelock();
                                            }
                                        }
                                    }
                                    _ => {}
                                },
                                EV_SYN if event.code == SYN_REPORT => {
                                    if touch_active && !is_down && !hal.is_screen_on() && is_inside_fod_area(cur_x, cur_y) {
                                        is_down = true;
                                        last_down_time = Instant::now();
                                        hal.on_pointer_down(cur_x, cur_y);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        log_warn!("Touch device read error: {e}; reopening...");
                        break;
                    }
                }
            } else if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    log_warn!("Touch device poll error: {err}; reopening...");
                    break;
                }
            }

            if is_down && !hal.is_finger_down() {
                is_down = false;
                release_wakelock();
            }

            let wd_ms = if hal.is_active() && hal.is_finger_held() { 12_000 } else { 1_500 };
            if is_down && last_down_time.elapsed() >= Duration::from_millis(wd_ms) {
                log_warn!("FOD touch watchdog ({}ms) -> releasing HBM", wd_ms);
                is_down = false;
                hal.on_pointer_up();
                release_wakelock();
            }
        }

        if is_down {
            hal.on_pointer_up();
            release_wakelock();
        }
        std::thread::sleep(Duration::from_secs(1));
    }) {
        log_warn!("Failed to spawn fod_touch_monitor: {e}");
    }
}
