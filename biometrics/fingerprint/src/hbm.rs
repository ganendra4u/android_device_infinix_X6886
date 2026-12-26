use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use parking_lot::Mutex;
use crate::{log_info, log_warn};

const TRAN_LCM_HBM_STATE: &str = "/sys/kernel/tran_display/lcm_hbm_state";
const HBM_SAFETY_TIMEOUT_MS: u64 = 3_000;

static HBM_LOCK: Mutex<()> = Mutex::new(());
static HBM_ENABLED: AtomicBool = AtomicBool::new(false);
static HBM_GENERATION: AtomicU64 = AtomicU64::new(0);

fn write_node(enabled: bool) {
    let val = if enabled { b"1\n" } else { b"0\n" };
    if let Err(e) = fs::write(TRAN_LCM_HBM_STATE, val) {
        log_warn!("Failed to write {} to {}: {}", enabled as u8, TRAN_LCM_HBM_STATE, e);
        return;
    }
    if enabled {
        std::thread::sleep(Duration::from_millis(30));
        let _ = fs::write(TRAN_LCM_HBM_STATE, val);
    }
}

fn force_off_if_generation(expected: u64) {
    let _guard = HBM_LOCK.lock();
    if HBM_GENERATION.load(Ordering::SeqCst) != expected {
        return;
    }
    HBM_GENERATION.fetch_add(1, Ordering::SeqCst);
    if HBM_ENABLED.swap(false, Ordering::SeqCst) {
        log_warn!("HBM safety watchdog: forcing off after {}ms", HBM_SAFETY_TIMEOUT_MS);
        write_node(false);
    }
}

pub fn is_enabled() -> bool {
    HBM_ENABLED.load(Ordering::SeqCst)
}

pub fn set_hbm(enabled: bool) {
    let _guard = HBM_LOCK.lock();
    let generation = HBM_GENERATION.fetch_add(1, Ordering::SeqCst).wrapping_add(1);

    if enabled {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(HBM_SAFETY_TIMEOUT_MS));
            force_off_if_generation(generation);
        });
    }

    write_node(enabled);

    let prev = HBM_ENABLED.swap(enabled, Ordering::SeqCst);
    if prev != enabled {
        log_info!("LCM HBM {}", if enabled { "enabled" } else { "disabled" });
    }
}
