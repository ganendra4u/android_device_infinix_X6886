#![allow(non_snake_case)]

use fod_aidl_transsion::android::hardware::biometrics::fingerprint::IFingerprint::BnFingerprint;
use fod_aidl_transsion::service::FingerprintService;
use fod_aidl_transsion::{log_error, log_info, SERVICE_NAME};

fn main() -> anyhow::Result<()> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // Ensure clean HBM state & touch FOD gesture readiness at startup.
    fod_aidl_transsion::hbm::set_hbm(false);
    fod_aidl_transsion::refresh_rate::init();
    fod_aidl_transsion::input::ensure_gesture_fod_enabled();

    log_info!("Starting {} (Rust AIDL v3, Goodix UDFPS)...", SERVICE_NAME);

    rsbinder::ProcessState::init_default()
        .map_err(|e| anyhow::anyhow!("failed to initialize Binder ProcessState: {e}"))?;
    rsbinder::ProcessState::start_thread_pool();

    let binder = BnFingerprint::new_binder(FingerprintService::new());
    rsbinder::hub::add_service(SERVICE_NAME, binder.as_binder())?;

    log_info!("Registered {} with ServiceManager", SERVICE_NAME);

    std::thread::spawn(|| {
        match fod_aidl_transsion::hal::FingerprintHal::get_instance() {
            Ok(_) => log_info!("Goodix FingerprintHal initialized"),
            Err(e) => log_error!("FingerprintHal background init failed: {e}"),
        }
    });

    rsbinder::ProcessState::join_thread_pool()?;
    Ok(())
}
