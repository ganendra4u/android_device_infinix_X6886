use std::sync::Arc;
use parking_lot::Mutex;
use rsbinder::Strong;

use crate::android::hardware::biometrics::common::CommonProps::CommonProps;
use crate::android::hardware::biometrics::common::ICancellationSignal::{
    BnCancellationSignal, ICancellationSignal,
};
use crate::android::hardware::biometrics::common::OperationContext::OperationContext;
use crate::android::hardware::biometrics::fingerprint::Error::Error;
use crate::android::hardware::biometrics::fingerprint::FingerprintSensorType::FingerprintSensorType;
use crate::android::hardware::biometrics::fingerprint::IFingerprint::IFingerprint;
use crate::android::hardware::biometrics::fingerprint::ISession::{BnSession, ISession};
use crate::android::hardware::biometrics::fingerprint::ISessionCallback::ISessionCallback;
use crate::android::hardware::biometrics::fingerprint::PointerContext::PointerContext;
use crate::android::hardware::biometrics::fingerprint::SensorLocation::SensorLocation;
use crate::android::hardware::biometrics::fingerprint::SensorProps::SensorProps;
use crate::android::hardware::biometrics::fingerprint::SensorShape::SensorShape;
use crate::android::hardware::keymaster::HardwareAuthToken::HardwareAuthToken;
use crate::hal::{hw_auth_token_t, FingerprintHal};
use crate::input::{FOD_CENTER_X, FOD_CENTER_Y};
use crate::{log_debug, log_error, log_info, log_warn, COMMON_INTERFACE_HASH, COMMON_INTERFACE_VERSION};

const DEFAULT_SENSOR_RADIUS: i32 = 85;
const GOODIX_STORE_PATH: &str = "/data/vendor/goodix";

#[cfg(target_os = "android")]
fn prop_i32(key: &[u8], default: i32) -> i32 {
    extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    }
    let mut buf = [0u8; 92];
    let len = unsafe {
        __system_property_get(
            key.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_char,
        )
    };
    if len > 0 {
        if let Ok(v) = String::from_utf8_lossy(&buf[..len as usize]).trim().parse::<i32>() {
            return v;
        }
    }
    default
}

#[cfg(not(target_os = "android"))]
fn prop_i32(_key: &[u8], default: i32) -> i32 {
    default
}

pub struct CancellationSignalService {
    hal: Option<Arc<FingerprintHal>>,
}

impl CancellationSignalService {
    pub fn new(hal: Option<Arc<FingerprintHal>>) -> Self {
        Self { hal }
    }
}

impl rsbinder::Interface for CancellationSignalService {}

impl ICancellationSignal for CancellationSignalService {
    fn r#cancel(&self) -> rsbinder::BinderResult<()> {
        log_debug!("ICancellationSignal::cancel");
        if let Some(ref hal) = self.hal {
            hal.cancel();
        }
        Ok(())
    }

    fn r#getInterfaceVersion(&self) -> rsbinder::BinderResult<i32> {
        Ok(COMMON_INTERFACE_VERSION)
    }

    fn r#getInterfaceHash(&self) -> rsbinder::BinderResult<String> {
        Ok(COMMON_INTERFACE_HASH.to_string())
    }
}

pub struct SessionService {
    user_id: i32,
    cb: Strong<dyn ISessionCallback>,
    hal: Mutex<Option<Arc<FingerprintHal>>>,
}

impl SessionService {
    pub fn new(
        user_id: i32,
        cb: Strong<dyn ISessionCallback>,
        hal: Option<Arc<FingerprintHal>>,
    ) -> Self {
        Self {
            user_id,
            cb,
            hal: Mutex::new(hal),
        }
    }

    fn get_hal(&self) -> Option<Arc<FingerprintHal>> {
        let mut guard = self.hal.lock();
        if guard.is_none() {
            if let Ok(h) = FingerprintHal::get_instance() {
                let _ = std::fs::create_dir_all(GOODIX_STORE_PATH);
                h.set_callback(Some(self.cb.clone()));
                h.set_active_user(self.user_id, GOODIX_STORE_PATH);
                *guard = Some(h);
            }
        }
        guard.clone()
    }
}

impl rsbinder::Interface for SessionService {}

impl ISession for SessionService {
    fn r#generateChallenge(&self) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::generateChallenge");
        let cb = self.cb.clone();
        let hal_opt = self.get_hal();
        std::thread::spawn(move || {
            let challenge = match hal_opt.and_then(|h| h.pre_enroll().ok()) {
                Some(c) if c != 0 => c as i64,
                _ => {
                    let fallback = (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0x1234567887654321))
                        | 1;
                    log_warn!("pre_enroll returned 0/err; using fallback challenge 0x{:x}", fallback);
                    fallback as i64
                }
            };
            if let Err(e) = cb.onChallengeGenerated(challenge) {
                log_error!("onChallengeGenerated failed: {e}");
            }
        });
        Ok(())
    }

    fn r#revokeChallenge(&self, challenge: i64) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::revokeChallenge(0x{:x})", challenge);
        let cb = self.cb.clone();
        let hal_opt = self.get_hal();
        std::thread::spawn(move || {
            if let Some(hal) = hal_opt {
                hal.post_enroll(challenge as u64);
            }
            if let Err(e) = cb.onChallengeRevoked(challenge) {
                log_error!("onChallengeRevoked failed: {e}");
            }
        });
        Ok(())
    }

    fn r#enroll(&self, hat: &HardwareAuthToken) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        log_info!("ISession::enroll (userId={})", hat.userId);
        let hal_opt = self.get_hal();
        if let Some(ref hal) = hal_opt {
            let raw_hat = hw_auth_token_t::from_aidl(hat);
            let ret = hal.enroll(&raw_hat, 60);
            if ret != 0 {
                log_warn!("hal.enroll returned {ret}");
            }
        }
        Ok(BnCancellationSignal::new_binder(CancellationSignalService::new(hal_opt)))
    }

    fn r#authenticate(&self, operation_id: i64) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        log_info!("ISession::authenticate (op_id=0x{:x})", operation_id);
        let hal_opt = self.get_hal();
        if let Some(ref hal) = hal_opt {
            let ret = hal.authenticate(operation_id as u64);
            if ret != 0 {
                log_warn!("hal.authenticate returned {ret}");
            }
        }
        Ok(BnCancellationSignal::new_binder(CancellationSignalService::new(hal_opt)))
    }

    fn r#detectInteraction(&self) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        log_debug!("ISession::detectInteraction");
        Ok(BnCancellationSignal::new_binder(CancellationSignalService::new(self.get_hal())))
    }

    fn r#enumerateEnrollments(&self) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::enumerateEnrollments");
        let hal_opt = self.get_hal();
        let cb = self.cb.clone();
        std::thread::spawn(move || {
            if let Some(hal) = hal_opt {
                hal.enumerate();
            } else {
                let _ = cb.onError(Error::HW_UNAVAILABLE, 0);
            }
        });
        Ok(())
    }

    fn r#removeEnrollments(&self, enrollment_ids: &[i32]) -> rsbinder::BinderResult<()> {
        log_info!("ISession::removeEnrollments({:?})", enrollment_ids);
        let ids = enrollment_ids.to_vec();
        let cb = self.cb.clone();
        let hal_opt = self.get_hal();
        std::thread::spawn(move || {
            if let Some(hal) = hal_opt {
                hal.remove_enrollments(&ids);
                std::thread::sleep(std::time::Duration::from_millis(150));
                if hal.check_and_clear_remove_pending() {
                    log_warn!("Vendor HAL did not confirm removal");
                    let _ = cb.onError(Error::UNABLE_TO_REMOVE, 0);
                }
            } else {
                let _ = cb.onError(Error::HW_UNAVAILABLE, 0);
            }
        });
        Ok(())
    }

    fn r#getAuthenticatorId(&self) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::getAuthenticatorId");
        let hal_opt = self.get_hal();
        let cb = self.cb.clone();
        std::thread::spawn(move || {
            let auth_id = hal_opt.map(|h| h.get_authenticator_id()).unwrap_or(0);
            if let Err(e) = cb.onAuthenticatorIdRetrieved(auth_id as i64) {
                log_error!("onAuthenticatorIdRetrieved failed: {e}");
            }
        });
        Ok(())
    }

    fn r#invalidateAuthenticatorId(&self) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::invalidateAuthenticatorId");
        let hal_opt = self.get_hal();
        let cb = self.cb.clone();
        std::thread::spawn(move || {
            let new_auth_id = hal_opt.map(|h| h.invalidate_authenticator_id()).unwrap_or(0);
            if let Err(e) = cb.onAuthenticatorIdInvalidated(new_auth_id as i64) {
                log_error!("onAuthenticatorIdInvalidated failed: {e}");
            }
        });
        Ok(())
    }

    fn r#resetLockout(&self, _hat: &HardwareAuthToken) -> rsbinder::BinderResult<()> {
        log_debug!("ISession::resetLockout");
        let cb = self.cb.clone();
        std::thread::spawn(move || {
            if let Err(e) = cb.onLockoutCleared() {
                log_error!("onLockoutCleared failed: {e}");
            }
        });
        Ok(())
    }

    fn r#close(&self) -> rsbinder::BinderResult<()> {
        log_info!("ISession::close");
        if let Some(hal) = self.get_hal() {
            hal.cancel();
        }
        let cb = self.cb.clone();
        std::thread::spawn(move || {
            if let Err(e) = cb.onSessionClosed() {
                log_error!("onSessionClosed failed: {e}");
            }
        });
        Ok(())
    }

    fn r#onPointerDown(&self, _pointer_id: i32, x: i32, y: i32, _minor: f32, _major: f32) -> rsbinder::BinderResult<()> {
        log_debug!("onPointerDown({}, {})", x, y);
        if let Some(hal) = self.get_hal() {
            hal.on_pointer_down(x, y);
        }
        Ok(())
    }

    fn r#onPointerUp(&self, _pointer_id: i32) -> rsbinder::BinderResult<()> {
        log_debug!("onPointerUp");
        if let Some(hal) = self.get_hal() {
            hal.on_pointer_up();
        }
        Ok(())
    }

    fn r#onUiReady(&self) -> rsbinder::BinderResult<()> {
        log_debug!("onUiReady");
        if let Some(hal) = self.get_hal() {
            hal.on_ui_ready();
        }
        Ok(())
    }

    fn r#authenticateWithContext(
        &self,
        operation_id: i64,
        _context: &OperationContext,
    ) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        self.r#authenticate(operation_id)
    }

    fn r#enrollWithContext(
        &self,
        hat: &HardwareAuthToken,
        _context: &OperationContext,
    ) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        self.r#enroll(hat)
    }

    fn r#detectInteractionWithContext(
        &self,
        _context: &OperationContext,
    ) -> rsbinder::BinderResult<Strong<dyn ICancellationSignal>> {
        self.r#detectInteraction()
    }

    fn r#onPointerDownWithContext(&self, context: &PointerContext) -> rsbinder::BinderResult<()> {
        log_debug!("onPointerDownWithContext({}, {}, isAod={})", context.x, context.y, context.isAod);
        if let Some(hal) = self.get_hal() {
            hal.on_pointer_down(context.x as i32, context.y as i32);
        }
        Ok(())
    }

    fn r#onPointerUpWithContext(&self, _context: &PointerContext) -> rsbinder::BinderResult<()> {
        log_debug!("onPointerUpWithContext");
        if let Some(hal) = self.get_hal() {
            hal.on_pointer_up();
        }
        Ok(())
    }

    fn r#onContextChanged(&self, _context: &OperationContext) -> rsbinder::BinderResult<()> {
        Ok(())
    }

    fn r#onPointerCancelWithContext(&self, _context: &PointerContext) -> rsbinder::BinderResult<()> {
        log_debug!("onPointerCancelWithContext");
        if let Some(hal) = self.get_hal() {
            hal.on_pointer_up();
        }
        Ok(())
    }

    fn r#setIgnoreDisplayTouches(&self, _should_ignore: bool) -> rsbinder::BinderResult<()> {
        Ok(())
    }
}

pub struct FingerprintService;

impl FingerprintService {
    pub fn new() -> Self {
        Self
    }
}

impl rsbinder::Interface for FingerprintService {}

impl IFingerprint for FingerprintService {
    fn r#getSensorProps(&self) -> rsbinder::BinderResult<Vec<SensorProps>> {
        let x = prop_i32(b"persist.vendor.fod.x\0", FOD_CENTER_X);
        let y = prop_i32(b"persist.vendor.fod.y\0", FOD_CENTER_Y);
        let r = prop_i32(b"persist.vendor.fod.radius\0", DEFAULT_SENSOR_RADIUS);
        log_info!("IFingerprint::getSensorProps -> UNDER_DISPLAY_OPTICAL ({}, {}, r={})", x, y, r);
        Ok(vec![SensorProps {
            r#commonProps: CommonProps {
                r#sensorId: 0,
                r#sensorStrength: 2, // STRONG
                r#maxEnrollmentsPerUser: 5,
                r#componentInfo: vec![],
            },
            r#sensorType: FingerprintSensorType::UNDER_DISPLAY_OPTICAL,
            r#sensorLocations: vec![SensorLocation {
                r#displayId: 0,
                r#sensorLocationX: x,
                r#sensorLocationY: y,
                r#sensorRadius: r,
                r#display: String::new(),
                r#sensorShape: SensorShape::CIRCLE,
            }],
            r#supportsNavigationGestures: false,
            r#supportsDetectInteraction: false,
            r#halHandlesDisplayTouches: false,
            r#halControlsIllumination: false,
            r#touchDetectionParameters: None,
        }])
    }

    fn r#createSession(
        &self,
        sensor_id: i32,
        user_id: i32,
        cb: &Strong<dyn ISessionCallback>,
    ) -> rsbinder::BinderResult<Strong<dyn ISession>> {
        log_info!("IFingerprint::createSession(sensorId={}, userId={})", sensor_id, user_id);

        let mut hal_opt = FingerprintHal::get_instance().ok();
        if hal_opt.is_none() {
            for _ in 0..5 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if let Ok(h) = FingerprintHal::get_instance() {
                    hal_opt = Some(h);
                    break;
                }
            }
        }

        if let Some(ref hal) = hal_opt {
            let _ = std::fs::create_dir_all(GOODIX_STORE_PATH);
            hal.set_callback(Some(cb.clone()));
            hal.set_active_user(user_id, GOODIX_STORE_PATH);
        } else {
            log_warn!("FingerprintHal not ready yet; session created in deferred mode");
        }

        Ok(BnSession::new_binder(SessionService::new(user_id, cb.clone(), hal_opt)))
    }
}
