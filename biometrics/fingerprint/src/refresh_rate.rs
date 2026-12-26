//! AOSP/Lunaris FOD session refresh rate policy (locks to 120 Hz during active FOD).
//! Settings operations run on a dedicated worker thread via the persistent app_process helper.
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{mpsc, OnceLock};

const JOURNAL: &str = "/data/vendor/goodix/fod-refresh-rate.state";
const HELPER: &str = "/data/vendor/goodix/fod-refresh-settings.dex";
const HELPER_DEX: &[u8] = include_bytes!("../prebuilt/fod-refresh-settings.dex");

// AOSP / Lunaris OS uses system peak_refresh_rate and min_refresh_rate.
// Apply peak first (raise ceiling), then min (raise floor).
// Restore in reverse order (lower floor first, then lower ceiling).
const SETTINGS: [(&str, &str, &str); 2] = [
    ("system", "peak_refresh_rate", "120.0"),
    ("system", "min_refresh_rate", "120.0"),
];

#[cfg(target_os = "android")]
fn fod_120hz_enabled() -> bool {
    extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    }
    const KEY: &[u8] = b"persist.vendor.fingerprint.fod_120hz\0";
    let mut buf = [0u8; 92];
    let len = unsafe {
        __system_property_get(
            KEY.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_char,
        )
    };
    if len <= 0 {
        return true;
    }
    String::from_utf8_lossy(&buf[..len as usize]).trim() != "0"
}

#[cfg(not(target_os = "android"))]
fn fod_120hz_enabled() -> bool {
    true
}

trait Settings {
    fn get(&mut self, user: i32, index: usize) -> io::Result<String>;
    fn put(&mut self, user: i32, index: usize, value: &str) -> io::Result<()>;
}

struct Helper {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Helper {
    fn start() -> io::Result<Self> {
        let mut child = Command::new("/system/bin/app_process")
            .env("CLASSPATH", HELPER)
            .args(["/system/bin", "com.mahiro.fod.FodRefreshSettings"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut helper = Self { child, input, output };
        helper.request("PING")?;
        Ok(helper)
    }

    fn request(&mut self, request: &str) -> io::Result<String> {
        writeln!(self.input, "{request}")?;
        self.input.flush()?;
        let mut fd = libc::pollfd {
            fd: self.output.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let result = unsafe { libc::poll(&mut fd, 1, 5000) };
            if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if result <= 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "FOD settings helper timeout"));
            }
            break;
        }
        let mut line = String::new();
        if self.output.read_line(&mut line)? == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "FOD settings helper exited"));
        }
        let line = line.trim_end_matches(['\n', '\r']);
        line.strip_prefix("OK\t")
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other(format!("FOD settings helper: {line}")))
    }
}

#[derive(Default)]
struct AndroidSettings {
    helper: Option<Helper>,
}

impl AndroidSettings {
    fn request(&mut self, request: &str) -> io::Result<String> {
        if self.helper.is_none() {
            self.helper = Some(Helper::start()?);
        }
        let result = self.helper.as_mut().unwrap().request(request);
        if result.is_err() {
            self.helper = None;
        }
        result
    }
}

impl Settings for AndroidSettings {
    fn get(&mut self, user: i32, index: usize) -> io::Result<String> {
        let (ns, key, _) = SETTINGS[index];
        self.request(&format!("GET\t{user}\t{ns}\t{key}"))
    }

    fn put(&mut self, user: i32, index: usize, value: &str) -> io::Result<()> {
        if value.contains(['\t', '\n', '\r']) {
            return Err(io::Error::other("invalid setting value"));
        }
        let (ns, key, _) = SETTINGS[index];
        self.request(&format!("PUT\t{user}\t{ns}\t{key}\t{value}"))?;
        if self.get(user, index)? != value {
            return Err(io::Error::other("refresh setting did not take effect"));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Snapshot {
    user: i32,
    values: Vec<String>,
}

struct Policy<S> {
    settings: S,
    journal: PathBuf,
    saved: Option<Snapshot>,
    active_user: Option<i32>,
}

impl<S: Settings> Policy<S> {
    fn new(settings: S, journal: &Path) -> io::Result<Self> {
        let saved = match fs::read_to_string(journal) {
            Ok(text) => {
                let mut lines = text.lines();
                let user = lines
                    .next()
                    .and_then(|s| s.parse::<i32>().ok())
                    .filter(|u| *u >= 0)
                    .ok_or_else(|| io::Error::other("invalid refresh journal user"))?;
                let values: Vec<_> = lines.map(str::to_owned).collect();
                if values.len() != SETTINGS.len() {
                    return Err(io::Error::other("invalid refresh journal values"));
                }
                Some(Snapshot { user, values })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            settings,
            journal: journal.to_owned(),
            saved,
            active_user: None,
        })
    }

    fn save(&mut self, snapshot: Snapshot) -> io::Result<()> {
        if let Some(parent) = self.journal.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp = self.journal.with_extension("tmp");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        writeln!(file, "{}", snapshot.user)?;
        for value in &snapshot.values {
            if value.contains(['\n', '\r']) {
                return Err(io::Error::other("invalid setting value"));
            }
            writeln!(file, "{value}")?;
        }
        file.sync_all()?;
        fs::rename(temp, &self.journal)?;
        self.saved = Some(snapshot);
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        self.active_user = None;
        let Some(snapshot) = self.saved.clone() else {
            return Ok(());
        };
        let mut error = None;
        // Restore min_refresh_rate before peak_refresh_rate.
        for (i, &(_, _, forced)) in SETTINGS.iter().enumerate().rev() {
            let res = (|| {
                if self.settings.get(snapshot.user, i)? == forced {
                    self.settings.put(snapshot.user, i, &snapshot.values[i])?;
                }
                Ok::<_, io::Error>(())
            })();
            if let Err(e) = res {
                error = Some(e);
            }
        }
        if let Some(e) = error {
            return Err(e);
        }
        fs::remove_file(&self.journal)?;
        self.saved = None;
        Ok(())
    }

    fn begin(&mut self, user: i32) -> io::Result<()> {
        if self.active_user == Some(user) {
            return Ok(());
        }
        self.restore()?;
        let values = (0..SETTINGS.len())
            .map(|i| self.settings.get(user, i))
            .collect::<io::Result<Vec<_>>>()?;
        self.save(Snapshot { user, values })?;
        for (i, &(_, _, value)) in SETTINGS.iter().enumerate() {
            if let Err(e) = self.settings.put(user, i, value) {
                let _ = self.restore();
                return Err(e);
            }
        }
        self.active_user = Some(user);
        Ok(())
    }
}

fn sender() -> Option<&'static mpsc::Sender<Option<i32>>> {
    static WORKER: OnceLock<Option<mpsc::Sender<Option<i32>>>> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            let enabled = fod_120hz_enabled();
            if !enabled && !Path::new(JOURNAL).exists() {
                return None;
            }
            let (tx, rx) = mpsc::channel();
            std::thread::Builder::new()
                .name("fod_refresh_rate".into())
                .spawn(move || {
                    let prepare_helper = || -> io::Result<()> {
                        fs::create_dir_all("/data/vendor/goodix")?;
                        let temp = Path::new(HELPER).with_extension("tmp");
                        let _ = fs::remove_file(&temp);
                        fs::write(&temp, HELPER_DEX)?;
                        fs::set_permissions(&temp, fs::Permissions::from_mode(0o444))?;
                        fs::rename(temp, HELPER)?;
                        Ok(())
                    };
                    if let Err(e) = prepare_helper() {
                        crate::log_warn!("FOD refresh helper init: {e}");
                        return;
                    }
                    let mut policy = match Policy::new(AndroidSettings::default(), Path::new(JOURNAL)) {
                        Ok(p) => p,
                        Err(e) => {
                            crate::log_warn!("FOD refresh init: {e}");
                            return;
                        }
                    };
                    if let Err(e) = policy.settings.request("PING") {
                        crate::log_warn!("FOD refresh helper warmup: {e}");
                    }
                    if let Err(e) = policy.restore() {
                        crate::log_warn!("FOD refresh recovery: {e}");
                    }
                    while let Ok(mut target) = rx.recv() {
                        for next in rx.try_iter() {
                            target = next;
                        }
                        let started = std::time::Instant::now();
                        let result = match target {
                            Some(user) if enabled => policy.begin(user),
                            _ => policy.restore(),
                        };
                        match result {
                            Ok(()) => crate::log_info!(
                                "FOD refresh: user={target:?}, lock_120hz={}, elapsed={}ms",
                                enabled && target.is_some(),
                                started.elapsed().as_millis()
                            ),
                            Err(e) => crate::log_warn!("FOD refresh policy failed: {e}"),
                        }
                    }
                    let _ = policy.restore();
                })
                .ok()?;
            Some(tx)
        })
        .as_ref()
}

pub fn init() {
    let _ = sender();
}

pub fn begin(user: i32) {
    if user >= 0 {
        if let Some(tx) = sender() {
            let _ = tx.send(Some(user));
        }
    }
}

pub fn end() {
    if let Some(tx) = sender() {
        let _ = tx.send(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeSettings {
        values: HashMap<(i32, usize), String>,
        fail_once: Option<usize>,
    }

    impl Settings for FakeSettings {
        fn get(&mut self, user: i32, index: usize) -> io::Result<String> {
            Ok(self.values.get(&(user, index)).cloned().unwrap_or_else(|| "null".into()))
        }
        fn put(&mut self, user: i32, index: usize, value: &str) -> io::Result<()> {
            if self.fail_once == Some(index) {
                self.fail_once = None;
                return Err(io::Error::other("denied"));
            }
            self.values.insert((user, index), value.into());
            Ok(())
        }
    }

    fn policy(name: &str) -> Policy<FakeSettings> {
        let path = std::env::temp_dir().join(format!("fod-refresh-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut settings = FakeSettings::default();
        settings.values.insert((0, 0), "90.0".into());
        settings.values.insert((0, 1), "90.0".into());
        Policy::new(settings, &path).unwrap()
    }

    #[test]
    fn repeated_begin_preserves_original_and_user_changes() {
        let mut p = policy("repeat");
        p.begin(0).unwrap();
        p.begin(0).unwrap();
        p.settings.values.insert((0, 0), "60.0".into());
        p.restore().unwrap();
        assert_eq!(p.settings.get(0, 0).unwrap(), "60.0");
        assert_eq!(p.settings.get(0, 1).unwrap(), "90.0");
        assert!(!p.journal.exists());
    }

    #[test]
    fn partial_apply_failure_rolls_back() {
        let mut p = policy("rollback");
        p.settings.fail_once = Some(1);
        assert!(p.begin(0).is_err());
        assert_eq!(p.settings.get(0, 0).unwrap(), "90.0");
        assert_eq!(p.settings.get(0, 1).unwrap(), "90.0");
        assert!(p.saved.is_none());
    }

    #[test]
    fn service_restart_recovers_journal() {
        let mut p = policy("restart");
        p.begin(0).unwrap();
        let mut recovered = Policy::new(p.settings, &p.journal).unwrap();
        recovered.restore().unwrap();
        assert_eq!(recovered.settings.get(0, 0).unwrap(), "90.0");
        assert_eq!(recovered.settings.get(0, 1).unwrap(), "90.0");
    }

    #[test]
    fn switching_users_restores_previous_user() {
        let mut p = policy("users");
        p.begin(0).unwrap();
        p.begin(10).unwrap();
        assert_eq!(p.settings.get(0, 0).unwrap(), "90.0");
        assert_eq!(p.settings.get(10, 0).unwrap(), "120.0");
        p.restore().unwrap();
        assert_eq!(p.settings.get(10, 0).unwrap(), "null");
    }
}
