// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop integration that needs no window: the tray icon
//! (StatusNotifierItem over D-Bus), notifications
//! (org.freedesktop.Notifications) and the settings file. Linux only; the
//! rest of the app checks `tray::start`'s result and says what is missing.

use std::path::PathBuf;

/// Settings kept between runs: paths and preferences, never secrets.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub vault_dir: String,
    pub key: String,
    pub mountpoint: String,
    pub profile: String,
    pub notifications: bool,
    /// Notifications and the tray never name a vault or a path.
    pub discreet: bool,
}

impl Settings {
    fn path() -> Option<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(v) => PathBuf::from(v),
            None => vault::util::home_dir()?.join(".config"),
        };
        Some(base.join("vault").join("desktop.json"))
    }

    /// The saved settings over `defaults`; anything unreadable is ignored.
    pub fn load(defaults: Settings) -> Settings {
        let Some(v) = Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            return defaults;
        };
        let s = |k: &str, d: String| v.get(k).and_then(|x| x.as_str()).map(str::to_string).unwrap_or(d);
        let b = |k: &str, d: bool| v.get(k).and_then(|x| x.as_bool()).unwrap_or(d);
        Settings {
            vault_dir: s("vault_dir", defaults.vault_dir),
            key: s("key", defaults.key),
            mountpoint: s("mountpoint", defaults.mountpoint),
            profile: s("profile", defaults.profile),
            notifications: b("notifications", defaults.notifications),
            discreet: b("discreet", defaults.discreet),
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let p = Self::path().ok_or("no home directory")?;
        let dir = p.parent().ok_or("no settings directory")?;
        vault::platform::fs::create_private_dir_all(dir).map_err(|e| e.to_string())?;
        let v = serde_json::json!({
            "vault_dir": self.vault_dir, "key": self.key, "mountpoint": self.mountpoint,
            "profile": self.profile, "notifications": self.notifications, "discreet": self.discreet,
        });
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&v).expect("json")).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "linux")]
pub mod notify {
    use std::collections::HashMap;
    use zbus::zvariant::Value;

    /// Shows a desktop notification; neutral wording is the caller's job.
    pub fn send(conn: &zbus::blocking::Connection, summary: &str, body: &str) -> Result<u32, String> {
        let hints: HashMap<&str, Value<'_>> = HashMap::new();
        conn.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("Vault", 0u32, "", summary, body, Vec::<&str>::new(), hints, 8000i32),
        )
        .and_then(|m| m.body().deserialize::<u32>())
        .map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "linux")]
pub mod tray {
    use zbus::zvariant::OwnedObjectPath;

    pub const PATH: &str = "/StatusNotifierItem";
    type Pixmap = Vec<(i32, i32, Vec<u8>)>;

    struct Item {
        icon: Pixmap,
        activate: Box<dyn Fn() + Send + Sync>,
    }

    /// The StatusNotifierItem interface: an icon that opens the window when
    /// clicked. No menu (that would need com.canonical.dbusmenu).
    #[zbus::interface(name = "org.kde.StatusNotifierItem")]
    impl Item {
        #[zbus(property)]
        fn category(&self) -> String {
            "ApplicationStatus".into()
        }
        #[zbus(property)]
        fn id(&self) -> String {
            "vault".into()
        }
        #[zbus(property)]
        fn title(&self) -> String {
            "Vault".into()
        }
        #[zbus(property)]
        fn status(&self) -> String {
            "Active".into()
        }
        #[zbus(property)]
        fn icon_name(&self) -> String {
            String::new()
        }
        #[zbus(property)]
        fn icon_pixmap(&self) -> Pixmap {
            self.icon.clone()
        }
        #[zbus(property)]
        fn item_is_menu(&self) -> bool {
            false
        }
        #[zbus(property)]
        fn menu(&self) -> OwnedObjectPath {
            OwnedObjectPath::try_from("/NO_DBUSMENU").expect("valid path")
        }
        fn activate(&self, _x: i32, _y: i32) {
            (self.activate)();
        }
        fn secondary_activate(&self, _x: i32, _y: i32) {
            (self.activate)();
        }
        fn context_menu(&self, _x: i32, _y: i32) {
            (self.activate)();
        }
        fn scroll(&self, _delta: i32, _orientation: String) {}
    }

    /// RGBA rows to the ARGB32 (network byte order) the protocol wants.
    pub fn argb(rgba: &[u8], w: i32, h: i32) -> Pixmap {
        let px = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
        vec![(w, h, px)]
    }

    /// Publishes the tray icon on `conn`'s bus and registers it with the
    /// desktop's StatusNotifierWatcher. Fails when there is no tray host.
    /// The connection must be kept alive for the icon to stay.
    pub fn start(conn: &zbus::blocking::Connection, icon: Pixmap, activate: Box<dyn Fn() + Send + Sync>) -> Result<String, String> {
        let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        conn.object_server().at(PATH, Item { icon, activate }).map_err(|e| e.to_string())?;
        conn.request_name(name.as_str()).map_err(|e| e.to_string())?;
        conn.call_method(
            Some("org.kde.StatusNotifierWatcher"),
            "/StatusNotifierWatcher",
            Some("org.kde.StatusNotifierWatcher"),
            "RegisterStatusNotifierItem",
            &(name.as_str(),),
        )
        .map_err(|e| format!("no system tray is available ({e})"))?;
        Ok(name)
    }
}

/// What to tell the user about a change in the mounts, if anything.
/// Neutral by default: no names unless `discreet` is off.
pub fn events(before: &[(PathBuf, Option<u64>)], after: &[(PathBuf, Option<u64>)], discreet: bool) -> Vec<(String, String)> {
    let name = |p: &PathBuf| {
        if discreet {
            "A vault".to_string()
        } else {
            p.file_name()
                .map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
        }
    };
    let mut out = Vec::new();
    for (m, _) in before {
        if !after.iter().any(|(a, _)| a == m) {
            out.push(("Vault locked".into(), format!("{} was locked.", name(m))));
        }
    }
    for (m, left) in after {
        let was = before.iter().find(|(b, _)| b == m).and_then(|(_, l)| *l);
        if let (Some(was), Some(now)) = (was, *left)
            && was > 300
            && now <= 300
        {
            out.push(("Vault locking soon".into(), format!("{} locks in 5 minutes.", name(m))));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_events_are_neutral_when_discreet() {
        let a = PathBuf::from("/home/a/Secret Project");
        let before = vec![(a.clone(), Some(301))];
        let soon = vec![(a.clone(), Some(299))];
        let e = events(&before, &soon, true);
        assert_eq!(
            e,
            vec![("Vault locking soon".to_string(), "A vault locks in 5 minutes.".to_string())]
        );
        assert!(events(&soon, &soon, true).is_empty(), "once");
        let gone = events(&soon, &[], true);
        assert_eq!(gone[0].1, "A vault was locked.");
        assert!(!gone[0].1.contains("Secret"));
        assert_eq!(events(&soon, &[], false)[0].1, "Secret Project was locked.");
    }

    /// The tray against a stand-in StatusNotifierWatcher on a private bus.
    #[cfg(target_os = "linux")]
    #[test]
    fn tray_registers_and_activates() {
        use std::io::BufRead;
        use std::sync::{Arc, Mutex};
        /// Killed however the test ends.
        struct Bus(std::process::Child);
        impl Drop for Bus {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let Ok(child) = std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("SKIPPED: dbus-daemon is not available");
            return;
        };
        let mut bus = Bus(child);
        let mut addr = String::new();
        std::io::BufReader::new(bus.0.stdout.take().unwrap()).read_line(&mut addr).unwrap();
        let addr = addr.trim().to_string();
        let connect = || {
            zbus::blocking::connection::Builder::address(addr.as_str())
                .unwrap()
                .build()
                .unwrap()
        };

        struct Watcher(Arc<Mutex<Vec<String>>>);
        #[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
        impl Watcher {
            fn register_status_notifier_item(&self, service: String) {
                self.0.lock().unwrap().push(service);
            }
        }
        let registered = Arc::new(Mutex::new(Vec::new()));
        let host = connect();
        host.object_server()
            .at("/StatusNotifierWatcher", Watcher(Arc::clone(&registered)))
            .unwrap();
        host.request_name("org.kde.StatusNotifierWatcher").unwrap();

        let app = connect();
        let clicked = Arc::new(Mutex::new(0));
        let c = Arc::clone(&clicked);
        let icon = tray::argb(&[1, 2, 3, 4, 5, 6, 7, 8], 2, 1);
        let name = tray::start(&app, icon, Box::new(move || *c.lock().unwrap() += 1)).unwrap();
        assert_eq!(*registered.lock().unwrap(), vec![name.clone()]);

        let p = zbus::blocking::Proxy::new(&host, name.as_str(), tray::PATH, "org.kde.StatusNotifierItem").unwrap();
        assert_eq!(p.get_property::<String>("Id").unwrap(), "vault");
        let px: Vec<(i32, i32, Vec<u8>)> = p.get_property("IconPixmap").unwrap();
        assert_eq!(px, vec![(2, 1, vec![4, 1, 2, 3, 8, 5, 6, 7])], "RGBA to ARGB");
        p.call_method("Activate", &(0i32, 0i32)).unwrap();
        assert_eq!(*clicked.lock().unwrap(), 1);

        // No tray host: a clear error, not a hang.
        host.release_name("org.kde.StatusNotifierWatcher").unwrap();
        let lonely = connect();
        assert!(
            tray::start(&lonely, Vec::new(), Box::new(|| ()))
                .unwrap_err()
                .contains("no system tray")
        );
    }
}
