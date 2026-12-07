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
        self.save_to(&Self::path().ok_or("no home directory")?)
    }

    /// Writes the file with mode 0600 whatever the umask: it names the
    /// vault folder, the key file and the mount point.
    fn save_to(&self, p: &std::path::Path) -> Result<(), String> {
        let dir = p.parent().ok_or("no settings directory")?;
        vault::platform::fs::create_private_dir_all(dir).map_err(|e| e.to_string())?;
        let v = serde_json::json!({
            "vault_dir": self.vault_dir, "key": self.key, "mountpoint": self.mountpoint,
            "profile": self.profile, "notifications": self.notifications, "discreet": self.discreet,
        });
        let tmp = p.with_extension("json.tmp");
        // Created anew, so a leftover from an interrupted save (or a link
        // put in its place) is replaced, never written through.
        let _ = std::fs::remove_file(&tmp);
        let mut f = vault::platform::fs::create_new_private(&tmp).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut f, &serde_json::to_vec_pretty(&v).expect("json")).map_err(|e| e.to_string())?;
        drop(f);
        std::fs::rename(&tmp, p).map_err(|e| e.to_string())
    }
}

/// The tray menu's wording, the same on every platform.
#[cfg_attr(not(any(target_os = "linux", windows, target_os = "macos")), allow(dead_code))]
pub const OPEN_LABEL: &str = "Open Vault";
#[cfg_attr(not(any(target_os = "linux", windows, target_os = "macos")), allow(dead_code))]
pub const LOCK_ALL_LABEL: &str = "Lock all";
#[cfg_attr(not(any(target_os = "linux", windows, target_os = "macos")), allow(dead_code))]
pub const QUIT_LABEL: &str = "Quit";

/// What the tray asks the application to do.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(not(any(target_os = "linux", windows, target_os = "macos")), allow(dead_code))]
pub enum Action {
    Open,
    LockAll,
    Lock(PathBuf),
    Quit,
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
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use zbus::object_server::SignalEmitter;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    pub const PATH: &str = "/StatusNotifierItem";
    pub const MENU_PATH: &str = "/MenuBar";
    type Pixmap = Vec<(i32, i32, Vec<u8>)>;
    type Props = HashMap<String, OwnedValue>;
    type Layout = (i32, Props, Vec<OwnedValue>);

    pub use super::Action;
    type Handler = Arc<dyn Fn(Action) + Send + Sync>;

    struct Item {
        icon: Pixmap,
        on: Handler,
    }

    /// The StatusNotifierItem interface: the icon opens the window; the
    /// menu is served by [`Menu`].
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
            OwnedObjectPath::try_from(MENU_PATH).expect("valid path")
        }
        fn activate(&self, _x: i32, _y: i32) {
            (self.on)(Action::Open);
        }
        fn secondary_activate(&self, _x: i32, _y: i32) {
            (self.on)(Action::Open);
        }
        fn context_menu(&self, _x: i32, _y: i32) {
            (self.on)(Action::Open);
        }
        fn scroll(&self, _delta: i32, _orientation: String) {}
    }

    /// The menu's contents: mounted vaults with the label each shows.
    #[derive(Default)]
    struct State {
        revision: u32,
        mounts: Vec<(PathBuf, String)>,
    }

    struct Menu {
        state: Arc<Mutex<State>>,
        on: Handler,
    }

    const OPEN: i32 = 1;
    const LOCK_ALL: i32 = 2;
    const QUIT: i32 = 3;
    const SEP1: i32 = 4;
    const SEP2: i32 = 5;
    /// Mount `n` is item `MOUNT + n`.
    const MOUNT: i32 = 100;

    fn props(pairs: &[(&str, Value<'_>)]) -> Props {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    OwnedValue::try_from(v.try_clone().expect("plain value")).expect("plain value"),
                )
            })
            .collect()
    }

    impl Menu {
        fn items(&self) -> Vec<(i32, Props)> {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let any = !st.mounts.is_empty();
            let mut v = vec![
                (OPEN, props(&[("label", Value::from(super::OPEN_LABEL))])),
                (SEP1, props(&[("type", Value::from("separator"))])),
            ];
            for (n, (_, label)) in st.mounts.iter().enumerate() {
                v.push((MOUNT + n as i32, props(&[("label", Value::from(format!("Lock {label}")))])));
            }
            v.push((
                LOCK_ALL,
                props(&[("label", Value::from(super::LOCK_ALL_LABEL)), ("enabled", Value::from(any))]),
            ));
            v.push((SEP2, props(&[("type", Value::from("separator"))])));
            v.push((QUIT, props(&[("label", Value::from(super::QUIT_LABEL))])));
            v
        }

        fn click(&self, id: i32) {
            let a = match id {
                OPEN => Action::Open,
                LOCK_ALL => Action::LockAll,
                QUIT => Action::Quit,
                n if n >= MOUNT => {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    match st.mounts.get((n - MOUNT) as usize) {
                        Some((p, _)) => Action::Lock(p.clone()),
                        None => return,
                    }
                }
                _ => return,
            };
            (self.on)(a);
        }
    }

    /// com.canonical.dbusmenu, version 3: a flat menu under the root.
    #[zbus::interface(name = "com.canonical.dbusmenu")]
    impl Menu {
        fn get_layout(&self, parent: i32, _depth: i32, _names: Vec<String>) -> (u32, Layout) {
            let rev = self.state.lock().unwrap_or_else(|e| e.into_inner()).revision;
            let children = if parent == 0 {
                self.items()
                    .into_iter()
                    .map(|(id, p)| OwnedValue::try_from(Value::from((id, p, Vec::<OwnedValue>::new()))).expect("plain value"))
                    .collect()
            } else {
                Vec::new()
            };
            let root = if parent == 0 {
                props(&[("children-display", Value::from("submenu"))])
            } else {
                self.items()
                    .into_iter()
                    .find(|(id, _)| *id == parent)
                    .map(|(_, p)| p)
                    .unwrap_or_default()
            };
            (rev, (parent, root, children))
        }

        fn get_group_properties(&self, ids: Vec<i32>, _names: Vec<String>) -> Vec<(i32, Props)> {
            self.items()
                .into_iter()
                .filter(|(id, _)| ids.is_empty() || ids.contains(id))
                .collect()
        }

        fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedValue> {
            let mut item = self
                .items()
                .into_iter()
                .find(|(i, _)| *i == id)
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs("no such item".into()))?;
            item.1
                .remove(&name)
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs("no such property".into()))
        }

        fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
            if event_id == "clicked" {
                self.click(id);
            }
        }

        fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
            for (id, ev, _, _) in &events {
                if ev == "clicked" {
                    self.click(*id);
                }
            }
            Vec::new()
        }

        fn about_to_show(&self, _id: i32) -> bool {
            false
        }

        fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
            (Vec::new(), Vec::new())
        }

        #[zbus(signal)]
        async fn layout_updated(emitter: &SignalEmitter<'_>, revision: u32, parent: i32) -> zbus::Result<()>;

        #[zbus(property)]
        fn version(&self) -> u32 {
            3
        }
        #[zbus(property)]
        fn text_direction(&self) -> String {
            "ltr".into()
        }
        #[zbus(property)]
        fn status(&self) -> String {
            "normal".into()
        }
        #[zbus(property)]
        fn icon_theme_path(&self) -> Vec<String> {
            Vec::new()
        }
    }

    /// A published tray icon; dropping it does not remove it (the
    /// connection does, at exit).
    pub struct Tray {
        conn: zbus::blocking::Connection,
        state: Arc<Mutex<State>>,
    }

    impl Tray {
        /// Nothing to do on the UI thread here (D-Bus serves the menu).
        pub fn pump(&self) {}

        /// Shows these mounts in the menu, each with its label.
        pub fn set_mounts(&self, mounts: Vec<(PathBuf, String)>) {
            let rev = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.mounts == mounts {
                    return;
                }
                st.mounts = mounts;
                st.revision += 1;
                st.revision
            };
            if let Ok(iface) = self.conn.object_server().interface::<_, Menu>(MENU_PATH) {
                let _ = zbus::block_on(Menu::layout_updated(iface.signal_emitter(), rev, 0));
            }
        }
    }

    /// RGBA rows to the ARGB32 (network byte order) the protocol wants.
    pub fn argb(rgba: &[u8], w: i32, h: i32) -> Pixmap {
        let px = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
        vec![(w, h, px)]
    }

    /// Publishes the tray icon and its menu on `conn`'s bus and registers it
    /// with the desktop's StatusNotifierWatcher. Fails when there is no tray
    /// host. The connection must stay open for the icon to stay.
    pub fn start(conn: &zbus::blocking::Connection, icon: Pixmap, on: Handler) -> Result<Tray, String> {
        let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let state = Arc::new(Mutex::new(State::default()));
        let s = conn.object_server();
        s.at(PATH, Item { icon, on: Arc::clone(&on) }).map_err(|e| e.to_string())?;
        s.at(
            MENU_PATH,
            Menu {
                state: Arc::clone(&state),
                on,
            },
        )
        .map_err(|e| e.to_string())?;
        conn.request_name(name.as_str()).map_err(|e| e.to_string())?;
        conn.call_method(
            Some("org.kde.StatusNotifierWatcher"),
            "/StatusNotifierWatcher",
            Some("org.kde.StatusNotifierWatcher"),
            "RegisterStatusNotifierItem",
            &(name.as_str(),),
        )
        .map_err(|e| format!("no system tray is available ({e})"))?;
        Ok(Tray { conn: conn.clone(), state })
    }
}

/// A global shortcut through the XDG desktop portal (GlobalShortcuts),
/// which KDE Plasma and GNOME 48 or later provide. The desktop shows the
/// binding to the user, who may change or refuse it.
#[cfg(target_os = "linux")]
pub mod shortcut {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use zbus::blocking::{Connection, Proxy};
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    pub const ID: &str = "emergency-lock";
    const DEST: &str = "org.freedesktop.portal.Desktop";
    const PATH: &str = "/org/freedesktop/portal/desktop";
    const IFACE: &str = "org.freedesktop.portal.GlobalShortcuts";

    /// Where the shortcut stands, for the Settings page.
    pub type State = Arc<Mutex<Result<String, String>>>;

    /// Calls a portal method that answers through a Request object's
    /// Response signal, subscribing before the call as the protocol needs.
    fn request(
        conn: &Connection,
        method: &str,
        token: &str,
        call: impl FnOnce(&Proxy<'_>) -> zbus::Result<OwnedObjectPath>,
    ) -> Result<HashMap<String, OwnedValue>, String> {
        let sender = conn.unique_name().ok_or("no bus name")?.trim_start_matches(':').replace('.', "_");
        let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
        let req = Proxy::new(conn, DEST, path, "org.freedesktop.portal.Request").map_err(|e| e.to_string())?;
        let mut responses = req.receive_signal("Response").map_err(|e| e.to_string())?;
        let portal = Proxy::new(conn, DEST, PATH, IFACE).map_err(|e| e.to_string())?;
        call(&portal).map_err(|e| format!("{method}: {e}"))?;
        let m = responses.next().ok_or("the portal closed")?;
        let (code, results): (u32, HashMap<String, OwnedValue>) = m.body().deserialize().map_err(|e| e.to_string())?;
        match code {
            0 => Ok(results),
            1 => Err("the shortcut was refused".into()),
            _ => Err(format!("{method} failed")),
        }
    }

    /// Asks the portal for the shortcut and calls `on` whenever it is
    /// pressed. Runs in the background (the desktop may ask the user
    /// first); `state` reports the outcome.
    pub fn start(conn: Connection, on: Arc<dyn Fn() + Send + Sync>, state: State) {
        std::thread::spawn(move || {
            let r = (|| -> Result<String, String> {
                let tok = |k: &str, v: &str| (k.to_string(), Value::from(v.to_string()));
                let opts: HashMap<String, Value<'_>> = [tok("handle_token", "vault_create"), tok("session_handle_token", "vault")].into();
                let res = request(&conn, "CreateSession", "vault_create", |p| p.call("CreateSession", &(opts,)))?;
                let session = res
                    .get("session_handle")
                    .and_then(|v| String::try_from(v.try_clone().ok()?).ok())
                    .ok_or("the portal gave no session")?;
                let session = OwnedObjectPath::try_from(session).map_err(|e| e.to_string())?;
                let props: HashMap<String, Value<'_>> = [
                    tok("description", "Lock every vault now (emergency lock)"),
                    tok("preferred_trigger", "CTRL+ALT+SHIFT+L"),
                ]
                .into();
                let opts: HashMap<String, Value<'_>> = [tok("handle_token", "vault_bind")].into();
                let s2 = session.clone();
                let res = request(&conn, "BindShortcuts", "vault_bind", move |p| {
                    p.call("BindShortcuts", &(s2, vec![(ID, props)], "", opts))
                })?;
                let trigger = res
                    .get("shortcuts")
                    .and_then(|v| <Vec<(String, HashMap<String, OwnedValue>)>>::try_from(v.try_clone().ok()?).ok())
                    .and_then(|v| v.into_iter().find(|(id, _)| id == ID))
                    .and_then(|(_, p)| String::try_from(p.get("trigger_description")?.try_clone().ok()?).ok())
                    .unwrap_or_else(|| "as set in the desktop's settings".into());
                let portal = Proxy::new(&conn, DEST, PATH, IFACE).map_err(|e| e.to_string())?;
                let mut activated = portal.receive_signal("Activated").map_err(|e| e.to_string())?;
                *state.lock().unwrap_or_else(|e| e.into_inner()) = Ok(trigger);
                for m in activated.by_ref() {
                    if let Ok((s, id, _, _)) = m
                        .body()
                        .deserialize::<(OwnedObjectPath, String, u64, HashMap<String, OwnedValue>)>()
                        && s == session
                        && id == ID
                    {
                        on();
                    }
                }
                Err("the portal connection closed".into())
            })();
            *state.lock().unwrap_or_else(|e| e.into_inner()) = r.map(|_| String::new());
        });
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

    /// desktop.json and devices.json are owner-only whatever the umask,
    /// also when they replace a file or a leftover that was not.
    #[cfg(unix)]
    #[test]
    fn settings_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        use vault::sentinel::usb;
        let d = std::env::temp_dir().join(format!("vault-desktop-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (desktop, devices) = (d.join("vault").join("desktop.json"), d.join("vault").join("devices.json"));
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let settings = Settings {
            vault_dir: "/v".into(),
            key: "/k".into(),
            mountpoint: "/m".into(),
            profile: "standard".into(),
            notifications: true,
            discreet: true,
        };
        let entry = usb::Enrolled {
            name: "key".into(),
            id: "usb:1050:0407:1".into(),
            description: "a key".into(),
        };
        for round in 0..2 {
            settings.save_to(&desktop).unwrap();
            usb::save(&devices, std::slice::from_ref(&entry)).unwrap();
            for p in [&desktop, &devices] {
                assert_eq!(mode(p), 0o600, "{} (round {round})", p.display());
                assert!(!p.with_extension("json.tmp").exists());
                // Next round: an older, readable file and a stale leftover.
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
                std::fs::write(p.with_extension("json.tmp"), b"stale").unwrap();
            }
        }
        assert_eq!(usb::load(&devices).unwrap().len(), 1);
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&desktop).unwrap()).unwrap();
        assert_eq!(saved["key"], "/k");
        let _ = std::fs::remove_dir_all(&d);
    }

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
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = Arc::clone(&got);
        let icon = tray::argb(&[1, 2, 3, 4, 5, 6, 7, 8], 2, 1);
        let t = tray::start(&app, icon, Arc::new(move |a| g.lock().unwrap().push(a))).unwrap();
        let name = registered.lock().unwrap()[0].clone();
        assert!(name.starts_with("org.kde.StatusNotifierItem-"));

        let p = zbus::blocking::Proxy::new(&host, name.as_str(), tray::PATH, "org.kde.StatusNotifierItem").unwrap();
        assert_eq!(p.get_property::<String>("Id").unwrap(), "vault");
        let px: Vec<(i32, i32, Vec<u8>)> = p.get_property("IconPixmap").unwrap();
        assert_eq!(px, vec![(2, 1, vec![4, 1, 2, 3, 8, 5, 6, 7])], "RGBA to ARGB");
        p.call_method("Activate", &(0i32, 0i32)).unwrap();
        let menu_path: zbus::zvariant::OwnedObjectPath = p.get_property("Menu").unwrap();

        // The menu, as a tray host reads it.
        let m = zbus::blocking::Proxy::new(&host, name.as_str(), menu_path.as_str(), "com.canonical.dbusmenu").unwrap();
        type Layout = (
            i32,
            std::collections::HashMap<String, zbus::zvariant::OwnedValue>,
            Vec<zbus::zvariant::OwnedValue>,
        );
        let labels = |m: &zbus::blocking::Proxy| -> (u32, Vec<(i32, String)>) {
            let (rev, (_, _, kids)): (u32, Layout) = m.call("GetLayout", &(0i32, -1i32, Vec::<String>::new())).unwrap();
            let kids = kids
                .into_iter()
                .map(|k| {
                    let (id, props, _): Layout = k.try_into().unwrap();
                    let label = props
                        .get("label")
                        .map(|v| String::try_from(v.try_clone().unwrap()).unwrap())
                        .unwrap_or_default();
                    (id, label)
                })
                .collect();
            (rev, kids)
        };
        let (rev0, items) = labels(&m);
        assert!(items.iter().any(|(_, l)| l == "Open Vault") && items.iter().any(|(_, l)| l == "Lock all"));
        let mut updates = m.receive_signal("LayoutUpdated").unwrap();
        t.set_mounts(vec![(PathBuf::from("/home/a/Private"), "Private".into())]);
        assert!(updates.next().is_some(), "LayoutUpdated");
        let (rev1, items) = labels(&m);
        assert!(rev1 > rev0);
        let (id, _) = items.iter().find(|(_, l)| l == "Lock Private").expect("mount item").clone();
        m.call_method("Event", &(id, "clicked", zbus::zvariant::Value::from(0i32), 0u32))
            .unwrap();
        let quit = items.iter().find(|(_, l)| l == "Quit").unwrap().0;
        m.call_method("Event", &(quit, "clicked", zbus::zvariant::Value::from(0i32), 0u32))
            .unwrap();
        assert_eq!(
            *got.lock().unwrap(),
            vec![
                tray::Action::Open,
                tray::Action::Lock(PathBuf::from("/home/a/Private")),
                tray::Action::Quit
            ]
        );

        // No tray host: a clear error, not a hang.
        host.release_name("org.kde.StatusNotifierWatcher").unwrap();
        let lonely = connect();
        assert!(
            tray::start(&lonely, Vec::new(), Arc::new(|_| ()))
                .err()
                .unwrap()
                .contains("no system tray")
        );
    }

    /// The global shortcut against a stand-in portal on a private bus.
    #[cfg(target_os = "linux")]
    #[test]
    fn shortcut_binds_and_fires() {
        use std::collections::HashMap;
        use std::io::BufRead;
        use std::sync::{Arc, Mutex};
        use zbus::zvariant::{OwnedValue, Value};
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
        let connect = || zbus::blocking::connection::Builder::address(addr.trim()).unwrap().build().unwrap();

        struct Portal;
        #[zbus::interface(name = "org.freedesktop.portal.GlobalShortcuts")]
        impl Portal {
            async fn create_session(
                &self,
                #[zbus(header)] h: zbus::message::Header<'_>,
                #[zbus(connection)] c: &zbus::Connection,
                _opts: HashMap<String, OwnedValue>,
            ) -> zbus::zvariant::OwnedObjectPath {
                let who = h.sender().unwrap().to_string();
                let path = format!(
                    "/org/freedesktop/portal/desktop/request/{}/vault_create",
                    who.trim_start_matches(':').replace('.', "_")
                );
                let res: HashMap<&str, Value<'_>> =
                    [("session_handle", Value::from("/org/freedesktop/portal/desktop/session/x/vault"))].into();
                c.emit_signal(
                    Some(who.as_str()),
                    path.as_str(),
                    "org.freedesktop.portal.Request",
                    "Response",
                    &(0u32, res),
                )
                .await
                .unwrap();
                path.try_into().unwrap()
            }
            async fn bind_shortcuts(
                &self,
                #[zbus(header)] h: zbus::message::Header<'_>,
                #[zbus(connection)] c: &zbus::Connection,
                _session: zbus::zvariant::OwnedObjectPath,
                shortcuts: Vec<(String, HashMap<String, OwnedValue>)>,
                _parent: String,
                _opts: HashMap<String, OwnedValue>,
            ) -> zbus::zvariant::OwnedObjectPath {
                assert_eq!(shortcuts[0].0, super::shortcut::ID);
                let who = h.sender().unwrap().to_string();
                let path = format!(
                    "/org/freedesktop/portal/desktop/request/{}/vault_bind",
                    who.trim_start_matches(':').replace('.', "_")
                );
                let desc: HashMap<&str, Value<'_>> = [("trigger_description", Value::from("Ctrl+Alt+Shift+L"))].into();
                let res: HashMap<&str, Value<'_>> = [("shortcuts", Value::from(vec![(super::shortcut::ID, desc)]))].into();
                c.emit_signal(
                    Some(who.as_str()),
                    path.as_str(),
                    "org.freedesktop.portal.Request",
                    "Response",
                    &(0u32, res),
                )
                .await
                .unwrap();
                path.try_into().unwrap()
            }
        }
        let host = connect();
        host.object_server().at("/org/freedesktop/portal/desktop", Portal).unwrap();
        host.request_name("org.freedesktop.portal.Desktop").unwrap();

        let fired = Arc::new(Mutex::new(0));
        let f = Arc::clone(&fired);
        let state: super::shortcut::State = Arc::new(Mutex::new(Err("starting".into())));
        super::shortcut::start(connect(), Arc::new(move || *f.lock().unwrap() += 1), Arc::clone(&state));
        let t = std::time::Instant::now();
        while state.lock().unwrap().is_err() && t.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(*state.lock().unwrap(), Ok("Ctrl+Alt+Shift+L".to_string()));
        let fire = |id: &str, session: &str| {
            let o: HashMap<&str, Value<'_>> = HashMap::new();
            let s = zbus::zvariant::ObjectPath::try_from(session).unwrap();
            host.emit_signal(
                None::<&str>,
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.GlobalShortcuts",
                "Activated",
                &(s, id, 0u64, o),
            )
            .unwrap();
        };
        fire("something-else", "/org/freedesktop/portal/desktop/session/x/vault");
        fire(super::shortcut::ID, "/org/freedesktop/portal/desktop/session/x/other");
        fire(super::shortcut::ID, "/org/freedesktop/portal/desktop/session/x/vault");
        let t = std::time::Instant::now();
        while *fired.lock().unwrap() == 0 && t.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(*fired.lock().unwrap(), 1, "only our shortcut in our session");
    }
}
