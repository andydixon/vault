// SPDX-License-Identifier: GPL-3.0-or-later

//! Attached USB devices outside Linux (where sysfs is read directly, in
//! `sentinel::usb`): IOKit's registry on macOS and SetupAPI on Windows.
//! Both are unverified at run time. `None` means the list cannot be read.

/// One device as the system reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Raw {
    /// Where it is attached: IOKit's location ID or Windows' instance ID.
    pub port: String,
    pub vendor: u16,
    pub product: u16,
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

/// The vendor, product and serial number in a Windows device instance ID
/// (`USB\VID_1050&PID_0407\0123456`). A last part containing `&` was made
/// up by Windows for a device without a serial number; interfaces of a
/// composite device (`&MI_`) are skipped.
pub fn parse_instance_id(id: &str) -> Option<(u16, u16, Option<String>)> {
    let mut parts = id.splitn(3, '\\');
    if !parts.next()?.eq_ignore_ascii_case("USB") {
        return None;
    }
    let ids = parts.next()?.to_ascii_uppercase();
    if ids.contains("&MI_") {
        return None;
    }
    let field = |k: &str| {
        ids.split('&')
            .find_map(|f| f.strip_prefix(k))
            .and_then(|h| u16::from_str_radix(h, 16).ok())
    };
    let (v, p) = (field("VID_")?, field("PID_")?);
    let serial = parts.next().filter(|s| !s.is_empty() && !s.contains('&')).map(str::to_string);
    Some((v, p, serial))
}

#[cfg(windows)]
pub fn enumerate() -> Option<Vec<Raw>> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_ALLCLASSES, DIGCF_PRESENT, SP_DEVINFO_DATA, SPDRP_DEVICEDESC, SPDRP_MFG, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
        SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
    };
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let text = |b: &[u16]| {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        let s = String::from_utf16_lossy(&b[..n]);
        (!s.trim().is_empty()).then(|| s.trim().to_string())
    };
    let usb = wide("USB");
    // SAFETY: a device information set for present USB devices, destroyed
    // below; every buffer is passed with its true size in bytes or units.
    unsafe {
        let set = SetupDiGetClassDevsW(
            std::ptr::null(),
            usb.as_ptr(),
            std::ptr::null_mut(),
            DIGCF_ALLCLASSES | DIGCF_PRESENT,
        );
        if set as isize == INVALID_HANDLE_VALUE as isize {
            return None;
        }
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let mut info: SP_DEVINFO_DATA = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
            if SetupDiEnumDeviceInfo(set, i, &mut info) == 0 {
                break;
            }
            i += 1;
            let mut buf = [0u16; 512];
            let mut need = 0u32;
            if SetupDiGetDeviceInstanceIdW(set, &info, buf.as_mut_ptr(), buf.len() as u32, &mut need) == 0 {
                continue;
            }
            let Some(id) = text(&buf) else { continue };
            let Some((vendor, product, serial)) = parse_instance_id(&id) else {
                continue;
            };
            let prop = |which| {
                let mut b = [0u16; 256];
                let ok = SetupDiGetDeviceRegistryPropertyW(
                    set,
                    &info,
                    which,
                    std::ptr::null_mut(),
                    b.as_mut_ptr().cast(),
                    (b.len() * 2) as u32,
                    std::ptr::null_mut(),
                );
                if ok == 0 { None } else { text(&b) }
            };
            let (model, manufacturer) = (prop(SPDRP_DEVICEDESC), prop(SPDRP_MFG));
            out.push(Raw {
                port: id,
                vendor,
                product,
                serial,
                manufacturer,
                model,
            });
        }
        SetupDiDestroyDeviceInfoList(set);
        Some(out)
    }
}

#[cfg(target_vendor = "apple")]
pub fn enumerate() -> Option<Vec<Raw>> {
    mac::enumerate()
}

#[cfg(not(any(windows, target_vendor = "apple")))]
pub fn enumerate() -> Option<Vec<Raw>> {
    None
}

/// IOKit and CoreFoundation, loaded at run time (no Apple SDK to build).
#[cfg(target_vendor = "apple")]
mod mac {
    use super::Raw;
    use std::ffi::{CStr, c_char, c_void};
    use std::sync::OnceLock;

    type Ref = *const c_void;
    const UTF8: u32 = 0x0800_0100;
    const SINT64: i32 = 4;

    pub(crate) struct Api {
        _io: libloading::Library,
        _cf: libloading::Library,
        pub matching: unsafe extern "C" fn(*const c_char) -> Ref,
        pub services: unsafe extern "C" fn(u32, Ref, *mut u32) -> i32,
        pub next: unsafe extern "C" fn(u32) -> u32,
        pub release_obj: unsafe extern "C" fn(u32) -> i32,
        pub property: unsafe extern "C" fn(u32, Ref, Ref, u32) -> Ref,
        pub string: unsafe extern "C" fn(Ref, *const c_char, u32) -> Ref,
        pub release: unsafe extern "C" fn(Ref),
        pub type_of: unsafe extern "C" fn(Ref) -> usize,
        pub num_type: unsafe extern "C" fn() -> usize,
        pub str_type: unsafe extern "C" fn() -> usize,
        pub num_value: unsafe extern "C" fn(Ref, i32, *mut c_void) -> u8,
        pub str_value: unsafe extern "C" fn(Ref, *mut c_char, isize, u32) -> u8,
        // Power notifications (`platform::power`).
        pub register_power: unsafe extern "C" fn(*mut c_void, *mut Ref, PowerCallback, *mut u32) -> u32,
        pub port_source: unsafe extern "C" fn(Ref) -> Ref,
        pub allow_power: unsafe extern "C" fn(u32, isize) -> i32,
        pub run_loop_current: unsafe extern "C" fn() -> Ref,
        pub run_loop_add: unsafe extern "C" fn(Ref, Ref, Ref),
        pub run_loop_run: unsafe extern "C" fn(),
        pub default_mode: *const Ref,
    }

    pub(crate) type PowerCallback = unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void);

    // SAFETY: function pointers and a pointer to a constant in a library
    // that stays loaded for the life of the process.
    unsafe impl Send for Api {}
    unsafe impl Sync for Api {}

    pub(crate) fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: Apple's system frameworks from their fixed paths, each
            // symbol read with its documented C type.
            unsafe {
                let io = libloading::Library::new("/System/Library/Frameworks/IOKit.framework/IOKit").ok()?;
                let cf = libloading::Library::new("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation").ok()?;
                Some(Api {
                    matching: *io.get(b"IOServiceMatching").ok()?,
                    services: *io.get(b"IOServiceGetMatchingServices").ok()?,
                    next: *io.get(b"IOIteratorNext").ok()?,
                    release_obj: *io.get(b"IOObjectRelease").ok()?,
                    property: *io.get(b"IORegistryEntryCreateCFProperty").ok()?,
                    register_power: *io.get(b"IORegisterForSystemPower").ok()?,
                    port_source: *io.get(b"IONotificationPortGetRunLoopSource").ok()?,
                    allow_power: *io.get(b"IOAllowPowerChange").ok()?,
                    string: *cf.get(b"CFStringCreateWithCString").ok()?,
                    release: *cf.get(b"CFRelease").ok()?,
                    type_of: *cf.get(b"CFGetTypeID").ok()?,
                    num_type: *cf.get(b"CFNumberGetTypeID").ok()?,
                    str_type: *cf.get(b"CFStringGetTypeID").ok()?,
                    num_value: *cf.get(b"CFNumberGetValue").ok()?,
                    str_value: *cf.get(b"CFStringGetCString").ok()?,
                    run_loop_current: *cf.get(b"CFRunLoopGetCurrent").ok()?,
                    run_loop_add: *cf.get(b"CFRunLoopAddSource").ok()?,
                    run_loop_run: *cf.get(b"CFRunLoopRun").ok()?,
                    default_mode: *cf.get::<*const Ref>(b"kCFRunLoopDefaultMode").ok()?,
                    _io: io,
                    _cf: cf,
                })
            }
        })
        .as_ref()
    }

    /// A property of registry entry `e`, as a number or a string.
    ///
    /// SAFETY: `e` is a live registry entry.
    unsafe fn prop(a: &Api, e: u32, key: &CStr) -> (Option<i64>, Option<String>) {
        // SAFETY: the key string and the copied property are released here.
        unsafe {
            let k = (a.string)(std::ptr::null(), key.as_ptr(), UTF8);
            if k.is_null() {
                return (None, None);
            }
            let v = (a.property)(e, k, std::ptr::null(), 0);
            (a.release)(k);
            if v.is_null() {
                return (None, None);
            }
            let t = (a.type_of)(v);
            let mut r = (None, None);
            if t == (a.num_type)() {
                let mut n = 0i64;
                if (a.num_value)(v, SINT64, (&mut n as *mut i64).cast()) != 0 {
                    r.0 = Some(n);
                }
            } else if t == (a.str_type)() {
                let mut buf = [0 as c_char; 256];
                if (a.str_value)(v, buf.as_mut_ptr(), buf.len() as isize, UTF8) != 0 {
                    let s = CStr::from_ptr(buf.as_ptr()).to_string_lossy().trim().to_string();
                    r.1 = (!s.is_empty()).then_some(s);
                }
            }
            (a.release)(v);
            r
        }
    }

    pub(super) fn enumerate() -> Option<Vec<Raw>> {
        let a = api()?;
        // Newer macOS names the class IOUSBHostDevice, older IOUSBDevice.
        for class in [c"IOUSBHostDevice", c"IOUSBDevice"] {
            // SAFETY: the matching dictionary is consumed by the call; the
            // iterator and each entry are released.
            unsafe {
                let dict = (a.matching)(class.as_ptr());
                if dict.is_null() {
                    continue;
                }
                let mut iter = 0u32;
                if (a.services)(0, dict, &mut iter) != 0 {
                    continue;
                }
                let mut out = Vec::new();
                loop {
                    let e = (a.next)(iter);
                    if e == 0 {
                        break;
                    }
                    let (v, p) = (prop(a, e, c"idVendor").0, prop(a, e, c"idProduct").0);
                    if let (Some(v), Some(p)) = (v, p) {
                        out.push(Raw {
                            port: prop(a, e, c"locationID").0.map_or_else(String::new, |l| format!("{l:08x}")),
                            vendor: v as u16,
                            product: p as u16,
                            serial: prop(a, e, c"USB Serial Number").1,
                            manufacturer: prop(a, e, c"USB Vendor Name").1,
                            model: prop(a, e, c"USB Product Name").1,
                        });
                    }
                    (a.release_obj)(e);
                }
                (a.release_obj)(iter);
                if !out.is_empty() {
                    return Some(out);
                }
            }
        }
        Some(Vec::new())
    }
}

#[cfg(target_vendor = "apple")]
pub(crate) use mac::api as apple_api;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_instance_ids() {
        assert_eq!(
            parse_instance_id(r"USB\VID_1050&PID_0407\0012345"),
            Some((0x1050, 0x0407, Some("0012345".into())))
        );
        assert_eq!(parse_instance_id(r"USB\VID_046D&PID_C52B\5&2A3B&0&1"), Some((0x046d, 0xc52b, None)));
        assert_eq!(parse_instance_id(r"USB\VID_1050&PID_0407&MI_00\6&1"), None);
        assert_eq!(parse_instance_id(r"HID\VID_1050&PID_0407\x"), None);
    }
}
