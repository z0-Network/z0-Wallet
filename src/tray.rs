//! The tray icon. With it, closing the window only hides it: the wallet, its sync and the
//! built-in node keep running until Quit in the tray menu. Without a tray (macOS, a Linux
//! desktop with no StatusNotifier host) closing the window quits.

pub const TOOLTIP: &str = "z0 Wallet";
pub const OPEN: &str = "Open z0 Wallet";
pub const QUIT: &str = "Quit";

const ICO: &[u8] = include_bytes!("../res/z0-wallet.ico");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseAction {
    Hide,
    Quit,
}

/// What the window's close button does.
pub fn on_close(tray: bool) -> CloseAction {
    if tray {
        CloseAction::Hide
    } else {
        CloseAction::Quit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

/// The wallet icon as RGBA: the PNG image in the .ico whose size is closest to `size`.
pub fn icon_rgba(size: u32) -> Option<(Vec<u8>, u32, u32)> {
    let count = usize::from(u16::from_le_bytes(ICO.get(4..6)?.try_into().ok()?));
    let mut best: Option<(u32, &[u8])> = None;
    for i in 0..count {
        let e = ICO.get(6 + 16 * i..22 + 16 * i)?;
        let w = if e[0] == 0 { 256 } else { u32::from(e[0]) };
        let len = u32::from_le_bytes(e[8..12].try_into().ok()?) as usize;
        let off = u32::from_le_bytes(e[12..16].try_into().ok()?) as usize;
        let data = ICO.get(off..off.checked_add(len)?)?;
        if best.is_none_or(|(b, _)| w.abs_diff(size) < b.abs_diff(size)) {
            best = Some((w, data));
        }
    }
    decode_png(best?.1)
}

fn decode_png(data: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let mut d = png::Decoder::new(std::io::Cursor::new(data));
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().ok()?;
    let mut buf = vec![0; r.output_buffer_size()?];
    let info = r.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf.chunks(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => buf.chunks(2).flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    Some((rgba, info.width, info.height))
}

#[cfg(any(windows, target_os = "linux"))]
pub use imp::{create, Tray};

/// No tray on other systems: closing the window quits.
#[cfg(not(any(windows, target_os = "linux")))]
pub fn create(_on: impl Fn(TrayAction) + Send + Sync + 'static) -> Option<()> {
    None
}

#[cfg(any(windows, target_os = "linux"))]
mod imp {
    use std::sync::Arc;

    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    use super::{icon_rgba, TrayAction, OPEN, QUIT, TOOLTIP};

    pub struct Tray {
        _icon: TrayIcon,
    }

    /// Put the icon in the tray. Call on the UI thread after the window exists. `on` runs on
    /// whichever thread the system reports the click from.
    pub fn create(on: impl Fn(TrayAction) + Send + Sync + 'static) -> Option<Tray> {
        if !available() {
            return None;
        }
        let (rgba, w, h) = icon_rgba(if cfg!(windows) { 32 } else { 64 })?;
        let icon = Icon::from_rgba(rgba, w, h).ok()?;
        let menu = Menu::new();
        let open = MenuItem::new(OPEN, true, None);
        let quit = MenuItem::new(QUIT, true, None);
        menu.append_items(&[&open, &quit]).ok()?;
        let (open_id, quit_id) = (open.id().clone(), quit.id().clone());
        let on = Arc::new(on);
        let o = on.clone();
        let _ = MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
            if e.id == open_id {
                o(TrayAction::Show);
            } else if e.id == quit_id {
                o(TrayAction::Quit);
            }
        })));
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| match e {
            TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } | TrayIconEvent::DoubleClick { .. } => {
                on(TrayAction::Show)
            }
            _ => {}
        }));
        let icon = TrayIconBuilder::new().with_tooltip(TOOLTIP).with_icon(icon).with_menu(Box::new(menu)).with_menu_on_left_click(false).build().ok()?;
        Some(Tray { _icon: icon })
    }

    #[cfg(windows)]
    fn available() -> bool {
        true
    }

    /// A StatusNotifier host must be on the session bus, or the icon would show nowhere.
    #[cfg(target_os = "linux")]
    fn available() -> bool {
        let Ok(conn) = zbus::blocking::Connection::session() else { return false };
        let Ok(dbus) = zbus::blocking::fdo::DBusProxy::new(&conn) else { return false };
        let Ok(name) = zbus::names::BusName::try_from("org.kde.StatusNotifierWatcher") else { return false };
        dbus.name_has_owner(name).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_hides_only_with_a_tray() {
        assert_eq!(on_close(true), CloseAction::Hide);
        assert_eq!(on_close(false), CloseAction::Quit);
    }

    #[test]
    fn icon_decodes() {
        for (want, got) in [(16, 16), (32, 32), (40, 32), (64, 64), (100, 128)] {
            let (rgba, w, h) = icon_rgba(want).expect("icon");
            assert_eq!((w, h), (got, got));
            assert_eq!(rgba.len(), (w * h * 4) as usize);
            assert!(rgba.chunks(4).any(|p| p[3] == 255), "not blank");
        }
    }
}
