use image::imageops::FilterType;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/icon_64.png");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenWindow,
    ToggleMaster,
    ToggleEacPause,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayColorState {
    Off,
    Active,
    EacPaused,
}

pub struct TrayController {
    tray: TrayIcon,
    id_open: MenuId,
    id_toggle: MenuId,
    id_eac: MenuId,
    id_quit: MenuId,
    last_state: TrayColorState,
}

impl TrayController {
    pub fn create() -> Result<Self, String> {
        let menu = Menu::new();
        let item_open = MenuItem::new("Открыть Obhod", true, None);
        let item_toggle = MenuItem::new("Включить / Выключить", true, None);
        let item_eac = MenuItem::new("Пауза DPI (для античита EAC)", true, None);
        let item_quit = MenuItem::new("Выход из трея", true, None);

        let id_open = item_open.id().clone();
        let id_toggle = item_toggle.id().clone();
        let id_eac = item_eac.id().clone();
        let id_quit = item_quit.id().clone();

        menu.append(&item_open).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_toggle).map_err(|e| e.to_string())?;
        menu.append(&item_eac).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_quit).map_err(|e| e.to_string())?;

        let icon = build_tray_logo_icon(TrayColorState::Off)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Obhod — Discord · Apex Legends · Antigravity")
            .with_icon(icon)
            .build()
            .map_err(|e| format!("Не удалось создать иконку в трее: {e}"))?;

        Ok(Self {
            tray,
            id_open,
            id_toggle,
            id_eac,
            id_quit,
            last_state: TrayColorState::Off,
        })
    }

    pub fn update_state(&mut self, state: TrayColorState, tooltip: &str) {
        if state != self.last_state {
            if let Ok(icon) = build_tray_logo_icon(state) {
                let _ = self.tray.set_icon(Some(icon));
            }
            self.last_state = state;
        }
        let _ = self.tray.set_tooltip(Some(tooltip));
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        // Left-click or double-click on the tray icon opens the window immediately
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            match ev {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => return Some(TrayAction::OpenWindow),
                _ => {}
            }
        }

        if let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.id_open {
                return Some(TrayAction::OpenWindow);
            }
            if ev.id == self.id_toggle {
                return Some(TrayAction::ToggleMaster);
            }
            if ev.id == self.id_eac {
                return Some(TrayAction::ToggleEacPause);
            }
            if ev.id == self.id_quit {
                return Some(TrayAction::Quit);
            }
        }
        None
    }
}

/// Decodes the embedded Obhod logo, resizes cleanly to 32x32 (optimal Windows tray size),
/// and paints a crisp bottom-right status indicator dot.
fn build_tray_logo_icon(state: TrayColorState) -> Result<Icon, String> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG)
        .map_err(|e| format!("PNG decode: {e}"))?
        .resize_exact(32, 32, FilterType::Lanczos3)
        .into_rgba8();
    let (w, h) = img.dimensions();
    let mut rgba = img.into_raw();

    let (dr, dg, db) = match state {
        TrayColorState::Active => (34u8, 197u8, 94u8),
        TrayColorState::EacPaused => (245u8, 158u8, 11u8),
        TrayColorState::Off => (148u8, 163u8, 184u8),
    };

    let cx = (w as f32) * 0.78;
    let cy = (h as f32) * 0.78;
    let r_outer = (w as f32) * 0.23;
    let r_inner = (w as f32) * 0.16;

    for y in 0..h {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * w + x) * 4) as usize;
            if dist <= r_inner {
                rgba[idx] = dr;
                rgba[idx + 1] = dg;
                rgba[idx + 2] = db;
                rgba[idx + 3] = 255;
            } else if dist <= r_outer {
                rgba[idx] = 7;
                rgba[idx + 1] = 12;
                rgba[idx + 2] = 24;
                rgba[idx + 3] = 255;
            }
        }
    }

    Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())
}

/// Builds a crisp 64x64 `egui::IconData` for the Windows taskbar & window titlebar.
pub fn build_window_icon() -> Option<eframe::egui::IconData> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(eframe::egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}
