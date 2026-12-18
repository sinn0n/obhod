use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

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

        let icon = build_shield_icon(TrayColorState::Off)?;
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
            if let Ok(icon) = build_shield_icon(state) {
                let _ = self.tray.set_icon(Some(icon));
            }
            self.last_state = state;
        }
        let _ = self.tray.set_tooltip(Some(tooltip));
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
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

/// Generates a crisp 32x32 RGBA shield icon in memory (zero external icon dependency).
fn build_shield_icon(state: TrayColorState) -> Result<Icon, String> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let (r, g, b) = match state {
        TrayColorState::Active => (34u8, 197u8, 94u8),    // emerald green
        TrayColorState::EacPaused => (245u8, 158u8, 11u8), // amber
        TrayColorState::Off => (100u8, 116u8, 139u8),      // slate gray
    };

    for y in 0..size {
        for x in 0..size {
            let fx = (x as f32 - 15.5) / 14.0;
            let fy = (y as f32 - 15.5) / 14.0;
            let in_shield = if fy < 0.0 {
                fx.abs() <= 0.85 && fy >= -0.88
            } else {
                let max_x = 0.85 * (1.0 - fy * 0.92).max(0.0);
                fx.abs() <= max_x && fy <= 0.92
            };
            let idx = (y * size + x) * 4;
            if in_shield {
                let border = (fx.abs() > 0.72 && fy < 0.0) || fy < -0.76;
                if border {
                    rgba[idx] = 240;
                    rgba[idx + 1] = 248;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = 255;
                } else {
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
                    rgba[idx + 3] = 255;
                }
            }
        }
    }

    Icon::from_rgba(rgba, size as u32, size as u32).map_err(|e| e.to_string())
}
