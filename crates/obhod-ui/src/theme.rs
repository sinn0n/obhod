use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Pos2, Rect, Response,
    Sense, Stroke, StrokeKind, Ui, Vec2,
};

// Cyber Emerald / Obsidian Gaming Palette (Variant B)
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(7, 12, 24);
pub const BG_CANVAS: Color32 = Color32::from_rgb(11, 17, 32);
pub const BG_CARD: Color32 = Color32::from_rgb(17, 24, 39);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(20, 30, 48);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(30, 41, 59);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);

pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(34, 197, 94);
pub const ACCENT_EMERALD_DARK: Color32 = Color32::from_rgb(22, 163, 74);
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(99, 102, 241);
pub const ACCENT_ROSE: Color32 = Color32::from_rgb(244, 63, 94);
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const ACCENT_RED: Color32 = Color32::from_rgb(239, 68, 68);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(37, 99, 235);

/// Loads native Windows Segoe UI font (for razor-sharp Cyrillic rendering) and applies the obsidian gaming theme.
pub fn setup_fonts_and_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "segoe_ui".to_owned());
        }
    }
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
            list.insert(0, "consolas".to_owned());
        }
    }
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.extreme_bg_color = BG_SIDEBAR;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 41, 59);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(30, 41, 59);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(51, 65, 85));
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(51, 65, 85);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(51, 65, 85);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_CYAN);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = Color32::from_rgb(30, 58, 138);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    ctx.set_style(style);
}

/// Standard dark elevated card frame.
pub fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(14.0)
}

/// Gaming card with a crisp colored left accent bar (Discord / GearUP style).
pub fn accent_card(ui: &mut Ui, accent: Color32, add_contents: impl FnOnce(&mut Ui)) {
    let resp = card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.set_min_width(ui.available_width());
                add_contents(ui);
            });
        });
    });

    let rect = resp.response.rect;
    let bar = Rect::from_min_max(
        Pos2::new(rect.left() + 1.0, rect.top() + 8.0),
        Pos2::new(rect.left() + 5.0, rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), accent);
}

/// Smooth modern pill toggle switch (replaces rough checkboxes on service cards).
pub fn toggle_switch(ui: &mut Ui, on: &mut bool) -> Response {
    let desired_size = Vec2::new(40.0, 21.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
    let visuals = ui.style().interact(&response);

    let bg = if *on {
        ACCENT_EMERALD_DARK
    } else {
        Color32::from_rgb(51, 65, 85)
    };
    let radius = rect.height() * 0.5;
    ui.painter()
        .rect_filled(rect, CornerRadius::same(radius as u8), bg);
    if response.hovered() {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(radius as u8),
            Stroke::new(1.0_f32, visuals.fg_stroke.color),
            StrokeKind::Inside,
        );
    }

    let knob_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let center = Pos2::new(knob_x, rect.center().y);
    ui.painter()
        .circle_filled(center, radius - 3.0, Color32::WHITE);

    response
}

/// Draws a live glowing cyan sparkline chart of recent ping samples (ms).
pub fn ping_sparkline(ui: &mut Ui, samples: &VecDeque<u32>, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(
        rect,
        CornerRadius::same(8),
        Color32::from_rgba_unmultiplied(15, 23, 42, 180),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    // Subtle horizontal grid line
    let mid_y = rect.center().y;
    painter.line_segment(
        [Pos2::new(rect.left() + 6.0, mid_y), Pos2::new(rect.right() - 6.0, mid_y)],
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(71, 85, 105, 65)),
    );

    if samples.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Замер пинга...",
            egui::FontId::proportional(11.0),
            TEXT_MUTED,
        );
        return;
    }

    let pad = 6.0_f32;
    let inner = rect.shrink(pad);
    let min_v = samples.iter().copied().min().unwrap_or(0).saturating_sub(5);
    let max_v = samples.iter().copied().max().unwrap_or(100).max(min_v + 15);
    let span = (max_v - min_v) as f32;

    let count = samples.len();
    let pts: Vec<Pos2> = if count == 1 {
        let y = inner.center().y;
        vec![Pos2::new(inner.left(), y), Pos2::new(inner.right(), y)]
    } else {
        samples
            .iter()
            .enumerate()
            .map(|(i, &val)| {
                let t = i as f32 / (count - 1) as f32;
                let x = inner.left() + t * inner.width();
                let norm = (val.saturating_sub(min_v) as f32 / span).clamp(0.0, 1.0);
                let y = inner.bottom() - norm * inner.height();
                Pos2::new(x, y)
            })
            .collect()
    };

    // Soft glow stroke + crisp main line
    painter.add(egui::Shape::line(
        pts.clone(),
        Stroke::new(4.5_f32, Color32::from_rgba_unmultiplied(56, 189, 248, 55)),
    ));
    painter.add(egui::Shape::line(
        pts.clone(),
        Stroke::new(2.0_f32, ACCENT_CYAN),
    ));
    if let Some(&last) = pts.last() {
        painter.circle_filled(last, 3.5, ACCENT_EMERALD);
    }
}

/// Loads embedded `assets/icon_64.png` as an egui `ColorImage` for displaying our logo in the sidebar.
pub fn load_logo_color_image(png_bytes: &[u8]) -> Option<egui::ColorImage> {
    let img = image::load_from_memory(png_bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        &img.into_raw(),
    ))
}
