use std::sync::Arc;

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, Stroke};

pub const BG: Color32 = Color32::from_rgb(0x0a, 0x0c, 0x11);
pub const SURFACE: Color32 = Color32::from_rgb(0x11, 0x14, 0x1d);
pub const SURFACE_ALT: Color32 = Color32::from_rgb(0x17, 0x1c, 0x28);
pub const INPUT: Color32 = Color32::from_rgb(0x1b, 0x21, 0x30);
pub const BORDER: Color32 = Color32::from_rgb(0x25, 0x2c, 0x3c);
#[allow(dead_code)]
pub const BORDER_H: Color32 = Color32::from_rgb(0x39, 0x42, 0x5a);
pub const TEXT: Color32 = Color32::from_rgb(0xe9, 0xec, 0xf5);
pub const DIM: Color32 = Color32::from_rgb(0x8b, 0x93, 0xa8);
pub const MUTED: Color32 = Color32::from_rgb(0x5b, 0x63, 0x78);
/// CustomTkinter's dark-theme CTkEntry placeholder color (`gray62`).
pub const PLACEHOLDER: Color32 = Color32::from_rgb(158, 158, 158);
pub const ACCENT: Color32 = Color32::from_rgb(0x7b, 0x5c, 0xff);
pub const ACCENT_H: Color32 = Color32::from_rgb(0x94, 0x7d, 0xff);
pub const ACCENT_SOFT: Color32 = Color32::from_rgb(0x24, 0x1f, 0x45);
pub const OK: Color32 = Color32::from_rgb(0x2e, 0xe6, 0xa8);
pub const OK_SOFT: Color32 = Color32::from_rgb(0x0e, 0x2f, 0x27);
pub const WARN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x20);
pub const WARN_SOFT: Color32 = Color32::from_rgb(0x32, 0x26, 0x0b);
pub const ERR: Color32 = Color32::from_rgb(0xff, 0x5c, 0x6c);
pub const ERR_SOFT: Color32 = Color32::from_rgb(0x33, 0x13, 0x19);
pub const WHITE: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
pub const OK_INK: Color32 = Color32::from_rgb(0x04, 0x11, 0x0d);
pub const ERR_INK: Color32 = Color32::from_rgb(0x1a, 0x05, 0x08);

pub fn regular() -> FontFamily {
    FontFamily::Proportional
}

pub fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn mono() -> FontFamily {
    FontFamily::Monospace
}

pub fn mono_bold() -> FontFamily {
    FontFamily::Name("mono_bold".into())
}

/// Match CustomTkinter's font scaling: the requested logical size is turned into
/// whole physical pixels (round half to even) and then back into egui points.
pub fn tk_font(ppp: f32, size: f32, family: FontFamily) -> FontId {
    let scaled = size * ppp;
    let floor = scaled.floor();
    let frac = scaled - floor;
    let physical = if (frac - 0.5).abs() < 1e-4 {
        if (floor as i64) % 2 == 0 {
            floor
        } else {
            floor + 1.0
        }
    } else {
        scaled.round()
    };
    FontId::new((physical / ppp).max(1.0), family)
}

pub fn tk_ui(ppp: f32, size: f32) -> FontId {
    tk_font(ppp, size, regular())
}

pub fn tk_bold(ppp: f32, size: f32) -> FontId {
    tk_font(ppp, size, bold())
}

pub fn tk_mono(ppp: f32, size: f32) -> FontId {
    tk_font(ppp, size, mono())
}

pub fn tk_mono_bold(ppp: f32, size: f32) -> FontId {
    tk_font(ppp, size, mono_bold())
}

fn load_windows_font(font_dir: &std::path::Path, file: &str) -> Option<Arc<FontData>> {
    let bytes = std::fs::read(font_dir.join(file)).ok()?;
    Some(Arc::new(FontData::from_owned(bytes)))
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fallback_prop = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let fallback_mono = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let font_dir = std::path::Path::new(&windir).join("Fonts");

    let mut prop: Vec<String> = Vec::new();
    let mut bold_family: Vec<String> = Vec::new();
    let mut mono_family: Vec<String> = Vec::new();
    let mut mono_bold_family: Vec<String> = Vec::new();

    if let Some(data) = load_windows_font(&font_dir, "segoeui.ttf") {
        fonts.font_data.insert("segoe".into(), data);
        prop.push("segoe".into());
        bold_family.push("segoe".into());
    }
    if let Some(data) = load_windows_font(&font_dir, "segoeuib.ttf") {
        fonts.font_data.insert("segoe_bold".into(), data);
        bold_family.insert(0, "segoe_bold".into());
    }
    if let Some(data) = load_windows_font(&font_dir, "seguisym.ttf") {
        fonts.font_data.insert("segoe_sym".into(), data);
        prop.push("segoe_sym".into());
        bold_family.push("segoe_sym".into());
        mono_family.push("segoe_sym".into());
        mono_bold_family.push("segoe_sym".into());
    }
    if let Some(data) = load_windows_font(&font_dir, "consola.ttf") {
        fonts.font_data.insert("consola".into(), data);
        mono_family.insert(0, "consola".into());
        mono_bold_family.push("consola".into());
    }
    if let Some(data) = load_windows_font(&font_dir, "consolab.ttf") {
        fonts.font_data.insert("consola_bold".into(), data);
        mono_bold_family.insert(0, "consola_bold".into());
    }

    if prop.is_empty() {
        prop = fallback_prop.clone();
    } else {
        prop.extend(fallback_prop.iter().cloned());
    }
    if bold_family.is_empty() || bold_family.iter().all(|n| n != "segoe_bold") {
        bold_family = prop.clone();
    } else {
        bold_family.extend(fallback_prop.iter().cloned());
    }
    if mono_family.is_empty() {
        mono_family = fallback_mono.clone();
    } else {
        mono_family.extend(fallback_mono.iter().cloned());
    }
    if mono_bold_family.is_empty() || mono_bold_family.iter().all(|n| n != "consola_bold") {
        mono_bold_family = mono_family.clone();
    } else {
        mono_bold_family.extend(fallback_mono.iter().cloned());
    }

    fonts.families.insert(FontFamily::Proportional, prop);
    fonts
        .families
        .insert(FontFamily::Name("bold".into()), bold_family);
    fonts.families.insert(FontFamily::Monospace, mono_family);
    fonts
        .families
        .insert(FontFamily::Name("mono_bold".into()), mono_bold_family);
    ctx.set_fonts(fonts);
}

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Dark);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = INPUT;
    visuals.faint_bg_color = SURFACE_ALT;
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0, WHITE);
    ctx.set_visuals_of(egui::Theme::Dark, visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(0.0, 0.0);
        style.spacing.button_padding = egui::vec2(0.0, 0.0);
    });
}

/// Decode the embedded application icon (PNG) into RGBA pixels.
pub fn icon_rgba(target: u32) -> (Vec<u8>, u32, u32) {
    let bytes: &[u8] = include_bytes!("../../assets/icon.png");
    let img = image::load_from_memory(bytes)
        .expect("embedded icon.png must be a valid image")
        .to_rgba8();
    let resized = image::imageops::resize(
        &img,
        target,
        target,
        image::imageops::FilterType::Lanczos3,
    );
    (resized.into_raw(), target, target)
}
