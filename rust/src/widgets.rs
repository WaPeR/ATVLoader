use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{
    self, pos2, Align, Align2, Color32, CornerRadius, FontId, Layout, Margin, Pos2, Rect, Response,
    Sense, Stroke, StrokeKind, TextEdit, Ui, UiBuilder,
};

use crate::theme::*;

/// Rounded rectangle with an inner 1px stroke.
pub fn box_round(ui: &Ui, rect: Rect, radius: u8, fill: Color32, border: Color32) {
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(radius), fill);
    p.rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
}

#[derive(Clone, Copy)]
pub struct ButtonLook {
    pub bg: Color32,
    pub hover: Color32,
    pub fg: Color32,
    pub border: Option<Color32>,
    pub disabled_bg: Color32,
    pub disabled_fg: Color32,
    pub radius: u8,
}

pub fn primary_look(radius: u8) -> ButtonLook {
    ButtonLook {
        bg: ACCENT,
        hover: ACCENT_H,
        fg: WHITE,
        border: None,
        disabled_bg: ACCENT_SOFT,
        disabled_fg: DIM,
        radius,
    }
}

pub fn ghost_look(radius: u8) -> ButtonLook {
    ButtonLook {
        bg: SURFACE_ALT,
        hover: INPUT,
        fg: TEXT,
        border: Some(BORDER),
        disabled_bg: SURFACE_ALT,
        disabled_fg: MUTED,
        radius,
    }
}

/// Completed-step variant of the ghost button: green text and green border.
pub fn success_look(radius: u8) -> ButtonLook {
    ButtonLook {
        fg: OK,
        border: Some(OK),
        ..ghost_look(radius)
    }
}

/// Draw and interact with a CTk-style bold button. Returns true when clicked.
pub fn button(
    ui: &Ui,
    rect: Rect,
    id_salt: &str,
    label: &str,
    font_size: f32,
    enabled: bool,
    look: ButtonLook,
) -> bool {
    draw_button(ui, rect, id_salt, label, font_size, enabled, look, true)
}

/// Same button with a regular-weight label (used by the log Clear action).
#[allow(clippy::too_many_arguments)]
pub fn button_regular(
    ui: &Ui,
    rect: Rect,
    id_salt: &str,
    label: &str,
    font_size: f32,
    enabled: bool,
    look: ButtonLook,
) -> bool {
    draw_button(ui, rect, id_salt, label, font_size, enabled, look, false)
}

#[allow(clippy::too_many_arguments)]
fn draw_button(
    ui: &Ui,
    rect: Rect,
    id_salt: &str,
    label: &str,
    font_size: f32,
    enabled: bool,
    look: ButtonLook,
    bold_label: bool,
) -> bool {
    let id = ui.make_persistent_id(("atv-button", id_salt));
    let resp = ui.interact(rect, id, if enabled { Sense::click() } else { Sense::hover() });
    let hovered = enabled && resp.hovered();
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let (bg, fg) = if !enabled {
        (look.disabled_bg, look.disabled_fg)
    } else if hovered {
        (look.hover, look.fg)
    } else {
        (look.bg, look.fg)
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(look.radius), bg);
    if let Some(border) = look.border {
        let bc = if enabled { border } else { BORDER };
        p.rect_stroke(
            rect,
            CornerRadius::same(look.radius),
            Stroke::new(1.0, bc),
            StrokeKind::Inside,
        );
    }
    let family = if bold_label { bold() } else { regular() };
    let font = tk_font(ui.ctx().pixels_per_point(), font_size, family);
    p.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
    enabled && resp.clicked()
}

/// Draw a single-line text input (frameless TextEdit on top of our own box).
pub fn text_input(
    ui: &mut Ui,
    rect: Rect,
    id_salt: &str,
    value: &mut String,
    hint: &str,
    password: bool,
    font: FontId,
) -> Response {
    // CTkEntry keeps an 8px horizontal inset for the inner Tk entry; the
    // frameless TextEdit sits at the top of its scope, so offset it to center
    // the row vertically like Tk does.
    let inner = Rect::from_min_max(
        pos2(rect.left() + 8.667, rect.top() + 5.333),
        pos2(rect.right() - 8.0, rect.bottom() + 5.333),
    );
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            let hint_text = egui::RichText::new(hint).font(font.clone()).color(PLACEHOLDER);
            let edit = TextEdit::singleline(value)
                .id_salt(id_salt)
                .password(password)
                .frame(egui::Frame::NONE)
                .font(font)
                .text_color(TEXT)
                .hint_text(hint_text)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(0, 0));
            ui.add(edit)
        },
    )
    .inner
}

/// Middle-ellipsis path, like `_short_path` in the Python app.
pub fn short_path(path: &str, limit: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= limit || limit < 4 {
        return path.to_string();
    }
    let keep = limit - 3;
    let left = keep / 2;
    let right = keep - left;
    let head: String = chars[..left].iter().collect();
    let tail: String = chars[chars.len() - right..].iter().collect();
    format!("{head}...{tail}")
}

/// Measure a single-line string in the given font.
pub fn text_width(ui: &Ui, text: &str, font: FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_string(), font, Color32::WHITE)
        .size()
        .x
}

/// Draw a single-line string with optional extra letter spacing (used to match
/// Tk's rounded integer advance widths on monospace fonts).
#[allow(clippy::too_many_arguments)]
pub fn text_spaced(
    ui: &Ui,
    pos: Pos2,
    align: Align2,
    text: &str,
    font: FontId,
    color: Color32,
    letter_spacing: f32,
) {
    text_spaced_painter(ui.painter(), pos, align, text, font, color, letter_spacing);
}

#[allow(clippy::too_many_arguments)]
pub fn text_spaced_clipped(
    ui: &Ui,
    clip: Rect,
    pos: Pos2,
    align: Align2,
    text: &str,
    font: FontId,
    color: Color32,
    letter_spacing: f32,
) {
    let painter = ui.painter().with_clip_rect(clip);
    text_spaced_painter(&painter, pos, align, text, font, color, letter_spacing);
}

#[allow(clippy::too_many_arguments)]
fn text_spaced_painter(
    painter: &egui::Painter,
    pos: Pos2,
    align: Align2,
    text: &str,
    font: FontId,
    color: Color32,
    letter_spacing: f32,
) {
    if letter_spacing == 0.0 {
        painter.text(pos, align, text, font, color);
        return;
    }
    let mut job = LayoutJob::default();
    job.append(
        text,
        0.0,
        TextFormat {
            font_id: font,
            color,
            extra_letter_spacing: letter_spacing,
            ..Default::default()
        },
    );
    let galley = painter.layout_job(job);
    let rect = align.anchor_size(pos, galley.size());
    painter.galley(rect.min, galley, color);
}

#[cfg(windows)]
#[repr(C)]
struct WinSystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

/// Local wall clock as HH:MM:SS.
pub fn local_hms() -> String {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLocalTime(lpSystemTime: *mut WinSystemTime);
        }
        let mut st = WinSystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe { GetLocalTime(&mut st) };
        format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
    }
    #[cfg(not(windows))]
    {
        "00:00:00".to_string()
    }
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(not(windows))]
    {
        false
    }
}
