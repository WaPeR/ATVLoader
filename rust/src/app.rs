use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, Galley, Margin, Rect, Sense, Stroke,
    StrokeKind, TextureHandle, Ui,
};

use crate::discovery::{self, AppleTvDevice};
use crate::i18n::{tr, trf};
use crate::install::{self, InstallEvent};
use crate::pairing;
use crate::theme::*;
use crate::tunnel::{self, Tunnel, TunnelInfo};
use crate::widgets;
use crate::zsign;

pub const VERSION: &str = "1.5";

// Geometry calibrated against the live Python app at 150% (logical px @ 100%
// DPI; multiplied by pixels_per_point on screen).
const HEADER_TOP: f32 = 14.0;
const HEADER_TOTAL_H: f32 = 86.0; // top margin + header (62) + 10px gap to scroll area
const SCROLL_LEFT: f32 = 30.0;
const SCROLL_RIGHT: f32 = 40.667;
const COL_GAP: f32 = 13.333;
const CONTENT_TOP_PAD: f32 = 6.0; // gap between scroll viewport and column content
const CAPTION_CENTER_Y: f32 = 14.0; // relative to inner content origin (y=92)
const CARDS_TOP: f32 = 34.0; // relative to inner content origin (cards start at y=126)
const CARD_RADIUS: u8 = 14;
const CARD_PAD_L: f32 = 18.667; // accent column + 16px content padding
const CARD_PAD_R: f32 = 16.0;
const CARD_HEAD_TOP: f32 = 10.667;
const CARD_CONTENT_TOP: f32 = 54.0;
const CARD_CONTENT_BOTTOM: f32 = 10.667;
const PICKER_H: f32 = 50.0;
const ROW_H: f32 = 34.0;
const CARD_GAP: f32 = 10.0;
const BUTTON_GAP: f32 = 9.333;
const STEP1_H: f32 = 114.667;
const STEP2_H: f32 = 308.667;
const STEP4_H: f32 = 110.667;
const CONNECTOR_H: f32 = 10.0;
const SESSION_MIN_H: f32 = 110.0;
const LOG_MIN_H: f32 = 200.0;
const HINT_LINE_H: f32 = 13.333;
const HINT_PAD: f32 = 1.333;
const LOG_LINE_H: f32 = 12.667;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Idle,
    Ok,
    Err,
}

#[derive(Clone)]
struct StepState {
    mark: Mark,
    status: Option<(String, Color32)>,
}

impl StepState {
    fn new() -> Self {
        Self {
            mark: Mark::Idle,
            status: None,
        }
    }

    fn reset(&mut self) {
        self.mark = Mark::Idle;
        self.status = None;
    }

    fn set_status(&mut self, text: impl Into<String>, color: Color32) {
        self.status = Some((text.into(), color));
    }

    fn mark_ok(&mut self) {
        self.mark = Mark::Ok;
    }

    fn mark_err(&mut self) {
        self.mark = Mark::Err;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChipState {
    Neutral,
    Ok,
    Err,
}

#[derive(Clone)]
struct Chip {
    label: String,
    state: ChipState,
}

impl Chip {
    fn new(label: impl Into<String>, state: ChipState) -> Self {
        Self {
            label: label.into(),
            state,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Level {
    Info,
    Success,
    Warning,
    Error,
}

enum SignOutcome {
    Ok { output: String },
    Err(String),
}

enum ScanOutcome {
    Devices(Vec<AppleTvDevice>),
    Error(String),
}

enum PairMsg {
    Log(String),
    PinRequest,
    Done(Result<(), String>),
}

struct PinDialogState {
    input: String,
    focus_pending: bool,
}

enum TunnelMsg {
    Log(String),
    Done(Result<(Tunnel, TunnelInfo), String>),
}

enum InstallMsg {
    Event(InstallEvent),
    Done(Result<(), String>),
}

struct LogEntry {
    time: String,
    text: String,
    level: Level,
}

struct Metrics {
    col_w: f32,
    inner_w: f32,
    hint: Arc<Galley>,
    hint_h: f32,
    step3_h: f32,
    cols_h: f32,
}

pub struct AtvApp {
    icon_tex: TextureHandle,
    zsign_path: Option<PathBuf>,
    zsign_error: Option<String>,
    output_dir: PathBuf,
    ipa_path: Option<String>,
    p12_path: Option<String>,
    prov_path: Option<String>,
    password: String,
    show_pw: bool,
    bundle_id: String,
    signed_ipa: Option<String>,
    rsd_address: Option<String>,
    rsd_port: Option<u16>,
    busy: bool,
    signing: bool,
    sign_rx: Option<mpsc::Receiver<SignOutcome>>,
    devices: Vec<AppleTvDevice>,
    selected_device: Option<usize>,
    scanned: bool,
    scanning: bool,
    scan_rx: Option<mpsc::Receiver<ScanOutcome>>,
    dropdown_open: bool,
    pairing: bool,
    pair_rx: Option<mpsc::Receiver<PairMsg>>,
    pin_tx: Option<mpsc::Sender<Option<String>>>,
    pin_dialog: Option<PinDialogState>,
    tunneling: bool,
    tunnel_rx: Option<mpsc::Receiver<TunnelMsg>>,
    tunnel: Option<Tunnel>,
    installing: bool,
    install_rx: Option<mpsc::Receiver<InstallMsg>>,
    install_progress: Option<f32>,
    log_file: Option<PathBuf>,
    chip_zsign: Chip,
    chip_proto: Chip,
    chip_admin: Chip,
    step1: StepState,
    step2: StepState,
    step3: StepState,
    step4: StepState,
    logs: Vec<LogEntry>,
}

impl AtvApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (rgba, w, h) = icon_rgba(256);
        let color_image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
        let icon_tex = cc
            .egui_ctx
            .load_texture("app_icon", color_image, egui::TextureOptions::LINEAR);

        let (zsign_path, zsign_error) = match zsign::resolve_zsign() {
            Ok(path) => (Some(path), None),
            Err(err) => (None, Some(err)),
        };
        let output_dir = home_dir().join("ATVLoader");
        let _ = std::fs::create_dir_all(&output_dir);
        let mut app = Self {
            icon_tex,
            zsign_path: zsign_path.clone(),
            zsign_error,
            output_dir,
            ipa_path: None,
            p12_path: None,
            prov_path: None,
            password: String::new(),
            show_pw: false,
            bundle_id: String::new(),
            signed_ipa: None,
            rsd_address: None,
            rsd_port: None,
            busy: false,
            signing: false,
            sign_rx: None,
            devices: Vec::new(),
            selected_device: None,
            scanned: false,
            scanning: false,
            scan_rx: None,
            dropdown_open: false,
            pairing: false,
            pair_rx: None,
            pin_tx: None,
            pin_dialog: None,
            tunneling: false,
            tunnel_rx: None,
            tunnel: None,
            installing: false,
            install_rx: None,
            install_progress: None,
            log_file: std::env::var_os("ATVLOADER_LOG_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            chip_zsign: Chip::new("zsign", ChipState::Neutral),
            chip_proto: Chip::new("protocol", ChipState::Neutral),
            chip_admin: Chip::new("admin", ChipState::Neutral),
            step1: StepState::new(),
            step2: StepState::new(),
            step3: StepState::new(),
            step4: StepState::new(),
            logs: Vec::new(),
        };
        app.check_environment();
        app
    }

    fn check_environment(&mut self) {
        if let Some(path) = &self.zsign_path {
            self.chip_zsign = Chip::new("zsign", ChipState::Ok);
            self.log(format!("zsign: {}", path.display()), Level::Info);
        } else {
            self.chip_zsign = Chip::new(tr("zsign missing"), ChipState::Err);
            self.log(
                tr("zsign not found — place zsign.exe next to ATVLoader.exe"),
                Level::Warning,
            );
            if let Some(err) = &self.zsign_error {
                self.log(format!("zsign: {err}"), Level::Warning);
            }
        }

        self.chip_proto = Chip::new(tr("protocol"), ChipState::Ok);
        self.log(tr("Native protocol stack: ready"), Level::Info);

        self.log(
            trf("Platform: {platform}", &[("platform", "Windows".to_string())]),
            Level::Info,
        );
        if widgets::is_admin() {
            self.chip_admin = Chip::new("admin", ChipState::Ok);
            self.log(tr("Running as Administrator ✓"), Level::Success);
        } else {
            self.chip_admin = Chip::new(tr("not admin"), ChipState::Err);
            self.log(
                tr("NOT running as admin — tunnel step will fail! Restart as admin."),
                Level::Warning,
            );
        }
        self.log(
            tr("Pair every session: Scan → Pair → Tunnel → Install."),
            Level::Info,
        );
    }

    fn log(&mut self, text: impl Into<String>, level: Level) {
        let text = text.into();
        let time = widgets::local_hms();
        if let Some(path) = &self.log_file {
            use std::io::Write;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(file, "{time} [{level:?}] {text}");
            }
        }
        self.logs.push(LogEntry { time, text, level });
    }

    #[allow(dead_code)]
    fn wip_action(&mut self, name: &str) {
        self.log(
            format!("{name}: {}", tr("Port pending — coming in a later phase")),
            Level::Warning,
        );
    }

    // ── header ────────────────────────────────────────────────────────────
    fn draw_header(&self, ui: &Ui, rect: Rect) {
        let ppp = ui.ctx().pixels_per_point();
        let p = ui.painter();
        let top = rect.top() + HEADER_TOP;
        let left = rect.left() + 24.0;
        let right = rect.right() - 24.0;

        let icon_rect = Rect::from_min_size(pos2(left, top + 8.0), vec2(46.0, 46.0));
        p.image(
            self.icon_tex.id(),
            icon_rect,
            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
            WHITE,
        );

        let tx = left + 46.0 + 14.0;
        p.text(
            pos2(tx, top + 17.0),
            Align2::LEFT_CENTER,
            "ATVLoader",
            tk_bold(ppp, 25.0),
            TEXT,
        );
        let sub = format!(
            "{}   ·   {}",
            tr("Sideload tvOS apps from Windows — no Mac, no Xcode"),
            tr("Mod. by WaPeR")
        );
        p.text(
            pos2(tx, top + 48.0),
            Align2::LEFT_CENTER,
            sub,
            tk_ui(ppp, 11.0),
            DIM,
        );

        // version chip on the right
        let vw = 56.0;
        let vh = 26.0;
        let vrect = Rect::from_min_size(
            pos2(right - vw, top + 18.0),
            vec2(vw, vh),
        );
        p.rect_filled(vrect, CornerRadius::same(8), ACCENT_SOFT);
        p.text(
            vrect.center(),
            Align2::CENTER_CENTER,
            format!(" v{VERSION} "),
            tk_mono_bold(ppp, 10.0),
            ACCENT_H,
        );

        // status chips to the left of the version chip
        let chips = [&self.chip_zsign, &self.chip_proto, &self.chip_admin];
        let text_font = tk_ui(ppp, 11.0);
        let dot_font = tk_ui(ppp, 9.0);
        let mut widths = [0.0f32; 3];
        for (i, chip) in chips.iter().enumerate() {
            let tw = widgets::text_width(ui, &chip.label, text_font.clone());
            widths[i] = 10.0 + 12.0 + 4.667 + tw + 10.0;
        }
        let gap = 8.0;
        let total = widths[0] + widths[1] + widths[2] + gap * 2.0;
        let mut x = vrect.left() - 12.0 - total;
        let ch = 28.0;
        let y = top + 16.667;
        for (i, chip) in chips.iter().enumerate() {
            let r = Rect::from_min_size(pos2(x, y), vec2(widths[i], ch));
            p.rect_filled(r, CornerRadius::same(9), SURFACE);
            p.rect_stroke(
                r,
                CornerRadius::same(9),
                Stroke::new(1.0, BORDER),
                StrokeKind::Inside,
            );
            let dot_color = match chip.state {
                ChipState::Ok => OK,
                ChipState::Err => ERR,
                ChipState::Neutral => MUTED,
            };
            let txt_color = if chip.state == ChipState::Ok { TEXT } else { DIM };
            p.text(
                pos2(r.left() + 16.0, r.center().y),
                Align2::CENTER_CENTER,
                "●",
                dot_font.clone(),
                dot_color,
            );
            p.text(
                pos2(r.left() + 26.667, r.center().y),
                Align2::LEFT_CENTER,
                &chip.label,
                text_font.clone(),
                txt_color,
            );
            x += widths[i] + gap;
        }
    }

    // ── helpers for state ─────────────────────────────────────────────────
    fn signed_ready(&self) -> bool {
        self.signed_ipa.is_some()
            && self.tunnel.is_some()
            && self.rsd_address.is_some()
            && self.rsd_port.is_some()
    }

    // ── content ───────────────────────────────────────────────────────────
    fn draw_content(&mut self, ui: &mut Ui, content: Rect, m: Metrics) {
        let ppp = ui.ctx().pixels_per_point();
        let origin = content.min;
        let left_x = origin.x + SCROLL_LEFT;
        let right_x = left_x + m.col_w + COL_GAP;
        let top = origin.y + CARDS_TOP;
        let bottom_y = origin.y + m.cols_h;

        let caption_font = tk_bold(ppp, 9.0);
        ui.painter().text(
            pos2(left_x + 16.0, origin.y + CAPTION_CENTER_Y),
            Align2::LEFT_CENTER,
            tr("PREPARE THE APP"),
            caption_font.clone(),
            MUTED,
        );
        ui.painter().text(
            pos2(right_x + 16.0, origin.y + CAPTION_CENTER_Y),
            Align2::LEFT_CENTER,
            tr("SEND IT TO YOUR APPLE TV"),
            caption_font,
            MUTED,
        );

        // left column
        let step1 = Rect::from_min_size(pos2(left_x, top), vec2(m.col_w, STEP1_H));
        self.draw_step1(ui, step1);

        let conn1 = Rect::from_min_size(
            pos2(left_x + 34.0, step1.bottom()),
            vec2(2.0, CONNECTOR_H),
        );
        ui.painter().rect_filled(conn1, CornerRadius::same(1), BORDER);

        let step2 = Rect::from_min_size(pos2(left_x, conn1.bottom()), vec2(m.col_w, STEP2_H));
        self.draw_step2(ui, step2);

        let tips_top = step2.bottom() + CARD_GAP;
        let session_h = (bottom_y - tips_top).max(SESSION_MIN_H);
        let session = Rect::from_min_size(pos2(left_x, tips_top), vec2(m.col_w, session_h));
        self.draw_session(ui, session);

        // right column
        let step3 = Rect::from_min_size(pos2(right_x, top), vec2(m.col_w, m.step3_h));
        self.draw_step3(ui, step3, m.hint.clone(), m.hint_h);

        let conn2 = Rect::from_min_size(
            pos2(right_x + 34.0, step3.bottom()),
            vec2(2.0, CONNECTOR_H),
        );
        ui.painter().rect_filled(conn2, CornerRadius::same(1), BORDER);

        let step4 = Rect::from_min_size(pos2(right_x, conn2.bottom()), vec2(m.col_w, STEP4_H));
        self.draw_step4(ui, step4);

        let log_top = step4.bottom() + CARD_GAP;
        let log_h = (bottom_y - log_top).max(LOG_MIN_H);
        let log_rect = Rect::from_min_size(pos2(right_x, log_top), vec2(m.col_w, log_h));
        self.draw_log(ui, log_rect);

        let _ = m.inner_w;
    }

    fn draw_step1(&mut self, ui: &mut Ui, rect: Rect) {
        let content = draw_step_card(
            ui,
            rect,
            1,
            &tr("Select IPA"),
            &tr("Pick the tvOS app you want to install"),
            &self.step1,
        );
        let picker = Rect::from_min_size(content.min, vec2(content.width(), PICKER_H));
        let ipa_lbl = tr("IPA");
        let all_lbl = tr("All files");
        let filters = [
            (ipa_lbl.as_str(), &["ipa"][..]),
            (all_lbl.as_str(), &["*"][..]),
        ];
        let label = tr("IPA file");
        let browse = tr("Browse");
        if let Some(p) = file_picker(
            ui,
            picker,
            "browse-ipa",
            &label,
            self.ipa_path.as_deref(),
            &browse,
            &filters,
        ) {
            self.ipa_path = Some(p.clone());
            let mb = std::fs::metadata(&p)
                .map(|m| m.len() as f64 / 1_048_576.0)
                .unwrap_or(0.0);
            self.step1.mark_ok();
            self.step1.set_status(format!("{mb:.1} MB"), TEXT);
            let name = Path::new(&p)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.clone());
            let msg = trf(
                "IPA: {name} ({size:.1} MB)",
                &[("name", name), ("size", format!("{mb:.1}"))],
            );
            self.log(msg, Level::Info);
        }
    }

    fn draw_step2(&mut self, ui: &mut Ui, rect: Rect) {
        let ppp = ui.ctx().pixels_per_point();
        let content = draw_step_card(
            ui,
            rect,
            2,
            &tr("Sign the app"),
            &tr("Use your Apple certificate and provisioning profile"),
            &self.step2,
        );
        let x = content.left();
        let w = content.width();
        let mut y = content.top();

        // .p12 picker
        let p12_rect = Rect::from_min_size(pos2(x, y), vec2(w, PICKER_H));
        let p12_lbl = tr("P12");
        let pfx_lbl = tr("PFX");
        let all_lbl = tr("All files");
        let filters = [
            (p12_lbl.as_str(), &["p12"][..]),
            (pfx_lbl.as_str(), &["pfx"][..]),
            (all_lbl.as_str(), &["*"][..]),
        ];
        let label = tr("Certificate (.p12)");
        let browse = tr("Browse");
        if let Some(p) = file_picker(
            ui,
            p12_rect,
            "browse-p12",
            &label,
            self.p12_path.as_deref(),
            &browse,
            &filters,
        ) {
            self.p12_path = Some(p);
        }
        y += PICKER_H + 8.0;

        // password row
        let pw_label = tr("Password");
        ui.painter().text(
            pos2(x + 10.0, y + ROW_H / 2.0),
            Align2::LEFT_CENTER,
            pw_label,
            tk_bold(ppp, 11.0),
            DIM,
        );
        let toggle_w = 60.0;
        let entry = Rect::from_min_size(
            pos2(x + 122.0, y),
            vec2((w - 122.0 - 6.0 - toggle_w).max(40.0), ROW_H),
        );
        widgets::box_round(ui, entry, 8, INPUT, BORDER);
        let hint = tr("leave blank if none");
        let entry_font = tk_mono(ppp, 12.0);
        widgets::text_input(
            ui,
            entry,
            "password",
            &mut self.password,
            &hint,
            !self.show_pw,
            entry_font,
        );
        let toggle_rect = Rect::from_min_size(pos2(x + w - toggle_w, y), vec2(toggle_w, ROW_H));
        let toggle_label = if self.show_pw { tr("Hide") } else { tr("Show") };
        if widgets::button(
            ui,
            toggle_rect,
            "toggle-pw",
            &toggle_label,
            11.0,
            true,
            widgets::ghost_look(9),
        ) {
            self.show_pw = !self.show_pw;
        }
        y += ROW_H + 8.0;

        // provisioning picker
        let prov_rect = Rect::from_min_size(pos2(x, y), vec2(w, PICKER_H));
        let prov_lbl = tr("Provisioning");
        let all_lbl2 = tr("All files");
        let filters2 = [
            (prov_lbl.as_str(), &["mobileprovision"][..]),
            (all_lbl2.as_str(), &["*"][..]),
        ];
        let label2 = tr("Provisioning profile");
        let browse2 = tr("Browse");
        if let Some(p) = file_picker(
            ui,
            prov_rect,
            "browse-prov",
            &label2,
            self.prov_path.as_deref(),
            &browse2,
            &filters2,
        ) {
            self.prov_path = Some(p);
        }
        y += PICKER_H + 8.0;

        // bundle id row
        let bid_label = tr("Bundle ID");
        ui.painter().text(
            pos2(x + 10.0, y + ROW_H / 2.0),
            Align2::LEFT_CENTER,
            bid_label,
            tk_bold(ppp, 11.0),
            DIM,
        );
        let bid_rect = Rect::from_min_size(pos2(x + 122.0, y), vec2((w - 122.0).max(40.0), ROW_H));
        widgets::box_round(ui, bid_rect, 8, INPUT, BORDER);
        let bid_hint = tr("com.example.app (optional)");
        widgets::text_input(
            ui,
            bid_rect,
            "bundle-id",
            &mut self.bundle_id,
            &bid_hint,
            false,
            tk_mono(ppp, 12.0),
        );
        y += ROW_H + 10.0;

        // sign button
        let sign_rect = Rect::from_min_size(pos2(x, y), vec2(w, 42.0));
        let sign_label = if self.signing {
            tr("Signing...")
        } else {
            tr("Sign IPA")
        };
        if widgets::button(
            ui,
            sign_rect,
            "sign",
            &sign_label,
            13.0,
            !self.signing,
            widgets::primary_look(10),
        ) {
            let ctx = ui.ctx().clone();
            self.start_sign(&ctx);
        }
    }

    fn start_sign(&mut self, ctx: &egui::Context) {
        let Some(ipa) = self.ipa_path.clone() else {
            show_dialog(tr("Missing"), tr("Select an IPA first"), false);
            return;
        };
        let Some(p12) = self.p12_path.clone() else {
            show_dialog(tr("Missing"), tr("Select a .p12 certificate"), false);
            return;
        };
        let Some(prov) = self.prov_path.clone() else {
            show_dialog(tr("Missing"), tr("Select a provisioning profile"), false);
            return;
        };
        let Some(zsign_path) = self.zsign_path.clone() else {
            show_dialog(tr("Missing"), tr("zsign.exe not found"), true);
            return;
        };

        let stem = Path::new(&ipa)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app".to_string());
        let output_path = self.output_dir.join(format!("signed_{stem}.ipa"));

        self.signing = true;
        self.busy = true;
        self.step2.reset();
        self.step2.set_status(tr("Signing..."), WARN);
        self.log(tr("Signing..."), Level::Info);
        self.log(tr("Signing IPA with zsign..."), Level::Info);

        let bid = self.bundle_id.trim().to_string();
        let req = zsign::SignRequest {
            zsign_path,
            ipa_path: PathBuf::from(ipa),
            p12_path: PathBuf::from(p12),
            password: self.password.clone(),
            provision_path: PathBuf::from(prov),
            output_path: output_path.clone(),
            bundle_id: if bid.is_empty() { None } else { Some(bid) },
        };
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let outcome = match zsign::sign_ipa(&req) {
                Ok(_) => SignOutcome::Ok {
                    output: output_path.to_string_lossy().into_owned(),
                },
                Err(message) => SignOutcome::Err(message),
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
        self.sign_rx = Some(rx);
    }

    fn poll_sign(&mut self) {
        let Some(rx) = self.sign_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.signing = false;
                self.busy = false;
                match outcome {
                    SignOutcome::Ok { output } => {
                        self.signed_ipa = Some(output.clone());
                        self.step4.reset();
                        self.step2.mark_ok();
                        self.step2.set_status(tr("Signed ✓"), OK);
                        self.log(
                            trf("Signed: {path}", &[("path", output)]),
                            Level::Success,
                        );
                    }
                    SignOutcome::Err(message) => {
                        self.step2.mark_err();
                        self.step2.set_status(tr("Failed"), ERR);
                        self.log(
                            trf("Failed: {message}", &[("message", message)]),
                            Level::Error,
                        );
                    }
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.sign_rx = Some(rx);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.signing = false;
                self.busy = false;
                self.step2.mark_err();
                self.step2.set_status(tr("Failed"), ERR);
                self.log(
                    trf(
                        "Failed: {message}",
                        &[("message", tr("zsign worker stopped"))],
                    ),
                    Level::Error,
                );
            }
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.scanning || self.signing {
            return;
        }
        self.scanning = true;
        self.busy = true;
        self.dropdown_open = false;
        self.step3.reset();
        self.step3.set_status(tr("Scanning..."), WARN);
        self.log(tr("Scanning..."), Level::Info);
        self.log(tr("Scanning network for Apple TVs..."), Level::Info);

        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let outcome = match discovery::discover_apple_tvs(std::time::Duration::from_secs(8)) {
                Ok(devices) => ScanOutcome::Devices(devices),
                Err(err) => ScanOutcome::Error(err),
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
        self.scan_rx = Some(rx);
    }

    fn poll_scan(&mut self) {
        let Some(rx) = self.scan_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.scanning = false;
                self.busy = false;
                self.scanned = true;
                self.dropdown_open = false;
                match outcome {
                    ScanOutcome::Devices(devices) => self.apply_scan_devices(devices),
                    ScanOutcome::Error(err) => {
                        self.log(
                            trf("Discovery error: {error}", &[("error", err)]),
                            Level::Warning,
                        );
                        self.apply_scan_devices(Vec::new());
                    }
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.scan_rx = Some(rx);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.scanning = false;
                self.busy = false;
                self.scanned = true;
                self.apply_scan_devices(Vec::new());
            }
        }
    }

    fn apply_scan_devices(&mut self, devices: Vec<AppleTvDevice>) {
        let count = devices.len();
        self.devices = devices;
        if count > 0 {
            self.selected_device = Some(0);
            self.step3.set_status(
                trf("{count} found", &[("count", count.to_string())]),
                OK,
            );
        } else {
            self.selected_device = None;
            self.step3.set_status(tr("No devices"), WARN);
        }
        self.log(
            trf("Found {count} device(s)", &[("count", count.to_string())]),
            Level::Info,
        );
    }

    fn start_pair(&mut self, ctx: &egui::Context) {
        if self.pairing || self.busy {
            return;
        }
        let Some(idx) = self.selected_device else {
            show_dialog(tr("No device"), tr("Scan for devices first"), false);
            return;
        };
        let Some(device) = self.devices.get(idx).cloned() else {
            return;
        };
        self.pairing = true;
        self.busy = true;
        self.dropdown_open = false;
        self.step3.set_status(tr("Pairing..."), WARN);
        self.log(
            trf(
                "Pairing with {name}...",
                &[("name", device.name.clone())],
            ),
            Level::Info,
        );

        let (tx, rx) = mpsc::channel::<PairMsg>();
        let (pin_tx, pin_rx) = mpsc::channel::<Option<String>>();
        self.pin_tx = Some(pin_tx);
        let ctx2 = ctx.clone();
        thread::spawn(move || {
            let tx_log = tx.clone();
            let ctx_log = ctx2.clone();
            let progress = move |msg: &str| {
                let _ = tx_log.send(PairMsg::Log(msg.to_string()));
                ctx_log.request_repaint();
            };
            let tx_pin = tx.clone();
            let ctx_pin = ctx2.clone();
            let mut pin_provider = move || {
                let _ = tx_pin.send(PairMsg::PinRequest);
                ctx_pin.request_repaint();
                match pin_rx.recv_timeout(std::time::Duration::from_secs(300)) {
                    Ok(Some(pin)) => Some(pin),
                    _ => None,
                }
            };
            let result = pairing::pair_device(
                &device.address,
                device.port,
                &device.identifier,
                &progress,
                &mut pin_provider,
            );
            let _ = tx.send(PairMsg::Done(result));
            ctx2.request_repaint();
        });
        self.pair_rx = Some(rx);
    }

    fn poll_pair(&mut self) {
        let Some(rx) = self.pair_rx.take() else {
            return;
        };
        let mut finished: Option<Result<(), String>> = None;
        loop {
            match rx.try_recv() {
                Ok(PairMsg::Log(msg)) => self.log(msg, Level::Info),
                Ok(PairMsg::PinRequest) => {
                    self.pin_dialog = Some(PinDialogState {
                        input: String::new(),
                        focus_pending: true,
                    });
                }
                Ok(PairMsg::Done(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.pair_rx = Some(rx);
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    finished = Some(Err("pairing worker stopped".to_string()));
                    break;
                }
            }
        }
        if let Some(result) = finished {
            self.finish_pair(result);
        }
    }

    fn finish_pair(&mut self, result: Result<(), String>) {
        self.pairing = false;
        self.busy = false;
        self.pin_dialog = None;
        self.pin_tx = None;
        self.pair_rx = None;
        match result {
            Ok(()) => {
                if let Some(idx) = self.selected_device {
                    if let Some(device) = self.devices.get_mut(idx) {
                        device.paired = true;
                    }
                }
                self.step3.set_status(tr("Paired"), OK);
                self.log(tr("Paired!"), Level::Success);
            }
            Err(err) => {
                self.step3.set_status(tr("Pairing failed"), ERR);
                self.log(
                    trf("Pairing failed: {error}", &[("error", err)]),
                    Level::Error,
                );
            }
        }
    }

    fn start_tunnel(&mut self, ctx: &egui::Context) {
        if self.tunneling || self.busy {
            return;
        }
        if !widgets::is_admin() {
            show_dialog(
                tr("Admin Required"),
                tr("Tunnel requires Administrator privileges.\n\nClose ATVLoader, right-click the .exe, and select 'Run as administrator'."),
                false,
            );
            return;
        }
        let Some(idx) = self.selected_device else {
            show_dialog(tr("No device"), tr("Scan for devices first"), false);
            return;
        };
        let Some(device) = self.devices.get(idx).cloned() else {
            return;
        };

        // Stop any previous tunnel before opening a new one.
        self.tunnel = None;
        self.install_progress = None;
        self.rsd_address = None;
        self.rsd_port = None;
        self.step3.reset();
        self.step4.reset();
        self.tunneling = true;
        self.busy = true;
        self.step3.set_status(tr("Connecting..."), WARN);
        self.log(tr("Starting tunnel..."), Level::Info);

        let (tx, rx) = mpsc::channel::<TunnelMsg>();
        let ctx2 = ctx.clone();
        thread::spawn(move || {
            let tx_log = tx.clone();
            let ctx_log = ctx2.clone();
            let progress: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |msg: &str| {
                let _ = tx_log.send(TunnelMsg::Log(msg.to_string()));
                ctx_log.request_repaint();
            });
            match tunnel::start_tunnel(&device.address, &device.identifier, progress) {
                Ok((tunnel, info)) => {
                    // Hand the live tunnel to the UI so installation can reuse it.
                    let _ = tx.send(TunnelMsg::Done(Ok((tunnel, info))));
                    ctx2.request_repaint();
                }
                Err(err) => {
                    let _ = tx.send(TunnelMsg::Done(Err(err)));
                    ctx2.request_repaint();
                }
            }
        });
        self.tunnel_rx = Some(rx);
    }

    fn poll_tunnel(&mut self) {
        let Some(rx) = self.tunnel_rx.take() else {
            return;
        };
        let mut keep = true;
        loop {
            match rx.try_recv() {
                Ok(TunnelMsg::Log(msg)) => self.log(msg, Level::Info),
                Ok(TunnelMsg::Done(result)) => {
                    self.tunneling = false;
                    self.busy = false;
                    match result {
                        Ok((tunnel, info)) => {
                            self.tunnel = Some(tunnel);
                            self.rsd_address = Some(info.rsd_address.clone());
                            self.rsd_port = Some(info.rsd_port);
                            self.step3.mark_ok();
                            self.step3.set_status(tr("Connected"), OK);
                            self.log(
                                trf(
                                    "Tunnel ready: [{address}]:{port}",
                                    &[
                                        ("address", info.rsd_address.clone()),
                                        ("port", info.rsd_port.to_string()),
                                    ],
                                ),
                                Level::Success,
                            );
                            self.log(tr("Tunnel active"), Level::Success);
                            // Keep the receiver alive: the data-plane threads
                            // still report progress/errors through it, and its
                            // disconnect signals that the tunnel has died.
                            keep = true;
                        }
                        Err(err) => {
                            self.step3.set_status(tr("Tunnel failed"), ERR);
                            self.log(err, Level::Error);
                            keep = false;
                        }
                    }
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.tunneling = false;
                    self.busy = false;
                    if self.tunnel.is_some() || self.rsd_address.is_some() {
                        self.tunnel = None;
                        self.rsd_address = None;
                        self.rsd_port = None;
                        self.step3.mark_err();
                        self.step3.set_status(tr("Tunnel failed"), ERR);
                        self.log(tr("Tunnel closed"), Level::Error);
                    } else {
                        self.step3.set_status(tr("Tunnel failed"), ERR);
                        self.log(tr("Tunnel closed unexpectedly"), Level::Error);
                    }
                    keep = false;
                    break;
                }
            }
        }
        if keep {
            self.tunnel_rx = Some(rx);
        }
    }

    fn check_tunnel_health(&mut self) {
        let dead = self
            .tunnel
            .as_ref()
            .map(|tunnel| !tunnel.is_alive())
            .unwrap_or(false);
        if !dead {
            return;
        }
        self.tunnel = None;
        self.tunnel_rx = None;
        self.rsd_address = None;
        self.rsd_port = None;
        self.step3.mark_err();
        self.step3.set_status(tr("Tunnel failed"), ERR);
        self.log(tr("Tunnel closed"), Level::Error);
    }

    fn start_install(&mut self, ctx: &egui::Context) {
        if self.installing || self.busy {
            return;
        }
        let Some(ipa) = self.signed_ipa.clone() else {
            show_dialog(tr("Missing"), tr("Select an IPA first"), false);
            return;
        };
        if !Path::new(&ipa).is_file() {
            show_dialog(
                tr("Missing"),
                trf("IPA not found: {path}", &[("path", ipa)]),
                false,
            );
            return;
        }
        let (Some(address), Some(port)) = (self.rsd_address.clone(), self.rsd_port) else {
            show_dialog(
                tr("No tunnel"),
                tr("Start a tunnel first (Step 3)"),
                false,
            );
            return;
        };
        if self.tunnel.is_none() {
            show_dialog(
                tr("No tunnel"),
                tr("Start a tunnel first (Step 3)"),
                false,
            );
            return;
        }

        self.installing = true;
        self.busy = true;
        self.install_progress = None;
        self.step4.reset();
        self.step4.set_status(tr("Installing..."), WARN);
        self.log(tr("Installing to Apple TV..."), Level::Info);

        let (tx, rx) = mpsc::channel::<InstallMsg>();
        let ctx2 = ctx.clone();
        thread::spawn(move || {
            let tx_ev = tx.clone();
            let ctx_ev = ctx2.clone();
            let report = move |event: InstallEvent| {
                let _ = tx_ev.send(InstallMsg::Event(event));
                ctx_ev.request_repaint();
            };
            let result = install::install_ipa(Path::new(&ipa), &address, port, false, &report);
            let _ = tx.send(InstallMsg::Done(result));
            ctx2.request_repaint();
        });
        self.install_rx = Some(rx);
    }

    fn poll_install(&mut self) {
        let Some(rx) = self.install_rx.take() else {
            return;
        };
        let mut keep = true;
        loop {
            match rx.try_recv() {
                Ok(InstallMsg::Event(event)) => match event {
                    InstallEvent::Log(msg) => self.log(msg, Level::Info),
                    InstallEvent::UploadPercent(percent) => {
                        self.install_progress = Some(percent as f32 * 0.5);
                    }
                    InstallEvent::InstallPercent { percent, .. } => {
                        self.install_progress =
                            Some(50.0 + percent.clamp(0.0, 100.0) * 0.5);
                    }
                },
                Ok(InstallMsg::Done(result)) => {
                    self.installing = false;
                    self.busy = false;
                    self.install_progress = None;
                    match result {
                        Ok(()) => {
                            self.step4.mark_ok();
                            self.step4.set_status(tr("Installed ✓"), OK);
                            self.log(tr("App installed!"), Level::Success);
                            self.log(tr("Check your Apple TV!"), Level::Success);
                        }
                        Err(err) => {
                            self.step4.mark_err();
                            self.step4.set_status(tr("Failed"), ERR);
                            self.log(
                                trf("Install failed: {error}", &[("error", err)]),
                                Level::Error,
                            );
                        }
                    }
                    keep = false;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.installing = false;
                    self.busy = false;
                    self.install_progress = None;
                    self.step4.mark_err();
                    self.step4.set_status(tr("Failed"), ERR);
                    self.log(
                        trf(
                            "Install failed: {error}",
                            &[("error", tr("install worker stopped"))],
                        ),
                        Level::Error,
                    );
                    keep = false;
                    break;
                }
            }
        }
        if keep {
            self.install_rx = Some(rx);
        }
    }

    fn draw_step3(&mut self, ui: &mut Ui, rect: Rect, hint: Arc<Galley>, hint_h: f32) {
        let ppp = ui.ctx().pixels_per_point();
        let content = draw_step_card(
            ui,
            rect,
            3,
            &tr("Connect Apple TV"),
            &tr("Scan, pair with the PIN and open the tunnel"),
            &self.step3,
        );
        let x = content.left();
        let w = content.width();
        let mut y = content.top();

        ui.painter().galley(pos2(x, y + 0.667), hint, MUTED);
        y += hint_h + 10.0;

        // device row
        let dev_label = tr("Device");
        ui.painter().text(
            pos2(x + 2.0, y + ROW_H / 2.0),
            Align2::LEFT_CENTER,
            dev_label,
            tk_bold(ppp, 11.0),
            DIM,
        );
        let dd = Rect::from_min_size(pos2(x + 72.0, y), vec2((w - 72.0).max(60.0), ROW_H));
        let dd_clickable = !self.devices.is_empty() && !self.busy;
        let dd_resp = ui.interact(
            dd,
            ui.make_persistent_id("device-dropdown"),
            if dd_clickable {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        if dd_clickable && dd_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if dd_resp.clicked() {
            self.dropdown_open = !self.dropdown_open;
        }
        ui.painter().rect_filled(dd, CornerRadius::same(8), INPUT);
        let arrow_rect = Rect::from_min_max(pos2(dd.right() - ROW_H, dd.top()), dd.max);
        ui.painter().rect_filled(
            arrow_rect,
            CornerRadius {
                nw: 0,
                ne: 8,
                sw: 0,
                se: 8,
            },
            ACCENT,
        );
        let dd_text = if self.devices.is_empty() {
            if self.scanned {
                tr("No devices found")
            } else {
                tr("No devices — click Scan")
            }
        } else {
            let idx = self
                .selected_device
                .unwrap_or(0)
                .min(self.devices.len() - 1);
            let d = &self.devices[idx];
            format!("{}  ({})", d.name, d.address)
        };
        let text_clip = Rect::from_min_max(
            dd.min,
            pos2(arrow_rect.left() - 2.0, dd.bottom()),
        );
        widgets::text_spaced_clipped(
            ui,
            text_clip,
            pos2(dd.left() + 8.667, dd.center().y + 2.0),
            Align2::LEFT_CENTER,
            &dd_text,
            tk_mono(ppp, 11.0),
            TEXT,
            0.1333,
        );
        // CustomTkinter's round-capped chevron.
        let cx = dd.right() - 16.667;
        let cy = dd.center().y + 0.333;
        let half = 5.667;
        let rise = 2.267;
        let p1 = pos2(cx - half, cy - rise);
        let p2 = pos2(cx, cy + rise);
        let p3 = pos2(cx + half, cy - rise);
        let stroke = Stroke::new(4.0, TEXT);
        ui.painter().line_segment([p1, p2], stroke);
        ui.painter().line_segment([p2, p3], stroke);
        for pt in [p1, p2, p3] {
            ui.painter().circle_filled(pt, 2.0, TEXT);
        }
        if self.dropdown_open && !self.devices.is_empty() {
            let row_h = 28.0;
            let popup_pos = pos2(dd.left(), dd.bottom() + 2.0);
            let popup_w = dd.width();
            let popup_h = row_h * self.devices.len() as f32 + 4.0;
            let popup_rect = Rect::from_min_size(popup_pos, vec2(popup_w, popup_h));
            if ui.input(|i| i.pointer.any_click()) {
                if let Some(pos) = ui.input(|i| i.pointer.interact_pos()) {
                    if !popup_rect.contains(pos) && !dd.contains(pos) {
                        self.dropdown_open = false;
                    }
                }
            }
            if self.dropdown_open {
                let mut chosen: Option<usize> = None;
                let popup_id = ui.make_persistent_id("device_dropdown_popup");
                egui::Area::new(popup_id)
                    .order(egui::Order::Foreground)
                    .fixed_pos(popup_pos)
                    .show(ui.ctx(), |ui| {
                        let p = ui.painter();
                        p.rect_filled(popup_rect, CornerRadius::same(8), SURFACE);
                        p.rect_stroke(
                            popup_rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0, BORDER),
                            StrokeKind::Inside,
                        );
                        for (i, d) in self.devices.iter().enumerate() {
                            let r = Rect::from_min_size(
                                pos2(
                                    popup_rect.left() + 2.0,
                                    popup_rect.top() + 2.0 + i as f32 * row_h,
                                ),
                                vec2(popup_w - 4.0, row_h),
                            );
                            let resp = ui.interact(
                                r,
                                ui.make_persistent_id(("device-option", i)),
                                Sense::click(),
                            );
                            if resp.hovered() {
                                p.rect_filled(r, CornerRadius::same(6), SURFACE_ALT);
                            }
                            let label = format!("{}  ({})", d.name, d.address);
                            widgets::text_spaced(
                                ui,
                                pos2(r.left() + 10.0, r.center().y + 1.333),
                                Align2::LEFT_CENTER,
                                &label,
                                tk_mono(ppp, 11.0),
                                TEXT,
                                0.1333,
                            );
                            if resp.clicked() {
                                chosen = Some(i);
                            }
                        }
                    });
                if let Some(i) = chosen {
                    self.selected_device = Some(i);
                    self.dropdown_open = false;
                    let d = &self.devices[i];
                    self.log(
                        trf(
                            "Selected: {name} at {address}:{port}",
                            &[
                                ("name", d.name.clone()),
                                ("address", d.address.clone()),
                                ("port", d.port.to_string()),
                            ],
                        ),
                        Level::Info,
                    );
                }
            }
        }
        y += ROW_H + 10.0;

        // scan / pair
        let total_phys = ((w - BUTTON_GAP) * ppp).round();
        let scan_phys = (total_phys / 2.0).floor();
        let scan_w = scan_phys / ppp;
        let pair_w = (total_phys - scan_phys) / ppp;
        let scan_rect = Rect::from_min_size(pos2(x, y), vec2(scan_w, ROW_H));
        let scan_done = self.scanned && !self.devices.is_empty();
        let scan_label = if self.scanning {
            tr("Scanning...")
        } else if scan_done {
            tr("1. Scan ✓")
        } else {
            tr("1. Scan")
        };
        let scan_look = if scan_done && !self.scanning {
            widgets::success_look(9)
        } else {
            widgets::ghost_look(9)
        };
        if widgets::button(
            ui,
            scan_rect,
            "scan",
            &scan_label,
            12.0,
            !self.busy,
            scan_look,
        ) {
            let ctx = ui.ctx().clone();
            self.start_scan(&ctx);
        }
        let pair_rect = Rect::from_min_size(pos2(x + scan_w + BUTTON_GAP, y), vec2(pair_w, ROW_H));
        let paired = self
            .selected_device
            .and_then(|i| self.devices.get(i))
            .map(|d| d.paired)
            .unwrap_or(false);
        let pair_label = if self.pairing {
            tr("Pairing...")
        } else if paired {
            tr("2. Paired ✓")
        } else {
            tr("2. Pair")
        };
        let pair_look = if paired && !self.pairing {
            widgets::success_look(9)
        } else {
            widgets::ghost_look(9)
        };
        if widgets::button(
            ui,
            pair_rect,
            "pair",
            &pair_label,
            12.0,
            self.selected_device.is_some() && !self.busy,
            pair_look,
        ) {
            let ctx = ui.ctx().clone();
            self.start_pair(&ctx);
        }
        y += ROW_H + 8.0;

        // tunnel
        let tun_rect = Rect::from_min_size(pos2(x, y), vec2(w, ROW_H));
        let tunnel_active = self.rsd_address.is_some() && self.rsd_port.is_some();
        let tun_label = if self.tunneling {
            tr("Starting...")
        } else if tunnel_active {
            tr("3. Tunnel Active ✓")
        } else {
            tr("3. Start Tunnel")
        };
        let tun_look = if tunnel_active && !self.tunneling {
            widgets::success_look(9)
        } else {
            widgets::primary_look(9)
        };
        if widgets::button(
            ui,
            tun_rect,
            "tunnel",
            &tun_label,
            12.0,
            self.selected_device.is_some() && !self.busy,
            tun_look,
        ) {
            let ctx = ui.ctx().clone();
            self.start_tunnel(&ctx);
        }
    }

    fn draw_step4(&mut self, ui: &mut Ui, rect: Rect) {
        let content = draw_step_card(
            ui,
            rect,
            4,
            &tr("Install to Apple TV"),
            &tr("Send the signed app over the tunnel"),
            &self.step4,
        );
        let btn = Rect::from_min_size(content.min, vec2(content.width(), 46.0));
        let label = if self.installing {
            tr("Installing...")
        } else {
            tr("Install App")
        };
        if widgets::button(
            ui,
            btn,
            "install",
            &label,
            15.0,
            self.signed_ready() && !self.busy,
            widgets::primary_look(10),
        ) {
            let ctx = ui.ctx().clone();
            self.start_install(&ctx);
        }
    }

    fn draw_session(&self, ui: &Ui, rect: Rect) {
        let ppp = ui.ctx().pixels_per_point();
        paint_plain_card(ui, rect);
        let p = ui.painter();
        p.text(
            pos2(rect.left() + 16.0, rect.top() + 17.0),
            Align2::LEFT_CENTER,
            tr("SESSION"),
            tk_bold(ppp, 9.0),
            MUTED,
        );

        let device = self
            .selected_device
            .and_then(|idx| self.devices.get(idx))
            .map(|d| format!("{}  ({})", d.name, d.address))
            .unwrap_or_else(|| "—".to_string());
        let tunnel = match (&self.rsd_address, self.rsd_port) {
            (Some(addr), Some(port)) => format!("[{addr}]:{port}"),
            _ => "—".to_string(),
        };
        let signed = self
            .signed_ipa
            .as_deref()
            .and_then(|path| Path::new(path).file_name())
            .map(|name| widgets::short_path(&name.to_string_lossy(), 42))
            .unwrap_or_else(|| "—".to_string());
        let output = widgets::short_path(&self.output_dir.display().to_string(), 42);
        let rows = [
            (
                tr("Device"),
                device,
                if self.selected_device.is_some() {
                    TEXT
                } else {
                    MUTED
                },
            ),
            (
                tr("Tunnel"),
                tunnel,
                if self.rsd_address.is_some() {
                    OK
                } else {
                    MUTED
                },
            ),
            (
                tr("Signed app"),
                signed,
                if self.signed_ipa.is_some() {
                    TEXT
                } else {
                    MUTED
                },
            ),
            (tr("Output"), output, DIM),
        ];
        let label_font = tk_bold(ppp, 9.0);
        let value_font = tk_mono(ppp, 10.0);
        let value_x = rect.left() + 96.0;
        for (i, (label, value, color)) in rows.iter().enumerate() {
            let y = rect.top() + 39.0 + i as f32 * 19.0;
            p.text(
                pos2(rect.left() + 16.0, y),
                Align2::LEFT_CENTER,
                label.as_str(),
                label_font.clone(),
                DIM,
            );
            let clip = Rect::from_min_max(
                pos2(value_x, y - 9.0),
                pos2(rect.right() - 12.0, y + 9.0),
            );
            p.with_clip_rect(clip).text(
                pos2(value_x, y),
                Align2::LEFT_CENTER,
                value.as_str(),
                value_font.clone(),
                *color,
            );
        }
    }

    fn draw_log(&mut self, ui: &mut Ui, rect: Rect) {
        let ppp = ui.ctx().pixels_per_point();
        paint_plain_card(ui, rect);

        ui.painter().text(
            pos2(rect.left() + 14.0, rect.top() + 24.0),
            Align2::LEFT_CENTER,
            tr("ACTIVITY"),
            tk_bold(ppp, 10.0),
            MUTED,
        );
        let clear_rect = Rect::from_min_size(
            pos2(rect.right() - 14.0 - 54.0, rect.top() + 12.667),
            vec2(54.0, 22.0),
        );
        let clear_look = widgets::ButtonLook {
            bg: Color32::TRANSPARENT,
            hover: SURFACE_ALT,
            fg: DIM,
            border: None,
            disabled_bg: Color32::TRANSPARENT,
            disabled_fg: MUTED,
            radius: 6,
        };
        let clear_label = tr("Clear");
        if widgets::button_regular(ui, clear_rect, "clear-log", &clear_label, 10.0, true, clear_look)
        {
            self.logs.clear();
        }

        let text_rect = Rect::from_min_max(
            pos2(rect.left() + 10.0, rect.top() + 40.0),
            pos2(rect.right() - 10.0, rect.bottom() - 10.0),
        );
        ui.painter()
            .rect_filled(text_rect, CornerRadius::same(10), BG);

        let cp = ui.painter().with_clip_rect(text_rect);
        // Tk Text keeps 10px CTk padding plus 1px border/padx on each side.
        let ox = text_rect.left() + 11.333;
        let oy = text_rect.top() + 13.333;
        let max_w = (text_rect.width() - 20.0 - 2.667).max(40.0);
        let avail_h = (text_rect.height() - 24.667).max(10.0);

        let time_font = tk_mono(ppp, 11.0);
        let mut layouts: Vec<Arc<Galley>> = Vec::with_capacity(self.logs.len());
        let mut total = 0.0f32;
        for entry in &self.logs {
            let color = match entry.level {
                Level::Info => DIM,
                Level::Success => OK,
                Level::Warning => WARN,
                Level::Error => ERR,
            };
            let prefix = match entry.level {
                Level::Info => "›",
                Level::Success => "✓",
                Level::Warning => "⚠",
                Level::Error => "✗",
            };
            let mut job = LayoutJob::default();
            job.wrap.max_width = max_w;
            job.append(
                &format!("  {}  ", entry.time),
                0.0,
                TextFormat {
                    font_id: time_font.clone(),
                    color: MUTED,
                    extra_letter_spacing: 0.1333,
                    line_height: Some(LOG_LINE_H),
                    ..Default::default()
                },
            );
            job.append(
                &format!("{prefix}  {}", entry.text),
                0.0,
                TextFormat {
                    font_id: time_font.clone(),
                    color,
                    extra_letter_spacing: 0.1333,
                    line_height: Some(LOG_LINE_H),
                    ..Default::default()
                },
            );
            let galley = cp.layout_job(job);
            total += galley.size().y;
            layouts.push(galley);
        }
        let mut y = if total > avail_h {
            oy + (avail_h - total)
        } else {
            oy
        };
        for galley in layouts {
            let h = galley.size().y;
            cp.galley(pos2(ox, y), galley, DIM);
            y += h;
        }
    }

    fn draw_pin_dialog(&mut self, root_ui: &mut Ui) {
        let Some(mut dialog) = self.pin_dialog.take() else {
            return;
        };
        let ctx = root_ui.ctx().clone();
        let screen = ctx.content_rect();
        let ppp = ctx.pixels_per_point();
        let outer = Rect::from_center_size(screen.center(), vec2(430.0, 275.0));
        let card = outer.shrink(14.0);
        let area_id = root_ui.make_persistent_id("pin_dialog_area");
        let mut closed = false;
        let mut result: Option<Option<String>> = None;
        egui::Area::new(area_id)
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(&ctx, |ui| {
                let (bg_rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                let p = ui.painter();
                p.rect_filled(
                    bg_rect,
                    CornerRadius::ZERO,
                    Color32::from_black_alpha(130),
                );
                p.rect_filled(outer, CornerRadius::same(10), BG);
                p.rect_stroke(
                    outer,
                    CornerRadius::same(10),
                    Stroke::new(1.0, BORDER),
                    StrokeKind::Inside,
                );
                p.rect_filled(card, CornerRadius::same(16), SURFACE);
                p.rect_stroke(
                    card,
                    CornerRadius::same(16),
                    Stroke::new(1.0, BORDER),
                    StrokeKind::Inside,
                );
                p.text(
                    pos2(card.center().x, card.top() + 32.0),
                    Align2::CENTER_CENTER,
                    tr("Enter the PIN from your Apple TV"),
                    tk_bold(ppp, 15.0),
                    TEXT,
                );
                p.text(
                    pos2(card.center().x, card.top() + 54.0),
                    Align2::CENTER_CENTER,
                    tr("A 6-digit code is shown on your TV screen"),
                    tk_ui(ppp, 11.0),
                    DIM,
                );
                let entry_rect = Rect::from_center_size(
                    pos2(card.center().x, card.top() + 112.0),
                    vec2(220.0, 56.0),
                );
                p.rect_filled(entry_rect, CornerRadius::same(12), BG);
                p.rect_stroke(
                    entry_rect,
                    CornerRadius::same(12),
                    Stroke::new(2.0, ACCENT),
                    StrokeKind::Inside,
                );
                let inner = Rect::from_min_max(
                    pos2(entry_rect.left() + 12.0, entry_rect.top()),
                    pos2(entry_rect.right() - 12.0, entry_rect.bottom()),
                );
                let edit_resp = ui
                    .scope_builder(
                        egui::UiBuilder::new()
                            .max_rect(inner)
                            .layout(egui::Layout::left_to_right(egui::Align::Center)),
                        |ui| {
                            let hint = egui::RichText::new("••••••")
                                .font(tk_mono_bold(ppp, 30.0))
                                .color(PLACEHOLDER);
                            let edit = egui::TextEdit::singleline(&mut dialog.input)
                                .id_salt("pin-input")
                                .frame(egui::Frame::NONE)
                                .font(tk_mono_bold(ppp, 30.0))
                                .text_color(TEXT)
                                .hint_text(hint)
                                .align(Align2::CENTER_CENTER)
                                .char_limit(6)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(0, 0));
                            ui.add(edit)
                        },
                    )
                    .inner;
                // Keep the PIN entry focused while the modal is open so typing
                // works as soon as the window regains foreground focus.
                if dialog.focus_pending || !edit_resp.has_focus() {
                    edit_resp.request_focus();
                    dialog.focus_pending = false;
                }
                let row_y = card.bottom() - 20.0 - 38.0;
                let btn_w = (card.width() - 48.0 - 12.0) / 2.0;
                let cancel_rect =
                    Rect::from_min_size(pos2(card.left() + 24.0, row_y), vec2(btn_w, 38.0));
                let pair_rect = Rect::from_min_size(
                    pos2(cancel_rect.right() + 12.0, row_y),
                    vec2(btn_w, 38.0),
                );
                let cancel_label = tr("Cancel");
                let pair_label = tr("Pair");
                let cancel = widgets::button(
                    ui,
                    cancel_rect,
                    "pin-cancel",
                    &cancel_label,
                    12.0,
                    true,
                    widgets::ghost_look(9),
                );
                let pair = widgets::button(
                    ui,
                    pair_rect,
                    "pin-ok",
                    &pair_label,
                    13.0,
                    true,
                    widgets::primary_look(10),
                );
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
                if cancel || escape {
                    result = Some(None);
                    closed = true;
                } else if pair || enter {
                    let pin = dialog.input.trim().to_string();
                    result = Some(if pin.is_empty() { None } else { Some(pin) });
                    closed = true;
                }
            });
        if closed {
            if let Some(pin) = result {
                if let Some(tx) = self.pin_tx.take() {
                    let _ = tx.send(pin);
                }
            }
            self.pin_dialog = None;
        } else {
            self.pin_dialog = Some(dialog);
        }
    }
}

impl eframe::App for AtvApp {
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_sign();
        self.poll_scan();
        self.poll_pair();
        self.poll_tunnel();
        self.check_tunnel_health();
        self.poll_install();
        // progress bar panel at the bottom
        egui::Panel::bottom("progress_panel")
            .show_separator_line(false)
            .frame(
                egui::Frame::new().fill(BG).inner_margin(Margin {
                    left: 24,
                    right: 24,
                    top: 8,
                    bottom: 8,
                }),
            )
            .show(root_ui, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 4.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(rect, CornerRadius::same(2), SURFACE_ALT);
                if self.busy {
                    if let Some(progress) = self.install_progress {
                        let frac = (progress / 100.0).clamp(0.0, 1.0);
                        let width = (rect.width() * frac).max(rect.height());
                        let bar = Rect::from_min_size(rect.min, vec2(width, rect.height()));
                        p.rect_filled(bar, CornerRadius::same(2), ACCENT);
                    } else {
                        let t = ui.input(|i| i.time) as f32;
                        let seg = rect.width() * 0.32;
                        let phase = (t * 0.8).fract();
                        let x = rect.left()
                            + (rect.width() - seg)
                                * (0.5 - 0.5 * (phase * std::f32::consts::TAU).cos());
                        let bar =
                            Rect::from_min_size(pos2(x, rect.top()), vec2(seg, rect.height()));
                        p.rect_filled(bar, CornerRadius::same(2), ACCENT);
                        ui.ctx().request_repaint();
                    }
                } else {
                    // CustomTkinter keeps a rounded accent cap visible at value 0.
                    let cap =
                        Rect::from_min_size(rect.min, vec2(rect.height(), rect.height()));
                    p.rect_filled(cap, CornerRadius::same(1), ACCENT);
                }
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG))
            .show(root_ui, |ui| {
                let w = ui.available_width();
                let (hdr_rect, _) =
                    ui.allocate_exact_size(vec2(w, HEADER_TOTAL_H), Sense::hover());
                self.draw_header(ui, hdr_rect);

                egui::ScrollArea::vertical()
                    .id_salt("content_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let ppp = ui.ctx().pixels_per_point();
                        let content_w = (w - SCROLL_LEFT - SCROLL_RIGHT).max(200.0);
                        let col_w = ((content_w - COL_GAP) / 2.0).max(150.0);
                        let inner_w = (col_w - CARD_PAD_L - CARD_PAD_R).max(100.0);

                        let hint_text = tr(
                            "Pair every session. On Apple TV: Settings → Remotes and Devices → Remote App and Devices.",
                        );
                        let mut job = LayoutJob::default();
                        job.wrap.max_width = (inner_w - 4.0).max(160.0);
                        job.append(
                            &hint_text,
                            0.0,
                            TextFormat {
                                font_id: tk_ui(ppp, 10.0),
                                color: MUTED,
                                line_height: Some(HINT_LINE_H),
                                ..Default::default()
                            },
                        );
                        let hint_galley = ui.painter().layout_job(job);
                        let hint_h =
                            hint_galley.rows.len().max(1) as f32 * HINT_LINE_H + HINT_PAD;
                        let step3_h = CARD_CONTENT_TOP
                            + hint_h
                            + 10.0
                            + ROW_H
                            + 10.0
                            + ROW_H
                            + 8.0
                            + ROW_H
                            + CARD_CONTENT_BOTTOM;
                        let left_fixed = STEP1_H + CONNECTOR_H + STEP2_H + CARD_GAP + SESSION_MIN_H;
                        let right_fixed = step3_h + CONNECTOR_H + STEP4_H + CARD_GAP + LOG_MIN_H;
                        let cards_stack_h = left_fixed.max(right_fixed);
                        let cols_h = CARDS_TOP + cards_stack_h;
                        let content_h = cols_h;

                        ui.add_space(CONTENT_TOP_PAD);
                        let (content_rect, _) =
                            ui.allocate_exact_size(vec2(w, content_h), Sense::hover());
                        let metrics = Metrics {
                            col_w,
                            inner_w,
                            hint: hint_galley,
                            hint_h,
                            step3_h,
                            cols_h,
                        };
                        self.draw_content(ui, content_rect, metrics);
                    });
            });
        self.draw_pin_dialog(root_ui);
    }
}

fn paint_plain_card(ui: &Ui, rect: Rect) {
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(CARD_RADIUS), SURFACE);
    p.rect_stroke(
        rect,
        CornerRadius::same(CARD_RADIUS),
        Stroke::new(1.0, BORDER),
        StrokeKind::Inside,
    );
}

fn paint_step_card(ui: &Ui, rect: Rect, mark: Mark) {
    let ppp = ui.ctx().pixels_per_point();
    let accent = match mark {
        Mark::Ok => OK,
        Mark::Err => ERR,
        Mark::Idle => ACCENT,
    };
    let p = ui.painter();
    // CustomTkinter renders StepCards square with no visible border; only the
    // left accent bar shows (2 physical pixels in the real app).
    p.rect_filled(rect, CornerRadius::ZERO, SURFACE);
    let stripe = Rect::from_min_size(rect.min, vec2(2.0 / ppp, rect.height()));
    p.rect_filled(stripe, CornerRadius::ZERO, accent);
}

fn draw_step_card(
    ui: &Ui,
    rect: Rect,
    num: u32,
    title: &str,
    subtitle: &str,
    step: &StepState,
) -> Rect {
    let ppp = ui.ctx().pixels_per_point();
    paint_step_card(ui, rect, step.mark);
    let p = ui.painter();
    let head_top = rect.top() + CARD_HEAD_TOP;
    let left = rect.left() + CARD_PAD_L;

    let badge = Rect::from_min_size(pos2(left, head_top + 2.667), vec2(36.0, 30.0));
    let (badge_bg, badge_fg, badge_txt) = match step.mark {
        Mark::Ok => (OK, OK_INK, "✓".to_string()),
        Mark::Err => (ERR, ERR_INK, "✕".to_string()),
        Mark::Idle => (ACCENT_SOFT, TEXT, num.to_string()),
    };
    p.rect_filled(badge, CornerRadius::same(15), badge_bg);
    p.text(
        badge.center(),
        Align2::CENTER_CENTER,
        badge_txt,
        tk_bold(ppp, 12.0),
        badge_fg,
    );

    let tx = left + 48.0;
    p.text(
        pos2(tx, head_top + 10.333),
        Align2::LEFT_CENTER,
        title,
        tk_bold(ppp, 14.0),
        TEXT,
    );
    if !subtitle.is_empty() {
        p.text(
            pos2(tx, head_top + 28.0),
            Align2::LEFT_CENTER,
            subtitle,
            tk_ui(ppp, 10.0),
            MUTED,
        );
    }

    let (status_text, status_color, status_bg) = match &step.status {
        None => (tr("WAITING"), MUTED, SURFACE_ALT),
        Some((text, color)) => {
            let bg = if *color == OK {
                OK_SOFT
            } else if *color == WARN {
                WARN_SOFT
            } else if *color == ERR {
                ERR_SOFT
            } else {
                SURFACE_ALT
            };
            (text.clone(), *color, bg)
        }
    };
    let padded = format!("  {status_text}  ");
    let status_font = tk_bold(ppp, 9.0);
    let tw = widgets::text_width(ui, &padded, status_font.clone());
    let chip_w = (tw + 16.0).max(24.0);
    let chip = Rect::from_min_size(
        pos2(rect.right() - CARD_PAD_R - chip_w, head_top + 6.667),
        vec2(chip_w, 22.0),
    );
    p.rect_filled(chip, CornerRadius::same(8), status_bg);
    p.text(
        chip.center(),
        Align2::CENTER_CENTER,
        padded,
        status_font,
        status_color,
    );

    Rect::from_min_max(
        pos2(left, rect.top() + CARD_CONTENT_TOP),
        pos2(rect.right() - CARD_PAD_R, rect.bottom() - CARD_CONTENT_BOTTOM),
    )
}

#[allow(clippy::too_many_arguments)]
fn file_picker(
    ui: &Ui,
    rect: Rect,
    id_salt: &str,
    label: &str,
    path: Option<&str>,
    browse_label: &str,
    filters: &[(&str, &[&str])],
) -> Option<String> {
    let ppp = ui.ctx().pixels_per_point();
    let selected = path.is_some();
    widgets::box_round(ui, rect, 10, INPUT, if selected { OK } else { BORDER });
    let p = ui.painter();
    p.text(
        pos2(rect.left() + 12.0, rect.top() + 16.0),
        Align2::LEFT_CENTER,
        label,
        tk_bold(ppp, 11.0),
        if selected { OK } else { DIM },
    );
    let path_font = tk_mono(ppp, 11.0);
    let char_w = ((widgets::text_width(ui, "0", path_font.clone()) * ppp).round() / ppp).max(1.0);
    let budget = (((rect.width() - 128.0) / char_w).floor() as usize).max(14);
    let (shown, color) = match path {
        Some(pth) => (widgets::short_path(pth, budget), TEXT),
        None => (tr("No file selected"), MUTED),
    };
    widgets::text_spaced(
        ui,
        pos2(rect.left() + 12.0, rect.top() + 35.0),
        Align2::LEFT_CENTER,
        &shown,
        path_font,
        color,
        0.1333,
    );
    let btn = Rect::from_min_size(
        pos2(rect.right() - 8.0 - 84.0, rect.top() + 8.667),
        vec2(84.0, 32.0),
    );
    if widgets::button(ui, btn, id_salt, browse_label, 11.0, true, widgets::ghost_look(9)) {
        let mut dlg = rfd::FileDialog::new().set_title(label);
        for (name, exts) in filters {
            dlg = dlg.add_filter(*name, exts);
        }
        return dlg.pick_file().map(|p| p.to_string_lossy().into_owned());
    }
    None
}

fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("."))
}

fn show_dialog(title: String, message: String, error: bool) {
    let level = if error {
        rfd::MessageLevel::Error
    } else {
        rfd::MessageLevel::Warning
    };
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(level)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}
