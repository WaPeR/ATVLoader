#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod discovery;
mod i18n;
mod pairing;
mod theme;
mod widgets;
mod zsign;

fn main() -> eframe::Result {
    let (rgba, w, h) = theme::icon_rgba(256);
    let icon = eframe::egui::IconData {
        rgba,
        width: w,
        height: h,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("ATVLoader")
            .with_inner_size([1040.0, 710.0])
            .with_min_inner_size([840.0, 620.0])
            .with_icon(icon),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "ATVLoader",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(app::AtvApp::new(cc)))
        }),
    )
}
