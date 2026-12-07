// SPDX-License-Identifier: GPL-3.0-or-later

use crate::Page;
use eframe::egui::{self, Color32, RichText};

#[derive(Clone, Copy)]
pub struct Pair(Color32, Color32);
impl Pair {
    pub fn get(self, v: &egui::Visuals) -> Color32 {
        if v.dark_mode { self.1 } else { self.0 }
    }
}
const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}
pub const BG: Pair = Pair(rgb(245, 246, 244), rgb(25, 29, 28));
pub const SIDEBAR: Pair = Pair(rgb(233, 237, 233), rgb(30, 36, 34));
pub const CARD: Pair = Pair(Color32::WHITE, rgb(33, 39, 37));
/// Separators and other decoration only: too faint to mark a control.
const LINE: Pair = Pair(rgb(217, 225, 220), rgb(58, 70, 65));
/// The outline of a field, card, button or checkbox: `LINE`'s hue, at
/// least 3:1 against the page and the cards (WCAG 2.1 AA, 1.4.11).
const OUTLINE: Pair = Pair(rgb(138, 143, 140), rgb(96, 116, 107));
pub const MUTED: Pair = Pair(rgb(76, 92, 87), rgb(164, 184, 175));
const INK: Pair = Pair(rgb(24, 40, 35), rgb(229, 239, 233));
/// Placeholder text in a field: the ink faded towards the field's fill,
/// but no further than 4.5:1 against it.
const HINT: Pair = Pair(rgb(104, 114, 110), rgb(147, 155, 151));
const HOVER: Pair = Pair(rgb(224, 234, 227), rgb(46, 61, 55));
const SELECTED: Pair = Pair(rgb(209, 230, 219), rgb(51, 79, 68));
const ACCENT: Pair = Pair(rgb(10, 91, 70), rgb(155, 233, 199));
const ACCENT_TEXT: Pair = Pair(Color32::WHITE, rgb(14, 40, 32));
pub const DANGER: Pair = Pair(rgb(156, 45, 47), rgb(245, 157, 154));
pub const GOOD: Pair = Pair(rgb(14, 109, 75), rgb(130, 216, 176));
pub const WARN: Pair = Pair(rgb(135, 85, 13), rgb(243, 187, 106));
pub const ERROR_SOFT: Pair = Pair(rgb(252, 235, 232), rgb(66, 41, 41));
pub const OK_SOFT: Pair = Pair(rgb(227, 242, 233), rgb(35, 65, 52));
const RADIUS: f32 = 8.0;
const RADIUS_SM: f32 = 5.0;
pub const SP: [f32; 3] = [6.0, 12.0, 20.0];

pub fn apply(ctx: &egui::Context) {
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        ctx.style_mut_of(theme, |s| {
            use egui::{FontFamily, FontId, TextStyle::*};
            s.spacing.item_spacing = egui::vec2(8.0, 7.0);
            s.spacing.button_padding = egui::vec2(12.0, 5.0);
            s.spacing.interact_size.y = 28.0;
            s.text_styles = [
                (Small, FontId::new(12.0, FontFamily::Proportional)),
                (Body, FontId::new(13.5, FontFamily::Proportional)),
                (Button, FontId::new(13.5, FontFamily::Proportional)),
                (Heading, FontId::new(20.0, FontFamily::Proportional)),
                (Monospace, FontId::new(13.0, FontFamily::Monospace)),
            ]
            .into();
            let v = &mut s.visuals;
            let dark = v.dark_mode;
            let g = |p: Pair| if dark { p.1 } else { p.0 };
            v.panel_fill = g(BG);
            v.window_fill = g(CARD);
            v.extreme_bg_color = g(BG);
            v.faint_bg_color = g(SIDEBAR);
            v.error_fg_color = g(DANGER);
            v.warn_fg_color = g(WARN);
            v.weak_text_color = Some(g(HINT));
            v.selection.bg_fill = g(SELECTED);
            v.selection.stroke = egui::Stroke::new(1.0, g(ACCENT));
            let w = &mut v.widgets;
            for ws in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
                ws.corner_radius = RADIUS_SM.into();
                ws.fg_stroke.color = g(INK);
            }
            w.noninteractive.bg_stroke.color = g(LINE);
            w.inactive.weak_bg_fill = g(CARD);
            w.inactive.bg_stroke = egui::Stroke::new(1.0, g(OUTLINE));
            w.hovered.weak_bg_fill = g(HOVER);
            w.hovered.bg_stroke = egui::Stroke::new(1.0, g(MUTED));
            w.active.weak_bg_fill = g(SELECTED);
            w.active.bg_stroke = egui::Stroke::new(1.0, g(ACCENT));
            w.open.weak_bg_fill = g(SELECTED);
        });
    }
}

pub fn muted(ui: &egui::Ui, t: &str) -> RichText {
    RichText::new(t).color(MUTED.get(ui.visuals()))
}

pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let v = ui.visuals();
    egui::Frame::new()
        .fill(CARD.get(v))
        .stroke(egui::Stroke::new(1.0, OUTLINE.get(v)))
        .corner_radius(RADIUS)
        .inner_margin(egui::Margin::same(SP[2] as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn filled(t: &str, fill: Color32, text: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(t).color(text))
        .fill(fill)
        .stroke(egui::Stroke::NONE)
        .corner_radius(RADIUS_SM)
        .min_size(egui::vec2(120.0, 32.0))
}

pub fn primary(ui: &egui::Ui, t: &str) -> egui::Button<'static> {
    filled(t, ACCENT.get(ui.visuals()), ACCENT_TEXT.get(ui.visuals()))
}

pub fn danger(ui: &egui::Ui, t: &str) -> egui::Button<'static> {
    let v = ui.visuals();
    filled(t, ERROR_SOFT.get(v), DANGER.get(v)).stroke(egui::Stroke::new(1.0, OUTLINE.get(v)))
}

/// Enter was pressed in this single-line field (which gives up focus).
pub fn submitted(ui: &egui::Ui, field: &egui::Response) -> bool {
    field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// An inline confirmation for an action that cannot be undone: the
/// question, then Confirm and Cancel. `Some(true)` when confirmed,
/// `Some(false)` when cancelled (also with Escape).
pub fn confirm(ui: &mut egui::Ui, question: &str, enabled: bool) -> Option<bool> {
    ui.label(RichText::new(question).strong());
    ui.horizontal_wrapped(|ui| {
        if ui.add_enabled(enabled, danger(ui, "Confirm")).clicked() {
            return Some(true);
        }
        if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            return Some(false);
        }
        None
    })
    .inner
}

pub enum Status {
    Active(String),
    Off,
    Unsupported,
    Failed,
    Unverified,
}

impl From<vault::sentinel::Status> for Status {
    fn from(s: vault::sentinel::Status) -> Status {
        use vault::sentinel::Status as S;
        match s {
            S::Active => Status::Active(String::new()),
            S::DisabledByUser => Status::Off,
            S::Unsupported => Status::Unsupported,
            S::Failed => Status::Failed,
            S::Unverified => Status::Unverified,
        }
    }
}

/// One protection and its real state: never a tick for something that
/// is not in force.
pub fn status_row(ui: &mut egui::Ui, what: &str, s: Status) {
    let v = ui.visuals().clone();
    ui.horizontal(|ui| {
        ui.label(what);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match s {
            Status::Active(detail) => {
                ui.label(RichText::new("Active").color(GOOD.get(&v)).strong());
                if !detail.is_empty() {
                    ui.label(muted(ui, &detail).small());
                }
            }
            Status::Off => {
                ui.label(muted(ui, "Off"));
            }
            Status::Unsupported => {
                ui.label(RichText::new("Not available").color(WARN.get(&v)));
            }
            Status::Failed => {
                ui.label(RichText::new("Failed").color(DANGER.get(&v)).strong());
            }
            Status::Unverified => {
                ui.label(RichText::new("Unverified").color(WARN.get(&v)));
            }
        });
    });
}

pub fn banner(ui: &mut egui::Ui, m: &Result<String, String>) -> bool {
    let (fill, text) = match m {
        Ok(t) => (OK_SOFT.get(ui.visuals()), t),
        Err(t) => (ERROR_SOFT.get(ui.visuals()), t),
    };
    egui::Frame::new()
        .fill(fill)
        .corner_radius(RADIUS_SM)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // On a tinted banner the usual outline is too faint.
            let outline = egui::Stroke::new(1.0, MUTED.get(ui.visuals()));
            if ui.add(egui::Button::new("Dismiss").small().stroke(outline)).clicked() {
                return true;
            }
            ui.label(text.as_str());
            false
        })
        .inner
}

pub fn page_header(ui: &mut egui::Ui, page: Page) {
    ui.label(RichText::new(page.label()).strong().size(35.0));
    ui.label(muted(ui, page.description()).size(14.0));
}

pub fn section_label(ui: &mut egui::Ui, title: &str) {
    ui.label(muted(ui, title).small().strong());
}

pub fn field(ui: &mut egui::Ui, title: &str, value: &mut String, password: bool, hint: &str) -> egui::Response {
    let label = ui.label(RichText::new(title).strong());
    let response = ui
        .add(
            egui::TextEdit::singleline(value)
                .id_salt(title)
                .password(password)
                .hint_text(hint)
                .margin(egui::Margin::symmetric(10, 7))
                .desired_width(f32::INFINITY),
        )
        .labelled_by(label.id);
    if password && let Some(mut state) = egui::text_edit::TextEditState::load(ui.ctx(), response.id) {
        state.clear_undoer();
        state.store(ui.ctx(), response.id);
    }
    response
}

pub fn working(ui: &mut egui::Ui, message: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(muted(ui, message));
    });
}

pub fn indicator(ui: &mut egui::Ui, label: &str, active: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), egui::Sense::hover());
    let colour = if active { GOOD } else { MUTED };
    ui.painter().circle_filled(rect.center(), 3.5, colour.get(ui.visuals()));
    ui.label(muted(ui, label).small());
}

pub fn brand(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.add_space(5.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 6, rgb(24, 51, 42));
        dial(ui.painter(), rect.center(), 9.0, rgb(168, 235, 207));
        ui.label(RichText::new("Vault").size(23.0).strong());
    });
}

pub fn nav_item(ui: &mut egui::Ui, page: Page, selected: bool, count: usize) -> egui::Response {
    let badge = if count > 0 { count.to_string() } else { String::new() };
    let label = RichText::new(page.label());
    let label = if selected { label.strong() } else { label };
    // The selected page is filled and outlined in the accent colour, which
    // is also its text colour: the fill alone is too close to the sidebar
    // to tell the state by. Its count is in that colour too.
    let v = ui.visuals();
    let count_colour = if selected { ACCENT.get(v) } else { MUTED.get(v) };
    let mut button = egui::Button::new(label)
        .right_text(RichText::new(badge).small().color(count_colour))
        .selected(selected)
        .frame_when_inactive(selected);
    if selected {
        button = button.stroke(egui::Stroke::new(1.0, ACCENT.get(v)));
    }
    let response = ui.add_sized([ui.available_width(), 30.0], button);
    if selected {
        let x = response.rect.left() + 2.0;
        let y = response.rect.center().y;
        ui.painter().line_segment(
            [egui::pos2(x, y - 6.0), egui::pos2(x, y + 6.0)],
            egui::Stroke::new(2.0, ACCENT.get(ui.visuals())),
        );
    }
    response
}

pub fn vault_overview(ui: &mut egui::Ui, name: &str, format: &str, mounted: bool, checking: bool) {
    let response = egui::Frame::new()
        .fill(rgb(21, 45, 37))
        .stroke(egui::Stroke::new(1.0, rgb(54, 93, 78)))
        .corner_radius(RADIUS)
        .inner_margin(egui::Margin::symmetric(24, 22))
        .show(ui, |ui| {
            let width = ui.available_width();
            ui.set_width(width);
            let text_width = if width > 470.0 { width - 216.0 } else { width };
            ui.scope(|ui| {
                ui.set_max_width(text_width);
                ui.label(RichText::new("Configured vault").color(rgb(164, 208, 188)).small().strong());
                ui.add_space(3.0);
                ui.add(egui::Label::new(RichText::new(name).color(rgb(241, 251, 245)).size(30.0).strong()).truncate())
                    .on_hover_text(name);
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format).color(rgb(190, 222, 206)).monospace().small());
                    ui.label(RichText::new("·").color(rgb(143, 186, 167)));
                    let status = if checking {
                        "Checking sessions…"
                    } else if mounted {
                        "Mount point active"
                    } else {
                        "Unmounted"
                    };
                    let colour = if mounted { rgb(162, 239, 198) } else { rgb(190, 222, 206) };
                    ui.label(RichText::new(status).color(colour).small());
                });
            });
        })
        .response;
    let rect = response.rect;
    if rect.width() > 520.0 {
        let painter = ui.painter();
        let centre = egui::pos2(rect.right() - 108.0, rect.center().y);
        for radius in [30.0, 43.0, 56.0] {
            painter.circle_stroke(centre, radius, egui::Stroke::new(1.0, rgb(60, 103, 86)));
        }
        for direction in [-1.0, 1.0] {
            let left = centre.x + 60.0 * direction;
            let right = centre.x + 87.0 * direction;
            painter.line_segment(
                [egui::pos2(left, centre.y), egui::pos2(right, centre.y)],
                egui::Stroke::new(1.0, rgb(88, 139, 118)),
            );
            painter.circle_filled(egui::pos2(right, centre.y), 2.0, rgb(127, 183, 157));
        }
        dial(painter, centre, 19.0, rgb(173, 233, 204));
    }
}

fn dial(painter: &egui::Painter, centre: egui::Pos2, radius: f32, colour: Color32) {
    let stroke = egui::Stroke::new(1.5, colour);
    let points = (0..6)
        .map(|n| {
            let a = n as f32 * std::f32::consts::TAU / 6.0;
            centre + egui::vec2(a.sin(), -a.cos()) * radius
        })
        .collect();
    painter.add(egui::Shape::closed_line(points, stroke));
    painter.circle_stroke(centre, radius * 0.42, stroke);
    painter.line_segment([centre, centre + egui::vec2(radius * 0.28, -radius * 0.28)], stroke);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG 2.1 relative luminance of an opaque colour.
    fn luminance(c: Color32) -> f64 {
        let lin = |u: u8| {
            let s = f64::from(u) / 255.0;
            if s <= 0.04045 { s / 12.92 } else { ((s + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    /// WCAG 2.1 contrast ratio, 1 to 21.
    fn contrast(a: Color32, b: Color32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn contrast_ratio_is_the_wcag_one() {
        assert!((contrast(Color32::WHITE, Color32::BLACK) - 21.0).abs() < 1e-9);
        assert!((contrast(Color32::WHITE, Color32::WHITE) - 1.0).abs() < 1e-9);
        // #767676 on white is the well-known 4.54:1.
        assert!((contrast(Color32::from_gray(0x76), Color32::WHITE) - 4.54).abs() < 0.01);
    }

    /// WCAG 2.1 AA: 3:1 for the boundaries of controls and for what shows
    /// their state (1.4.11), 4.5:1 for text (1.4.3), in both themes.
    #[test]
    fn colours_meet_wcag_aa() {
        const BOUNDARY: f64 = 3.0;
        const TEXT: f64 = 4.5;
        let pairs: [(&str, Pair, Pair, f64); 24] = [
            // Field, card, secondary-button and checkbox outlines, on a
            // card and on the page (a field's own fill is the page colour).
            ("outline on a card", OUTLINE, CARD, BOUNDARY),
            ("outline on the page", OUTLINE, BG, BOUNDARY),
            ("hovered outline on a card", MUTED, CARD, BOUNDARY),
            ("hovered outline on the page", MUTED, BG, BOUNDARY),
            ("focused or pressed outline on a card", ACCENT, CARD, BOUNDARY),
            ("focused or pressed outline on the page", ACCENT, BG, BOUNDARY),
            ("Dismiss outline on a success banner", MUTED, OK_SOFT, BOUNDARY),
            ("Dismiss outline on an error banner", MUTED, ERROR_SOFT, BOUNDARY),
            // The selected page in the sidebar: its outline against the
            // sidebar and against its own fill, then its label and count.
            ("selected page outline on the sidebar", ACCENT, SIDEBAR, BOUNDARY),
            ("selected page outline on its fill", ACCENT, SELECTED, BOUNDARY),
            ("selected page label and count", ACCENT, SELECTED, TEXT),
            ("page label on the sidebar", INK, SIDEBAR, TEXT),
            ("page label, hovered", INK, HOVER, TEXT),
            ("page count on the sidebar", MUTED, SIDEBAR, TEXT),
            ("page count, hovered", MUTED, HOVER, TEXT),
            // Placeholder instructions in a field, and a tick in its box.
            ("placeholder in a field", HINT, BG, TEXT),
            ("placeholder on a card", HINT, CARD, TEXT),
            ("tick on a card", INK, CARD, BOUNDARY),
            // The rest of the text.
            ("text on a card", INK, CARD, TEXT),
            ("text on the page", INK, BG, TEXT),
            ("muted text on a card", MUTED, CARD, TEXT),
            ("muted text on the page", MUTED, BG, TEXT),
            ("primary button label", ACCENT_TEXT, ACCENT, TEXT),
            ("danger button label", DANGER, ERROR_SOFT, TEXT),
        ];
        let mut failed = Vec::new();
        for (what, fg, bg, least) in pairs {
            for (theme, fg, bg) in [("light", fg.0, bg.0), ("dark", fg.1, bg.1)] {
                let ratio = contrast(fg, bg);
                if ratio < least {
                    failed.push(format!("{what} ({theme}): {ratio:.2}:1, needs {least}:1"));
                }
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// The inline confirmation answers only when asked to: Confirm (here
    /// by keyboard) is yes, Cancel or Escape is no, and nothing is neither.
    #[test]
    fn confirmation_needs_an_answer() {
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let frame = |ctx: &egui::Context, enabled: bool, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut answer = None;
            ctx.run_ui(input, |ui| answer = confirm(ui, "Remove it?", enabled))
                .drop_without_applying_deltas();
            answer
        };
        // Tab reaches Confirm first; Enter presses it. The answer may come
        // a frame after the key.
        let pressed = |enabled: bool| {
            let ctx = egui::Context::default();
            apply(&ctx);
            assert_eq!(frame(&ctx, enabled, vec![]), None);
            assert_eq!(frame(&ctx, enabled, vec![key(egui::Key::Tab)]), None);
            assert_eq!(frame(&ctx, enabled, vec![]), None);
            let now = frame(&ctx, enabled, vec![key(egui::Key::Enter)]);
            now.or_else(|| frame(&ctx, enabled, vec![]))
        };
        assert_eq!(pressed(true), Some(true));
        // Disabled (say, while another task runs), Confirm cannot be
        // reached: the first stop is Cancel.
        assert_eq!(pressed(false), Some(false));
        let ctx = egui::Context::default();
        apply(&ctx);
        assert_eq!(frame(&ctx, true, vec![]), None);
        assert_eq!(frame(&ctx, true, vec![key(egui::Key::Escape)]), Some(false));
    }

    /// The colours checked above are the ones the widgets are given.
    #[test]
    fn the_checked_colours_are_the_ones_applied() {
        let ctx = egui::Context::default();
        apply(&ctx);
        for (theme, dark) in [(egui::Theme::Light, false), (egui::Theme::Dark, true)] {
            let style = ctx.style_of(theme);
            let v = &style.visuals;
            assert_eq!(v.dark_mode, dark);
            let g = |p: Pair| p.get(v);
            // Fields, secondary buttons and checkbox boxes are outlined
            // with the widget stroke of their state.
            assert_eq!(v.widgets.inactive.bg_stroke, egui::Stroke::new(1.0, g(OUTLINE)));
            assert_eq!(v.widgets.hovered.bg_stroke.color, g(MUTED));
            assert_eq!(v.widgets.active.bg_stroke.color, g(ACCENT));
            assert_eq!(v.selection.stroke.color, g(ACCENT));
            assert_eq!(v.selection.bg_fill, g(SELECTED));
            assert_eq!(v.weak_text_color(), g(HINT));
            assert_eq!(v.text_edit_bg_color(), g(BG));
            assert_eq!(v.text_color(), g(INK));
            // Separators stay faint: they mark no control.
            assert_eq!(v.widgets.noninteractive.bg_stroke.color, g(LINE));
        }
    }
}
