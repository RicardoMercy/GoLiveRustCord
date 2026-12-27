//! Pure-CPU `tiny-skia` vector rendering helpers matching the GoLive RustCord dark cosmic aesthetic.
//! Zero OpenGL, zero DirectX, zero DXGI swapchain — 0% G-Sync/VRR flicker guaranteed.

use std::f32::consts::TAU;
use tiny_skia::{
    Color, FillRule, GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap,
    Point, RadialGradient, Rect, SpreadMode, Stroke, Transform,
};

// Palette (1:1 match to reference concept)
pub const BG_BASE: [u8; 4] = [8, 7, 17, 255];           // #080711
pub const CARD_BG: [u8; 4] = [17, 15, 30, 232];         // #110F1E (slight translucency)
pub const CARD_BORDER: [u8; 4] = [44, 38, 72, 255];     // #2C2648
pub const DIVIDER: [u8; 4] = [30, 26, 52, 255];         // #1E1A34
pub const PILL_BG: [u8; 4] = [13, 11, 26, 255];         // #0D0B1A
pub const PILL_BORDER: [u8; 4] = [74, 62, 134, 255];    // #4A3E86
pub const BTN_SUBTLE: [u8; 4] = [27, 24, 46, 255];      // #1B182E
pub const BTN_SUBTLE_HOV: [u8; 4] = [38, 34, 64, 255];  // #262240

pub const ACCENT_PURPLE: [u8; 4] = [139, 115, 255, 255]; // #8B73FF
pub const ACCENT_LIGHT: [u8; 4] = [196, 178, 255, 255];  // #C4B2FF
pub const EMERALD: [u8; 4] = [34, 211, 132, 255];        // #22D384
pub const EMERALD_SOFT: [u8; 4] = [52, 211, 153, 255];   // #34D399
pub const AMBER: [u8; 4] = [245, 180, 65, 255];          // #F5B441
pub const ROSE: [u8; 4] = [239, 68, 68, 255];            // #EF4444

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrbVisualState {
    Idle,
    Connecting,
    Cancelling,
    Active,
    Economy,
    Error,
}

impl OrbVisualState {
    pub fn ring_rgb(self) -> (u8, u8, u8) {
        match self {
            OrbVisualState::Idle => (154, 132, 255),      // cosmic violet
            OrbVisualState::Connecting => (245, 180, 65), // amber
            OrbVisualState::Cancelling => (239, 68, 68),  // rose/red
            OrbVisualState::Active => (34, 211, 132),     // emerald
            OrbVisualState::Economy => (108, 174, 255),   // calm sky-blue
            OrbVisualState::Error => (239, 68, 68),       // rose
        }
    }

    pub fn wave_rgb(self) -> (u8, u8, u8) {
        match self {
            OrbVisualState::Idle => (134, 96, 255),
            OrbVisualState::Connecting => (245, 166, 35),
            OrbVisualState::Cancelling => (220, 64, 88),
            OrbVisualState::Active => (34, 197, 128),
            OrbVisualState::Economy => (88, 148, 255),
            OrbVisualState::Error => (220, 64, 88),
        }
    }

    pub fn heading(self) -> &'static str {
        match self {
            OrbVisualState::Idle => "Desconectado",
            OrbVisualState::Connecting => "Conectando…",
            OrbVisualState::Cancelling => "Cancelando…",
            OrbVisualState::Active => "Protegido",
            OrbVisualState::Economy => "Rede Direta",
            OrbVisualState::Error => "Erro",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagKind {
    Us,
    Mx,
    Globe,
}

pub fn classify_flag(name: &str, host: &str) -> FlagKind {
    let lower = name.to_ascii_lowercase();
    if lower.contains("eua")
        || lower.contains("nova york")
        || lower.contains("costa oeste")
        || lower.contains("us-free")
        || lower.contains("usa")
        || lower.contains("new york")
        || host.starts_with("194.180.")
        || host.starts_with("195.86.")
        || host.starts_with("149.22.")
    {
        FlagKind::Us
    } else if lower.contains("méxico")
        || lower.contains("mexico")
        || lower.contains("mx-free")
        || host.starts_with("84.20.")
    {
        FlagKind::Mx
    } else {
        FlagKind::Globe
    }
}

/// Converts verbose route names into clean, friendly `(location_title, subtitle)`.
pub fn friendly_route_label(name: &str) -> (String, String) {
    let lower = name.to_ascii_lowercase();
    if lower.contains("nova york") {
        let server = name
            .split('·')
            .nth(1)
            .map(|s| s.split('(').next().unwrap_or(s).trim())
            .unwrap_or("US-FREE")
            .to_string();
        ("Nova York, EUA".to_string(), server)
    } else if lower.contains("costa oeste") {
        let server = name
            .split('·')
            .nth(1)
            .map(|s| s.split('(').next().unwrap_or(s).trim())
            .unwrap_or("US-FREE")
            .to_string();
        ("Costa Oeste, EUA".to_string(), server)
    } else if lower.contains("méxico") || lower.contains("mexico") {
        let server = name
            .split('·')
            .nth(1)
            .map(|s| s.split('(').next().unwrap_or(s).trim())
            .unwrap_or("MX-FREE")
            .to_string();
        ("México".to_string(), server)
    } else {
        let clean = name.split('(').next().unwrap_or(name).trim().to_string();
        (clean, "Rota personalizada".to_string())
    }
}

#[inline]
pub fn rgba(c: [u8; 4]) -> Color {
    Color::from_rgba8(c[0], c[1], c[2], c[3])
}

#[inline]
pub fn rgba_a(r: u8, g: u8, b: u8, a: u8) -> Color {
    Color::from_rgba8(r, g, b, a)
}

pub fn make_paint(c: Color) -> Paint<'static> {
    let mut p = Paint::default();
    p.set_color(c);
    p.anti_alias = true;
    p
}

pub fn fill_round_rect(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    color: Color,
) {
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let rr = r.min(w * 0.5).min(h * 0.5).max(0.0);
    let Some(path) = rounded_rect_path(x, y, w, h, rr) else {
        return;
    };
    let paint = make_paint(color);
    pm.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
}

/// Fills a rectangle flush against the top-right window corner:
/// sharp 90° top-left, bottom-left, and bottom-right corners with a rounded top-right corner (`tr_r`).
pub fn fill_top_right_round_rect(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    tr_r: f32,
    color: Color,
) {
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let r = tr_r.min(w).min(h).max(0.0);
    let mut pb = PathBuilder::new();
    let x1 = x + w;
    let y1 = y + h;
    pb.move_to(x, y);
    if r > 0.01 {
        let k = 0.552_284_8 * r;
        pb.line_to(x1 - r, y);
        pb.cubic_to(x1 - r + k, y, x1, y + r - k, x1, y + r);
    } else {
        pb.line_to(x1, y);
    }
    pb.line_to(x1, y1);
    pb.line_to(x, y1);
    pb.close();
    if let Some(path) = pb.finish() {
        let paint = make_paint(color);
        pm.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
    }
}

pub fn stroke_round_rect(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    stroke_w: f32,
    color: Color,
) {
    if w <= 0.0 || h <= 0.0 || stroke_w <= 0.0 {
        return;
    }
    let half = stroke_w * 0.5;
    let rr = (r - half).min((w - stroke_w) * 0.5).min((h - stroke_w) * 0.5).max(0.0);
    let Some(path) = rounded_rect_path(x + half, y + half, w - stroke_w, h - stroke_w, rr) else {
        return;
    };
    let paint = make_paint(color);
    let stroke = Stroke {
        width: stroke_w,
        line_join: LineJoin::Round,
        line_cap: LineCap::Round,
        ..Stroke::default()
    };
    pm.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
}

pub fn rounded_rect_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> Option<tiny_skia::Path> {
    let mut pb = PathBuilder::new();
    let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
    if r <= 0.01 {
        let rect = Rect::from_xywh(x, y, w, h)?;
        pb.push_rect(rect);
        return pb.finish();
    }
    let k = 0.552_284_8 * r;
    let x1 = x + w;
    let y1 = y + h;
    pb.move_to(x + r, y);
    pb.line_to(x1 - r, y);
    pb.cubic_to(x1 - r + k, y, x1, y + r - k, x1, y + r);
    pb.line_to(x1, y1 - r);
    pb.cubic_to(x1, y1 - r + k, x1 - r + k, y1, x1 - r, y1);
    pb.line_to(x + r, y1);
    pb.cubic_to(x + r - k, y1, x, y1 - r + k, x, y1 - r);
    pb.line_to(x, y + r);
    pb.cubic_to(x, y + r - k, x + r - k, y, x + r, y);
    pb.close();
    pb.finish()
}

pub fn fill_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, color: Color) {
    let mut pb = PathBuilder::new();
    pb.push_circle(cx, cy, r);
    if let Some(path) = pb.finish() {
        let paint = make_paint(color);
        pm.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
    }
}

pub fn stroke_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, width: f32, color: Color) {
    let mut pb = PathBuilder::new();
    pb.push_circle(cx, cy, r);
    if let Some(path) = pb.finish() {
        let paint = make_paint(color);
        let stroke = Stroke {
            width,
            ..Stroke::default()
        };
        pm.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }
}

pub fn draw_line(pm: &mut Pixmap, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: Color) {
    let mut pb = PathBuilder::new();
    pb.move_to(x0, y0);
    pb.line_to(x1, y1);
    if let Some(path) = pb.finish() {
        let paint = make_paint(color);
        let stroke = Stroke {
            width,
            line_cap: LineCap::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }
}

/// Draws the cosmic dark backdrop with a gentle radial ambient glow centered on `(cx, cy)`.
pub fn draw_cosmic_background(pm: &mut Pixmap, w: f32, h: f32, cx: f32, cy: f32, state: OrbVisualState) {
    pm.fill(rgba(BG_BASE));
    let (wr, wg, wb) = state.wave_rgb();
    let max_r = (w.max(h) * 0.72).max(1.0);
    if let Some(shader) = RadialGradient::new(
        Point::from_xy(cx, cy),
        Point::from_xy(cx, cy),
        max_r,
        vec![
            GradientStop::new(0.0, rgba_a(wr, wg, wb, 58)),
            GradientStop::new(0.32, rgba_a(wr, wg, wb, 28)),
            GradientStop::new(0.68, rgba_a(wr / 2, wg / 2, wb / 2, 10)),
            GradientStop::new(1.0, rgba_a(0, 0, 0, 0)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        let mut paint = Paint::default();
        paint.shader = shader;
        if let Some(rect) = Rect::from_xywh(0.0, 0.0, w, h) {
            pm.fill_rect(rect, &paint, Transform::identity(), None);
        }
    }
}

pub const RIPPLE_ANIM_SECS: f32 = 0.65;

/// Draws 14 layered silky anti-aliased Bezier wave ribbons sweeping across the screen behind the orb.
/// `surge` (0.0..=1.0) adds a momentary energy lift during clicks or tunnel state transitions.
pub fn draw_wave_ribbons(
    pm: &mut Pixmap,
    w: f32,
    cy: f32,
    s: f32,
    state: OrbVisualState,
    phase: f32,
    surge: f32,
) {
    let (wr, wg, wb) = state.wave_rgb();
    let surge_c = surge.clamp(0.0, 1.0);
    // Upper crest + lower crest mirrored wave ribbons (7 strands each = 14 silky ribbons)
    let bands: [(f32, f32, f32, f32, f32, u8); 2] = [
        (30.0, -28.0, 44.0, -14.0, 0.0, 150),
        (-22.0, 32.0, -30.0, 18.0, 1.45, 126),
    ];

    for (b_idx, &(a1, a2, a3, a4, p_off, base_alpha)) in bands.iter().enumerate() {
        let count = 7usize;
        let amp_mul = 1.0 + surge_c * 0.42;
        let mut stops = Vec::with_capacity(5);
        for i in 0..count {
            let fi = i as f32;
            let centered = fi - 3.0;
            let spread = centered * 6.4 * s;
            let wobble = (phase * 1.15 + p_off + fi * 0.34).sin() * (6.2 + surge_c * 4.0) * s;
            let y_left = cy + (if b_idx == 0 { 15.0 } else { -8.0 }) * s + spread * 0.92;
            let y_right = cy + (if b_idx == 0 { -17.0 } else { 14.0 }) * s + spread * 0.88;

            let mut pb = PathBuilder::new();
            pb.move_to(-12.0 * s, y_left);
            let segs = 24;
            for step in 1..=segs {
                let t = step as f32 / segs as f32;
                let x = -12.0 * s + (w + 24.0 * s) * t;
                // Graceful flowing undulation weaving past the orb
                let wave = ((t * TAU * 1.15 + p_off + fi * 0.12 + phase * 0.52).sin() * a1 * s
                    + (t * TAU * 2.05 - fi * 0.16 - phase * 0.38).cos() * (a2 * 0.40) * s
                    + (t * TAU * 0.5 + b_idx as f32 + phase * 0.22).sin() * (a3 * 0.26) * s)
                    * amp_mul
                    + wobble * (t * std::f32::consts::PI).sin();
                let center_dip = (1.0 - ((t - 0.5) * 2.4).abs().min(1.0)).powi(2) * a4 * 0.25 * s;
                let base_y = y_left + (y_right - y_left) * t;
                pb.line_to(x, base_y + wave * 0.52 + center_dip);
            }
            if let Some(path) = pb.finish() {
                let edge_fade = 1.0 - (centered.abs() / 3.8);
                let alpha = (base_alpha as f32
                    * (0.28 + 0.72 * edge_fade)
                    * (1.0 + surge_c * 0.28))
                    .clamp(14.0, 215.0) as u8;
                stops.clear();
                stops.push(GradientStop::new(0.0, rgba_a(wr, wg, wb, (alpha as f32 * 0.22) as u8)));
                stops.push(GradientStop::new(
                    0.22,
                    rgba_a(wr.saturating_add(40), wg.saturating_add(32), wb, alpha),
                ));
                stops.push(GradientStop::new(
                    0.5,
                    rgba_a(228, 218, 255, (alpha as f32 * (0.44 + surge_c * 0.22)) as u8),
                ));
                stops.push(GradientStop::new(
                    0.78,
                    rgba_a(wr.saturating_add(36), wg.saturating_add(28), wb, alpha),
                ));
                stops.push(GradientStop::new(1.0, rgba_a(wr, wg, wb, (alpha as f32 * 0.20) as u8)));
                let mut paint = Paint {
                    anti_alias: true,
                    ..Paint::default()
                };
                if let Some(shader) = LinearGradient::new(
                    Point::from_xy(0.0, cy),
                    Point::from_xy(w, cy),
                    stops.clone(),
                    SpreadMode::Pad,
                    Transform::identity(),
                ) {
                    paint.shader = shader;
                } else {
                    paint.set_color(rgba_a(wr, wg, wb, alpha));
                }
                let stroke = Stroke {
                    width: (0.95 + edge_fade * 0.85 + surge_c * 0.35) * s,
                    ..Stroke::default()
                };
                pm.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
            }
        }
    }
}

/// Draws the hero circular power orb with 60 animated radial ticks, breathing outer halo,
/// eased hover lift + rotating ring glint, click shockwave ripple, glossy core, and power symbol.
#[allow(clippy::too_many_arguments)]
pub fn draw_hero_orb(
    pm: &mut Pixmap,
    cx: f32,
    cy: f32,
    r: f32,
    s: f32,
    state: OrbVisualState,
    hover_t: f32,
    pressed: bool,
    time_s: f32,
    ripple_t: Option<f32>,
) {
    let (rr, rg, rb) = state.ring_rgb();
    let ht = hover_t.clamp(0.0, 1.0);
    let breathe = (time_s * 1.45).sin() * 0.5 + 0.5; // gentle 0..1 sine breathing
    let boost = if pressed { -0.08 } else { ht * 0.22 };

    // Smooth hover lift (1.0 -> 1.032) and tactile press dip (0.955)
    let scale_mul = if pressed { 0.955 } else { 1.0 + 0.032 * ht };
    let radius = r * scale_mul;

    // 0. Expanding click / state-change shockwave ripple
    if let Some(rt) = ripple_t.filter(|&t| (0.0..RIPPLE_ANIM_SECS).contains(&t)) {
        let u = (rt / RIPPLE_ANIM_SECS).clamp(0.0, 1.0);
        let eu = ease_out_cubic(u);
        let rip_r = radius + eu * 68.0 * s;
        let rip_a = ((1.0 - u).powi(2) * 195.0) as u8;
        let rip_w = (3.4 * (1.0 - u * 0.72) * s).max(0.8);
        stroke_circle(
            pm,
            cx,
            cy,
            rip_r,
            rip_w,
            rgba_a(rr.saturating_add(42), rg.saturating_add(38), rb.saturating_add(16), rip_a),
        );
        // Subtle trailing secondary echo ring
        if u > 0.14 {
            let u2 = ((u - 0.14) / 0.86).clamp(0.0, 1.0);
            let rip_r2 = radius + ease_out_cubic(u2) * 48.0 * s;
            let rip_a2 = ((1.0 - u2).powi(2) * 110.0) as u8;
            stroke_circle(
                pm,
                cx,
                cy,
                rip_r2,
                (1.8 * (1.0 - u2 * 0.6) * s).max(0.6),
                rgba_a(228, 218, 255, rip_a2),
            );
        }
    }

    // 1. 60 crisp radial ticks encircling the orb (batched into 3 stroke paths instead of 60 calls!)
    let tick_count = 60;
    let inner_t = radius + (13.5 + ht * 2.0) * s;
    let outer_t = radius + (20.5 + ht * 3.2) * s;
    let shimmer_speed = match state {
        OrbVisualState::Connecting | OrbVisualState::Cancelling => 28.0,
        OrbVisualState::Active => 11.0,
        _ => 7.5,
    };
    let head = (time_s * shimmer_speed) % tick_count as f32;
    let tc_f = tick_count as f32;

    let mut base_minor_pb = PathBuilder::new();
    let mut base_major_pb = PathBuilder::new();
    let mut shimmer_pb = PathBuilder::new();

    for i in 0..tick_count {
        let ang = (i as f32 / tc_f) * TAU - std::f32::consts::FRAC_PI_2;
        let (sin_a, cos_a) = ang.sin_cos();
        let d_raw = (i as f32 - head + tc_f) % tc_f;
        let dist = d_raw.min((head - i as f32 + tc_f) % tc_f);
        let shimmer = match state {
            OrbVisualState::Active => (1.0 - (dist / 10.0)).max(0.0).powi(2),
            OrbVisualState::Connecting | OrbVisualState::Cancelling => {
                (1.0 - (dist / 9.0)).max(0.0).powi(2)
            }
            _ => (1.0 - (dist / 7.5)).max(0.0).powi(2) * (0.45 + 0.55 * ht),
        };
        let extra_len = shimmer * (2.6 + ht * 1.4) * s;
        let x0 = cx + cos_a * inner_t;
        let y0 = cy + sin_a * inner_t;
        let x1 = cx + cos_a * (outer_t + extra_len);
        let y1 = cy + sin_a * (outer_t + extra_len);
        if shimmer > 0.22 {
            shimmer_pb.move_to(x0, y0);
            shimmer_pb.line_to(x1, y1);
        } else if i % 5 == 0 || state == OrbVisualState::Active {
            base_major_pb.move_to(x0, y0);
            base_major_pb.line_to(x1, y1);
        } else {
            base_minor_pb.move_to(x0, y0);
            base_minor_pb.line_to(x1, y1);
        }
    }
    let minor_a = (66.0 + ht * 44.0).clamp(40.0, 240.0) as u8;
    let major_a = ((if state == OrbVisualState::Active { 135.0 } else { 110.0 }) + ht * 44.0)
        .clamp(40.0, 244.0) as u8;
    let minor_col = if state == OrbVisualState::Active {
        rgba_a(rr.saturating_add(30), rg.saturating_add(30), rb, minor_a)
    } else {
        rgba_a(176, 166, 224, minor_a)
    };
    let major_col = if state == OrbVisualState::Active {
        rgba_a(rr.saturating_add(36), rg.saturating_add(36), rb, major_a)
    } else {
        rgba_a(190, 180, 232, major_a)
    };
    let shim_col = rgba_a(
        rr.saturating_add(64),
        rg.saturating_add(60),
        rb.saturating_add(24),
        (195.0 + ht * 50.0).clamp(150.0, 248.0) as u8,
    );
    let base_stroke = Stroke {
        width: 1.12 * s,
        line_cap: LineCap::Round,
        ..Stroke::default()
    };
    let shim_stroke = Stroke {
        width: 1.52 * s,
        line_cap: LineCap::Round,
        ..Stroke::default()
    };
    if let Some(p) = base_minor_pb.finish() {
        pm.stroke_path(&p, &make_paint(minor_col), &base_stroke, Transform::identity(), None);
    }
    if let Some(p) = base_major_pb.finish() {
        pm.stroke_path(&p, &make_paint(major_col), &base_stroke, Transform::identity(), None);
    }
    if let Some(p) = shimmer_pb.finish() {
        pm.stroke_path(&p, &make_paint(shim_col), &shim_stroke, Transform::identity(), None);
    }

    // 2. Soft breathing outer halo glow
    let halo_r = radius + (24.0 + breathe * 4.5 + ht * 12.0) * s;
    let halo_a = (72.0 + breathe * 22.0 + ht * 44.0).clamp(0.0, 158.0) as u8;
    if let Some(shader) = RadialGradient::new(
        Point::from_xy(cx, cy),
        Point::from_xy(cx, cy),
        halo_r,
        vec![
            GradientStop::new(0.0, rgba_a(rr, rg, rb, halo_a)),
            GradientStop::new(0.72, rgba_a(rr, rg, rb, (halo_a as f32 * 0.45) as u8)),
            GradientStop::new(0.86, rgba_a(rr, rg, rb, (halo_a as f32 * 0.16) as u8)),
            GradientStop::new(1.0, rgba_a(0, 0, 0, 0)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        let mut pb = PathBuilder::new();
        pb.push_circle(cx, cy, halo_r);
        if let Some(p) = pb.finish() {
            let mut paint = Paint::default();
            paint.shader = shader;
            paint.anti_alias = true;
            pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
    }

    // 3. Outer dark metallic bevel rim
    fill_circle(pm, cx, cy, radius + 7.5 * s, rgba_a(10, 8, 22, 240));
    stroke_circle(
        pm,
        cx,
        cy,
        radius + 6.5 * s,
        1.2 * s,
        rgba_a(rr, rg, rb, (60.0 + breathe * 16.0 + ht * 68.0).clamp(0.0, 175.0) as u8),
    );

    // 4. Glossy dark concentric orb interior
    let mut pb = PathBuilder::new();
    pb.push_circle(cx, cy, radius);
    if let Some(path) = pb.finish() {
        let mut paint = Paint::default();
        paint.anti_alias = true;
        if let Some(shader) = RadialGradient::new(
            Point::from_xy(cx, cy - radius * 0.38),
            Point::from_xy(cx, cy),
            radius * 1.15,
            vec![
                GradientStop::new(
                    0.0,
                    rgba_a(
                        (58.0 + boost * 42.0 + breathe * 6.0).clamp(0.0, 255.0) as u8,
                        (52.0 + boost * 40.0 + breathe * 5.0).clamp(0.0, 255.0) as u8,
                        (86.0 + boost * 48.0 + breathe * 8.0).clamp(0.0, 255.0) as u8,
                        255,
                    ),
                ),
                GradientStop::new(0.36, rgba_a(21, 18, 38, 255)),
                GradientStop::new(0.84, rgba_a(11, 9, 22, 255)),
                GradientStop::new(1.0, rgba_a(rr / 2, rg / 2, rb / 2, 255)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            paint.shader = shader;
        } else {
            paint.set_color(rgba_a(16, 13, 30, 255));
        }
        pm.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
    }

    // 5. Glowing neon inner ring (pure & uniform around full circumference)
    stroke_circle(
        pm,
        cx,
        cy,
        radius - 1.2 * s,
        (5.5 + ht * 1.4) * s,
        rgba_a(rr, rg, rb, (42.0 + breathe * 14.0 + ht * 46.0).min(125.0) as u8),
    );
    stroke_circle(
        pm,
        cx,
        cy,
        radius - 1.2 * s,
        (2.1 + ht * 0.35) * s,
        rgba_a(
            rr.saturating_add((22.0 + ht * 24.0) as u8),
            rg.saturating_add((22.0 + ht * 24.0) as u8),
            rb.saturating_add(16),
            255,
        ),
    );

    // 6b. Subtle rotating specular glint orbiting the neon ring when hovered, connecting, or cancelling
    let glint_alpha = if matches!(state, OrbVisualState::Connecting | OrbVisualState::Cancelling) {
        0.90
    } else {
        ht * 0.85
    };
    if glint_alpha > 0.02 {
        let glint_ang = time_s
            * (if matches!(state, OrbVisualState::Connecting | OrbVisualState::Cancelling) {
                3.6
            } else {
                1.9
            });
        let mut gp = PathBuilder::new();
        let gr = radius - 1.2 * s;
        for i in 0..=14 {
            let t = i as f32 / 14.0;
            let a = glint_ang + (t - 0.5) * 0.68;
            let gx = cx + a.cos() * gr;
            let gy = cy + a.sin() * gr;
            if i == 0 {
                gp.move_to(gx, gy);
            } else {
                gp.line_to(gx, gy);
            }
        }
        if let Some(p) = gp.finish() {
            let gs = Stroke {
                width: 3.1 * s,
                line_cap: LineCap::Round,
                ..Stroke::default()
            };
            pm.stroke_path(
                &p,
                &make_paint(rgba_a(250, 245, 255, (glint_alpha * 225.0) as u8)),
                &gs,
                Transform::identity(),
                None,
            );
        }
    }

    // 7. Crisp glowing Power Symbol (⏻)
    let sym_r = 25.5 * s * scale_mul;
    let sym_glow = rgba_a(rr, rg, rb, (82.0 + breathe * 20.0 + ht * 52.0).min(175.0) as u8);
    let sym_core = rgba_a(244, 238, 255, 255);

    let mut arc = PathBuilder::new();
    let start_ang = -std::f32::consts::FRAC_PI_2 + 0.54;
    let sweep = TAU - 1.08;
    let steps = 40;
    for i in 0..=steps {
        let ang = start_ang + (i as f32 / steps as f32) * sweep;
        let x = cx + ang.cos() * sym_r;
        let y = cy + 2.0 * s + ang.sin() * sym_r;
        if i == 0 {
            arc.move_to(x, y);
        } else {
            arc.line_to(x, y);
        }
    }
    if let Some(p) = arc.finish() {
        let glow_s = Stroke {
            width: (8.5 + ht * 2.2) * s,
            line_cap: LineCap::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(sym_glow), &glow_s, Transform::identity(), None);
        let core_s = Stroke {
            width: 4.1 * s,
            line_cap: LineCap::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(sym_core), &core_s, Transform::identity(), None);
    }

    // Power top stem
    draw_line(
        pm,
        cx,
        cy - 27.5 * s * scale_mul,
        cx,
        cy - 4.0 * s * scale_mul,
        (8.5 + ht * 2.2) * s,
        sym_glow,
    );
    draw_line(
        pm,
        cx,
        cy - 27.5 * s * scale_mul,
        cx,
        cy - 4.0 * s * scale_mul,
        4.1 * s,
        sym_core,
    );
}

/// Draws the embedded master GoLive RustCord brand logo (transparent outside, preserved 3D purple fold).
pub fn draw_brand_logo(pm: &mut Pixmap, x: f32, y: f32, size: f32) {
    let logo = crate::icon::brand_logo_pixmap();
    let lw = logo.width() as f32;
    let lh = logo.height() as f32;
    let paint = tiny_skia::PixmapPaint {
        quality: tiny_skia::FilterQuality::Bilinear,
        ..tiny_skia::PixmapPaint::default()
    };
    let transform = Transform::from_scale(size / lw.max(1.0), size / lh.max(1.0)).post_translate(x, y);
    pm.draw_pixmap(0, 0, logo.as_ref(), &paint, transform, None);
}

/// Draws a crisp circular vector flag (`US`, `MX`, or cosmic `Globe`), cached per `(kind, radius_px)`.
pub fn draw_flag_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, kind: FlagKind) {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    let d = ((r * 2.0).ceil() as u32 + 2).max(4);
    let key = (kind, d);
    static FLAG_CACHE: OnceLock<Mutex<HashMap<(FlagKind, u32), Pixmap>>> = OnceLock::new();
    let cache = FLAG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    let mid = d as f32 * 0.5;
    let ox = (cx - mid).round();
    let oy = (cy - mid).round();
    let ppaint = tiny_skia::PixmapPaint::default();

    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        pm.draw_pixmap(0, 0, cached.as_ref(), &ppaint, Transform::from_translate(ox, oy), None);
        return;
    }

    let Some(mut tmp) = Pixmap::new(d, d) else {
        return;
    };
    let rad = r;

    match kind {
        FlagKind::Us => {
            tmp.fill(rgba_a(245, 245, 248, 255));
            let stripe_h = (rad * 2.0) / 13.0;
            for i in 0..13 {
                if i % 2 == 0 {
                    let y0 = mid - rad + i as f32 * stripe_h;
                    if let Some(rect) = Rect::from_xywh(mid - rad, y0, rad * 2.0, stripe_h + 0.5) {
                        tmp.fill_rect(rect, &make_paint(rgba_a(194, 48, 66, 255)), Transform::identity(), None);
                    }
                }
            }
            let canton_h = stripe_h * 7.0;
            let canton_w = rad * 1.05;
            if let Some(rect) = Rect::from_xywh(mid - rad, mid - rad, canton_w, canton_h) {
                tmp.fill_rect(rect, &make_paint(rgba_a(38, 62, 138, 255)), Transform::identity(), None);
            }
            // Tiny crisp stars grid
            for row in 0..4 {
                for col in 0..4 {
                    let sx = mid - rad + (col as f32 + 0.55) * (canton_w / 4.2);
                    let sy = mid - rad + (row as f32 + 0.6) * (canton_h / 4.3);
                    fill_circle(&mut tmp, sx, sy, (rad * 0.068).max(0.75), rgba_a(250, 250, 255, 255));
                }
            }
        }
        FlagKind::Mx => {
            let third = (rad * 2.0) / 3.0;
            if let Some(rect) = Rect::from_xywh(mid - rad, mid - rad, third + 0.5, rad * 2.0) {
                tmp.fill_rect(rect, &make_paint(rgba_a(0, 128, 72, 255)), Transform::identity(), None);
            }
            if let Some(rect) = Rect::from_xywh(mid - rad + third, mid - rad, third + 0.5, rad * 2.0) {
                tmp.fill_rect(rect, &make_paint(rgba_a(245, 245, 248, 255)), Transform::identity(), None);
            }
            if let Some(rect) = Rect::from_xywh(mid - rad + third * 2.0, mid - rad, third + 0.5, rad * 2.0) {
                tmp.fill_rect(rect, &make_paint(rgba_a(206, 42, 54, 255)), Transform::identity(), None);
            }
            fill_circle(&mut tmp, mid, mid, rad * 0.20, rgba_a(148, 108, 52, 255));
        }
        FlagKind::Globe => {
            fill_circle(&mut tmp, mid, mid, rad, rgba_a(38, 32, 68, 255));
            stroke_circle(&mut tmp, mid, mid, rad * 0.68, (rad * 0.09).max(1.0), rgba_a(168, 148, 255, 255));
            draw_line(&mut tmp, mid - rad * 0.68, mid, mid + rad * 0.68, mid, (rad * 0.08).max(1.0), rgba_a(168, 148, 255, 255));
            let mut meridian = PathBuilder::new();
            meridian.push_circle(mid, mid, rad * 0.68);
            if let Some(p) = meridian.finish() {
                let s_t = Transform::from_translate(-mid, -mid)
                    .post_scale(0.45, 1.0)
                    .post_translate(mid, mid);
                let stroke = Stroke { width: (rad * 0.08).max(1.0), ..Stroke::default() };
                tmp.stroke_path(&p, &make_paint(rgba_a(168, 148, 255, 255)), &stroke, s_t, None);
            }
        }
    }

    // Apply circular anti-aliased alpha mask directly into premultiplied sprite cache
    let data = tmp.data_mut();
    for sy in 0..d {
        let dy = sy as f32 + 0.5 - mid;
        for sx in 0..d {
            let dx = sx as f32 + 0.5 - mid;
            let dist = (dx * dx + dy * dy).sqrt();
            let mask_a = (rad + 0.6 - dist).clamp(0.0, 1.0);
            let i = ((sy * d + sx) * 4) as usize;
            if mask_a <= 0.001 {
                data[i] = 0;
                data[i + 1] = 0;
                data[i + 2] = 0;
                data[i + 3] = 0;
            } else if mask_a < 0.999 {
                data[i] = (data[i] as f32 * mask_a).round() as u8;
                data[i + 1] = (data[i + 1] as f32 * mask_a).round() as u8;
                data[i + 2] = (data[i + 2] as f32 * mask_a).round() as u8;
                data[i + 3] = (data[i + 3] as f32 * mask_a).round() as u8;
            }
        }
    }
    stroke_circle(&mut tmp, mid, mid, r, 0.9, rgba_a(255, 255, 255, 36));
    pm.draw_pixmap(0, 0, tmp.as_ref(), &ppaint, Transform::from_translate(ox, oy), None);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 24 {
            guard.clear();
        }
        guard.insert(key, tmp);
    }
}

pub fn draw_pulse_icon(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let h = size * 0.44;
    let w = size * 0.48;
    let mut pb = PathBuilder::new();
    pb.move_to(cx - w, cy + h * 0.05);
    pb.line_to(cx - w * 0.48, cy + h * 0.05);
    pb.line_to(cx - w * 0.22, cy - h * 0.82);
    pb.line_to(cx + w * 0.14, cy + h * 0.85);
    pb.line_to(cx + w * 0.42, cy - h * 0.18);
    pb.line_to(cx + w * 0.56, cy + h * 0.05);
    pb.line_to(cx + w, cy + h * 0.05);
    if let Some(p) = pb.finish() {
        let stroke = Stroke {
            width: (size * 0.095).max(1.3),
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }
}

pub fn draw_gear_icon(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let r_outer = size * 0.42;
    let r_inner = size * 0.28;
    let teeth = 8;
    let sw = (size * 0.11).max(1.3);
    for i in 0..teeth {
        let ang = (i as f32 / teeth as f32) * TAU;
        let (sa, ca) = ang.sin_cos();
        draw_line(
            pm,
            cx + ca * r_inner * 0.9,
            cy + sa * r_inner * 0.9,
            cx + ca * r_outer,
            cy + sa * r_outer,
            sw * 1.15,
            color,
        );
    }
    stroke_circle(pm, cx, cy, r_inner, sw * 1.0, color);
    fill_circle(pm, cx, cy, size * 0.15, rgba(BG_BASE));
    stroke_circle(pm, cx, cy, size * 0.12, sw * 0.72, color);
}

pub fn draw_sparkle_icon(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let star = |pm: &mut Pixmap, scx: f32, scy: f32, sr: f32| {
        let mut pb = PathBuilder::new();
        let inner = sr * 0.26;
        pb.move_to(scx, scy - sr);
        pb.quad_to(scx + inner, scy - inner, scx + sr, scy);
        pb.quad_to(scx + inner, scy + inner, scx, scy + sr);
        pb.quad_to(scx - inner, scy + inner, scx - sr, scy);
        pb.quad_to(scx - inner, scy - inner, scx, scy - sr);
        pb.close();
        if let Some(p) = pb.finish() {
            pm.fill_path(&p, &make_paint(color), FillRule::Winding, Transform::identity(), None);
        }
    };
    star(pm, cx - size * 0.10, cy + size * 0.08, size * 0.34);
    star(pm, cx + size * 0.26, cy - size * 0.24, size * 0.20);
}

pub fn draw_chevron_right(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let d = size * 0.34;
    let mut pb = PathBuilder::new();
    pb.move_to(cx - d * 0.5, cy - d);
    pb.line_to(cx + d * 0.6, cy);
    pb.line_to(cx - d * 0.5, cy + d);
    if let Some(p) = pb.finish() {
        let stroke = Stroke {
            width: (size * 0.13).max(1.3),
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }
}

pub fn draw_back_arrow(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let d = size * 0.34;
    let mut pb = PathBuilder::new();
    pb.move_to(cx + d * 0.5, cy - d);
    pb.line_to(cx - d * 0.55, cy);
    pb.line_to(cx + d * 0.5, cy + d);
    if let Some(p) = pb.finish() {
        let stroke = Stroke {
            width: (size * 0.13).max(1.4),
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }
}

/// 4-bar mobile signal indicator colored by ping latency.
pub fn draw_signal_bars(pm: &mut Pixmap, x: f32, y_bottom: f32, s: f32, ping_ms: Option<u32>) {
    let (active_bars, col) = match ping_ms {
        Some(ms) if ms <= 60 => (4, rgba(EMERALD)),
        Some(ms) if ms <= 125 => (3, rgba(EMERALD_SOFT)),
        Some(ms) if ms <= 185 => (2, rgba(AMBER)),
        Some(_) => (1, rgba(ROSE)),
        None => (0, rgba_a(98, 92, 128, 255)),
    };
    let bar_w = 2.6 * s;
    let gap = 2.2 * s;
    let heights = [4.5, 7.2, 10.0, 12.8];
    for (i, bh) in heights.iter().enumerate() {
        let bx = x + i as f32 * (bar_w + gap);
        let h = bh * s;
        let c = if i < active_bars {
            col
        } else {
            rgba_a(66, 60, 92, 255)
        };
        fill_round_rect(pm, bx, y_bottom - h, bar_w, h, 1.0 * s, c);
    }
}

pub fn draw_toggle_switch(pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, on: bool, hovered: bool) {
    let r = h * 0.5;
    if hovered {
        stroke_round_rect(
            pm,
            x - 1.0,
            y - 1.0,
            w + 2.0,
            h + 2.0,
            r + 1.0,
            1.8,
            if on {
                rgba_a(168, 146, 255, 92)
            } else {
                rgba_a(139, 115, 255, 78)
            },
        );
    }
    if on {
        let mut paint = Paint::default();
        paint.anti_alias = true;
        if let Some(shader) = LinearGradient::new(
            Point::from_xy(x, y),
            Point::from_xy(x + w, y + h),
            vec![
                GradientStop::new(0.0, rgba_a(if hovered { 164 } else { 148 }, if hovered { 138 } else { 122 }, 255, 255)),
                GradientStop::new(1.0, rgba_a(112, 86, 240, 255)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            paint.shader = shader;
        } else {
            paint.set_color(rgba(ACCENT_PURPLE));
        }
        if let Some(p) = rounded_rect_path(x, y, w, h, r) {
            pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
    } else {
        fill_round_rect(
            pm,
            x,
            y,
            w,
            h,
            r,
            rgba_a(if hovered { 50 } else { 38 }, if hovered { 45 } else { 34 }, if hovered { 82 } else { 64 }, 255),
        );
        stroke_round_rect(
            pm,
            x,
            y,
            w,
            h,
            r,
            1.0,
            if hovered {
                rgba_a(144, 128, 210, 215)
            } else {
                rgba_a(86, 78, 122, 160)
            },
        );
    }
    let knob_r = if hovered { r - 2.3 } else { r - 3.0 };
    let knob_cx = if on { x + w - r } else { x + r };
    let knob_cy = y + r;
    fill_circle(pm, knob_cx, knob_cy, knob_r, rgba_a(250, 250, 255, 255));
}

/// DownLow-style smooth capsule progress bar.
pub fn draw_capsule_progress(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ratio: f32,
    color_start: Color,
    color_end: Color,
) {
    let r = h * 0.5;
    fill_round_rect(pm, x, y, w, h, r, rgba_a(34, 30, 58, 255));
    let clamped = ratio.clamp(0.0, 1.0);
    let fw = (w * clamped).max(if clamped > 0.0 { h } else { 0.0 });
    if fw <= 0.0 {
        return;
    }
    if let Some(p) = rounded_rect_path(x, y, fw.min(w), h, r) {
        let mut paint = Paint::default();
        paint.anti_alias = true;
        if let Some(shader) = LinearGradient::new(
            Point::from_xy(x, y),
            Point::from_xy(x + w, y),
            vec![
                GradientStop::new(0.0, color_start),
                GradientStop::new(1.0, color_end),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            paint.shader = shader;
        } else {
            paint.set_color(color_end);
        }
        pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
    }
}

pub const CHECK_ANIM_SECS: f32 = 0.55;

pub fn ease_out_cubic(t: f32) -> f32 {
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

fn ease_out_back(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0) - 1.0;
    1.0 + 2.701_58 * x * x * x + 1.701_58 * x * x
}

/// Port of DownLow's crisp animated green checkmark (`check_pixels`):
/// ease-out-back scale + two-leg cubic stroke + subtle expanding emerald ring!
pub fn draw_animated_checkmark(
    pm: &mut Pixmap,
    cx: f32,
    cy: f32,
    size: f32,
    elapsed_secs: Option<f32>,
    color: Color,
) {
    let anim = elapsed_secs.filter(|&t| t < CHECK_ANIM_SECS);
    let (scale, leg1, leg2, ring_r, ring_a) = match anim {
        Some(t) => {
            let s = 0.80 + 0.20 * ease_out_back(t / 0.42);
            let l1 = ease_out_cubic(t / 0.19);
            let l2 = ease_out_cubic((t - 0.15) / 0.27);
            let ru = ((t - 0.08) / (CHECK_ANIM_SECS - 0.08)).clamp(0.0, 1.0);
            let rr = size * (0.28 + 0.34 * ease_out_cubic(ru));
            let ra = if t > 0.08 {
                0.38 * (1.0 - ru).powi(2)
            } else {
                0.0
            };
            (s, l1, l2, rr, ra)
        }
        None => (1.0, 1.0, 1.0, 0.0, 0.0),
    };

    if ring_a > 0.005 {
        let mut rc = color;
        rc.set_alpha(ring_a);
        stroke_circle(pm, cx, cy, ring_r, (size * 0.065).max(1.2), rc);
    }

    let unit = size * 0.5 * scale;
    let p0 = (cx - 0.62 * unit, cy + 0.02 * unit);
    let p1 = (cx - 0.16 * unit, cy + 0.48 * unit);
    let p2 = (cx + 0.66 * unit, cy - 0.44 * unit);
    let stroke_w = (size * 0.125 * scale).max(1.6);

    let mut pb = PathBuilder::new();
    if leg1 > 0.001 {
        let e1 = (p0.0 + (p1.0 - p0.0) * leg1, p0.1 + (p1.1 - p0.1) * leg1);
        pb.move_to(p0.0, p0.1);
        pb.line_to(e1.0, e1.1);
        if leg2 > 0.001 {
            let e2 = (p1.0 + (p2.0 - p1.0) * leg2, p1.1 + (p2.1 - p1.1) * leg2);
            pb.line_to(e2.0, e2.1);
        }
    }
    if let Some(p) = pb.finish() {
        let stroke = Stroke {
            width: stroke_w,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UpdateEmblemState {
    Idle,
    Checking,
    Downloading(f32),
    Available,
    UpToDate,
    Error,
}

/// Crisp downward arrow + rounded base tray for downloading/applying states.
pub fn draw_download_icon(pm: &mut Pixmap, cx: f32, cy: f32, size: f32, color: Color) {
    let u = size * 0.5;
    let sw = (size * 0.105).max(1.8);
    let stroke = Stroke {
        width: sw,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Stroke::default()
    };

    // Vertical stem + downward chevron
    let mut pb = PathBuilder::new();
    pb.move_to(cx, cy - u * 0.72);
    pb.line_to(cx, cy + u * 0.28);
    pb.move_to(cx - u * 0.44, cy - u * 0.12);
    pb.line_to(cx, cy + u * 0.34);
    pb.line_to(cx + u * 0.44, cy - u * 0.12);
    if let Some(p) = pb.finish() {
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }

    // Short rounded base tray
    let mut tray = PathBuilder::new();
    tray.move_to(cx - u * 0.62, cy + u * 0.46);
    tray.line_to(cx - u * 0.62, cy + u * 0.68);
    tray.line_to(cx + u * 0.62, cy + u * 0.68);
    tray.line_to(cx + u * 0.62, cy + u * 0.46);
    if let Some(p) = tray.finish() {
        pm.stroke_path(&p, &make_paint(color), &stroke, Transform::identity(), None);
    }
}

/// Layered cosmic circular emblem for the Updates tab, matching the Home orb visual language.
#[allow(clippy::too_many_arguments)]
pub fn draw_update_emblem(
    pm: &mut Pixmap,
    cx: f32,
    cy: f32,
    r: f32,
    s: f32,
    state: UpdateEmblemState,
    time_s: f32,
    check_elapsed: Option<f32>,
) {
    let (rr, rg, rb) = match state {
        UpdateEmblemState::Idle => (139, 115, 255),
        UpdateEmblemState::Checking => (156, 130, 255),
        UpdateEmblemState::Downloading(ratio) => {
            let t = ratio.clamp(0.0, 1.0);
            (
                (118.0 + (34.0 - 118.0) * t) as u8,
                (178.0 + (211.0 - 178.0) * t) as u8,
                (255.0 + (132.0 - 255.0) * t) as u8,
            )
        }
        UpdateEmblemState::Available => (166, 132, 255),
        UpdateEmblemState::UpToDate => (34, 211, 132),
        UpdateEmblemState::Error => (244, 92, 114),
    };

    // 1. Soft ambient radial aura
    let halo_r = r + 48.0 * s;
    if let Some(shader) = RadialGradient::new(
        Point::from_xy(cx, cy),
        Point::from_xy(cx, cy),
        halo_r,
        vec![
            GradientStop::new(0.0, rgba_a(rr, rg, rb, 54)),
            GradientStop::new(0.55, rgba_a(rr, rg, rb, 22)),
            GradientStop::new(1.0, rgba_a(0, 0, 0, 0)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        let mut pb = PathBuilder::new();
        pb.push_circle(cx, cy, halo_r);
        if let Some(p) = pb.finish() {
            let mut paint = Paint::default();
            paint.shader = shader;
            paint.anti_alias = true;
            pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
    }

    // 2. Outer hairline orbital ring
    stroke_circle(pm, cx, cy, r + 8.0 * s, 1.0 * s, rgba_a(rr, rg, rb, 46));

    // 3. Glossy dark jewel orb core
    if let Some(shader) = RadialGradient::new(
        Point::from_xy(cx, cy - r * 0.25),
        Point::from_xy(cx, cy),
        r * 1.15,
        vec![
            GradientStop::new(0.0, rgba_a(32, 26, 62, 245)),
            GradientStop::new(0.62, rgba_a(14, 11, 28, 250)),
            GradientStop::new(1.0, rgba_a(10, 8, 22, 255)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        let mut pb = PathBuilder::new();
        pb.push_circle(cx, cy, r);
        if let Some(p) = pb.finish() {
            let mut paint = Paint::default();
            paint.shader = shader;
            paint.anti_alias = true;
            pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
    } else {
        fill_circle(pm, cx, cy, r, rgba_a(16, 13, 32, 250));
    }

    // Crisp accent rim
    stroke_circle(pm, cx, cy, r, 1.5 * s, rgba_a(rr, rg, rb, 155));

    // 4. Dynamic state overlay arc on rim
    match state {
        UpdateEmblemState::Checking => {
            let start = time_s * 3.6;
            let sweep = 1.85;
            let segs = 28;
            let mut pb = PathBuilder::new();
            for i in 0..=segs {
                let ang = start + (i as f32 / segs as f32) * sweep;
                let (sa, ca) = ang.sin_cos();
                let px = cx + ca * r;
                let py = cy + sa * r;
                if i == 0 {
                    pb.move_to(px, py);
                } else {
                    pb.line_to(px, py);
                }
            }
            if let Some(p) = pb.finish() {
                let stroke = Stroke {
                    width: 2.6 * s,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                };
                pm.stroke_path(
                    &p,
                    &make_paint(rgba_a(206, 192, 255, 245)),
                    &stroke,
                    Transform::identity(),
                    None,
                );
            }
        }
        UpdateEmblemState::Downloading(ratio) => {
            let start = -std::f32::consts::FRAC_PI_2;
            let sweep = ratio.clamp(0.03, 1.0) * TAU;
            let segs = ((sweep / TAU) * 56.0).ceil().max(8.0) as usize;
            let mut pb = PathBuilder::new();
            for i in 0..=segs {
                let ang = start + (i as f32 / segs as f32) * sweep;
                let (sa, ca) = ang.sin_cos();
                let px = cx + ca * r;
                let py = cy + sa * r;
                if i == 0 {
                    pb.move_to(px, py);
                } else {
                    pb.line_to(px, py);
                }
            }
            if let Some(p) = pb.finish() {
                let stroke = Stroke {
                    width: 2.8 * s,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                };
                pm.stroke_path(
                    &p,
                    &make_paint(rgba_a(122, 222, 186, 245)),
                    &stroke,
                    Transform::identity(),
                    None,
                );
            }
        }
        _ => {}
    }

    // 5. Centered inner icon
    match state {
        UpdateEmblemState::Idle | UpdateEmblemState::Checking => {
            draw_brand_logo(pm, cx - 17.0 * s, cy - 17.0 * s, 34.0 * s);
        }
        UpdateEmblemState::Downloading(_) => {
            draw_download_icon(pm, cx, cy, 28.0 * s, rgba_a(228, 224, 255, 245));
        }
        UpdateEmblemState::Available => {
            draw_sparkle_icon(pm, cx, cy, 32.0 * s, rgba_a(234, 224, 255, 255));
        }
        UpdateEmblemState::UpToDate => {
            draw_animated_checkmark(pm, cx, cy, 38.0 * s, check_elapsed, rgba(EMERALD));
        }
        UpdateEmblemState::Error => {
            draw_line(pm, cx, cy - 10.0 * s, cx, cy + 2.0 * s, 2.8 * s, rgba(ROSE));
            fill_circle(pm, cx, cy + 9.0 * s, 1.9 * s, rgba(ROSE));
        }
    }
}

/// Lush full-capsule gradient CTA pill button with soft hover halo and tactile press shift.
#[allow(clippy::too_many_arguments)]
pub fn draw_gradient_pill_btn(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    s: f32,
    hover_t: f32,
    pressed: bool,
    primary: bool,
) {
    let r = h * 0.5;
    let ht = hover_t.clamp(0.0, 1.0);
    if primary {
        if ht > 0.0 {
            stroke_round_rect(
                pm,
                x - 1.5 * s,
                y - 1.5 * s,
                w + 3.0 * s,
                h + 3.0 * s,
                r + 1.5 * s,
                2.6 * s,
                rgba_a(158, 134, 255, (76.0 * ht) as u8),
            );
        }
        let delta: i32 = if pressed {
            -14
        } else {
            (14.0 * ht) as i32
        };
        let clamp_u8 = |v: i32| v.clamp(0, 255) as u8;
        let c0 = rgba_a(clamp_u8(156 + delta), clamp_u8(130 + delta), 255, 255);
        let c1 = rgba_a(clamp_u8(106 + delta), clamp_u8(78 + delta), clamp_u8(236 + delta / 2), 255);
        if let Some(p) = rounded_rect_path(x, y, w, h, r) {
            let mut paint = Paint::default();
            paint.anti_alias = true;
            if let Some(shader) = LinearGradient::new(
                Point::from_xy(x, y),
                Point::from_xy(x + w, y + h),
                vec![GradientStop::new(0.0, c0), GradientStop::new(1.0, c1)],
                SpreadMode::Pad,
                Transform::identity(),
            ) {
                paint.shader = shader;
            } else {
                paint.set_color(c0);
            }
            pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
        stroke_round_rect(
            pm,
            x,
            y,
            w,
            h,
            r,
            1.0 * s,
            rgba_a(214, 202, 255, (115.0 + 75.0 * ht) as u8),
        );
    } else {
        let fill = if pressed {
            rgba_a(20, 17, 38, 240)
        } else if ht > 0.0 {
            rgba_a(36, 31, 64, 248)
        } else {
            rgba_a(26, 22, 48, 238)
        };
        fill_round_rect(pm, x, y, w, h, r, fill);
        stroke_round_rect(
            pm,
            x,
            y,
            w,
            h,
            r,
            1.0 * s,
            rgba_a(139, 115, 255, (90.0 + 95.0 * ht) as u8),
        );
    }
}

/// Converts tiny-skia premultiplied RGBA into Windows 32-bit BGRA top-down DIB bytes.
pub fn blit_rgba_to_bgra(src_rgba: &[u8], dst_bgra: &mut [u8]) {
    for (dst, src) in dst_bgra
        .chunks_exact_mut(4)
        .zip(src_rgba.chunks_exact(4))
    {
        dst[0] = src[2];
        dst[1] = src[1];
        dst[2] = src[0];
        dst[3] = 255;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_label_and_flag_mapping_work() {
        let (title, sub) = friendly_route_label("EUA Nova York · US-FREE#138 (Chave A)");
        assert_eq!(title, "Nova York, EUA");
        assert_eq!(sub, "US-FREE#138");
        assert_eq!(classify_flag("EUA Nova York · US-FREE#138", "194.180.34.9"), FlagKind::Us);
        assert_eq!(classify_flag("México · MX-FREE#16", "84.20.27.53"), FlagKind::Mx);
        assert_eq!(classify_flag("Meu Servidor Custom", "1.2.3.4"), FlagKind::Globe);
    }

    #[test]
    fn checkmark_animation_settles_cleanly() {
        let mut a = Pixmap::new(50, 50).unwrap();
        let mut b = Pixmap::new(50, 50).unwrap();
        let mut done = Pixmap::new(50, 50).unwrap();
        let mut rest = Pixmap::new(50, 50).unwrap();
        draw_animated_checkmark(&mut a, 25.0, 25.0, 36.0, Some(0.10), rgba(EMERALD));
        draw_animated_checkmark(&mut b, 25.0, 25.0, 36.0, Some(0.30), rgba(EMERALD));
        draw_animated_checkmark(&mut done, 25.0, 25.0, 36.0, Some(CHECK_ANIM_SECS), rgba(EMERALD));
        draw_animated_checkmark(&mut rest, 25.0, 25.0, 36.0, None, rgba(EMERALD));
        assert_ne!(a.data(), b.data());
        assert_ne!(b.data(), rest.data());
        assert_eq!(done.data(), rest.data());
    }

    #[test]
    fn capsule_progress_handles_bounds() {
        let mut pm = Pixmap::new(120, 12).unwrap();
        draw_capsule_progress(&mut pm, 0.0, 2.0, 120.0, 8.0, 0.0, rgba(ACCENT_PURPLE), rgba(EMERALD));
        draw_capsule_progress(&mut pm, 0.0, 2.0, 120.0, 8.0, 0.65, rgba(ACCENT_PURPLE), rgba(EMERALD));
        draw_capsule_progress(&mut pm, 0.0, 2.0, 120.0, 8.0, 1.5, rgba(ACCENT_PURPLE), rgba(EMERALD));
        // Center pixel should be opaque
        assert_eq!(pm.data()[(6 * 120 + 60) * 4 + 3], 255);
    }
}
