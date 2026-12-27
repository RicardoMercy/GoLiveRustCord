#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconTone {
    Idle,
    Connecting,
    Active,
    Error,
}

impl IconTone {
    pub fn rgba(self) -> [u8; 4] {
        match self {
            IconTone::Idle => [139, 107, 255, 255],    // cosmic purple
            IconTone::Connecting => [245, 180, 65, 255], // amber
            IconTone::Active => [34, 197, 94, 255],    // emerald green
            IconTone::Error => [239, 68, 68, 255],     // rose red
        }
    }
}

/// Signed distance to a rounded equilateral-like play triangle pointing right.
fn sd_rounded_play_triangle(px: f32, py: f32, cx: f32, cy: f32, scale: f32, corner_r: f32) -> f32 {
    // Vertices relative to center (pointing right, optically centered)
    let ax = cx - 0.36 * scale;
    let ay = cy - 0.48 * scale;
    let bx = cx - 0.36 * scale;
    let by = cy + 0.48 * scale;
    let vx = cx + 0.50 * scale;
    let vy = cy;

    let sd_seg = |px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32| -> f32 {
        let dx = x1 - x0;
        let dy = y1 - y0;
        let len_sq = dx * dx + dy * dy;
        let t = (((px - x0) * dx + (py - y0) * dy) / len_sq.max(1e-6)).clamp(0.0, 1.0);
        let qx = x0 + t * dx;
        let qy = y0 + t * dy;
        ((px - qx).powi(2) + (py - qy).powi(2)).sqrt()
    };

    let d1 = sd_seg(px, py, ax, ay, bx, by);
    let d2 = sd_seg(px, py, bx, by, vx, vy);
    let d3 = sd_seg(px, py, vx, vy, ax, ay);
    let min_d = d1.min(d2).min(d3);

    // Cross product signs (clockwise/CCW check)
    let cross = |x0: f32, y0: f32, x1: f32, y1: f32| -> f32 {
        (x1 - x0) * (py - y0) - (y1 - y0) * (px - x0)
    };
    let c1 = cross(ax, ay, bx, by);
    let c2 = cross(bx, by, vx, vy);
    let c3 = cross(vx, vy, ax, ay);
    let inside = (c1 <= 0.0 && c2 <= 0.0 && c3 <= 0.0) || (c1 >= 0.0 && c2 >= 0.0 && c3 >= 0.0);

    let signed = if inside { -min_d } else { min_d };
    signed - corner_r
}

/// Signed distance to a rounded square (squircle-like icon container).
fn sd_round_box(px: f32, py: f32, cx: f32, cy: f32, half: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (half - r);
    let qy = (py - cy).abs() - (half - r);
    let out = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let inn = qx.max(qy).min(0.0);
    out + inn - r
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t.clamp(0.0, 1.0))
        .round()
        .clamp(0.0, 255.0) as u8
}

/// Generates a 4x4 supersampled anti-aliased RGBA icon matching the GoLive RustCord brand logo
/// (deep cosmic squircle + glowing purple ring + purple-violet gradient play triangle + status dot).
pub fn build_rgba_icon_sized(size: u32, tone: IconTone, show_status_dot: bool) -> (Vec<u8>, u32, u32) {
    let ss: u32 = if size <= 48 { 4 } else { 2 };
    let samples = (ss * ss) as f32;
    let mut data = vec![0u8; (size * size * 4) as usize];

    let accent = tone.rgba();
    let s = size as f32;
    let cx = s * 0.5;
    let cy = s * 0.5;
    let half = s * 0.455;
    let box_r = s * 0.24;
    let ring_w = (s * 0.055).max(1.2);
    let tri_scale = s * 0.47;
    let tri_corner = s * 0.075;

    let dot_cx = s * 0.785;
    let dot_cy = s * 0.785;
    let dot_r = s * 0.145;
    let dot_border = (s * 0.055).max(1.0);

    for y in 0..size {
        for x in 0..size {
            let mut r = 0.0f32;
            let mut g = 0.0f32;
            let mut b = 0.0f32;
            let mut a = 0.0f32;

            for sy in 0..ss {
                for sx in 0..ss {
                    let fx = x as f32 + (sx as f32 + 0.5) / ss as f32;
                    let fy = y as f32 + (sy as f32 + 0.5) / ss as f32;

                    let mut pixel = [0u8; 4];

                    // Optional status dot badge on top-right/bottom-right for tray clarity
                    let dot_d = if show_status_dot {
                        ((fx - dot_cx).powi(2) + (fy - dot_cy).powi(2)).sqrt()
                    } else {
                        f32::MAX
                    };

                    if show_status_dot && dot_d <= dot_r {
                        pixel = accent;
                    } else if show_status_dot && dot_d <= dot_r + dot_border {
                        pixel = [11, 9, 22, 255];
                    } else {
                        let bd = sd_round_box(fx, fy, cx, cy, half, box_r);
                        if bd <= 0.0 {
                            if bd >= -ring_w {
                                // Subtle top-bright gradient ring
                                let t = (fy / s).clamp(0.0, 1.0);
                                let rr = lerp_u8(accent[0].saturating_add(45), (accent[0] as f32 * 0.65) as u8, t);
                                let gg = lerp_u8(accent[1].saturating_add(30), (accent[1] as f32 * 0.65) as u8, t);
                                let bb = lerp_u8(accent[2], (accent[2] as f32 * 0.85) as u8, t);
                                pixel = [rr, gg, bb, 255];
                            } else {
                                // Play triangle check
                                let td = sd_rounded_play_triangle(
                                    fx,
                                    fy,
                                    cx + s * 0.025,
                                    cy,
                                    tri_scale,
                                    tri_corner,
                                );
                                if td <= 0.0 {
                                    // Vibrant lavender -> royal violet gradient
                                    let u = ((fx - cx) / tri_scale + 0.5).clamp(0.0, 1.0);
                                    let v = ((fy - cy) / tri_scale + 0.5).clamp(0.0, 1.0);
                                    let t = (u * 0.55 + v * 0.45).clamp(0.0, 1.0);
                                    let tr = lerp_u8(196, 86, t);
                                    let tg = lerp_u8(155, 67, t);
                                    let tb = lerp_u8(255, 228, t);
                                    // Bright specular edge highlight on top-left face
                                    let highlight = (1.0 - v) * 0.16;
                                    pixel = [
                                        (tr as f32 + (255.0 - tr as f32) * highlight) as u8,
                                        (tg as f32 + (255.0 - tg as f32) * highlight) as u8,
                                        (tb as f32 + (255.0 - tb as f32) * highlight) as u8,
                                        255,
                                    ];
                                } else {
                                    // Deep cosmic background with soft radial violet core glow
                                    let rdist = (((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt() / half)
                                        .clamp(0.0, 1.0);
                                    let glow = (1.0 - rdist).powi(2);
                                    let br = (12.0 + glow * 34.0).clamp(0.0, 255.0) as u8;
                                    let bg = (10.0 + glow * 22.0).clamp(0.0, 255.0) as u8;
                                    let bb = (26.0 + glow * 64.0).clamp(0.0, 255.0) as u8;
                                    pixel = [br, bg, bb, 255];
                                }
                            }
                        }
                    }

                    let pa = pixel[3] as f32 / 255.0;
                    r += pixel[0] as f32 * pa;
                    g += pixel[1] as f32 * pa;
                    b += pixel[2] as f32 * pa;
                    a += pa;
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            if a > 0.0 {
                data[idx] = (r / a).round().clamp(0.0, 255.0) as u8;
                data[idx + 1] = (g / a).round().clamp(0.0, 255.0) as u8;
                data[idx + 2] = (b / a).round().clamp(0.0, 255.0) as u8;
                data[idx + 3] = ((a / samples) * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    (data, size, size)
}

pub fn build_rgba_icon(tone: IconTone) -> (Vec<u8>, u32, u32) {
    build_rgba_icon_sized(32, tone, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_dimensions_and_alpha() {
        let (rgba, w, h) = build_rgba_icon(IconTone::Active);
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        // Corner should be transparent
        assert_eq!(rgba[3], 0);
        // Center should be opaque (gradient play triangle)
        let center_idx = ((16 * 32 + 16) * 4) as usize;
        assert_eq!(rgba[center_idx + 3], 255);
    }

    #[test]
    fn icon_supports_app_logo_without_dot() {
        let (rgba, w, h) = build_rgba_icon_sized(48, IconTone::Idle, false);
        assert_eq!((w, h), (48, 48));
        assert_eq!(rgba.len(), 48 * 48 * 4);
        assert_eq!(rgba[3], 0);
    }
}
