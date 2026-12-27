use std::sync::OnceLock;
use tiny_skia::Pixmap;

static LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");
static LOGO_PIXMAP: OnceLock<Pixmap> = OnceLock::new();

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
            IconTone::Idle => [139, 107, 255, 255],      // cosmic purple
            IconTone::Connecting => [245, 180, 65, 255], // amber
            IconTone::Active => [34, 197, 94, 255],      // emerald green
            IconTone::Error => [239, 68, 68, 255],       // rose red
        }
    }
}

/// Returns the embedded 128x128 premultiplied RGBA master brand logo pixmap (decoded once).
pub fn brand_logo_pixmap() -> &'static Pixmap {
    LOGO_PIXMAP.get_or_init(|| {
        Pixmap::decode_png(LOGO_PNG).expect("embedded assets/logo.png must be a valid PNG")
    })
}

/// Area-downsamples the embedded master logo pixmap to `size x size` straight RGBA.
/// Tray status dot appears ONLY for non-idle states (`Active`, `Connecting`, `Error`).
pub fn build_rgba_icon_sized(size: u32, tone: IconTone, show_status_dot: bool) -> (Vec<u8>, u32, u32) {
    let src = brand_logo_pixmap();
    let sw = src.width() as f32;
    let sh = src.height() as f32;
    let src_data = src.data();
    let src_stride = src.width() as usize;

    let mut data = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let scale_x = sw / s;
    let scale_y = sh / s;

    let draw_dot = show_status_dot && tone != IconTone::Idle;
    let accent = tone.rgba();
    let dot_cx = s * 0.80;
    let dot_cy = s * 0.80;
    let dot_r = s * 0.145;
    let dot_border = (s * 0.055).max(1.0);

    for y in 0..size {
        let sy0 = y as f32 * scale_y;
        let sy1 = (y + 1) as f32 * scale_y;
        let iy0 = sy0.floor().max(0.0) as usize;
        let iy1 = sy1.ceil().min(sh) as usize;

        for x in 0..size {
            let sx0 = x as f32 * scale_x;
            let sx1 = (x + 1) as f32 * scale_x;
            let ix0 = sx0.floor().max(0.0) as usize;
            let ix1 = sx1.ceil().min(sw) as usize;

            let mut pr = 0.0f32;
            let mut pg = 0.0f32;
            let mut pb = 0.0f32;
            let mut pa = 0.0f32;
            let mut w_sum = 0.0f32;

            for iy in iy0..iy1 {
                let wy = (sy1.min((iy + 1) as f32) - sy0.max(iy as f32)).max(0.0);
                if wy <= 0.0 {
                    continue;
                }
                let row = iy * src_stride;
                for ix in ix0..ix1 {
                    let wx = (sx1.min((ix + 1) as f32) - sx0.max(ix as f32)).max(0.0);
                    let w = wx * wy;
                    if w <= 0.0 {
                        continue;
                    }
                    let si = (row + ix) * 4;
                    // tiny-skia Pixmap stores premultiplied RGBA
                    pr += src_data[si] as f32 * w;
                    pg += src_data[si + 1] as f32 * w;
                    pb += src_data[si + 2] as f32 * w;
                    pa += src_data[si + 3] as f32 * w;
                    w_sum += w;
                }
            }

            let (mut r, mut g, mut b, mut a) = if w_sum > 0.0 && pa > 0.0 {
                let avg_a = pa / w_sum; // 0..255
                let inv = 255.0 / pa;
                (
                    (pr * inv).clamp(0.0, 255.0),
                    (pg * inv).clamp(0.0, 255.0),
                    (pb * inv).clamp(0.0, 255.0),
                    avg_a.clamp(0.0, 255.0),
                )
            } else {
                (0.0, 0.0, 0.0, 0.0)
            };

            if draw_dot {
                let fx = x as f32 + 0.5;
                let fy = y as f32 + 0.5;
                let dot_d = ((fx - dot_cx).powi(2) + (fy - dot_cy).powi(2)).sqrt();
                if dot_d <= dot_r + 0.5 {
                    let cov = (dot_r + 0.5 - dot_d).clamp(0.0, 1.0);
                    let (dr, dg, db) = (accent[0] as f32, accent[1] as f32, accent[2] as f32);
                    let out_a = cov + (a / 255.0) * (1.0 - cov);
                    if out_a > 1e-4 {
                        r = (dr * cov + r * (a / 255.0) * (1.0 - cov)) / out_a;
                        g = (dg * cov + g * (a / 255.0) * (1.0 - cov)) / out_a;
                        b = (db * cov + b * (a / 255.0) * (1.0 - cov)) / out_a;
                        a = out_a * 255.0;
                    }
                } else if dot_d <= dot_r + dot_border + 0.5 {
                    let cov = (dot_r + dot_border + 0.5 - dot_d).clamp(0.0, 1.0);
                    let (dr, dg, db) = (10.0, 8.0, 20.0);
                    let out_a = cov + (a / 255.0) * (1.0 - cov);
                    if out_a > 1e-4 {
                        r = (dr * cov + r * (a / 255.0) * (1.0 - cov)) / out_a;
                        g = (dg * cov + g * (a / 255.0) * (1.0 - cov)) / out_a;
                        b = (db * cov + b * (a / 255.0) * (1.0 - cov)) / out_a;
                        a = out_a * 255.0;
                    }
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            data[idx] = r.round().clamp(0.0, 255.0) as u8;
            data[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            data[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            data[idx + 3] = a.round().clamp(0.0, 255.0) as u8;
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
    fn icon_dimensions_and_transparent_exterior() {
        let (rgba, w, h) = build_rgba_icon(IconTone::Idle);
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        // Outside corners are completely transparent (zero black square!)
        assert_eq!(rgba[3], 0);
        assert_eq!(rgba[((31 * 32 + 31) * 4 + 3) as usize], 0);
        // Hollow center triangle cutout (x=15, y=16) is transparent
        let hole_idx = ((16 * 32 + 15) * 4) as usize;
        assert_eq!(rgba[hole_idx + 3], 0);
        // Logo body (left vertical ribbon x=9, y=16) is opaque purple
        let leg_idx = ((16 * 32 + 9) * 4) as usize;
        assert_eq!(rgba[leg_idx + 3], 255);
        assert!(rgba[leg_idx + 2] > rgba[leg_idx + 1]);
        // Idle has NO status dot at bottom-right (x=25, y=25)
        let dot_idx = ((25 * 32 + 25) * 4) as usize;
        assert_eq!(rgba[dot_idx + 3], 0);
    }

    #[test]
    fn icon_shows_status_dot_only_when_non_idle() {
        let (rgba, _, _) = build_rgba_icon(IconTone::Active);
        let dot_idx = ((25 * 32 + 25) * 4) as usize;
        assert_eq!(rgba[dot_idx + 3], 255);
        assert!(rgba[dot_idx + 1] > rgba[dot_idx]); // emerald green
    }

    #[test]
    fn icon_supports_app_logo_without_dot() {
        let (rgba, w, h) = build_rgba_icon_sized(48, IconTone::Active, false);
        assert_eq!((w, h), (48, 48));
        assert_eq!(rgba[3], 0);
        let dot_idx = ((38 * 48 + 38) * 4) as usize;
        assert_eq!(rgba[dot_idx + 3], 0);
    }
}
