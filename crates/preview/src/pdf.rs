//! PDF pages as pixels, drawn by hayro, a page at a time.

use std::sync::Arc;

use hayro::hayro_interpret::InterpreterSettings;
use hayro::hayro_syntax::{LoadPdfError, Pdf};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::{PixmapSettings, RenderCache, RenderSettings};

/// The most pixels a page is drawn with, along either side: more than a canvas takes, or than
/// any screen shows.
pub const MAX_SIDE: u32 = 8192;
const MAX_RGBA_BYTES: usize = 64 * 1024 * 1024;

fn rgba_len(width: u32, height: u32) -> Option<usize> {
    if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
        return None;
    }
    (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)
        .filter(|&bytes| bytes <= MAX_RGBA_BYTES)
}

pub(crate) fn check_bitmap(width: u32, height: u32, bytes: &[u8]) -> Result<(), String> {
    if rgba_len(width, height) != Some(bytes.len()) {
        return Err("invalid or oversized PDF bitmap".into());
    }
    Ok(())
}

/// A PDF document.
pub struct Document {
    pdf: Pdf,
}

/// A page, drawn.
pub struct Page {
    pub width: u32,
    pub height: u32,
    /// Its RGBA pixels, row by row, opaque.
    pub pixels: Vec<u8>,
}

impl Document {
    pub fn open(data: Vec<u8>) -> Result<Self, String> {
        match Pdf::new(Arc::new(data)) {
            Ok(pdf) => Ok(Self { pdf }),
            Err(LoadPdfError::Decryption(_)) => Err("it is encrypted".to_string()),
            Err(LoadPdfError::Invalid) => Err("it is not a PDF, or a damaged one".to_string()),
        }
    }

    /// Each page's size, in points, as it shows: rotated if it says so.
    pub fn sizes(&self) -> Vec<(f32, f32)> {
        self.pdf
            .pages()
            .iter()
            .map(|page| page.render_dimensions())
            .collect()
    }

    /// The page `index`, drawn `width` pixels wide, or narrower if it would be more than
    /// [`MAX_SIDE`] pixels on a side, on white.
    pub fn render(&self, index: usize, width: u32) -> Result<Page, String> {
        let pages = self.pdf.pages();
        let page = pages.get(index).ok_or("no such page")?;
        let scale = scale(width, page.render_dimensions()).ok_or("the page has no size")?;
        let pixmap = hayro::render(
            page,
            &RenderCache::new(),
            &InterpreterSettings::default(),
            &RenderSettings::default(),
            &PixmapSettings {
                x_scale: scale,
                y_scale: scale,
                bg_color: WHITE,
            },
        );
        let width = pixmap.width().into();
        let height = pixmap.height().into();
        let bytes = pixmap.data_as_u8_slice();
        check_bitmap(width, height, bytes)?;
        Ok(Page {
            width,
            height,
            pixels: bytes.to_vec(),
        })
    }
}

/// The scale that draws a page of `size`, in points, `width` pixels wide, or narrower if it would
/// be more than [`MAX_SIDE`] pixels on a side.
fn scale(width: u32, (page_width, page_height): (f32, f32)) -> Option<f32> {
    if !(page_width.is_finite() && page_width > 0.0 && page_height.is_finite() && page_height > 0.0)
    {
        return None;
    }
    let (w, h) = (f64::from(page_width), f64::from(page_height));
    let area_scale = ((MAX_RGBA_BYTES / 4) as f64 / (w * h)).sqrt();
    let scale = (f64::from(width.min(MAX_SIDE)) / w)
        .min(f64::from(MAX_SIDE) / h)
        .min(area_scale) as f32;
    // Check the same f32 products hayro truncates to integer dimensions before it allocates.
    // Rounding the scale up to f32 can put an exact boundary just over budget.
    [scale, scale.next_down()].into_iter().find(|&s| {
        s.is_finite()
            && s > 0.0
            && rgba_len((page_width * s) as u32, (page_height * s) as u32).is_some()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-page PDF, 200 by 100 points, with a black square at its bottom left.
    fn square() -> Vec<u8> {
        let content = "0 0 0 rg 0 0 50 50 re f";
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R >>".to_string(),
            format!(
                "<< /Length {} >>\nstream\n{content}\nendstream",
                content.len()
            ),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, object) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", i + 1).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn draws_a_page() {
        let document = Document::open(square()).unwrap();
        assert_eq!(document.sizes(), [(200.0, 100.0)]);
        let page = document.render(0, 400).unwrap();
        assert_eq!((page.width, page.height), (400, 200));
        assert_eq!(page.pixels.len(), 400 * 200 * 4);
        let pixel = |x: usize, y: usize| &page.pixels[(y * 400 + x) * 4..][..4];
        // White above, black in the square, at the bottom left, opaque everywhere.
        assert_eq!(pixel(300, 20), [255, 255, 255, 255]);
        assert_eq!(pixel(20, 180), [0, 0, 0, 255]);
        assert!(document.render(1, 400).is_err());
    }

    #[test]
    fn stays_within_bounds() {
        assert_eq!(scale(400, (200.0, 100.0)), Some(2.0));
        assert_eq!(
            scale(u32::MAX, (200.0, 25.0)),
            Some(MAX_SIDE as f32 / 200.0)
        );
        assert_eq!(scale(400, (200.0, 1e6)), Some(MAX_SIDE as f32 / 1e6));
        assert_eq!(scale(400, (0.0, 100.0)), None);
        assert_eq!(scale(400, (f32::NAN, 100.0)), None);
        assert_eq!(scale(0, (200.0, 100.0)), None);
    }

    #[test]
    fn bitmap_budget_applies_before_render_and_transfer() {
        assert_eq!(scale(8192, (8192.0, 8192.0)), Some(0.5));
        assert_eq!(rgba_len(4096, 4096), Some(MAX_RGBA_BYTES));
        assert_eq!(rgba_len(4097, 4096), None);
        assert_eq!(rgba_len(u32::MAX, u32::MAX), None);
        assert!(check_bitmap(2, 2, &[0; 15]).is_err());
        assert!(check_bitmap(2, 2, &[0; 16]).is_ok());
        assert!(check_bitmap(8192, 8192, &[]).is_err());
    }

    #[test]
    fn refuses_what_is_not_a_pdf() {
        assert!(Document::open(b"not a pdf".to_vec()).is_err());
    }
}
