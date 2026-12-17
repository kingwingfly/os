//! Offline native `PreviewJob` compute engine backed by `os-preview` (#148 Phase 5).
//!
//! Runs `PdfOpen`, `PdfRender`, `PdfClose`, `ListArchive`, `Diagram`, and `Highlight` locally
//! inside `os-native-gui` without needing browser Web Workers, while strictly enforcing per-surface
//! PDF document ownership, bounded document slots, and automatic cleanup on surface unmap / reset.

use os_gui_proto::{
    ArchiveMember, MAX_ARCHIVE_BYTES, MAX_PDF_BYTES, PdfPageSize, PreviewJobKind, PreviewJobOutput,
    SurfaceId,
};
use os_preview::code::Code;
use os_preview::language::Group;
use os_preview::pdf::{Document as PdfDocument, MAX_SIDE as MAX_PDF_SIDE};
use std::collections::HashMap;

/// Maximum simultaneously open PDF documents held in memory across all GUI surfaces.
pub const MAX_OPEN_PDF_DOCS: usize = 32;

/// Rendered RGBA PDF bitmap ready to deliver to a Document surface via `onbinary` (`type: "pdf-frame"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedPdfFrame {
    pub doc_id: u32,
    pub page: u32,
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Output of executing a single `DisplayCmd::PreviewJob` on [`NativePreviewEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewExecution {
    pub output: PreviewJobOutput,
    pub pdf_frame: Option<RenderedPdfFrame>,
}

/// Stateful native compute engine executing `PreviewJobKind` requests for `/usr/bin/preview` and
/// `/usr/bin/present-app`.
pub struct NativePreviewEngine {
    pdfs: HashMap<(SurfaceId, u32), PdfDocument>,
    next_doc_id: u32,
    code_web: Option<Code>,
    code_systems: Option<Code>,
    code_apps: Option<Code>,
    code_scripts: Option<Code>,
}

impl Default for NativePreviewEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NativePreviewEngine {
    pub fn new() -> Self {
        Self {
            pdfs: HashMap::new(),
            next_doc_id: 1,
            code_web: None,
            code_systems: None,
            code_apps: None,
            code_scripts: None,
        }
    }

    pub fn open_pdf_count(&self) -> usize {
        self.pdfs.len()
    }

    /// Close all PDF documents owned by `surface_id` (called on `DisplayCmd::Unmap`).
    pub fn close_surface(&mut self, surface_id: SurfaceId) {
        self.pdfs.retain(|&(sid, _), _| sid != surface_id);
    }

    /// Close all open PDF documents across all surfaces (called on `DisplayCmd::SeatReset`).
    pub fn clear(&mut self) {
        self.pdfs.clear();
    }

    fn highlighter_mut(&mut self, group: Group) -> &mut Code {
        match group {
            Group::Web => self.code_web.get_or_insert_with(os_preview::code::web),
            Group::Systems => self
                .code_systems
                .get_or_insert_with(os_preview::code::systems),
            Group::Apps => self.code_apps.get_or_insert_with(os_preview::code::apps),
            Group::Scripts => self
                .code_scripts
                .get_or_insert_with(os_preview::code::scripts),
        }
    }

    fn parse_group(raw: &str) -> Option<Group> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "web" => Some(Group::Web),
            "systems" => Some(Group::Systems),
            "apps" => Some(Group::Apps),
            "scripts" => Some(Group::Scripts),
            _ => None,
        }
    }

    fn highlight(&mut self, language: &str, group_hint: &str, text: &str) -> Result<String, String> {
        if let Some(group) = Self::parse_group(group_hint) {
            if let Ok(html) = self.highlighter_mut(group).highlight(language, text) {
                return Ok(html);
            }
        }
        if let Some(lang) = os_preview::language::LANGUAGES
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(language))
        {
            return self.highlighter_mut(lang.group).highlight(language, text);
        }
        for group in [Group::Web, Group::Systems, Group::Apps, Group::Scripts] {
            if let Ok(html) = self.highlighter_mut(group).highlight(language, text) {
                return Ok(html);
            }
        }
        Err(format!("unsupported language: {language}"))
    }

    /// Execute a single `PreviewJobKind` using `os-preview` engines.
    pub fn execute(
        &mut self,
        surface_id: SurfaceId,
        kind: PreviewJobKind,
        pinned_bytes: Option<Vec<u8>>,
    ) -> PreviewExecution {
        match kind {
            PreviewJobKind::PdfOpen {} => {
                if self.pdfs.len() >= MAX_OPEN_PDF_DOCS {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "too many open PDF documents".into(),
                        },
                        pdf_frame: None,
                    };
                }
                let Some(bytes) = pinned_bytes else {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "missing pinned PDF descriptor".into(),
                        },
                        pdf_frame: None,
                    };
                };
                if bytes.len() as u64 > MAX_PDF_BYTES {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "PDF exceeds maximum preview size".into(),
                        },
                        pdf_frame: None,
                    };
                }
                match PdfDocument::open(bytes) {
                    Ok(doc) => {
                        let pages = doc
                            .sizes()
                            .into_iter()
                            .map(|(w, h)| PdfPageSize {
                                width_milli: (w.max(0.0) * 1000.0).round() as u32,
                                height_milli: (h.max(0.0) * 1000.0).round() as u32,
                            })
                            .collect();
                        let doc_id = self.next_doc_id;
                        self.next_doc_id = self.next_doc_id.saturating_add(1).max(1);
                        self.pdfs.insert((surface_id, doc_id), doc);
                        PreviewExecution {
                            output: PreviewJobOutput::PdfOpened { doc_id, pages },
                            pdf_frame: None,
                        }
                    }
                    Err(detail) => PreviewExecution {
                        output: PreviewJobOutput::Error { detail },
                        pdf_frame: None,
                    },
                }
            }
            PreviewJobKind::PdfRender {
                doc_id,
                page,
                width,
            } => {
                let Some(doc) = self.pdfs.get(&(surface_id, doc_id)) else {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "PDF document handle not found for this surface".into(),
                        },
                        pdf_frame: None,
                    };
                };
                let target_w = width.clamp(1, MAX_PDF_SIDE);
                match doc.render(page as usize, target_w) {
                    Ok(rendered) => PreviewExecution {
                        output: PreviewJobOutput::PdfRendered {
                            doc_id,
                            page,
                            width: rendered.width,
                            height: rendered.height,
                        },
                        pdf_frame: Some(RenderedPdfFrame {
                            doc_id,
                            page,
                            width: rendered.width,
                            height: rendered.height,
                            pixels: rendered.pixels,
                        }),
                    },
                    Err(detail) => PreviewExecution {
                        output: PreviewJobOutput::Error { detail },
                        pdf_frame: None,
                    },
                }
            }
            PreviewJobKind::PdfClose { doc_id } => {
                self.pdfs.remove(&(surface_id, doc_id));
                PreviewExecution {
                    output: PreviewJobOutput::PdfClosed {},
                    pdf_frame: None,
                }
            }
            PreviewJobKind::ListArchive {} => {
                let Some(bytes) = pinned_bytes else {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "missing pinned archive descriptor".into(),
                        },
                        pdf_frame: None,
                    };
                };
                if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
                    return PreviewExecution {
                        output: PreviewJobOutput::Error {
                            detail: "archive exceeds maximum preview size".into(),
                        },
                        pdf_frame: None,
                    };
                }
                match os_preview::archive::list(&bytes) {
                    Ok((members, more)) => PreviewExecution {
                        output: PreviewJobOutput::ArchiveListed {
                            entries: members
                                .into_iter()
                                .map(|m| ArchiveMember {
                                    path: m.path,
                                    size: m.size,
                                    directory: m.directory,
                                })
                                .collect(),
                            more,
                        },
                        pdf_frame: None,
                    },
                    Err(detail) => PreviewExecution {
                        output: PreviewJobOutput::Error { detail },
                        pdf_frame: None,
                    },
                }
            }
            PreviewJobKind::Diagram { source } => match os_preview::diagram::svg(&source) {
                Ok(svg) => PreviewExecution {
                    output: PreviewJobOutput::Text { text: svg },
                    pdf_frame: None,
                },
                Err(detail) => PreviewExecution {
                    output: PreviewJobOutput::Error { detail },
                    pdf_frame: None,
                },
            },
            PreviewJobKind::Highlight {
                language,
                group,
                text,
            } => match self.highlight(&language, &group, &text) {
                Ok(html) => PreviewExecution {
                    output: PreviewJobOutput::Text { text: html },
                    pdf_frame: None,
                },
                Err(detail) => PreviewExecution {
                    output: PreviewJobOutput::Error { detail },
                    pdf_frame: None,
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pdf_bytes() -> Vec<u8> {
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

    fn minimal_tar_bytes() -> Vec<u8> {
        // Build a valid POSIX ustar 512-byte header + content block + 1024 zero trailer.
        let content = b"hello from tar";
        let mut header = [0u8; 512];
        header[..9].copy_from_slice(b"notes.txt");
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", content.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(cksum.as_bytes());

        let mut out = Vec::with_capacity(2048);
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        out.resize(1024, 0);
        out.resize(2048, 0);
        out
    }

    #[test]
    fn preview_engine_pdf_surface_isolation_and_render() {
        let mut engine = NativePreviewEngine::new();
        let opened = engine.execute(10, PreviewJobKind::PdfOpen {}, Some(minimal_pdf_bytes()));
        let doc_id = match opened.output {
            PreviewJobOutput::PdfOpened { doc_id, pages } => {
                assert_eq!(pages.len(), 1);
                assert_eq!(pages[0].width_milli, 200_000);
                assert_eq!(pages[0].height_milli, 100_000);
                doc_id
            }
            other => panic!("expected PdfOpened, got {other:?}"),
        };

        // Another surface must NOT be able to render surface 10's PDF handle!
        let cross = engine.execute(
            20,
            PreviewJobKind::PdfRender {
                doc_id,
                page: 0,
                width: 200,
            },
            None,
        );
        assert!(matches!(cross.output, PreviewJobOutput::Error { .. }));

        // Owning surface renders valid RGBA pixels.
        let rendered = engine.execute(
            10,
            PreviewJobKind::PdfRender {
                doc_id,
                page: 0,
                width: 200,
            },
            None,
        );
        assert_eq!(
            rendered.output,
            PreviewJobOutput::PdfRendered {
                doc_id,
                page: 0,
                width: 200,
                height: 100,
            }
        );
        let frame = rendered.pdf_frame.expect("rendered RGBA frame");
        assert_eq!(frame.pixels.len(), 200 * 100 * 4);

        // Unmapping surface releases PDF handle.
        engine.close_surface(10);
        assert_eq!(engine.open_pdf_count(), 0);
    }

    #[test]
    fn preview_engine_lists_archives_renders_diagrams_and_highlights_code() {
        let mut engine = NativePreviewEngine::new();

        let archive = engine.execute(1, PreviewJobKind::ListArchive {}, Some(minimal_tar_bytes()));
        match archive.output {
            PreviewJobOutput::ArchiveListed { entries, more } => {
                assert!(!more);
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].path, "notes.txt");
                assert_eq!(entries[0].size, 14);
                assert!(!entries[0].directory);
            }
            other => panic!("expected ArchiveListed, got {other:?}"),
        }

        let diagram = engine.execute(
            1,
            PreviewJobKind::Diagram {
                source: "flowchart LR\n  A[Start] --> B[Done]".into(),
            },
            None,
        );
        match diagram.output {
            PreviewJobOutput::Text { text } => {
                assert!(text.contains("<svg") && text.contains("Start") && text.contains("Done"));
                assert!(!text.contains("<script"));
            }
            other => panic!("expected diagram SVG Text, got {other:?}"),
        }

        let code = engine.execute(
            1,
            PreviewJobKind::Highlight {
                language: "rust".into(),
                group: "systems".into(),
                text: "fn main() { println!(\"hi\"); }".into(),
            },
            None,
        );
        match code.output {
            PreviewJobOutput::Text { text } => {
                assert!(text.contains("hl-") && text.contains("main"));
            }
            other => panic!("expected highlighted HTML Text, got {other:?}"),
        }
    }
}
