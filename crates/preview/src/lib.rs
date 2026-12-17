//! The terminal's file previews that are too large to load with the page: PDF pages, Mermaid
//! diagrams and highlighted code. Each runs in a web worker of its own, which the page starts when
//! a preview first needs it, and which keeps the work off the page's thread.
//!
//! The terminal UI takes only [`language`], to know which worker highlights what, and [`Worker`],
//! to start them. The engines are features, each a worker's:
//!
//! - `pdf`: [`pdf`], PDF pages as pixels, drawn by hayro.
//! - `archive`: [`archive`], the members of ZIP and tar archives.
//! - `diagram`: [`diagram`], Mermaid diagrams as SVG, laid out and drawn by merman.
//! - `code`: [`code`], code highlighted by tree-sitter, with arborium's grammars.
//! - `worker`: [`worker`], serving a page's requests in a web worker.
//!
//! A page asks a worker `[id, method, ...arguments]`, and it answers `[id, true, value]`, or
//! `[id, false, error]`; it says [`READY`] once it listens, as what comes before goes unheard,
//! and one that cannot start, as when its code fails to load, answers `[0, false, error]`.

#[cfg(feature = "archive")]
pub mod archive;
#[cfg(feature = "code")]
pub mod code;
#[cfg(feature = "code")]
mod php_scanner;
#[cfg(feature = "diagram")]
pub mod diagram;
pub use os_preview_language as language;
#[cfg(feature = "pdf")]
pub mod pdf;
#[cfg(feature = "worker")]
pub mod worker;

use language::Group;

/// What a worker says once it listens.
pub const READY: &str = "ready";

/// The workers, by what they do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Worker {
    /// `open(bytes)`: a document's ID and its pages' sizes, in points, `[width, height, ...]`;
    /// `render(document, page, width)`: the page drawn `width` pixels wide, `[width, height,
    /// RGBA pixels]`; `close(document)`.
    Pdf,
    /// `list(bytes)`: the archive's first members, `[[path, size, directory], ...]`, and whether
    /// it has more.
    Archive,
    /// `svg(source)`: the Mermaid diagram `source`, as SVG.
    Diagram,
    /// `highlight(language, text)`: `text`, highlighted as `language`, by its name in
    /// [`language::LANGUAGES`], as HTML.
    Code(Group),
}

impl Worker {
    /// The script that starts the worker, which `scripts/build.mjs` writes.
    pub fn script(self) -> &'static str {
        match self {
            Self::Pdf => "/preview_pdf_loader.js",
            Self::Archive => "/preview_archive_loader.js",
            Self::Diagram => "/preview_diagram_loader.js",
            Self::Code(Group::Web) => "/preview_code_web_loader.js",
            Self::Code(Group::Systems) => "/preview_code_systems_loader.js",
            Self::Code(Group::Apps) => "/preview_code_apps_loader.js",
            Self::Code(Group::Scripts) => "/preview_code_scripts_loader.js",
        }
    }
}
