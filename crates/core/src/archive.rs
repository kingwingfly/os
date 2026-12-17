//! zip, unzip and tar: what each is asked to do, and where an archive's members may go. The
//! archives themselves are read and written in a container (crates/jobs).
use serde::{Deserialize, Serialize};

use crate::resolve;

/// The most members an archive may have, ...
pub const ENTRIES_MAX: usize = 10_000;
/// ... and the most bytes they may expand to, together.
pub const EXPANDED_MAX: u64 = 1_000_000_000;

pub use abi::accelerator::{Existing, Format};

/// One zip, unzip, tar or faststart command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "job", rename_all = "lowercase")]
pub enum Job {
    /// Write `paths` into the new archive `archive`; relative ones are found in `directory`, if
    /// given (tar -C), and stored relative to it.
    Create {
        format: Format,
        archive: String,
        paths: Vec<String>,
        recursive: bool,
        verbose: bool,
        #[serde(default)]
        directory: Option<String>,
        /// Store symbolic and hard links as links, as tar does unless -h, and zip with -y;
        /// otherwise what they lead to.
        #[serde(default)]
        links: bool,
    },
    /// Write the members of `archive`, or those named in `members`, into `directory`.
    Extract {
        /// Zip for unzip; for tar, whatever the archive is, tar or gzipped tar.
        zip: bool,
        archive: String,
        directory: Option<String>,
        existing: Existing,
        members: Vec<String>,
        verbose: bool,
    },
    /// List the members of `archive`.
    List {
        zip: bool,
        archive: String,
        verbose: bool,
    },
    /// Replace the MP4 or QuickTime file `file` with itself made faststart: its index before
    /// its media.
    Faststart { file: String },
}

/// Where the member `name` of an archive goes in `directory`, or why it is skipped. A leading
/// `/` is removed, as Info-ZIP and GNU tar remove it; the second value says whether one was.
pub fn member_path(directory: &str, name: &str) -> Result<(String, bool), String> {
    if name.chars().any(char::is_control) {
        return Err("its name contains a control character".into());
    }
    if name.contains('\\') {
        return Err("its name contains a backslash".into());
    }
    let relative = name.trim_start_matches('/');
    let stripped = relative.len() != name.len();
    let mut parts = Vec::new();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err("its name contains '..'".into()),
            part => parts.push(part),
        }
    }
    if parts.is_empty() {
        return Err("its name is empty".into());
    }
    let path = resolve(directory, &parts.join("/"))?;
    // Without '..', the path stays inside; check anyway.
    if !path.starts_with(&format!("{}/", directory.trim_end_matches('/'))) && directory != "/" {
        return Err("it would be written outside the directory".into());
    }
    Ok((path, stripped))
}

/// The name an archive stores for the input typed as `typed`: without a leading `/` or `./`,
/// and without anything up to its last `..`, as GNU tar removes it, so that no name the archive
/// stores climbs out of where it is extracted.
pub fn stored_name(typed: &str) -> String {
    let parts: Vec<&str> = typed
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let after = parts.iter().rposition(|p| *p == "..").map_or(0, |i| i + 1);
    parts[after..].join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_stay_inside_their_directory() {
        assert_eq!(
            member_path("/home/a/out", "docs/spéctrum.md"),
            Ok(("/home/a/out/docs/spéctrum.md".into(), false))
        );
        assert_eq!(
            member_path("/x", "/etc/passwd"),
            Ok(("/x/etc/passwd".into(), true))
        );
        assert_eq!(member_path("/x", "./a//b/"), Ok(("/x/a/b".into(), false)));
        assert_eq!(member_path("/", "a"), Ok(("/a".into(), false)));
        for bad in [
            "../evil",
            "a/../../b",
            "",
            "/",
            "a\\b",
            "a\nb",
            "a/.directory/b",
        ] {
            assert!(member_path("/x", bad).is_err(), "{bad:?}");
        }
        assert!(member_path("/x", &"d/".repeat(20)).is_err());
        assert_eq!(stored_name("/home/a/docs/"), "home/a/docs");
        assert_eq!(stored_name("../../x/./y"), "x/y");
        assert_eq!(stored_name("./notes.md"), "notes.md");
        assert_eq!(stored_name("docs/../notes.md"), "notes.md");
        assert_eq!(stored_name("a/../../b/c"), "b/c");
    }
}
