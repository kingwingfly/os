//! Archives and video: zip, unzip, tar, faststart and jobs.

use clap::{ArgGroup, Parser, ValueHint};

use super::{Manual, Section};

/// make a zip archive
///
/// Writes PATHs into the new archive ARCHIVE (.zip is added to a name without an extension), as
/// a process of its own, from the files as they were when it started. It appears at once and can be read
/// while it is written.
///
/// Names are stored as typed, without a leading / or ../. Links are followed, their files
/// stored, unless -y stores them as links. Files already compressed are stored as they are, the
/// rest deflated. What you cannot read is reported and left out. An archive that exists is not
/// updated: remove it first.
///
/// Ctrl+C cancels and removes the unfinished archive. Closing its terminal also cancels it.
#[derive(Parser, Debug)]
#[command(name = "zip")]
pub struct Zip {
    /// what directories hold too
    #[arg(short = 'r', visible_short_alias = 'R', long = "recurse-paths")]
    pub recursive: bool,
    /// store symbolic links as links
    #[arg(short = 'y', long = "symlinks")]
    pub links: bool,
    /// quietly
    #[arg(short = 'q', long = "quiet", overrides_with = "verbose")]
    pub quiet: bool,
    /// name each member (the default)
    #[arg(short = 'v', long = "verbose", overrides_with = "quiet")]
    pub verbose: bool,
    #[arg(value_hint = ValueHint::AnyPath, value_name = "ARCHIVE")]
    pub archive: String,
    #[arg(value_hint = ValueHint::AnyPath, required = true, value_name = "PATH")]
    pub paths: Vec<String>,
}
impl Manual for Zip {
    const SECTION: Section = Section::Archives;
    const NEEDS: &'static str = "r on what is archived, w and x where the archive goes.";
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("zip -r notes.zip notes", "a tree"),
        ("zip -ry site.zip site", "links kept"),
        ("fd -e md -X zip docs.zip", "what fd found"),
    ];
    const SEE: &'static [&'static str] = &["unzip", "tar", "jobs"];
}

/// extract or list a zip archive
///
/// Extracts the members of ARCHIVE, or the MEMBERs named, into the working directory or DIR,
/// which is made if missing. Files appear one by one; Ctrl+C leaves those already extracted, and
/// -n continues later.
///
/// A file that exists is replaced only if you say so: unzip asks replace? [y]es, [n]o, [A]ll,
/// [N]one. A replaced file is removed and made anew, as Info-ZIP does: yours, with the archived
/// mode; its other names keep the old file.
///
/// New files and directories get the archived permission bits (000 too), or 644 and 755 when the
/// archive keeps none, as zips made elsewhere may. Symbolic links are made last, so nothing is
/// written through one from the same archive. Members with .. in their names, devices and
/// duplicates are skipped with a warning; a leading / is removed. Members named that are not
/// there, and an empty archive, are failures.
#[derive(Parser, Debug)]
#[command(name = "unzip")]
pub struct Unzip {
    /// list the members instead
    #[arg(short = 'l')]
    pub list: bool,
    /// replace without asking
    #[arg(short = 'o', overrides_with = "never")]
    pub overwrite: bool,
    /// never replace
    #[arg(short = 'n', overrides_with = "overwrite")]
    pub never: bool,
    /// quietly
    #[arg(short = 'q')]
    pub quiet: bool,
    /// extract into DIR
    #[arg(value_hint = ValueHint::DirPath, short = 'd', value_name = "DIR")]
    pub directory: Option<String>,
    #[arg(value_hint = ValueHint::AnyPath, value_name = "ARCHIVE")]
    pub archive: String,
    #[arg(value_name = "MEMBER")]
    pub members: Vec<String>,
}
impl Manual for Unzip {
    const SECTION: Section = Section::Archives;
    const NEEDS: &'static str = "r on the archive; w and x where members go.";
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("unzip photos.zip", "here"),
        ("unzip -d restored -o backup.zip", "elsewhere, replacing"),
        ("unzip -l backup.zip | grep report", "search the list"),
    ];
    const SEE: &'static [&'static str] = &["zip", "tar", "jobs"];
}

/// make, extract or list a tar archive
///
/// Creates (-c), extracts (-x) or lists (-t) a tar archive, gzipped with -z or a .tgz or
/// .tar.gz name (gzip is recognized on reading, whatever the name). Options may be bundled (-czf)
/// or written without a dash (czf), as in GNU tar; -f names the archive, -C the directory to work
/// in.
///
/// Creating stores symbolic links as links and a file's second name as a hard link, unless -h
/// stores what links lead to; it replaces an archive that exists. Extracting replaces files that
/// exist, removing them first, as GNU tar does; links are made, symbolic ones last.
///
/// Extracted files and directories get the archived permission bits less the umask (022), or,
/// for root, exactly, setuid, setgid and sticky too. Members with .. and devices are skipped with
/// a warning; a leading / is removed. PATHs not in the archive are failures.
#[derive(Parser, Debug)]
#[command(
    name = "tar",
    override_usage = "tar -c [-z] [-v] [-h] -f ARCHIVE [-C DIR] PATH...\n       tar -x [-z] [-v] [-k|--skip-old-files] -f ARCHIVE [-C DIR] [MEMBER...]\n       tar -t [-z] [-v] -f ARCHIVE",
    group(ArgGroup::new("mode").required(true).args(["create", "extract", "list"]))
)]
pub struct Tar {
    /// create
    #[arg(short = 'c', long = "create")]
    pub create: bool,
    /// extract
    #[arg(short = 'x', long = "extract", visible_alias = "get")]
    pub extract: bool,
    /// list
    #[arg(short = 't', long = "list")]
    pub list: bool,
    /// gzip
    #[arg(short = 'z', long = "gzip", visible_aliases = ["gunzip", "ungzip"])]
    pub gzip: bool,
    /// name each member
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
    /// store what links lead to
    #[arg(short = 'h', long = "dereference")]
    pub dereference: bool,
    /// the archive
    #[arg(value_hint = ValueHint::AnyPath, short = 'f', long = "file", value_name = "ARCHIVE")]
    pub file: Option<String>,
    /// work in DIR
    #[arg(value_hint = ValueHint::DirPath, short = 'C', long = "directory", value_name = "DIR")]
    pub directory: Option<String>,
    /// keep files that exist, reporting each
    #[arg(short = 'k', long = "keep-old-files", overrides_with_all = ["skip_old_files", "overwrite"])]
    pub keep_old_files: bool,
    /// keep them silently
    #[arg(long = "skip-old-files", overrides_with_all = ["keep_old_files", "overwrite"])]
    pub skip_old_files: bool,
    /// replace them (the default)
    #[arg(long = "overwrite", overrides_with_all = ["keep_old_files", "skip_old_files"])]
    pub overwrite: bool,
    #[arg(value_hint = ValueHint::AnyPath, value_name = "PATH")]
    pub paths: Vec<String>,
}
impl Manual for Tar {
    fn check(args: &[String]) -> Result<(), String> {
        tar_args(args).map(drop)
    }
    const SECTION: Section = Section::Archives;
    const NEEDS: &'static str = "r on what is archived and on the archive; w and x where files go.";
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("tar -czf notes.tgz notes", "create, gzipped"),
        ("tar -xvf notes.tgz -C restored", "extract elsewhere"),
        ("tar -tvf notes.tgz", "list with modes and links"),
    ];
    const SEE: &'static [&'static str] = &["zip", "unzip", "jobs"];
}

/// make an MP4 video or audio file play while it downloads
///
/// Moves the index of FILE, an MP4, M4V, MOV or M4A file, before its media, as ffmpeg -c copy
/// -movflags +faststart and qt-faststart do, and replaces FILE with the result. Nothing is
/// re-encoded: the boxes are reordered, and the offsets in the index follow.
///
/// Without that, a player must fetch the end of the file before it starts, and cannot play it at
/// all while it is still uploading. upload warns of such a file; this fixes it where it is.
///
/// It runs apart, in a container, as zip and tar do (see ps). FILE is written in
/// place, as it would be by an editor: it keeps its owner, mode, ACLs and other names, and shows
/// its old content until the new one is whole. A file already faststart is left as it is; one
/// that is not an MP4 or QuickTime file, or a fragmented one, is refused.
#[derive(Parser, Debug)]
#[command(name = "faststart")]
pub struct Faststart {
    #[arg(value_hint = ValueHint::AnyPath, value_name = "FILE")]
    pub file: String,
}
impl Manual for Faststart {
    const SECTION: Section = Section::Archives;
    const NEEDS: &'static str = "r and w on FILE.";
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("faststart holiday.mp4", "make it stream"),
        ("fd -e mp4 -x faststart", "every MP4 below"),
    ];
    const SEE: &'static [&'static str] = &["upload", "jobs"];
}

/// list processes and this browser's unfinished uploads
///
/// Lists the terminal's own jobs (pipelines of /usr/bin run with &, or stopped with Ctrl+Z: %N,
/// which fg, bg and kill take), your processes (zip, unzip, tar and faststart, as ps does) and
/// the files this browser is writing (uploads and recordings, by their descriptors, fdN), with
/// their state and progress. Attached work ends when its terminal closes. jobs cancel ID
/// stops one: a process by the first characters of its PID, a descriptor as fdN, which closes
/// it.
#[derive(Parser, Debug)]
#[command(name = "jobs", override_usage = "jobs\n       jobs cancel ID")]
pub struct Jobs {
    #[arg(value_name = "cancel", value_parser = ["cancel"], requires = "id")]
    pub cancel: Option<String>,
    #[arg(value_name = "ID")]
    pub id: Option<String>,
}
impl Manual for Jobs {
    const SECTION: Section = Section::Archives;
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("jobs", "what is running"),
        ("jobs cancel 3fa9", "stop a process"),
        ("jobs cancel fd3", "stop an upload, or a recording"),
    ];
    const SEE: &'static [&'static str] = &["zip", "unzip", "tar", "upload"];
}

/// bring a job to the foreground
///
/// Continues the terminal's job JOB (%N, as jobs lists it; the latest if none) in the
/// foreground: its output shows, the terminal's input is its, Ctrl+C ends it, and Ctrl+Z stops
/// it again.
#[derive(Parser, Debug)]
#[command(name = "fg")]
pub struct Fg {
    #[arg(value_name = "JOB")]
    pub job: Option<String>,
}
impl Manual for Fg {
    const SECTION: Section = Section::Archives;
    const EXAMPLES: &'static [(&'static str, &'static str)] =
        &[("fg", "the latest job"), ("fg %2", "job 2")];
    const SEE: &'static [&'static str] = &["bg", "jobs", "kill"];
}

/// continue a job in the background
///
/// Continues the terminal's stopped job JOB (%N, as jobs lists it; the latest if none) in the
/// background, as if it had been started with &: its output still shows, and the terminal's
/// input is the shell's.
#[derive(Parser, Debug)]
#[command(name = "bg")]
pub struct Bg {
    #[arg(value_name = "JOB")]
    pub job: Option<String>,
}
impl Manual for Bg {
    const SECTION: Section = Section::Archives;
    const EXAMPLES: &'static [(&'static str, &'static str)] =
        &[("bg", "the latest job"), ("bg %1", "job 1")];
    const SEE: &'static [&'static str] = &["fg", "jobs", "kill"];
}

/// list the account's processes
///
/// Lists your processes, the zip, unzip, tar and faststart you started, from any tab or device,
/// the latest first: its PID, state and command. Detached remote work can outlive its terminal.
#[derive(Parser, Debug)]
#[command(name = "ps")]
pub struct Ps {}
impl Manual for Ps {
    const SECTION: Section = Section::Archives;
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("ps", "what runs, and what ran"),
        ("ps | grep unzip", "the unzips"),
    ];
    const SEE: &'static [&'static str] = &["kill", "jobs"];
}

/// signal a process
///
/// Sends each process named by its PID (or the start of it, as ps shows it), or each job the
/// terminal runs (%N, as jobs lists it), a signal: TERM, unless another is named. TERM, INT,
/// HUP, QUIT, PIPE and KILL end a process; STOP and TSTP stop it at its next system call, and
/// CONT continues it. An archive process stops between steps, keeping what it wrote. Yours, or
/// anyone's as root.
#[derive(Parser, Debug)]
#[command(
    name = "kill",
    override_usage = "kill [-s SIGNAL | -SIGNAL] PID|%JOB...\n       kill -l"
)]
pub struct Kill {
    /// the signal to send, by name (TERM, SIGTERM) or number (15); -SIGNAL says it too
    #[arg(short = 's', long = "signal", value_name = "SIGNAL")]
    pub signal: Option<String>,
    /// list the signals' names
    #[arg(short = 'l', long = "list")]
    pub list: bool,
    #[arg(value_name = "PID", required_unless_present = "list")]
    pub pids: Vec<String>,
}
impl Manual for Kill {
    const SECTION: Section = Section::Archives;
    const EXAMPLES: &'static [(&'static str, &'static str)] = &[
        ("kill 3fa9", "end it"),
        ("kill %1", "end the terminal's job 1"),
        ("kill -STOP 7", "stop process 7; kill -CONT 7 continues it"),
        ("kill -l", "the signals"),
    ];
    const SEE: &'static [&'static str] = &["ps", "jobs", "fg", "bg"];
}

/// `faststart [--] FILE`
pub fn faststart_args(args: &[String]) -> Result<os_core::archive::Job, String> {
    let faststart = super::parse::<Faststart>(args)?;
    Ok(os_core::archive::Job::Faststart {
        file: faststart.file,
    })
}

/// zip's arguments: `zip [-r] [-y] [-q] [--] ARCHIVE PATH...`. As Info-ZIP does, a name without
/// an extension gets .zip.
pub fn zip_args(args: &[String]) -> Result<os_core::archive::Job, String> {
    let zip = super::parse::<Zip>(args)?;
    let mut archive = zip.archive;
    if !archive.rsplit('/').next().unwrap_or_default().contains('.') {
        archive.push_str(".zip");
    }
    Ok(os_core::archive::Job::Create {
        format: os_core::archive::Format::Zip,
        archive,
        paths: zip.paths,
        recursive: zip.recursive,
        verbose: !zip.quiet,
        directory: None,
        links: zip.links,
    })
}

/// unzip's arguments: `unzip [-l] [-o|-n] [-q] [-d DIR] [--] ARCHIVE [MEMBER...]`.
pub fn unzip_args(args: &[String]) -> Result<os_core::archive::Job, String> {
    let unzip = super::parse::<Unzip>(args)?;
    Ok(if unzip.list {
        os_core::archive::Job::List {
            zip: true,
            archive: unzip.archive,
            verbose: true,
        }
    } else {
        os_core::archive::Job::Extract {
            zip: true,
            archive: unzip.archive,
            directory: unzip.directory,
            existing: if unzip.overwrite {
                os_core::archive::Existing::Replace
            } else if unzip.never {
                os_core::archive::Existing::Skip
            } else {
                os_core::archive::Existing::Ask
            },
            members: unzip.members,
            verbose: !unzip.quiet,
        }
    })
}

/// tar's arguments, as GNU tar takes them: bundled (`-czf a.tgz`), long (`--file=a.tgz`), or old
/// style (`czf a.tgz`), whose options' values follow it in order (`cfC a.tar dir`).
pub fn tar_args(args: &[String]) -> Result<os_core::archive::Job, String> {
    let mut spelled = Vec::new();
    let mut rest = args.iter();
    if let Some(first) = args
        .first()
        .filter(|a| !a.starts_with('-') && !a.is_empty())
    {
        rest.next();
        for letter in first.chars() {
            spelled.push(format!("-{letter}"));
            if matches!(letter, 'f' | 'C') {
                spelled.push(
                    rest.next()
                        .cloned()
                        .ok_or(format!("tar: -{letter} needs a value"))?,
                );
            }
        }
    }
    spelled.extend(rest.cloned());
    let tar = super::parse::<Tar>(&spelled)?;
    let archive = tar.file.ok_or_else(|| {
        "tar: name the archive with -f; this terminal has no tape drive".to_string()
    })?;
    if tar.create {
        if tar.paths.is_empty() {
            return Err("tar: refusing to create an empty archive; name what to put in it".into());
        }
        // -C is where the paths are found, and what their names are relative to, as GNU tar
        // works in it.
        return Ok(os_core::archive::Job::Create {
            format: tar_format(&archive, tar.gzip),
            archive,
            paths: tar.paths,
            recursive: true,
            verbose: tar.verbose,
            directory: tar.directory,
            links: !tar.dereference,
        });
    }
    if tar.extract {
        return Ok(os_core::archive::Job::Extract {
            zip: false,
            archive,
            directory: tar.directory,
            existing: if tar.keep_old_files {
                os_core::archive::Existing::Keep
            } else if tar.skip_old_files {
                os_core::archive::Existing::Skip
            } else {
                os_core::archive::Existing::Replace
            },
            members: tar.paths,
            verbose: tar.verbose,
        });
    }
    Ok(os_core::archive::Job::List {
        zip: false,
        archive,
        verbose: tar.verbose,
    })
}

/// The format a new archive named `name` gets: gzipped tar for .tgz and .tar.gz names.
fn tar_format(name: &str, gzip: bool) -> os_core::archive::Format {
    let lower = name.to_lowercase();
    if gzip || lower.ends_with(".tgz") || lower.ends_with(".tar.gz") {
        os_core::archive::Format::Tgz
    } else {
        os_core::archive::Format::Tar
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_core::archive::{Existing, Format, Job};

    fn args(line: &str) -> Vec<String> {
        os_core::split_command(line).unwrap()
    }

    #[test]
    fn faststart_takes_one_file() {
        assert_eq!(
            faststart_args(&args("clip.mp4")).unwrap(),
            Job::Faststart {
                file: "clip.mp4".into()
            }
        );
        assert_eq!(
            faststart_args(&args("-- -odd.mp4")).unwrap(),
            Job::Faststart {
                file: "-odd.mp4".into()
            }
        );
        for bad in ["", "a.mp4 b.mp4", "-v a.mp4"] {
            assert!(faststart_args(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn zip_and_unzip_arguments() {
        assert_eq!(
            zip_args(&args("-rq notes docs 'a b.md'")).unwrap(),
            Job::Create {
                format: Format::Zip,
                archive: "notes.zip".into(),
                paths: vec!["docs".into(), "a b.md".into()],
                recursive: true,
                verbose: false,
                directory: None,
                links: false,
            }
        );
        assert!(matches!(
            zip_args(&args("-ry site site")).unwrap(),
            Job::Create { links: true, .. }
        ));
        assert!(matches!(
            tar_args(&args("-chf a.tar docs")).unwrap(),
            Job::Create { links: false, .. }
        ));
        assert!(zip_args(&args("only.zip")).is_err());
        assert!(zip_args(&args("-x a.zip b")).is_err());
        assert_eq!(
            unzip_args(&args("-o -d out a.zip one.txt")).unwrap(),
            Job::Extract {
                zip: true,
                archive: "a.zip".into(),
                directory: Some("out".into()),
                existing: Existing::Replace,
                members: vec!["one.txt".into()],
                verbose: true,
            }
        );
        assert!(matches!(
            unzip_args(&args("-l a.zip")).unwrap(),
            Job::List { zip: true, .. }
        ));
        assert!(matches!(
            unzip_args(&args("-nq a.zip")).unwrap(),
            Job::Extract {
                existing: Existing::Skip,
                verbose: false,
                ..
            }
        ));
        assert!(unzip_args(&args("-d")).is_err());
    }

    #[test]
    fn tar_takes_bundled_old_style_and_long_options() {
        for line in [
            "-czf a.tgz docs",
            "czf a.tgz docs",
            "-c -z -f a.tgz docs",
            "--create --gzip --file=a.tgz docs",
            "-cf a.tar.gz docs",
        ] {
            assert_eq!(
                tar_args(&args(line)).unwrap(),
                Job::Create {
                    format: Format::Tgz,
                    archive: if line.contains("tar.gz") {
                        "a.tar.gz"
                    } else {
                        "a.tgz"
                    }
                    .into(),
                    paths: vec!["docs".into()],
                    recursive: true,
                    verbose: false,
                    directory: None,
                    links: true,
                },
                "{line}"
            );
        }
        assert_eq!(
            tar_args(&args("-xvkf a.tar -C 'out dir' one")).unwrap(),
            Job::Extract {
                zip: false,
                archive: "a.tar".into(),
                directory: Some("out dir".into()),
                existing: Existing::Keep,
                members: vec!["one".into()],
                verbose: true,
            }
        );
        assert!(matches!(
            tar_args(&args("-xf a.tar --skip-old-files")).unwrap(),
            Job::Extract {
                existing: Existing::Skip,
                ..
            }
        ));
        assert!(matches!(
            tar_args(&args("tf a.tar")).unwrap(),
            Job::List { verbose: false, .. }
        ));
        assert_eq!(
            tar_args(&args("-cf a.tar -C src x /abs")).unwrap(),
            Job::Create {
                format: Format::Tar,
                archive: "a.tar".into(),
                paths: vec!["x".into(), "/abs".into()],
                recursive: true,
                verbose: false,
                directory: Some("src".into()),
                links: true,
            }
        );
        for bad in [
            "-cx -f a",
            "-c docs",
            "-cf",
            "-cf a.tar",
            "-q -f a",
            "--nope -f a",
            "docs",
        ] {
            assert!(tar_args(&args(bad)).is_err(), "{bad}");
        }
    }
}
