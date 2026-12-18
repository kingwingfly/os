mod amutable;
mod amutable_p5;
mod amutable_p6;
mod audio_e2ee;
mod boot_storage;
mod cloud_iam;
pub mod common;
mod gui_apps;
mod hostfs_mounts;
mod services_net;
mod suites;
mod sysmon;

use crate::cdp::{self, Browser, BrowserConfig, CdpError, server::StaticServer};
pub use common::SuiteContext;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

const DEFAULT_URL: &str = "http://127.0.0.1:8787";
const USAGE: &str = "cargo xtask e2e [--url URL | --dist DIR] [--filter PAT] [--jobs N] [--headless-shell] [--screenshot-dir DIR]
Runs all Chromium CDP browser E2E suites (core, boot/storage, cloud/IAM, GUI apps, HostFS/mounts, services/net).
PAT matches a substring of the suite name. The URL defaults to OS_TEST_URL or http://127.0.0.1:8787.
Use --dist DIR to serve a built dist/ directory with the built-in COOP/COEP HTTP server. The default job count is 1.";

fn all_suites() -> Vec<suites::Suite> {
    let mut all = suites::ALL.to_vec();
    all.extend(amutable::suites());
    all.extend(amutable_p5::suites());
    all.extend(amutable_p6::suites());
    all.extend(audio_e2ee::suites());
    all.extend(boot_storage::suites());
    all.extend(cloud_iam::suites());
    all.extend(gui_apps::suites());
    all.extend(hostfs_mounts::suites());
    all.extend(services_net::suites());
    all.extend(sysmon::suites());
    all
}

#[derive(Debug, PartialEq)]
struct Options {
    url: String,
    dist: Option<PathBuf>,
    filter: String,
    jobs: usize,
    headless_shell: bool,
    screenshot_dir: Option<PathBuf>,
}

impl Options {
    fn parse(args: Vec<String>, env_url: Option<String>) -> crate::Result<Self> {
        let mut options = Self {
            url: env_url
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| DEFAULT_URL.into()),
            dist: None,
            filter: String::new(),
            jobs: 1,
            headless_shell: false,
            screenshot_dir: None,
        };
        let mut args = args.into_iter();
        let mut seen = HashSet::new();
        while let Some(key) = args.next() {
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate e2e option {key}").into());
            }
            let mut value = || {
                args.next()
                    .filter(|s| !s.starts_with("--") && !s.is_empty())
                    .ok_or_else(|| format!("missing value for {key}"))
            };
            match key.as_str() {
                "--url" => options.url = value()?,
                "--dist" => options.dist = Some(value()?.into()),
                "--filter" => options.filter = value()?,
                "--jobs" => {
                    options.jobs = value()?
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("--jobs requires a positive integer")?
                }
                "--headless-shell" => options.headless_shell = true,
                "--screenshot-dir" => options.screenshot_dir = Some(value()?.into()),
                _ => return Err(format!("unknown e2e option {key}\n{USAGE}").into()),
            }
        }
        if seen.contains("--url") && options.dist.is_some() {
            return Err("choose either --url or --dist, not both".into());
        }
        if options.dist.is_none() {
            let host_path = options
                .url
                .strip_prefix("http://")
                .or_else(|| options.url.strip_prefix("https://"));
            if !host_path.is_some_and(|s| {
                !s.is_empty()
                    && !s.starts_with('/')
                    && !s.contains(['?', '#'])
                    && !s.contains(char::is_whitespace)
            }) {
                return Err(format!("expected an HTTP(S) base URL, got {}", options.url).into());
            }
            options
                .url
                .truncate(options.url.trim_end_matches('/').len());
        }
        Ok(options)
    }
}

fn run_suite(
    browser: &Browser,
    suite: &suites::Suite,
    options: &Options,
    dist_dir: &Path,
    repo_root: &Path,
) -> cdp::Result<()> {
    let context = browser.new_context()?;
    let page = context.new_page()?;
    let ip = format!("e2e-{}-{}", suite.name, common::unique_suffix());
    page.set_extra_http_headers(&[("CF-Connecting-IP", &ip)])?;
    let ctx = SuiteContext {
        browser,
        context: &context,
        page: &page,
        base_url: &options.url,
        dist_dir,
        repo_root,
        is_wrangler: options.dist.is_none(),
    };
    let outcome = (suite.run)(&ctx).and_then(|()| {
        let setup_errors = page.setup_errors();
        if !setup_errors.is_empty() {
            return Err(CdpError::Message(format!(
                "CDP target setup errors: {setup_errors:?}"
            )));
        }
        Ok(())
    });
    outcome.map_err(|err| {
        let mut report = err.to_string();
        let diagnostics = page.diagnostics();
        if !report.ends_with(&diagnostics) {
            report.push('\n');
            report.push_str(&diagnostics);
        }
        if let Some(dir) = &options.screenshot_dir {
            let path = dir.join(format!("{}.png", suite.name));
            let capture = || -> cdp::Result<()> {
                let png = page.capture_screenshot()?;
                fs::create_dir_all(dir)?;
                fs::write(&path, png)?;
                Ok(())
            };
            report.push_str(&match capture() {
                Ok(()) => format!("\nScreenshot: {}", path.display()),
                Err(e) => format!("\nScreenshot {} failed: {e}", path.display()),
            });
        }
        CdpError::Message(report)
    })
}

pub fn run(args: Vec<String>) -> crate::Result<()> {
    if matches!(args.as_slice(), [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut options = Options::parse(args, std::env::var("OS_TEST_URL").ok())?;
    let all = all_suites();
    let selected: Vec<_> = all
        .iter()
        .filter(|s| s.name.contains(&options.filter))
        .collect();
    if selected.is_empty() {
        return Err(format!("no e2e suite matches {:?}", options.filter).into());
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("cannot determine repository root")?
        .to_path_buf();
    let dist_dir = match options.dist.clone() {
        Some(dir) => dir,
        None => crate::paths::dist_dir()?,
    };
    let _server = match &options.dist {
        Some(dir) => {
            let server = StaticServer::start(dir, None)?;
            options.url = server.url();
            Some(server)
        }
        None => None,
    };
    let browser = Browser::launch(BrowserConfig {
        headless_shell: options.headless_shell,
        ..BrowserConfig::default()
    })?;
    let next = AtomicUsize::new(0);
    let failures = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..options.jobs.min(selected.len()) {
            scope.spawn(|| {
                while let Some(suite) = selected.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let start = Instant::now();
                    match run_suite(&browser, suite, &options, &dist_dir, &repo_root) {
                        Ok(()) => println!("PASS {} ({:.2?})", suite.name, start.elapsed()),
                        Err(e) => {
                            failures.fetch_add(1, Ordering::Relaxed);
                            eprintln!("FAIL {} ({:.2?})\n{e}", suite.name, start.elapsed());
                        }
                    }
                }
            });
        }
    });
    let failed = failures.into_inner();
    if failed > 0 {
        return Err(format!("{failed} of {} e2e suites failed", selected.len()).into());
    }
    println!("{} e2e suite(s) passed", selected.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str], env: Option<&str>) -> crate::Result<Options> {
        Options::parse(
            args.iter().map(|s| s.to_string()).collect(),
            env.map(str::to_owned),
        )
    }

    #[test]
    fn defaults_and_environment_url() {
        assert_eq!(
            parse(&[], None).unwrap(),
            Options {
                url: DEFAULT_URL.into(),
                dist: None,
                filter: "".into(),
                jobs: 1,
                headless_shell: false,
                screenshot_dir: None,
            }
        );
        assert_eq!(
            parse(&[], Some("https://example.test/os/")).unwrap().url,
            "https://example.test/os"
        );
        let dist_opts = parse(&["--dist", "dist"], Some("https://unused.test")).unwrap();
        assert_eq!(dist_opts.dist, Some(PathBuf::from("dist")));
    }

    #[test]
    fn parses_all_flags_and_url_overrides_environment() {
        let options = parse(
            &[
                "--jobs",
                "3",
                "--filter",
                "boot",
                "--headless-shell",
                "--screenshot-dir",
                "failure shots",
                "--url",
                "http://localhost:3000/",
            ],
            Some("https://unused.test"),
        )
        .unwrap();
        assert_eq!(
            options,
            Options {
                url: "http://localhost:3000".into(),
                dist: None,
                filter: "boot".into(),
                jobs: 3,
                headless_shell: true,
                screenshot_dir: Some("failure shots".into())
            }
        );
    }

    #[test]
    fn rejects_unknown_or_incomplete_flags_and_invalid_job_counts() {
        for args in [
            &["--wat"][..],
            &["--filter"],
            &["--dist"],
            &["--url", "http://127.0.0.1:8787", "--dist", "dist"],
            &["--jobs", "0"],
            &["--jobs", "-1"],
            &["--jobs", "1.5"],
            &["--url", "--headless-shell"],
            &["--url", "localhost"],
            &["--url", "http://"],
            &["--screenshot-dir"],
            &["--jobs", "1", "--jobs", "2"],
            &["--headless-shell", "yes"],
        ] {
            assert!(parse(args, None).is_err(), "{args:?}");
        }
    }

    #[test]
    fn unmatched_filter_fails_before_browser_launch() {
        let error = run(vec![
            "--url".into(),
            DEFAULT_URL.into(),
            "--filter".into(),
            "no-such-suite".into(),
        ])
        .unwrap_err();
        assert!(error.to_string().contains("no e2e suite matches"));
    }

    #[test]
    fn registered_suites_are_complete_and_uniquely_named() {
        let all = all_suites();
        assert_eq!(all.len(), 35);
        let names: HashSet<&str> = all.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), all.len(), "duplicate suite name registered");
        assert!(names.contains("phase4-amutable-immutable-and-homed"));
        assert!(names.contains("phase5-amutable-resilience-and-updates"));
        assert!(names.contains("phase6-varlink-and-tpm2-boundary"));
        assert!(names.contains("gui-sysmon"));
    }
}
