//! tty/stty are user-space programs over the client kernel's ioctl calls.
use serde_json::Value;
use std::ffi::OsString;

const STTY_HELP: &str = "\
stty — show or change terminal settings

Usage: stty [OPTIONS] [SETTING]...

Without settings, shows the terminal's modes and size. Supports sane, raw, cooked, echo, icanon, isig, tostop, opost and onlcr (prefix a mode with - to disable it), size, and min N, time N, rows N or cols N. Settings belong to this terminal tab.

Options:
  -a, --all  show all supported settings

Examples:
  stty -a     # show modes
  stty sane   # restore canonical input and echo

See also: tty. man stty opens the manual page.";

struct SttyArgs<'a> {
    all: bool,
    settings: Vec<&'a str>,
}

/// `stty`'s arguments, as `os_core::cli::terminal::Stty` defines them and clap parsed them:
/// `-a`/`--all` (repeatable, as `-aa`) and `--` count only before the first SETTING; from
/// there on everything is a SETTING (`allow_hyphen_values`), as are words starting with `-`
/// that are not `-a` (`-echo`) or that clap did not know (`--al`).
fn parse_stty_args(args: &[String]) -> Result<SttyArgs<'_>, String> {
    let mut all = false;
    let mut settings = Vec::new();
    let mut positional_only = false;
    for arg in args {
        if !positional_only && settings.is_empty() {
            if arg == "--" {
                positional_only = true;
                continue;
            }
            if arg == "--all"
                || (arg.len() >= 2 && arg.starts_with('-') && arg[1..].bytes().all(|b| b == b'a'))
            {
                all = true;
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--all=") {
                return Err(format!(
                    "unexpected value '{rest}' for '--all' found; no more were expected; stty -h shows how to use it"
                ));
            }
        }
        settings.push(arg.as_str());
    }
    Ok(SttyArgs { all, settings })
}

fn ioctl(request: u32, arg: Value) -> Result<Value, String> {
    #[cfg(target_os = "wasi")]
    {
        let calls =
            serde_json::json!([{"ioctl": {"fd": 0, "request": request, "arg": arg}}]).to_string();
        // SAFETY: the engine reads this string and writes the returned length to our buffer.
        let len = unsafe { super::sys(calls.as_ptr(), calls.len()) };
        if len > 65536 {
            return Err("invalid ioctl response".into());
        }
        let mut out = vec![0; len];
        unsafe { super::reply(out.as_mut_ptr()) };
        let value: Value = serde_json::from_slice(&out).map_err(|e| e.to_string())?;
        let result = &value["results"][0];
        if let Some(value) = result.get("ok") {
            return Ok(value.clone());
        }
        Err(match result["err"]["errno"].as_str().unwrap_or("EIO") {
            "ENOTTY" => "Inappropriate ioctl for device",
            "EBADF" => "Bad file descriptor",
            "EINVAL" => "Invalid argument",
            "EOPNOTSUPP" => "Operation not supported",
            _ => "Input/output error",
        }
        .into())
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let _ = (request, arg);
        Err("terminal ioctls require the WASI engine".into())
    }
}

pub fn tty(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<_> = args.skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: tty [-s|--silent]\nPrint the terminal attached to standard input.");
        return 0;
    }
    if args
        .iter()
        .any(|a| a != "-s" && a != "--silent" && a != "--quiet")
    {
        eprintln!("tty: invalid option");
        return 2;
    }
    match ioctl(0x80045430, Value::Null) {
        Ok(value) => {
            if args.is_empty() {
                println!("{}", value["name"].as_str().unwrap_or("/dev/tty"));
            }
            0
        }
        Err(_) => {
            if args.is_empty() {
                println!("not a tty");
            }
            1
        }
    }
}

pub fn stty(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{STTY_HELP}");
        return 0;
    }
    let result = (|| -> Result<(), String> {
        let opts = parse_stty_args(&args)?;
        let mut modes = ioctl(0x5401, Value::Null)?;
        let mut size = ioctl(0x5413, Value::Null)?;
        if opts.settings.is_empty() || opts.all {
            println!("rows {}; columns {};", size["rows"], size["columns"]);
            let flags: Vec<_> = [
                ("lflag", 8, "echo"),
                ("lflag", 2, "icanon"),
                ("lflag", 1, "isig"),
                ("lflag", 256, "tostop"),
                ("oflag", 1, "opost"),
                ("oflag", 4, "onlcr"),
            ]
            .iter()
            .map(|(field, bit, name)| {
                format!(
                    "{}{name}",
                    if modes[field].as_u64().unwrap_or(0) & bit != 0 {
                        ""
                    } else {
                        "-"
                    }
                )
            })
            .collect();
            println!(
                "{}; min {}; time {};",
                flags.join(" "),
                modes["cc"][6],
                modes["cc"][5]
            );
        }
        let mut iter = opts.settings.iter().copied();
        let mut changed = false;
        let mut resized = false;
        while let Some(setting) = iter.next() {
            match setting {
                "size" => println!("{} {}", size["rows"], size["columns"]),
                "min" | "time" | "rows" | "cols" => {
                    let value: u32 = iter
                        .next()
                        .ok_or_else(|| format!("missing argument to '{setting}'"))?
                        .parse()
                        .map_err(|_| format!("invalid {setting}"))?;
                    if setting == "min" || setting == "time" {
                        if value > 255 {
                            return Err(format!("invalid {setting}"));
                        }
                        modes["cc"][if setting == "min" { 6 } else { 5 }] = value.into();
                        changed = true;
                    } else {
                        if value == 0 || value > 65535 {
                            return Err(format!("invalid {setting}"));
                        }
                        size[if setting == "rows" { "rows" } else { "columns" }] = value.into();
                        resized = true;
                    }
                }
                "sane" | "cooked" => {
                    modes["iflag"] = 256.into();
                    modes["oflag"] = 5.into();
                    modes["lflag"] = 571.into();
                    modes["cc"][6] = 1.into();
                    modes["cc"][5] = 0.into();
                    changed = true;
                }
                "raw" => {
                    modes["iflag"] = 0.into();
                    modes["oflag"] = 0.into();
                    modes["lflag"] = 0.into();
                    modes["cc"][6] = 1.into();
                    modes["cc"][5] = 0.into();
                    changed = true;
                }
                mode => {
                    let (on, name) = mode.strip_prefix('-').map_or((true, mode), |s| (false, s));
                    let (field, bit) = match name {
                        "echo" => ("lflag", 8),
                        "icanon" => ("lflag", 2),
                        "isig" => ("lflag", 1),
                        "tostop" => ("lflag", 256),
                        "opost" => ("oflag", 1),
                        "onlcr" => ("oflag", 4),
                        _ => return Err(format!("invalid argument '{mode}'")),
                    };
                    let flags = modes[field].as_u64().unwrap_or(0);
                    modes[field] = (if on { flags | bit } else { flags & !bit }).into();
                    changed = true;
                }
            }
        }
        if changed {
            ioctl(0x5402, modes)?;
        }
        if resized {
            ioctl(0x5414, size)?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("stty: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn stty_help_flag_exits_zero() {
        assert_eq!(stty(["stty", "-h"].into_iter().map(OsString::from)), 0);
        assert_eq!(stty(["stty", "--help"].into_iter().map(OsString::from)), 0);
    }

    /// The help is `os_core::cli`'s for stty, written out so that `coreutils.wasm` does not link
    /// every command's clap definition for it; the tests (not the binary) check they agree.
    #[test]
    fn stty_help_is_the_manuals() {
        assert_eq!(Some(STTY_HELP.to_string()), os_core::cli::help("stty"));
    }

    /// And the parser accepts what clap did, as the definition says.
    #[test]
    fn stty_parses_as_clap_did() {
        use os_core::cli::{parse, terminal::Stty};
        for line in [
            &[][..],
            &["-a"],
            &["--all"],
            &["-aa", "sane"],
            &["-echo", "-a"],
            &["sane", "--all"],
            &["--", "-a"],
            &["rows", "24", "cols", "80"],
            &["--al"],
            &["-a", "--", "--all"],
        ] {
            let args = strings(line);
            let ours = parse_stty_args(&args).unwrap();
            let clap = parse::<Stty>(&args).unwrap();
            assert_eq!(ours.all, clap.all, "{line:?}");
            assert_eq!(ours.settings, clap.settings, "{line:?}");
        }
        assert!(parse_stty_args(&strings(&["--all=yes"])).is_err());
        assert!(parse::<Stty>(&strings(&["--all=yes"])).is_err());
    }

    #[test]
    fn stty_parses_all_flag_and_hyphenated_modes() {
        let a = strings(&["-a", "-echo", "rows", "24"]);
        let parsed = parse_stty_args(&a).unwrap();
        assert!(parsed.all);
        assert_eq!(parsed.settings, vec!["-echo", "rows", "24"]);

        let b = strings(&["--all", "-aa", "sane"]);
        let parsed = parse_stty_args(&b).unwrap();
        assert!(parsed.all);
        assert_eq!(parsed.settings, vec!["sane"]);

        // After the first SETTING, clap took everything as a SETTING.
        let c = strings(&["sane", "--all", "-a", "--"]);
        let parsed = parse_stty_args(&c).unwrap();
        assert!(!parsed.all);
        assert_eq!(parsed.settings, vec!["sane", "--all", "-a", "--"]);

        let d = strings(&["--", "-a"]);
        let parsed = parse_stty_args(&d).unwrap();
        assert!(!parsed.all);
        assert_eq!(parsed.settings, vec!["-a"]);

        assert!(parse_stty_args(&strings(&["--all=yes"])).is_err());
    }
}
