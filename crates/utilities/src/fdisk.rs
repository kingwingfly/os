//! `fdisk` — GPT partition table editor working on both `/dev/vdN` raw block devices (via
//! `BLK_*` ioctls) and regular disk image files.
//!
//! Supports `-l`/`--list` non-interactive inspection and full interactive/scriptable menu
//! commands (`g`, `n`, `d`, `t`, `c`, `p`, `v`, `m`, `w`, `q`, `L`).

use crate::partition_editor::{
    OsPartitionTarget, PARTITION_TYPE_PRESETS, PartitionEditor, PartitionTarget,
    format_human_size, partition_type_display,
};
use cowfs::gpt::GPT_ENTRY_COUNT;
use std::fs;
use std::io::{self, BufRead, Write};

const USAGE: &str = "\
Usage:
  fdisk -l [DEVICE...]        List partition tables for specified or discovered disks
  fdisk DEVICE                Edit GPT partition table interactively or via piped script

Interactive commands:
  g   create a new empty GPT partition table
  n   add a new partition (accepts +sizeK/+sizeM/+sizeG/+sizeT or exact sector)
  d   delete a partition
  t   change a partition type (efi, linux, luks, swap, root, home, os-esp, or GUID)
  c   change a partition name (GPT label)
  p   print the partition table
  v   verify the partition table
  L   list known partition type aliases
  m   print this menu
  w   write table to disk and exit (syncs and re-reads kernel partition table)
  q   quit without saving changes
";

fn print_menu(w: &mut impl Write) -> io::Result<()> {
    writeln!(w, "Help (GPT):")?;
    writeln!(w, "  g   create a new empty GPT partition table")?;
    writeln!(w, "  n   add a new partition")?;
    writeln!(w, "  d   delete a partition")?;
    writeln!(w, "  t   change a partition type")?;
    writeln!(w, "  c   change a partition name")?;
    writeln!(w, "  p   print the partition table")?;
    writeln!(w, "  v   verify the partition table")?;
    writeln!(w, "  L   list known partition types")?;
    writeln!(w, "  m   print this menu")?;
    writeln!(w, "  w   write table to disk and exit")?;
    writeln!(w, "  q   quit without saving changes")?;
    Ok(())
}

fn print_type_list(w: &mut impl Write) -> io::Result<()> {
    for preset in PARTITION_TYPE_PRESETS {
        writeln!(
            w,
            "{:>3}  {:<8} {:<22} {}",
            preset.code,
            preset.alias,
            preset.label,
            preset.guid.to_uuid_string().to_ascii_uppercase()
        )?;
    }
    Ok(())
}

fn prompt_line(
    r: &mut impl BufRead,
    w: &mut impl Write,
    prompt: &str,
) -> io::Result<Option<String>> {
    write!(w, "{prompt}")?;
    w.flush()?;
    let mut line = String::new();
    let n = r.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn discover_whole_disks() -> Vec<String> {
    let mut disks = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("vd")
                && !name.contains('p')
            {
                disks.push(format!("/dev/{name}"));
            }
        }
    }
    disks.sort();
    disks
}

/// Run an interactive or piped script `fdisk` session against `editor`.
pub fn run_session(
    editor: &mut PartitionEditor,
    r: &mut impl BufRead,
    w: &mut impl Write,
) -> Result<i32, String> {
    writeln!(
        w,
        "Welcome to fdisk (OS GPT partition editor).\n\
         Changes will remain in memory only, until you decide to write them.\n\
         Be careful before using the write command."
    )
    .map_err(|e| e.to_string())?;
    if !editor.has_gpt() {
        writeln!(
            w,
            "\nDevice does not contain a recognized GPT partition table.\n\
             Use 'g' to create a new GPT disklabel."
        )
        .map_err(|e| e.to_string())?;
    }

    loop {
        let Some(cmd) = prompt_line(r, w, "\nCommand (m for help): ").map_err(|e| e.to_string())?
        else {
            // EOF without 'w' exits cleanly without writing (matching Linux fdisk).
            return Ok(0);
        };
        if cmd.is_empty() {
            continue;
        }
        match cmd.as_str() {
            "m" | "h" | "?" => {
                print_menu(w).map_err(|e| e.to_string())?;
            }
            "L" | "l" => {
                print_type_list(w).map_err(|e| e.to_string())?;
            }
            "p" => {
                write!(w, "{}", editor.render_summary()).map_err(|e| e.to_string())?;
            }
            "v" => match editor.verify() {
                Ok(lines) => {
                    for line in lines {
                        writeln!(w, "{line}").map_err(|e| e.to_string())?;
                    }
                }
                Err(errs) => {
                    for e in errs {
                        writeln!(w, "Error: {e}").map_err(|e| e.to_string())?;
                    }
                }
            },
            "g" => match editor.create_gpt(None) {
                Ok(guid) => {
                    writeln!(
                        w,
                        "Created a new GPT disklabel (GUID: {}).",
                        guid.to_uuid_string().to_ascii_uppercase()
                    )
                    .map_err(|e| e.to_string())?;
                }
                Err(e) => {
                    writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                }
            },
            "n" => {
                if !editor.has_gpt() {
                    match editor.create_gpt(None) {
                        Ok(guid) => {
                            writeln!(
                                w,
                                "Created a new GPT disklabel (GUID: {}).",
                                guid.to_uuid_string().to_ascii_uppercase()
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        Err(e) => {
                            writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                            continue;
                        }
                    }
                }
                let Some(default_num) = editor.next_free_number() else {
                    writeln!(w, "fdisk: all {GPT_ENTRY_COUNT} partitions are in use.")
                        .map_err(|e| e.to_string())?;
                    continue;
                };
                let Some(default_reg) = editor.default_free_region() else {
                    writeln!(w, "fdisk: no free sectors available.")
                        .map_err(|e| e.to_string())?;
                    continue;
                };

                let Some(num_ans) = prompt_line(
                    r,
                    w,
                    &format!("Partition number (1-{GPT_ENTRY_COUNT}, default {default_num}): "),
                )
                .map_err(|e| e.to_string())?
                else {
                    return Ok(0);
                };
                let part_num = if num_ans.is_empty() {
                    Some(default_num)
                } else {
                    match num_ans.parse::<u32>() {
                        Ok(n) => Some(n),
                        Err(_) => {
                            writeln!(w, "fdisk: invalid partition number '{num_ans}'")
                                .map_err(|e| e.to_string())?;
                            continue;
                        }
                    }
                };

                let default_first = default_reg.aligned_start();
                let Some(first_ans) = prompt_line(
                    r,
                    w,
                    &format!(
                        "First sector ({}-{}, default {default_first}): ",
                        default_reg.first_lba, default_reg.last_lba
                    ),
                )
                .map_err(|e| e.to_string())?
                else {
                    return Ok(0);
                };
                let first_lba = if first_ans.is_empty() {
                    Some(default_first)
                } else {
                    match first_ans.parse::<u64>() {
                        Ok(v) => Some(v),
                        Err(_) => {
                            writeln!(w, "fdisk: invalid first sector '{first_ans}'")
                                .map_err(|e| e.to_string())?;
                            continue;
                        }
                    }
                };
                let reg_last = first_lba
                    .and_then(|s| editor.free_region_containing(s))
                    .map(|reg| reg.last_lba)
                    .unwrap_or(default_reg.last_lba);

                let Some(last_ans) = prompt_line(
                    r,
                    w,
                    &format!(
                        "Last sector, +/-sectors or +/-size{{K,M,G,T}} ({}-{reg_last}, default {reg_last}): ",
                        first_lba.unwrap_or(default_first)
                    ),
                )
                .map_err(|e| e.to_string())?
                else {
                    return Ok(0);
                };
                let end_spec = if last_ans.is_empty() {
                    None
                } else {
                    Some(last_ans.as_str())
                };
                match editor.new_partition(part_num, first_lba, end_spec, None, None) {
                    Ok(p) => {
                        writeln!(
                            w,
                            "Created a new partition {} of type '{}' and of size {}.",
                            p.number,
                            partition_type_display(&p.type_guid),
                            format_human_size(p.size_bytes())
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    Err(e) => {
                        writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                    }
                }
            }
            "d" => {
                if editor.partitions().is_empty() {
                    writeln!(w, "No partition is defined yet!").map_err(|e| e.to_string())?;
                    continue;
                }
                let default_num = editor.partitions().last().map(|p| p.number).unwrap();
                let part_num = if editor.partitions().len() == 1 {
                    writeln!(w, "Selected partition {default_num}").map_err(|e| e.to_string())?;
                    default_num
                } else {
                    let Some(ans) = prompt_line(
                        r,
                        w,
                        &format!("Partition number (default {default_num}): "),
                    )
                    .map_err(|e| e.to_string())?
                    else {
                        return Ok(0);
                    };
                    if ans.is_empty() {
                        default_num
                    } else {
                        match ans.parse::<u32>() {
                            Ok(n) => n,
                            Err(_) => {
                                writeln!(w, "fdisk: invalid partition number '{ans}'")
                                    .map_err(|e| e.to_string())?;
                                continue;
                            }
                        }
                    }
                };
                match editor.delete_partition(part_num) {
                    Ok(removed) => {
                        writeln!(w, "Partition {} has been deleted.", removed.number)
                            .map_err(|e| e.to_string())?;
                    }
                    Err(e) => {
                        writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                    }
                }
            }
            "t" => {
                if editor.partitions().is_empty() {
                    writeln!(w, "No partition is defined yet!").map_err(|e| e.to_string())?;
                    continue;
                }
                let default_num = editor.partitions().last().map(|p| p.number).unwrap();
                let part_num = if editor.partitions().len() == 1 {
                    writeln!(w, "Selected partition {default_num}").map_err(|e| e.to_string())?;
                    default_num
                } else {
                    let Some(ans) = prompt_line(
                        r,
                        w,
                        &format!("Partition number (default {default_num}): "),
                    )
                    .map_err(|e| e.to_string())?
                    else {
                        return Ok(0);
                    };
                    if ans.is_empty() {
                        default_num
                    } else {
                        match ans.parse::<u32>() {
                            Ok(n) => n,
                            Err(_) => {
                                writeln!(w, "fdisk: invalid partition number '{ans}'")
                                    .map_err(|e| e.to_string())?;
                                continue;
                            }
                        }
                    }
                };
                let Some(type_ans) = prompt_line(
                    r,
                    w,
                    "Partition type or alias (type L to list all): ",
                )
                .map_err(|e| e.to_string())?
                else {
                    return Ok(0);
                };
                if type_ans == "L" || type_ans == "l" {
                    print_type_list(w).map_err(|e| e.to_string())?;
                    continue;
                }
                match editor.set_type(part_num, &type_ans) {
                    Ok(p) => {
                        writeln!(
                            w,
                            "Changed type of partition {} to '{}'.",
                            p.number,
                            partition_type_display(&p.type_guid)
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    Err(e) => {
                        writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                    }
                }
            }
            "c" => {
                if editor.partitions().is_empty() {
                    writeln!(w, "No partition is defined yet!").map_err(|e| e.to_string())?;
                    continue;
                }
                let default_num = editor.partitions().last().map(|p| p.number).unwrap();
                let part_num = if editor.partitions().len() == 1 {
                    default_num
                } else {
                    let Some(ans) = prompt_line(
                        r,
                        w,
                        &format!("Partition number (default {default_num}): "),
                    )
                    .map_err(|e| e.to_string())?
                    else {
                        return Ok(0);
                    };
                    if ans.is_empty() {
                        default_num
                    } else {
                        match ans.parse::<u32>() {
                            Ok(n) => n,
                            Err(_) => {
                                writeln!(w, "fdisk: invalid partition number '{ans}'")
                                    .map_err(|e| e.to_string())?;
                                continue;
                            }
                        }
                    }
                };
                let Some(name_ans) = prompt_line(r, w, "New name: ").map_err(|e| e.to_string())?
                else {
                    return Ok(0);
                };
                match editor.set_name(part_num, &name_ans) {
                    Ok(p) => {
                        writeln!(
                            w,
                            "Partition {} name changed to '{}'.",
                            p.number, p.name
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    Err(e) => {
                        writeln!(w, "fdisk: {e}").map_err(|e| e.to_string())?;
                    }
                }
            }
            "w" => match editor.write() {
                Ok(msg) => {
                    writeln!(w, "{msg}").map_err(|e| e.to_string())?;
                    return Ok(0);
                }
                Err(e) => {
                    return Err(format!("fdisk: {e}"));
                }
            },
            "q" => {
                return Ok(0);
            }
            other => {
                writeln!(w, "{other}: unknown command (type 'm' for help)")
                    .map_err(|e| e.to_string())?;
            }
        }
    }
}

pub fn run_with_opener(
    args: &[String],
    r: &mut impl BufRead,
    w: &mut impl Write,
    open_target: impl Fn(&str, bool) -> io::Result<Box<dyn PartitionTarget>>,
) -> (Vec<String>, i32) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        let _ = write!(w, "{USAGE}");
        return (Vec::new(), 0);
    }

    let mut list_mode = false;
    let mut targets = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-l" | "--list" => list_mode = true,
            s if s.starts_with('-') => {
                return (vec![format!("fdisk: unsupported option '{s}'")], 2);
            }
            path => targets.push(path.to_string()),
        }
    }

    if list_mode {
        if targets.is_empty() {
            targets = discover_whole_disks();
        }
        if targets.is_empty() {
            return (Vec::new(), 0);
        }
        let mut errs = Vec::new();
        for (idx, path) in targets.iter().enumerate() {
            match open_target(path, true).and_then(|t| {
                PartitionEditor::open(t).map_err(io::Error::other)
            }) {
                Ok(ed) => {
                    if idx > 0 {
                        let _ = writeln!(w);
                    }
                    let _ = write!(w, "{}", ed.render_summary());
                }
                Err(e) => errs.push(format!("fdisk: cannot open {path}: {e}")),
            }
        }
        let code = if errs.is_empty() { 0 } else { 1 };
        return (errs, code);
    }

    if targets.len() != 1 {
        return (
            vec!["fdisk: expected a single DEVICE argument (or use -l to list)".into()],
            2,
        );
    }
    let path = &targets[0];
    let target = match open_target(path, false) {
        Ok(t) => t,
        Err(e) => return (vec![format!("fdisk: cannot open {path}: {e}")], 1),
    };
    let mut editor = match PartitionEditor::open(target) {
        Ok(ed) => ed,
        Err(e) => return (vec![format!("fdisk: {e}")], 1),
    };
    match run_session(&mut editor, r, w) {
        Ok(code) => (Vec::new(), code),
        Err(e) => (vec![e], 1),
    }
}

pub fn run(args: &[String]) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let (errs, code) = run_with_opener(args, &mut reader, &mut writer, |path, ro| {
        Ok(Box::new(OsPartitionTarget::open(path, ro)?))
    });
    for err in errs {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowfs::gpt::{GPT_TYPE_ESP, GPT_TYPE_LUKS};
    use std::io::Cursor;

    #[test]
    fn fdisk_scriptable_session_creates_esp_and_luks_and_lists() {
        let dir = std::env::temp_dir().join(format!("os-fdisk-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let img = dir.join("arch.img");
        {
            let f = fs::File::create(&img).unwrap();
            f.set_len(128 * 1024 * 1024).unwrap();
        }
        let img_str = img.to_str().unwrap().to_string();

        // Scripted Arch partitioning: g -> n (1, default start, +40M) -> t (efi) -> n (2, default, default) -> t (2, luks) -> p -> v -> w
        let script = "g\nn\n1\n\n+40M\nt\nefi\nn\n2\n\n\nt\n2\nluks\np\nv\nw\n";
        let mut r = Cursor::new(script.as_bytes());
        let mut out = Vec::new();
        let (errs, code) = run_with_opener(
            std::slice::from_ref(&img_str),
            &mut r,
            &mut out,
            |p, ro| Ok(Box::new(OsPartitionTarget::open_image_file(p, ro)?)),
        );
        assert_eq!(code, 0, "errs={errs:?}, out={}", String::from_utf8_lossy(&out));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("EFI System"));
        assert!(text.contains("Linux LUKS"));
        assert!(text.contains("No errors detected."));
        assert!(text.contains("The partition table has been altered."));

        // Verify `fdisk -l` reads back the persisted GPT cleanly.
        let mut list_out = Vec::new();
        let mut empty_in = Cursor::new(&[][..]);
        let (lerrs, lcode) = run_with_opener(
            &["-l".into(), img_str.clone()],
            &mut empty_in,
            &mut list_out,
            |p, ro| Ok(Box::new(OsPartitionTarget::open_image_file(p, ro)?)),
        );
        assert_eq!(lcode, 0, "lerrs={lerrs:?}");
        let list_text = String::from_utf8(list_out).unwrap();
        assert!(list_text.contains("Disklabel type: gpt"));
        assert!(list_text.contains("EFI System"));
        assert!(list_text.contains("Linux LUKS"));

        let target = OsPartitionTarget::open_image_file(&img_str, true).unwrap();
        let ed = PartitionEditor::open(Box::new(target)).unwrap();
        assert_eq!(ed.partitions().len(), 2);
        assert_eq!(ed.partitions()[0].type_guid, GPT_TYPE_ESP);
        assert_eq!(ed.partitions()[1].type_guid, GPT_TYPE_LUKS);

        let _ = fs::remove_dir_all(&dir);
    }
}
