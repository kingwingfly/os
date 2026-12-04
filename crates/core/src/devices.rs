//! Device directory constants and name validation for remote sound devices (`/dev/snd/NAME`).

/// Where live sound devices live.
pub const SOUND: &str = "/dev/snd";

/// The longest a device's name may be, in bytes.
const NAME_MAX: usize = 255;

/// The device of `directory` a name given to `stream` names: NAME, or the whole
/// path, `directory`/NAME.
pub fn device_path(directory: &str, name: &str) -> Result<String, String> {
    let name = name.strip_prefix(&format!("{directory}/")).unwrap_or(name);
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > NAME_MAX
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(format!("Invalid device name: {name:?}"));
    }
    Ok(format!("{directory}/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_stay_in_their_directory() {
        assert_eq!(device_path(SOUND, "talk").unwrap(), "/dev/snd/talk");
        assert_eq!(
            device_path(SOUND, "/dev/snd/talk").unwrap(),
            "/dev/snd/talk"
        );
        assert!(device_path(SOUND, &"a".repeat(NAME_MAX)).is_ok());
        assert!(device_path(SOUND, &"a".repeat(NAME_MAX + 1)).is_err());
        for wrong in ["", ".", "..", "a/b", "a\\b", "a\nb", "/dev/snd/", "/dev/null"] {
            assert!(device_path(SOUND, wrong).is_err(), "{wrong:?}");
        }
    }
}
