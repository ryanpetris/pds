use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

fn nonempty_path(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|path| !path.is_empty()).map(PathBuf::from)
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    nonempty_path(env::var_os("HOME"))
}

pub(crate) fn config_home() -> Option<PathBuf> {
    select_config_home(env::var_os("XDG_CONFIG_HOME"), home_dir)
}

fn select_config_home(
    xdg: Option<OsString>,
    home: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    nonempty_path(xdg).or_else(|| home().map(|home| home.join(".config")))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::*;

    #[test]
    fn config_home_prefers_xdg_and_ignores_empty_values() {
        let empty = Some(OsStr::new(""));
        let home = OsStr::from_bytes(b"/home-\xff");
        let xdg = OsStr::from_bytes(b"/xdg-\xfe");
        let fallback = Path::new(home).join(".config");
        let xdg_path = Path::new(xdg);

        for (xdg, home, expected) in [
            (None, None, None),
            (empty, empty, None),
            (None, Some(home), Some(fallback.as_path())),
            (empty, Some(home), Some(fallback.as_path())),
            (Some(xdg), Some(home), Some(xdg_path)),
            (Some(xdg), None, Some(xdg_path)),
        ] {
            let actual = select_config_home(xdg.map(OsStr::to_os_string), || {
                nonempty_path(home.map(OsStr::to_os_string))
            });
            assert_eq!(actual.as_deref(), expected, "XDG={xdg:?}, HOME={home:?}");
        }
    }
}
