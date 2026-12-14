//! Runtime configuration from `config.ini` next to the executable; missing
//! file or key falls back to built-in defaults (ddraw first, auto-decode on).
use obfstr::obfstr;
use std::collections::HashSet;
use std::path::Path;

fn with_dll_extension(name: &str) -> String {
    if name.to_ascii_lowercase().ends_with(obfstr!(".dll")) {
        name.to_owned()
    } else {
        format!("{}{}", name, obfstr!(".dll"))
    }
}

/// A configured name must be a plain file name
fn valid_proxy_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains(['/', '\\'])
        && name != "."
        && name != ".."
}

fn parse_ini_key(text: &str, target_key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case(target_key)
        {
            let val = strip_inline_comment(value.trim()).trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn strip_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if (*byte == b';' || *byte == b'#')
            && (index == 0 || bytes[index - 1].is_ascii_whitespace())
        {
            return &value[..index];
        }
    }
    value
}

fn read_config(config_path: &Path) -> (Option<String>, Option<String>) {
    match std::fs::read_to_string(config_path) {
        Ok(text) => (Some(text), None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(error) => (None, Some(format!("cannot read {}: {error}", config_path.display()))),
    }
}

fn candidates_from(configured: Option<String>) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(name) = configured.filter(|candidate| valid_proxy_name(candidate)) {
        names.push(with_dll_extension(&name));
    }
    names.push(obfstr!("ddraw.dll").to_owned());
    names.push(obfstr!("d3d9.dll").to_owned());
    names.push(obfstr!("xinput1_4.dll").to_owned());

    let mut seen = HashSet::new();
    names.retain(|name| seen.insert(name.to_ascii_lowercase()));
    names
}

pub struct DecoderConfig {
    pub proxy_dll_names: Vec<String>,
    pub auto_decode_gamekit: bool,
    pub load_warning: Option<String>,
}

pub fn load_decoder_config(config_path: &Path) -> DecoderConfig {
    let (text, load_warning) = read_config(config_path);
    let proxy_dll_names = candidates_from(
        text.as_ref()
            .and_then(|text| parse_ini_key(text, obfstr!("proxy_name")))
            .or_else(|| Some(obfstr!("ddraw.dll").to_owned())),
    );
    let auto_decode_gamekit = text
        .as_ref()
        .and_then(|text| parse_ini_key(text, obfstr!("scryde_gamekitdata_auto_decode")))
        .is_none_or(|raw_value| {
            !matches!(
                raw_value.trim().to_lowercase().as_str(),
                "false" | "0" | "no" | "n" | "off" | "disable" | "disabled"
            )
        });
    DecoderConfig { proxy_dll_names, auto_decode_gamekit, load_warning }
}

pub fn proxy_candidates(config_path: &Path) -> Vec<String> {
    load_decoder_config(config_path).proxy_dll_names
}

pub fn scryde_gamekitdata_auto_decode(config_path: &Path) -> bool {
    load_decoder_config(config_path).auto_decode_gamekit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_is_added_when_missing() {
        assert_eq!(with_dll_extension("ddraw"), "ddraw.dll");
        assert_eq!(with_dll_extension("WindowsCodecs.dll"), "WindowsCodecs.dll");
        assert_eq!(with_dll_extension("XInput1_3.DLL"), "XInput1_3.DLL");
    }

    #[test]
    fn default_candidates_are_ddraw_d3d9_xinput() {
        let names = candidates_from(None);
        assert_eq!(names, vec!["ddraw.dll", "d3d9.dll", "xinput1_4.dll"]);
    }

    #[test]
    fn missing_config_file_defaults_to_ddraw_first() {
        let missing = std::env::temp_dir().join("aac-decoder-missing-config-test.ini");
        let _ = std::fs::remove_file(&missing);
        let names = proxy_candidates(&missing);
        assert_eq!(names, vec!["ddraw.dll", "d3d9.dll", "xinput1_4.dll"]);
    }

    #[test]
    fn configured_name_leads_and_is_not_duplicated() {
        let names = candidates_from(Some("d3d9".to_owned()));
        assert_eq!(names, vec!["d3d9.dll", "ddraw.dll", "xinput1_4.dll"]);
    }

    #[test]
    fn traversal_names_fall_back_to_default() {
        for evil in ["../evil", r"sub\dir", "..", "", "a/b.dll"] {
            let names = candidates_from(Some(evil.to_owned()));
            assert_eq!(names, vec!["ddraw.dll", "d3d9.dll", "xinput1_4.dll"], "{evil}");
        }
    }

    #[test]
    fn inline_comments_are_stripped_from_values() {
        let text = "proxy_name = ddraw.dll ; use this one\n";
        assert_eq!(parse_ini_key(text, "proxy_name"), Some("ddraw.dll".to_owned()));
        let text = "proxy_name = ddraw.dll #keep\n";
        assert_eq!(parse_ini_key(text, "proxy_name"), Some("ddraw.dll".to_owned()));
        let text = "proxy_name = ; nothing here\nproxy_name = d3d9.dll\n";
        assert_eq!(parse_ini_key(text, "proxy_name"), Some("d3d9.dll".to_owned()));
    }

    #[test]
    fn semicolon_without_space_stays_in_value() {
        let text = "proxy_name = weird;name.dll\n";
        assert_eq!(parse_ini_key(text, "proxy_name"), Some("weird;name.dll".to_owned()));
    }

    #[test]
    fn falsy_values_disable_auto_decode() {
        let path = std::env::temp_dir().join("aac-decoder-bool-falsy-test.ini");
        for falsy in ["false", "0", "no", "n", "off", "disable", "disabled", "FALSE", " Off "] {
            std::fs::write(&path, format!("scryde_gamekitdata_auto_decode = {falsy}\n"))
                .expect("scratch ini");
            assert!(!scryde_gamekitdata_auto_decode(&path), "{falsy}");
        }
        for truthy in ["true", "1", "yes", ""] {
            std::fs::write(&path, format!("scryde_gamekitdata_auto_decode = {truthy}\n"))
                .expect("scratch ini");
            assert!(scryde_gamekitdata_auto_decode(&path), "{truthy}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_lookup_ignores_case_and_surrounding_space() {
        let text = "  PROXY_NAME  =  d3d9  \n";
        assert_eq!(parse_ini_key(text, "proxy_name"), Some("d3d9".to_owned()));
    }

    #[test]
    fn comment_only_config_has_no_values() {
        let text = "; proxy_name = nope\n# scryde_gamekitdata_auto_decode = false\n";
        assert_eq!(parse_ini_key(text, "proxy_name"), None);
        assert_eq!(parse_ini_key(text, "scryde_gamekitdata_auto_decode"), None);
    }

    #[test]
    fn overlong_proxy_name_falls_back_to_default() {
        let long_name = "a".repeat(65);
        let names = candidates_from(Some(long_name));
        assert_eq!(names, vec!["ddraw.dll", "d3d9.dll", "xinput1_4.dll"]);
    }

    #[test]
    fn dedup_ignores_the_configured_name_case() {
        let names = candidates_from(Some("DDRAW".to_owned()));
        assert_eq!(names, vec!["DDRAW.dll", "d3d9.dll", "xinput1_4.dll"]);
    }

    #[test]
    fn unreadable_config_is_reported_but_defaults_are_used() {
        let path =
            std::env::temp_dir().join(format!("aac-decoder-invalid-{}.ini", std::process::id()));
        std::fs::write(&path, [0xff, 0xfe]).expect("scratch ini");
        let config = load_decoder_config(&path);
        assert!(config.load_warning.is_some());
        assert_eq!(config.proxy_dll_names, vec!["ddraw.dll", "d3d9.dll", "xinput1_4.dll"]);
        assert!(config.auto_decode_gamekit);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_config_has_no_warning() {
        let path =
            std::env::temp_dir().join(format!("aac-decoder-missing-{}.ini", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(load_decoder_config(&path).load_warning.is_none());
    }
}
