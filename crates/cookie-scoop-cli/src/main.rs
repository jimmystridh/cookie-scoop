use clap::{Parser, ValueEnum};
use cookie_scoop::{
    BrowserName, ChromiumBrowser, CookieHeaderOptions, CookieHeaderSort, CookieMode,
    GetCookiesOptions, ProfileSelection,
};

#[derive(Clone, ValueEnum)]
enum ChromiumTarget {
    Chrome,
    Chromium,
    Brave,
    Arc,
    Dia,
}

impl From<ChromiumTarget> for ChromiumBrowser {
    fn from(target: ChromiumTarget) -> Self {
        match target {
            ChromiumTarget::Chrome => Self::Chrome,
            ChromiumTarget::Chromium => Self::Chromium,
            ChromiumTarget::Brave => Self::Brave,
            ChromiumTarget::Arc => Self::Arc,
            ChromiumTarget::Dia => Self::Dia,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cookie-scoop",
    about = "Extract browser cookies from Chrome, Edge, Firefox, and Safari"
)]
struct Cli {
    /// URL to extract cookies for (must include protocol)
    #[arg(long, value_parser = non_blank)]
    url: String,

    /// Browser backends to try (comma-separated: chrome,edge,firefox,safari)
    #[arg(long, value_delimiter = ',', value_parser = parse_browser)]
    browsers: Option<Vec<BrowserName>>,

    /// Cookie retrieval mode: merge or first [default: SWEET_COOKIE_MODE, or merge]
    #[arg(long, value_parser = parse_mode)]
    mode: Option<CookieMode>,

    /// Output as Cookie header string instead of JSON
    #[arg(long)]
    header: bool,

    /// Chrome profile name or path. Repeat to read multiple profiles
    #[arg(long, value_parser = non_blank)]
    chrome_profile: Vec<String>,

    /// Edge profile name or path. Repeat to read multiple profiles
    #[arg(long, value_parser = non_blank)]
    edge_profile: Vec<String>,

    /// Firefox profile name or path. Repeat to read multiple profiles
    #[arg(long, value_parser = non_blank)]
    firefox_profile: Vec<String>,

    /// Read all discovered profiles for selected Chrome, Edge, and Firefox backends
    #[arg(long, conflicts_with_all = ["chrome_profile", "edge_profile", "firefox_profile"])]
    all_profiles: bool,

    /// Browser targeted by the Chrome backend (Arc and Dia are macOS-only)
    #[arg(long, value_enum)]
    chromium_browser: Option<ChromiumTarget>,

    /// Safari cookies file path. Repeat to read multiple files
    #[arg(long, value_parser = non_blank)]
    safari_cookies_file: Vec<String>,

    /// Allowlist of cookie names (comma-separated)
    #[arg(long, value_delimiter = ',', value_parser = non_blank)]
    names: Option<Vec<String>>,

    /// Additional origins (comma-separated)
    #[arg(long, value_delimiter = ',', value_parser = non_blank)]
    origins: Option<Vec<String>>,

    /// Include expired cookies
    #[arg(long)]
    include_expired: bool,

    /// Timeout for OS helper calls in milliseconds
    #[arg(long)]
    timeout_ms: Option<u64>,

    /// Inline cookies JSON string
    #[arg(long, value_parser = non_blank)]
    inline_json: Option<String>,

    /// Inline cookies base64 string
    #[arg(long, value_parser = non_blank)]
    inline_base64: Option<String>,

    /// Inline cookies file path
    #[arg(long, value_parser = non_blank)]
    inline_file: Option<String>,

    /// Dedupe cookies by name in header output
    #[arg(long)]
    dedupe_by_name: bool,

    /// Sort cookies by name in header output. Turn off with --sort=false
    #[arg(
        long,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_value = "true",
        default_missing_value = "true"
    )]
    sort: bool,

    /// Enable debug output
    #[arg(long)]
    debug: bool,
}

fn non_blank(value: &str) -> Result<String, &'static str> {
    if value.trim().is_empty() {
        return Err("the value is blank");
    }
    Ok(value.to_owned())
}

fn parse_browser(value: &str) -> Result<BrowserName, &'static str> {
    BrowserName::from_str_loose(value).ok_or("expected chrome, edge, firefox or safari")
}

fn parse_mode(value: &str) -> Result<CookieMode, &'static str> {
    match value.to_lowercase().as_str() {
        "merge" => Ok(CookieMode::Merge),
        "first" => Ok(CookieMode::First),
        _ => Err("expected merge or first"),
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let mut options = GetCookiesOptions::new(&cli.url);
    if let Some(b) = cli.browsers {
        options = options.browsers(b);
    }
    if let Some(m) = cli.mode {
        options = options.mode(m);
    }
    if let Some(profiles) = cli_profiles(cli.all_profiles, cli.chrome_profile) {
        options = options.chrome_profiles(profiles);
    }
    if let Some(profiles) = cli_profiles(cli.all_profiles, cli.edge_profile) {
        options = options.edge_profiles(profiles);
    }
    if let Some(profiles) = cli_profiles(cli.all_profiles, cli.firefox_profile) {
        options = options.firefox_profiles(profiles);
    }
    if let Some(browser) = cli.chromium_browser {
        options = options.chromium_browser(browser.into());
    }
    if !cli.safari_cookies_file.is_empty() {
        options = options.safari_cookies_files(cli.safari_cookies_file);
    }
    if let Some(ref n) = cli.names {
        options = options.names(n.clone());
    }
    if let Some(ref o) = cli.origins {
        options = options.origins(o.clone());
    }
    if cli.include_expired {
        options = options.include_expired(true);
    }
    if let Some(t) = cli.timeout_ms {
        options = options.timeout_ms(t);
    }
    if let Some(ref j) = cli.inline_json {
        options = options.inline_cookies_json(j);
    }
    if let Some(ref b) = cli.inline_base64 {
        options = options.inline_cookies_base64(b);
    }
    if let Some(ref f) = cli.inline_file {
        options = options.inline_cookies_file(f);
    }
    if cli.debug {
        options = options.debug(true);
    }

    let result = cookie_scoop::get_cookies(options).await;

    if cli.debug || cli.header {
        for warning in &result.warnings {
            eprintln!("warning: {warning}");
        }
    }

    if cli.header {
        let header_options = CookieHeaderOptions {
            dedupe_by_name: cli.dedupe_by_name,
            sort: if cli.sort {
                CookieHeaderSort::Name
            } else {
                CookieHeaderSort::None
            },
        };
        println!(
            "{}",
            cookie_scoop::to_cookie_header(&result.cookies, &header_options)
        );
    } else {
        match serde_json::to_string_pretty(&result) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("Failed to serialize result: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn cli_profiles(all: bool, names: Vec<String>) -> Option<ProfileSelection> {
    if all {
        Some(ProfileSelection::All)
    } else if names.is_empty() {
        None
    } else {
        Some(ProfileSelection::Selected(names))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(
            ["cookie-scoop", "--url", "https://example.test"]
                .iter()
                .chain(arguments),
        )
    }

    #[test]
    fn sorting_can_be_turned_off() {
        assert!(parse(&[]).unwrap().sort);
        assert!(parse(&["--sort"]).unwrap().sort);
        assert!(!parse(&["--sort=false"]).unwrap().sort);
    }

    #[test]
    fn refuses_unknown_browsers_and_modes() {
        assert!(parse(&["--browsers", "Chrome, firefox"]).is_ok());
        assert!(parse(&["--mode", "First"]).is_ok());
        assert!(parse(&[]).unwrap().mode.is_none());
        for arguments in [["--browsers", "chrome,opera"], ["--mode", "frist"]] {
            assert!(parse(&arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn refuses_blank_values() {
        for option in [
            "--url",
            "--browsers",
            "--mode",
            "--chrome-profile",
            "--edge-profile",
            "--firefox-profile",
            "--safari-cookies-file",
            "--names",
            "--origins",
            "--inline-json",
            "--inline-base64",
            "--inline-file",
        ] {
            for value in ["", " "] {
                let arguments = [format!("{option}={value}")];
                let result = if option == "--url" {
                    Cli::try_parse_from(["cookie-scoop", &arguments[0]])
                } else {
                    parse(&[&arguments[0]])
                };
                assert!(result.is_err(), "{option} {value:?}");
            }
        }
        assert!(parse(&["--names", "session,,csrf"]).is_err());
    }
}
