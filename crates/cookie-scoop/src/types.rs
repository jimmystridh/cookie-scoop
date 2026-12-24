use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserName {
    Chrome,
    Edge,
    Firefox,
    Safari,
}

impl BrowserName {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "chrome" => Some(Self::Chrome),
            "edge" => Some(Self::Edge),
            "firefox" => Some(Self::Firefox),
            "safari" => Some(Self::Safari),
            _ => None,
        }
    }
}

impl std::fmt::Display for BrowserName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Chrome => write!(f, "chrome"),
            Self::Edge => write!(f, "edge"),
            Self::Firefox => write!(f, "firefox"),
            Self::Safari => write!(f, "safari"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChromiumBrowser {
    Chrome,
    Chromium,
    Brave,
    Arc,
    Dia,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSelection {
    Selected(Vec<String>),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CookieSameSite {
    Strict,
    Lax,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CookieMode {
    Merge,
    First,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieSource {
    pub browser: BrowserName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(
        rename = "storeId",
        alias = "store_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub store_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "hostOnly", skip_serializing_if = "Option::is_none")]
    pub host_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(rename = "httpOnly", skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(rename = "sameSite", skip_serializing_if = "Option::is_none")]
    pub same_site: Option<CookieSameSite>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<CookieSource>,
}

#[derive(Debug, Clone)]
pub struct GetCookiesOptions {
    pub url: String,
    pub origins: Option<Vec<String>>,
    pub names: Option<Vec<String>>,
    pub browsers: Option<Vec<BrowserName>>,
    pub profile: Option<String>,
    pub chrome_profile: Option<String>,
    pub edge_profile: Option<String>,
    pub firefox_profile: Option<String>,
    pub safari_cookies_file: Option<String>,
    pub chrome_profiles: Option<ProfileSelection>,
    pub edge_profiles: Option<ProfileSelection>,
    pub firefox_profiles: Option<ProfileSelection>,
    pub safari_cookies_files: Option<Vec<String>>,
    pub chromium_browser: Option<ChromiumBrowser>,
    pub include_expired: Option<bool>,
    pub timeout_ms: Option<u64>,
    pub debug: Option<bool>,
    pub mode: Option<CookieMode>,
    pub inline_cookies_file: Option<String>,
    pub inline_cookies_json: Option<String>,
    pub inline_cookies_base64: Option<String>,
}

impl GetCookiesOptions {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            origins: None,
            names: None,
            browsers: None,
            profile: None,
            chrome_profile: None,
            edge_profile: None,
            firefox_profile: None,
            safari_cookies_file: None,
            chrome_profiles: None,
            edge_profiles: None,
            firefox_profiles: None,
            safari_cookies_files: None,
            chromium_browser: None,
            include_expired: None,
            timeout_ms: None,
            debug: None,
            mode: None,
            inline_cookies_file: None,
            inline_cookies_json: None,
            inline_cookies_base64: None,
        }
    }

    pub fn origins(mut self, origins: Vec<String>) -> Self {
        self.origins = Some(origins);
        self
    }

    pub fn names(mut self, names: Vec<String>) -> Self {
        self.names = Some(names);
        self
    }

    pub fn browsers(mut self, browsers: Vec<BrowserName>) -> Self {
        self.browsers = Some(browsers);
        self
    }

    pub fn chrome_profile(mut self, profile: impl Into<String>) -> Self {
        self.chrome_profile = Some(profile.into());
        self
    }

    pub fn edge_profile(mut self, profile: impl Into<String>) -> Self {
        self.edge_profile = Some(profile.into());
        self
    }

    pub fn firefox_profile(mut self, profile: impl Into<String>) -> Self {
        self.firefox_profile = Some(profile.into());
        self
    }

    pub fn safari_cookies_file(mut self, file: impl Into<String>) -> Self {
        self.safari_cookies_file = Some(file.into());
        self
    }

    pub fn chrome_profiles(mut self, profiles: ProfileSelection) -> Self {
        self.chrome_profiles = Some(profiles);
        self
    }

    pub fn edge_profiles(mut self, profiles: ProfileSelection) -> Self {
        self.edge_profiles = Some(profiles);
        self
    }

    pub fn firefox_profiles(mut self, profiles: ProfileSelection) -> Self {
        self.firefox_profiles = Some(profiles);
        self
    }

    pub fn safari_cookies_files(mut self, files: Vec<String>) -> Self {
        self.safari_cookies_files = Some(files);
        self
    }

    pub fn chromium_browser(mut self, browser: ChromiumBrowser) -> Self {
        self.chromium_browser = Some(browser);
        self
    }

    pub fn include_expired(mut self, include: bool) -> Self {
        self.include_expired = Some(include);
        self
    }

    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub fn debug(mut self, debug: bool) -> Self {
        self.debug = Some(debug);
        self
    }

    pub fn mode(mut self, mode: CookieMode) -> Self {
        self.mode = Some(mode);
        self
    }

    pub fn inline_cookies_file(mut self, file: impl Into<String>) -> Self {
        self.inline_cookies_file = Some(file.into());
        self
    }

    pub fn inline_cookies_json(mut self, json: impl Into<String>) -> Self {
        self.inline_cookies_json = Some(json.into());
        self
    }

    pub fn inline_cookies_base64(mut self, b64: impl Into<String>) -> Self {
        self.inline_cookies_base64 = Some(b64.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GetCookiesResult {
    pub cookies: Vec<Cookie>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CookieHeaderOptions {
    pub dedupe_by_name: bool,
    pub sort: CookieHeaderSort,
}

impl Default for CookieHeaderOptions {
    fn default() -> Self {
        Self {
            dedupe_by_name: false,
            sort: CookieHeaderSort::Name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieHeaderSort {
    Name,
    None,
}

pub(crate) fn normalize_names(names: &Option<Vec<String>>) -> Option<HashSet<String>> {
    let names = names.as_ref()?;
    let cleaned: HashSet<String> = names
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    Some(cleaned)
}

pub(crate) type CookieKey = (String, String, bool, String);

pub(crate) fn cookie_key(cookie: &Cookie) -> CookieKey {
    (
        cookie.name.clone(),
        cookie
            .domain
            .as_deref()
            .unwrap_or("")
            .trim_start_matches('.')
            .to_ascii_lowercase(),
        cookie.host_only == Some(true),
        cookie.path.as_deref().unwrap_or("/").to_owned(),
    )
}

pub(crate) fn dedupe_cookies(cookies: Vec<Cookie>) -> Vec<Cookie> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for cookie in cookies {
        if seen.insert(cookie_key(&cookie)) {
            result.push(cookie);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_store_id_in_camel_case_and_reads_both_spellings() {
        for name in ["storeId", "store_id"] {
            let source: CookieSource =
                serde_json::from_str(&format!(r#"{{"browser":"chrome","{name}":"profile"}}"#))
                    .unwrap();
            assert_eq!(source.store_id.as_deref(), Some("profile"), "{name}");
            assert_eq!(
                serde_json::to_string(&source).unwrap(),
                r#"{"browser":"chrome","storeId":"profile"}"#
            );
        }
    }
}
