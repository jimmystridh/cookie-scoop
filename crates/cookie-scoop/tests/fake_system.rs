#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use cookie_scoop::providers::chromium::linux_keyring::{
    get_linux_chromium_safe_storage_password, LinuxKeyringBackend,
};
use cookie_scoop::{get_cookies, BrowserName, GetCookiesOptions, GetCookiesResult};
use rusqlite::{params, Connection};

const PASSWORD_ITERATIONS: u32 = if cfg!(target_os = "macos") { 1003 } else { 1 };
const V11_SALT: &[u8] = if cfg!(target_os = "macos") {
    b"pepper"
} else {
    b"saltysalt"
};
const FAKE_PROGRAM: &str = r#"#!/bin/sh
echo "${0##*/} $*" >> "${0%/*}/calls"
case "${0##*/} $*" in
  *rave*) exit 1 ;;
  secret-tool*hromium*) exit 0 ;;
  kwallet-query*hromium*) echo "Failed to read entry" ;;
  dbus-send*) echo kdewallet ;;
  *) echo test-password ;;
esac
"#;

/// Every test starts here: from then on this process finds only fake password programs and an
/// empty home directory.
fn fake_system() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake_system");
        let _ = std::fs::remove_dir_all(&root);
        for directory in ["bin", "home"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        for program in ["security", "secret-tool", "kwallet-query", "dbus-send"] {
            let path = root.join("bin").join(program);
            std::fs::write(&path, FAKE_PROGRAM).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("SWEET_COOKIE_") {
                std::env::remove_var(key);
            }
        }
        std::env::set_var("SWEET_COOKIE_LINUX_KEYRING", "gnome");
        std::env::set_var("PATH", root.join("bin"));
        std::env::set_var("HOME", root.join("home"));
        std::env::set_var("XDG_CONFIG_HOME", root.join("home/.config"));
        root
    })
}

fn password_requests(application: &str) -> usize {
    std::fs::read_to_string(fake_system().join("bin/calls"))
        .unwrap_or_default()
        .lines()
        .filter(|call| call.contains(application))
        .count()
}

struct Row<'a> {
    name: &'a str,
    value: &'a str,
    host: &'a str,
    encrypted: &'a [u8],
    partition: &'a str,
}

const ROW: Row<'static> = Row {
    name: "",
    value: "",
    host: "example.test",
    encrypted: b"",
    partition: "",
};

fn chromium_database(profile: &Path, rows: &[Row]) -> PathBuf {
    std::fs::create_dir_all(profile).unwrap();
    let path = profile.join("Cookies");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE cookies (
            name TEXT, value TEXT, host_key TEXT, path TEXT, expires_utc INTEGER,
            samesite INTEGER, encrypted_value BLOB, is_secure INTEGER,
            is_httponly INTEGER, top_frame_site_key TEXT
         );",
    )
    .unwrap();
    for row in rows {
        db.execute(
            "INSERT INTO cookies VALUES (?1, ?2, ?3, '/', 0, 0, ?4, 0, 0, ?5)",
            params![row.name, row.value, row.host, row.encrypted, row.partition],
        )
        .unwrap();
    }
    path
}

fn encrypted(prefix: &[u8], salt: &[u8], value: &[u8]) -> Vec<u8> {
    let mut key = [0; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"test-password", salt, PASSWORD_ITERATIONS, &mut key);
    let ciphertext = cbc::Encryptor::<aes::Aes128>::new(&key.into(), &[0x20; 16].into())
        .encrypt_padded_vec_mut::<Pkcs7>(value);
    [prefix, &ciphertext].concat()
}

async fn read(browser: BrowserName, database: &Path) -> GetCookiesResult {
    fake_system();
    let options = GetCookiesOptions::new("https://example.test").browsers(vec![browser]);
    let path = database.to_string_lossy();
    get_cookies(match browser {
        BrowserName::Edge => options.edge_profile(path),
        BrowserName::Safari => options.safari_cookies_file(path),
        _ => options.chrome_profile(path),
    })
    .await
}

fn values(result: &GetCookiesResult) -> Vec<(&str, &str)> {
    let mut values: Vec<_> = result
        .cookies
        .iter()
        .map(|cookie| (cookie.name.as_str(), cookie.value.as_str()))
        .collect();
    values.sort();
    values
}

#[tokio::test]
async fn requests_no_password_when_no_matching_cookie_needs_one() {
    let scratch = tempfile::tempdir().unwrap();
    let secret = encrypted(b"v11", V11_SALT, b"hidden");
    let database = chromium_database(
        &scratch.path().join("edge/Default"),
        &[
            Row {
                name: "plain",
                value: "visible",
                ..ROW
            },
            Row {
                name: "app_bound",
                encrypted: b"v20unreadable",
                ..ROW
            },
            Row {
                name: "elsewhere",
                host: "other.test",
                encrypted: &secret,
                ..ROW
            },
            Row {
                name: "partitioned",
                encrypted: &secret,
                partition: "https://other.test",
                ..ROW
            },
        ],
    );
    let result = read(BrowserName::Edge, &database).await;
    assert_eq!(values(&result), [("plain", "visible")]);
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert_eq!(password_requests("dge"), 0);
}

#[tokio::test]
async fn keeps_readable_cookies_when_the_password_is_refused() {
    let scratch = tempfile::tempdir().unwrap();
    let secret = encrypted(b"v11", V11_SALT, b"hidden");
    let database = chromium_database(
        &scratch.path().join("Brave-Browser/Default"),
        &[
            Row {
                name: "plain",
                value: "visible",
                ..ROW
            },
            Row {
                name: "secret",
                encrypted: &secret,
                ..ROW
            },
        ],
    );
    let result = read(BrowserName::Chrome, &database).await;
    assert_eq!(values(&result), [("plain", "visible")]);
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert!(result.warnings[0].starts_with("Failed to read "));
    assert_eq!(
        result.warnings[1],
        "1 Chromium cookie(s) could not be decrypted."
    );
    assert!(password_requests("rave") > 0);
}

#[tokio::test]
async fn decrypts_each_version_with_its_own_key() {
    let scratch = tempfile::tempdir().unwrap();
    let v10_password: &[u8] = if cfg!(target_os = "macos") {
        b"test-password"
    } else {
        b"peanuts"
    };
    let mut v10_key = [0; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(
        v10_password,
        b"saltysalt",
        PASSWORD_ITERATIONS,
        &mut v10_key,
    );
    let v10 = [
        b"v10".as_slice(),
        &cbc::Encryptor::<aes::Aes128>::new(&v10_key.into(), &[0x20; 16].into())
            .encrypt_padded_vec_mut::<Pkcs7>(b"first"),
    ]
    .concat();
    let database = chromium_database(
        &scratch.path().join("chrome/Default"),
        &[
            Row {
                name: "v10",
                encrypted: &v10,
                ..ROW
            },
            Row {
                name: "v11",
                encrypted: &encrypted(b"v11", V11_SALT, b"second"),
                ..ROW
            },
        ],
    );
    let result = read(BrowserName::Chrome, &database).await;
    assert_eq!(values(&result), [("v10", "first"), ("v11", "second")]);
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
}

#[tokio::test]
async fn reports_a_linux_keyring_that_holds_no_password() {
    fake_system();
    for (backend, program) in [
        (LinuxKeyringBackend::Gnome, "secret-tool"),
        (LinuxKeyringBackend::Kwallet, "kwallet-query"),
    ] {
        let (password, warnings) =
            get_linux_chromium_safe_storage_password("chromium", Some(backend)).await;
        assert_eq!(password, "");
        assert_eq!(warnings.len(), 1, "{program}: {warnings:?}");
        assert!(warnings[0].contains(program));

        let (password, warnings) =
            get_linux_chromium_safe_storage_password("chrome", Some(backend)).await;
        assert_eq!(password, "test-password");
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn reports_foreign_and_truncated_safari_files() {
    let scratch = tempfile::tempdir().unwrap();
    let foreign = scratch.path().join("foreign");
    std::fs::write(&foreign, "SQLite format 3\0").unwrap();
    let truncated = scratch.path().join("truncated");
    std::fs::write(&truncated, b"cook\0\0\0\x01\0\0\0\x40\0\0\x01\0").unwrap();
    for file in [foreign, truncated] {
        let result = read(BrowserName::Safari, &file).await;
        assert!(result.cookies.is_empty());
        assert_eq!(
            result.warnings,
            ["Failed to read Safari cookies: the file is malformed"]
        );
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn reports_a_safari_store_it_may_not_open() {
    let store = fake_system().join("home/Library/Cookies");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("Cookies.binarycookies"), "").unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
    let refused = get_cookies(
        GetCookiesOptions::new("https://example.test").browsers(vec![BrowserName::Safari]),
    )
    .await;
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(refused.warnings.len(), 1);
    assert!(
        refused.warnings[0].contains("Permission denied"),
        "{:?}",
        refused.warnings
    );
}
