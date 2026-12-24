use std::process::{Command, Output};

fn cookie_scoop(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cookie-scoop"))
        .env_clear()
        .env("HOME", env!("CARGO_TARGET_TMPDIR"))
        .args(["--url", "https://example.test", "--browsers", "firefox"])
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn header_output_leaves_warnings_on_stderr() {
    let output = cookie_scoop(&[
        "--header",
        "--inline-json",
        r#"[{"name":"a","value":"1","domain":"example.test"},
            {"name":"b","value":"2","domain":"example.test","partitionKeyOpaque":true}]"#,
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "a=1\n");
    let warnings = String::from_utf8(output.stderr).unwrap();
    assert!(
        warnings.starts_with("warning: 1 inline cookie(s)"),
        "{warnings:?}"
    );
}
