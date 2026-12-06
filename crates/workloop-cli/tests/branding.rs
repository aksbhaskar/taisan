use std::process::Command;

#[test]
fn primary_and_legacy_commands_expose_taisan_help() {
    for binary in [
        env!("CARGO_BIN_EXE_taisan"),
        env!("CARGO_BIN_EXE_workloop-cli"),
    ] {
        let output = Command::new(binary).arg("--help").output().unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("Usage: taisan"));
        assert!(help.contains("workloop.db"));
    }
}

#[test]
fn taisan_version_flags_print_the_crate_version() {
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_taisan"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(output.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            concat!("taisan ", env!("CARGO_PKG_VERSION"), "\n"),
            "{flag}"
        );
        assert!(output.stderr.is_empty(), "{flag}");
    }
}
