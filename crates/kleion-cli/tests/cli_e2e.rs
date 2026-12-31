use std::io::Write;
use std::process::{Command, Output, Stdio};

use tempfile::tempdir;

fn run_cv(args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kleion"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn kleion binary");

    if !stdin_data.is_empty() {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn cli_full_lifecycle_tier1_to_tier2_and_purge() {
    let dir = tempdir().unwrap();
    let vault = dir.path().join("my.kleion");
    let vault_s = vault.to_str().unwrap();
    let keyfile = dir.path().join("my.keyfile");
    let keyfile_s = keyfile.to_str().unwrap();

    // 1. Init Tier 1 vault with recovery key
    let out = run_cv(
        &[
            "init",
            vault_s,
            "--name",
            "Personal",
            "--recovery",
            "--fast-kdf",
            "--password-stdin",
        ],
        "pw-v1\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Warning: Tier 1"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("klrec1-"));

    // 2. Add login item with secret via stdin line 2
    let out = run_cv(
        &[
            "add",
            vault_s,
            "--password-stdin",
            "--title",
            "GitHub",
            "--username",
            "applek",
            "--url",
            "https://github.com",
            "--tag",
            "dev",
            "--prompt-secret",
        ],
        "pw-v1\nmy-github-secret\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let item_uuid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert_eq!(item_uuid.len(), 32);

    // 3. List must NOT expose secret plaintext
    let out = run_cv(&["list", vault_s, "--password-stdin"], "pw-v1\n");
    assert!(out.status.success());
    let list_out = String::from_utf8_lossy(&out.stdout);
    assert!(list_out.contains("GitHub"));
    assert!(!list_out.contains("my-github-secret"));

    // 4. Get redacts secrets by default, reveals with --show-secrets
    let out = run_cv(&["get", vault_s, &item_uuid, "--password-stdin"], "pw-v1\n");
    assert!(out.status.success());
    let get_redacted = String::from_utf8_lossy(&out.stdout);
    assert!(get_redacted.contains("password: [REDACTED]"));
    assert!(!get_redacted.contains("my-github-secret"));

    let out = run_cv(
        &[
            "get",
            vault_s,
            &item_uuid,
            "--password-stdin",
            "--show-secrets",
        ],
        "pw-v1\n",
    );
    assert!(out.status.success());
    let get_plain = String::from_utf8_lossy(&out.stdout);
    assert!(get_plain.contains("password: my-github-secret"));

    // 5. Verify & info
    let out = run_cv(&["verify", vault_s, "--password-stdin"], "pw-v1\n");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("OK:"));

    let out = run_cv(&["info", vault_s, "--password-stdin"], "pw-v1\n");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Vault:           Personal"));

    // 6. Change Tier 1 master password
    let out = run_cv(
        &["passwd", vault_s, "--fast-kdf", "--password-stdin"],
        "pw-v1\npw-v2\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !run_cv(&["verify", vault_s, "--password-stdin"], "pw-v1\n")
            .status
            .success()
    );
    assert!(
        run_cv(&["verify", vault_s, "--password-stdin"], "pw-v2\n")
            .status
            .success()
    );

    // 7. Upgrade Tier 1 -> Tier 2 with generated keyfile + new recovery key
    let out = run_cv(
        &[
            "upgrade",
            vault_s,
            "--keyfile",
            keyfile_s,
            "--recovery",
            "--fast-kdf",
            "--password-stdin",
        ],
        "pw-v2\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&keyfile).unwrap().len(), 48);

    let upgrade_out = String::from_utf8_lossy(&out.stdout);
    let rec_line = upgrade_out
        .lines()
        .find(|l| l.contains("klrec1-"))
        .expect("new recovery key missing");
    let new_recovery = rec_line.split(": ").last().unwrap().trim().to_owned();

    // Password-only unlock now fails; keyfile + password succeeds; recovery key succeeds
    assert!(
        !run_cv(&["verify", vault_s, "--password-stdin"], "pw-v2\n")
            .status
            .success()
    );
    let out = run_cv(
        &[
            "get",
            vault_s,
            &item_uuid,
            "--keyfile",
            keyfile_s,
            "--password-stdin",
            "--show-secrets",
        ],
        "pw-v2\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("my-github-secret"));

    let out = run_cv(
        &["verify", vault_s, "--recovery", "--password-stdin"],
        &format!("{new_recovery}\n"),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 8. Change Tier 2 password (requires keyfile)
    let out = run_cv(
        &[
            "passwd",
            vault_s,
            "--keyfile",
            keyfile_s,
            "--fast-kdf",
            "--password-stdin",
        ],
        "pw-v2\npw-v3\n",
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 9. Delete -> list empty -> list --all shows DELETED -> purge -> verify
    let out = run_cv(
        &[
            "delete",
            vault_s,
            &item_uuid,
            "--keyfile",
            keyfile_s,
            "--password-stdin",
        ],
        "pw-v3\n",
    );
    assert!(out.status.success());

    let out = run_cv(
        &["list", vault_s, "--keyfile", keyfile_s, "--password-stdin"],
        "pw-v3\n",
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty());

    let out = run_cv(
        &[
            "list",
            vault_s,
            "--all",
            "--keyfile",
            keyfile_s,
            "--password-stdin",
        ],
        "pw-v3\n",
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("[DELETED]"));

    let out = run_cv(
        &["purge", vault_s, "--keyfile", keyfile_s, "--password-stdin"],
        "pw-v3\n",
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Purged 1"));

    let out = run_cv(
        &[
            "verify",
            vault_s,
            "--keyfile",
            keyfile_s,
            "--password-stdin",
        ],
        "pw-v3\n",
    );
    assert!(out.status.success());
}

#[test]
fn keyfile_gen_refuses_to_overwrite_existing() {
    let dir = tempdir().unwrap();
    let kf = dir.path().join("standalone.keyfile");
    let kf_s = kf.to_str().unwrap();

    let first = run_cv(&["keyfile-gen", kf_s], "");
    assert!(first.status.success());
    let orig = std::fs::read(&kf).unwrap();
    assert_eq!(orig.len(), 48);

    // Second invocation must fail and leave original keyfile untouched
    let second = run_cv(&["keyfile-gen", kf_s], "");
    assert!(!second.status.success());
    assert_eq!(std::fs::read(&kf).unwrap(), orig);
}

#[test]
fn cli_update_history_attach_export_blob_and_kdbx_roundtrip() {
    let dir = tempdir().unwrap();
    let v1 = dir.path().join("v1.kleion");
    let v2 = dir.path().join("v2.kleion");
    let kdbx = dir.path().join("backup.kdbx");
    let att_src = dir.path().join("cert.pem");
    let att_out = dir.path().join("cert_restored.pem");
    std::fs::write(
        &att_src,
        b"-----BEGIN CERT-----\nABC123\n-----END CERT-----\n",
    )
    .unwrap();

    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let kdbx_s = kdbx.to_str().unwrap();
    let att_src_s = att_src.to_str().unwrap();
    let att_out_s = att_out.to_str().unwrap();

    // Init v1
    assert!(
        run_cv(
            &[
                "init",
                v1_s,
                "--name",
                "Primary",
                "--fast-kdf",
                "--password-stdin"
            ],
            "pw1\n",
        )
        .status
        .success()
    );

    // Add item with sensitive --field triggers stderr warning
    let add_out = run_cv(
        &[
            "add",
            v1_s,
            "--password-stdin",
            "--title",
            "App",
            "--field",
            "password=old-pass",
        ],
        "pw1\n",
    );
    assert!(add_out.status.success());
    assert!(String::from_utf8_lossy(&add_out.stderr).contains("Warning: passing sensitive field"));
    let item_uuid = String::from_utf8_lossy(&add_out.stdout).trim().to_owned();

    // Update secret via --prompt-secret
    let upd = run_cv(
        &[
            "update",
            v1_s,
            &item_uuid,
            "--password-stdin",
            "--notes",
            "rotated",
            "--prompt-secret",
        ],
        "pw1\nnew-pass\n",
    );
    assert!(
        upd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&upd.stderr)
    );

    // History shows revision 1 with old-pass when --show-secrets is passed
    let hist = run_cv(
        &[
            "history",
            v1_s,
            &item_uuid,
            "--password-stdin",
            "--show-secrets",
        ],
        "pw1\n",
    );
    assert!(hist.status.success());
    assert!(String::from_utf8_lossy(&hist.stdout).contains("password: old-pass"));

    // Attach file & export-blob back to disk
    let att = run_cv(
        &[
            "attach",
            v1_s,
            &item_uuid,
            att_src_s,
            "--password-stdin",
            "--mime",
            "application/x-pem-file",
        ],
        "pw1\n",
    );
    assert!(
        att.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&att.stderr)
    );

    let exp_blob = run_cv(
        &[
            "export-blob",
            v1_s,
            &item_uuid,
            "cert.pem",
            att_out_s,
            "--password-stdin",
        ],
        "pw1\n",
    );
    assert!(
        exp_blob.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exp_blob.stderr)
    );
    assert_eq!(
        std::fs::read(&att_out).unwrap(),
        std::fs::read(&att_src).unwrap()
    );

    // Export to KDBX4 (prints unrepresentable report for history & attachment)
    let exp_kdbx = run_cv(
        &["export-kdbx", v1_s, kdbx_s, "--password-stdin"],
        "pw1\nkdbx-pw\n",
    );
    assert!(
        exp_kdbx.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exp_kdbx.stderr)
    );
    let exp_stdout = String::from_utf8_lossy(&exp_kdbx.stdout);
    assert!(exp_stdout.contains("Exported 1 item(s)"));
    assert!(exp_stdout.contains("Unrepresentable in KDBX"));

    // Import KDBX4 into a fresh vault v2
    assert!(
        run_cv(
            &[
                "init",
                v2_s,
                "--name",
                "Restored",
                "--fast-kdf",
                "--password-stdin"
            ],
            "pw2\n",
        )
        .status
        .success()
    );
    let imp_kdbx = run_cv(
        &["import-kdbx", v2_s, kdbx_s, "--password-stdin"],
        "pw2\nkdbx-pw\n",
    );
    assert!(
        imp_kdbx.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&imp_kdbx.stderr)
    );
    assert!(String::from_utf8_lossy(&imp_kdbx.stdout).contains("Imported 1 item(s)"));

    let list_v2 = run_cv(&["list", v2_s, "--password-stdin"], "pw2\n");
    assert!(list_v2.status.success());
    assert!(String::from_utf8_lossy(&list_v2.stdout).contains("App"));
}

#[test]
fn short_alias_kl_binary_matches_kleion_cli() {
    let dir = tempdir().unwrap();
    let vault = dir.path().join("alias.kleion");
    let vault_s = vault.to_str().unwrap();

    let v_full = Command::new(env!("CARGO_BIN_EXE_kleion"))
        .arg("--version")
        .output()
        .expect("failed to run kleion --version");
    let v_short = Command::new(env!("CARGO_BIN_EXE_kl"))
        .arg("--version")
        .output()
        .expect("failed to run kl --version");
    assert!(v_full.status.success());
    assert!(v_short.status.success());
    assert_eq!(v_full.stdout, v_short.stdout);

    let mut child = Command::new(env!("CARGO_BIN_EXE_kl"))
        .args([
            "init",
            vault_s,
            "--name",
            "AliasTest",
            "--fast-kdf",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn kl binary");
    child.stdin.as_mut().unwrap().write_all(b"pw-kl\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let list = run_cv(&["list", vault_s, "--password-stdin"], "pw-kl\n");
    assert!(
        list.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list.stderr)
    );
}
