//! A platform runs barry unattended inside a sandbox of its own: with a key,
//! a prompt and limits from the config file, and nobody to approve anything.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_testkit::{FakeLlm, Reply};

const UNATTENDED: &str = "[sandbox]\nunsandboxed = true\n[approvals]\nheadless = 'allow'\n";

struct Run {
    out: std::process::Output,
    dir: tempfile::TempDir,
    llm: FakeLlm,
}

impl Run {
    fn exists(&self, name: &str) -> bool {
        self.dir.path().join(name).exists()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }

    fn session_log(&self) -> String {
        std::fs::read_dir(self.dir.path().join("state/barry/sessions"))
            .expect("session dir")
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect()
    }

    fn system_prompt(&self) -> String {
        self.llm.requests()[0]["messages"][0]["content"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

fn tool(name: &str, arguments: serde_json::Value) -> Reply {
    Reply::Tool {
        name: name.to_string(),
        arguments,
    }
}

fn bash(command: &str) -> Reply {
    tool("bash", serde_json::json!({ "command": command }))
}

fn done() -> Reply {
    Reply::Text {
        content: "done".to_string(),
    }
}

async fn run(config: &str, args: &[&str], replies: Vec<Reply>) -> Run {
    let dir = tempfile::tempdir().expect("tempdir");
    let llm = FakeLlm::start(replies).await;
    let file = dir.path().join("config.toml");
    std::fs::write(&file, config).unwrap();
    std::fs::write(dir.path().join("AGENTS.md"), "Indent with tabs.").unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_barry"))
        .env("BARRY_CONFIG", &file)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("BARRY_BASE_URL", llm.uri())
        .env("PLATFORM_KEY", "run-secret-1")
        .current_dir(dir.path())
        .args(["-p", "go"])
        .args(args)
        .output()
        .await
        .expect("barry runs");
    Run { out, dir, llm }
}

/// Given headless approvals are allowed, when the model runs commands no rule
/// lists, then they run and the audit log says which setting approved them.
#[tokio::test(flavor = "multi_thread")]
async fn commands_that_would_ask_run_and_are_logged() {
    let r = run(
        UNATTENDED,
        &[],
        vec![bash("mkdir made && touch made/a.txt"), done()],
    )
    .await;

    assert_eq!(r.out.status.code(), Some(0), "{:?}", r.out);
    assert!(r.exists("made/a.txt"));
    assert!(r.session_log().contains("rule:approvals.headless"));
}

/// Given headless approvals are allowed, when a command matches a deny rule,
/// then it still does not run.
#[tokio::test(flavor = "multi_thread")]
async fn deny_rules_still_apply() {
    let config = format!(
        "{UNATTENDED}[[rule]]\nid = 'no-touch'\nmatch = 'touch a.txt'\ndecision = 'deny'\n"
    );
    // One rule of the user's and one of barry's own.
    for command in ["touch a.txt", "touch a.txt && sudo true"] {
        let r = run(&config, &[], vec![bash(command), done()]).await;

        assert_eq!(r.out.status.code(), Some(5), "{command}: {:?}", r.out);
        assert!(!r.exists("a.txt"), "{command}");
    }
}

/// Given headless approvals are allowed, when a read-denied file is asked for,
/// then its contents never reach the model.
#[tokio::test(flavor = "multi_thread")]
async fn read_deny_still_applies() {
    let secret = tempfile::tempdir().unwrap();
    let path = secret.path().join("key");
    std::fs::write(&path, "top-secret-content").unwrap();
    let config = format!(
        "{UNATTENDED}[fs]\nread_deny = ['{}']\n",
        secret.path().display()
    );
    let r = run(
        &config,
        &[],
        vec![tool("read", serde_json::json!({ "path": path })), done()],
    )
    .await;

    assert_eq!(r.out.status.code(), Some(5), "{:?}", r.out);
    let sent = serde_json::to_string(&r.llm.requests()).unwrap();
    assert!(!sent.contains("top-secret-content"));
}

/// Given an approval file as well, then the file's narrower list decides.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_file_is_not_widened() {
    let list = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        list.path(),
        "[[allow]]\ntool = 'bash'\ncommand = 'touch listed.txt'\n",
    )
    .unwrap();
    let r = run(
        UNATTENDED,
        &["--approval-file", list.path().to_str().unwrap()],
        vec![bash("touch other.txt"), done()],
    )
    .await;

    assert!(!r.exists("other.txt"));
}

/// Given a value that is neither allow nor deny, then nothing runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_misspelt_approval_setting_exits_2() {
    let r = run("[approvals]\nheadless = 'alow'\n", &[], vec![]).await;

    assert_eq!(r.out.status.code(), Some(2), "{:?}", r.out);
    assert!(r.stderr().contains("headless"), "{}", r.stderr());
}

/// Given a model profile, then its id, key and output limit are what the
/// provider sees, whether it is the default or named with --model.
#[tokio::test(flavor = "multi_thread")]
async fn a_model_profile_is_used() {
    let profile = "[models.main]\nid = 'org/big'\napi_key_env = 'PLATFORM_KEY'\nmax_output_tokens = 1234\ncontext_window = 100000\n";
    let default = format!("default_model = 'main'\n{profile}");
    for (config, args) in [
        (default.as_str(), vec![]),
        (profile, vec!["--model", "main"]),
    ] {
        let r = run(config, &args, vec![done()]).await;

        assert_eq!(r.out.status.code(), Some(0), "{:?}", r.out);
        assert_eq!(
            r.llm.last_auth_header().as_deref(),
            Some("Bearer run-secret-1")
        );
        assert_eq!(r.llm.requests()[0]["model"], "org/big");
        assert_eq!(r.llm.requests()[0]["max_tokens"], 1234);
    }
}

/// Given limits no run could work with, then nothing runs.
#[tokio::test(flavor = "multi_thread")]
async fn limits_that_cannot_work_exit_2() {
    for config in [
        "max_turns = 0\n",
        "[models.m]\nid = ''\n",
        "[models.m]\nid = 'x'\ncontext_window = 16000\n",
        "[models.m]\nid = 'x'\nmax_output_tokens = 0\n",
        "system_prompt = ' '\n",
    ] {
        let r = run(config, &[], vec![]).await;
        assert_eq!(r.out.status.code(), Some(2), "{config}: {:?}", r.out);
    }
}

/// Given `max_turns`, when the model does not finish in time, then the run
/// stops there and says so.
#[tokio::test(flavor = "multi_thread")]
async fn max_turns_is_configurable() {
    let r = run("max_turns = 2\n", &[], vec![bash("ls"), bash("ls")]).await;

    assert_eq!(r.out.status.code(), Some(3), "{:?}", r.out);
    assert_eq!(r.llm.requests().len(), 2);
    assert!(r.stderr().contains("turn limit reached"), "{}", r.stderr());
}

/// Given a system prompt, then it replaces barry's own, and the project's
/// AGENTS.md still follows it.
#[tokio::test(flavor = "multi_thread")]
async fn the_system_prompt_can_be_replaced() {
    let r = run(
        "system_prompt = '''Say \"$HOME\" & be brief.'''\n",
        &[],
        vec![done()],
    )
    .await;
    let prompt = r.system_prompt();
    assert!(prompt.starts_with("Say \"$HOME\" & be brief."), "{prompt}");
    assert!(!prompt.contains("You are barry"), "{prompt}");
    assert!(prompt.contains("Indent with tabs."), "{prompt}");
}

/// Given a provider that refuses and says why, then the person reads that, and
/// never the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_explained_without_the_key() {
    for status in [400, 401, 403] {
        let r = run(
            "default_model = 'm'\n[models.m]\nid = 'm'\napi_key_env = 'PLATFORM_KEY'\n",
            &[],
            vec![Reply::Error {
                status,
                message: "the provider is not set up (key run-secret-1)".to_string(),
            }],
        )
        .await;

        assert_eq!(r.out.status.code(), Some(1), "{:?}", r.out);
        let stderr = r.stderr();
        assert!(stderr.contains("the provider is not set up"), "{stderr}");
        assert!(!stderr.contains("run-secret-1"), "{stderr}");
    }
}

/// Given a profile with its own server or key, when another provider is
/// selected, then nothing runs: credentials never go to a host they were not
/// meant for.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_with_its_own_server_does_not_fit_another_provider() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(
        &file,
        "default_model = 'm'\n[models.m]\nid = 'm'\nbase_url = 'http://127.0.0.1:9/v1'\n",
    )
    .unwrap();
    for provider in ["anthropic", "codex"] {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_barry"))
            .env("BARRY_CONFIG", &file)
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("BARRY_PROVIDER", provider)
            .current_dir(dir.path())
            .args(["-p", "go"])
            .output()
            .await
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains(provider) && err.contains("base_url"), "{err}");
    }
}

/// Given a profile that only fits the OpenAI-compatible provider, when
/// `/provider` cannot switch, then the REPL still reports the old provider.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_switch_that_fails_changes_nothing() {
    use tokio::io::AsyncWriteExt as _;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(
        &file,
        "default_model = 'm'\n[models.m]\nid = 'm'\nbase_url = 'http://127.0.0.1:9/v1'\n",
    )
    .unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_barry"))
        .env("BARRY_CONFIG", &file)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env_remove("BARRY_PROVIDER")
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(b"/provider anthropic\n/provider\n/exit\n")
        .await
        .unwrap();
    drop(stdin);
    let out = child.wait_with_output().await.unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("provider: openai"), "{text}");
    assert!(!text.contains("provider: anthropic"), "{text}");
}

/// Given commands run without the OS sandbox, when one looks for barry's API
/// key, then it is in neither its own environment nor barry's, while other
/// variables are still there.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_cannot_read_the_api_key() {
    let config = format!(
        "default_model = 'm'\n{UNATTENDED}[models.m]\nid = 'm'\napi_key_env = 'PLATFORM_KEY'\n"
    );
    let look = "env; tr '\\0' '\\n' < /proc/$PPID/environ; ps eww $PPID; true";
    let r = run(&config, &[], vec![bash(look), done()]).await;

    assert_eq!(r.out.status.code(), Some(0), "{:?}", r.out);
    let auth = r.llm.last_auth_header();
    assert_eq!(auth.as_deref(), Some("Bearer run-secret-1"));
    let seen = r.llm.requests()[1]["messages"].to_string();
    assert!(seen.contains("BARRY_BASE_URL"), "{seen}");
    assert!(!seen.contains("run-secret-1"), "{seen}");
}
