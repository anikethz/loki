//! `run_with_secret` rules from the plan, sent over the socket.

#[path = "../../loki-bridge/tests/common/app.rs"]
mod app;

use std::{
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use app::*;
use loki_app::session::ApprovalAction;
use loki_core::{
    AccessPolicy, EntryDraft, Secret,
    protocol::{ClientKind, ErrorCode, Request, Response, RunOutput},
};
use serde_json::Value;
use uuid::Uuid;

const LIMIT: usize = 64 * 1024;

/// Built by `cargo test -p loki-app` into `<profile>/examples`. Test binaries
/// sit at different depths depending on the Cargo version, so look upwards.
fn probe() -> PathBuf {
    let name = format!("secret_probe{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .unwrap()
        .ancestors()
        .map(|dir| dir.join("examples").join(&name))
        .find(|path| path.is_file())
        .expect("secret_probe is missing; run `cargo test -p loki-app` without --test")
}

struct Runner {
    app: App,
    raw: Raw,
    dir: tempfile::TempDir,
}

impl Runner {
    fn new() -> Runner {
        let app = App::start();
        app.answer(Answer::Approve);
        Runner {
            raw: Raw::hello(ClientKind::Mcp, "runner"),
            app,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn request(&self, id: Uuid, program: impl AsRef<Path>, args: &[&str]) -> Request {
        Request::RunWithSecret {
            id,
            program: program.as_ref().to_str().unwrap().into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            cwd: self.dir.path().to_str().unwrap().into(),
        }
    }

    fn call(&mut self, id: Uuid, program: impl AsRef<Path>, args: &[&str]) -> Response {
        let request = self.request(id, program, args);
        self.raw.call_within(&request, Duration::from_secs(100))
    }

    #[track_caller]
    fn run(&mut self, id: Uuid, program: impl AsRef<Path>, args: &[&str]) -> RunOutput {
        match self.call(id, program, args) {
            Response::RunResult(output) => output,
            other => panic!("expected a result, got {other:?}"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn entry_with_password(&self, password: &str) -> Uuid {
        self.app
            .session
            .with_vault(|v| {
                v.add(EntryDraft {
                    title: "Special".into(),
                    password: Secret::new(password),
                    access: AccessPolicy::Ask.into(),
                    ..EntryDraft::default()
                })
                .unwrap()
            })
            .unwrap()
    }
}

#[track_caller]
fn error_code(response: Response) -> ErrorCode {
    match response {
        Response::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[test]
fn the_password_arrives_on_stdin_and_nowhere_else() {
    isolated("the_password_arrives_on_stdin_and_nowhere_else", || {
        let mut r = Runner::new();
        let password = "p&w d|\"q'%PATH%^<>!$(x)`y`;é€ z";
        let id = r.entry_with_password(password);
        let out = r.run(id, probe(), &["report", "report.json", "extra"]);
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(!out.timed_out && !out.truncated);

        let report: Value =
            serde_json::from_slice(&std::fs::read(r.path("report.json")).unwrap()).unwrap();
        let stdin: Vec<u8> = serde_json::from_value(report["stdin"].clone()).unwrap();
        let stdin = String::from_utf8(stdin).unwrap();
        assert!(
            [
                password.to_string(),
                format!("{password}\n"),
                format!("{password}\r\n")
            ]
            .contains(&stdin),
            "stdin was {stdin:?}"
        );
        assert_eq!(
            report["args"],
            serde_json::json!(["report", "report.json", "extra"])
        );
        for variable in report["env"].as_array().unwrap() {
            let variable = variable.as_str().unwrap();
            assert!(!variable.contains(password), "password in the environment");
            assert!(!variable.contains("p&w d|"), "password in the environment");
        }
        assert_eq!(
            Path::new(report["cwd"].as_str().unwrap())
                .canonicalize()
                .unwrap(),
            r.dir.path().canonicalize().unwrap()
        );
        // Nothing else appeared in the working folder.
        assert_eq!(std::fs::read_dir(r.dir.path()).unwrap().count(), 1);
    });
}

/// Nothing the program printed, and a note saying why.
#[track_caller]
fn assert_withheld(out: &RunOutput, password: &str) {
    for (name, text) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        assert!(
            !text.contains(password),
            "{name} shows the password: {text}"
        );
        for printed in ["plain[", "twice[", "split[", "harmless", "....."] {
            assert!(
                !text.contains(printed),
                "{name} still has program output ({} bytes, has {printed:?})",
                text.len()
            );
        }
    }
    assert!(
        !out.stdout.is_empty() || !out.stderr.is_empty(),
        "nothing says why the output is missing"
    );
}

#[test]
fn an_echoed_password_is_redacted() {
    isolated("an_echoed_password_is_redacted", || {
        let mut r = Runner::new();
        let out = r.run(r.app.allow, probe(), &["echo"]);
        assert_eq!(out.exit_code, Some(0));
        assert_withheld(&out, ALLOW_PW);
        // On one stream only, both are withheld; the exit code still arrives.
        for stream in ["stdout", "stderr"] {
            let out = r.run(r.app.allow, probe(), &["leak", stream, "3"]);
            assert_eq!(out.exit_code, Some(3), "{stream}");
            assert_withheld(&out, ALLOW_PW);
        }
        // Also with a password that needs JSON escaping.
        let password = "a\"b\\c/d é";
        let id = r.entry_with_password(password);
        assert_withheld(&r.run(id, probe(), &["echo"]), password);
    });
}

#[test]
fn truncation_does_not_leave_part_of_the_password() {
    isolated("truncation_does_not_leave_part_of_the_password", || {
        let mut r = Runner::new();
        let n = ALLOW_PW.len();
        let mut failures = Vec::new();
        for offset in [
            LIMIT / 4,
            LIMIT - n,
            LIMIT - 6,
            LIMIT - n / 2,
            LIMIT - n + 1,
            // Printed, though past what would have been returned.
            LIMIT + 10,
            200_000,
        ] {
            let out = r.run(r.app.allow, probe(), &["pad", &offset.to_string()]);
            for text in [&out.stdout, &out.stderr] {
                if text.contains(&ALLOW_PW[..5]) || text.contains(".....") {
                    failures.push((offset, text.len()));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "output returned though the password was printed (offset, bytes): {failures:?}"
        );
    });
}

#[test]
fn a_denied_command_never_starts() {
    isolated("a_denied_command_never_starts", || {
        let mut r = Runner::new();
        r.app.answer(Answer::Deny);
        for id in [r.app.ask, r.app.allow] {
            let response = r.call(id, probe(), &["mark", "ran.txt"]);
            assert_eq!(error_code(response), ErrorCode::Denied);
        }
        // Allow entries still prompt.
        assert_eq!(r.app.prompt_count(), 2);
        thread::sleep(Duration::from_secs(2));
        assert!(!r.path("ran.txt").exists(), "a denied command ran");

        r.app.answer(Answer::Approve);
        r.run(r.app.allow, probe(), &["mark", "ran.txt"]);
        assert_eq!(r.app.prompt_count(), 3);
        assert!(r.path("ran.txt").exists());
    });
}

#[test]
fn nothing_runs_while_locked_or_after_locking() {
    isolated("nothing_runs_while_locked_or_after_locking", || {
        let mut r = Runner::new();
        r.app.answer(Answer::Ignore);
        let session = r.app.session.clone();
        let locker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while session.pending_approval().is_none() {
                assert!(Instant::now() < deadline, "no prompt");
                thread::sleep(Duration::from_millis(10));
            }
            session.lock();
        });
        let response = r.call(r.app.allow, probe(), &["mark", "ran.txt"]);
        locker.join().unwrap();
        assert_eq!(error_code(response), ErrorCode::Locked);
        r.app.answer(Answer::Approve);
        let response = r.call(r.app.allow, probe(), &["mark", "ran.txt"]);
        assert_eq!(error_code(response), ErrorCode::Locked);
        thread::sleep(Duration::from_secs(1));
        assert!(!r.path("ran.txt").exists());
    });
}

#[test]
fn shell_characters_are_plain_text() {
    isolated("shell_characters_are_plain_text", || {
        let mut r = Runner::new();
        let args = [
            "report",
            "report.json",
            "a&echo x>injected",
            "b|more",
            ">redirected",
            "$(whoami)",
            "`id`",
            "%USERNAME%",
            "!PATH!",
            "^",
            "*.txt",
            "",
            "two words",
            "\"quoted\"",
            "trailing\\",
            "C:\\dir with space\\",
            "; exit 1",
            "ünïcode",
        ];
        let out = r.run(r.app.allow, probe(), &args);
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        let report: Value =
            serde_json::from_slice(&std::fs::read(r.path("report.json")).unwrap()).unwrap();
        assert_eq!(report["args"], serde_json::json!(args));
        assert_eq!(std::fs::read_dir(r.dir.path()).unwrap().count(), 1);
        match r.app.last_prompt().action {
            ApprovalAction::RunCommand { args: shown, .. } => assert_eq!(shown, args),
            other => panic!("wrong action {other:?}"),
        }
    });
}

/// A newline is either passed through literally or refused outright; it is never
/// split into a second argument or command.
#[test]
fn a_line_break_in_an_argument_is_literal_or_refused() {
    isolated("a_line_break_in_an_argument_is_literal_or_refused", || {
        let mut r = Runner::new();
        let args = ["report", "report.json", "line\nbreak", "tab\there"];
        match r.call(r.app.allow, probe(), &args) {
            Response::RunResult(_) => {
                let report: Value =
                    serde_json::from_slice(&std::fs::read(r.path("report.json")).unwrap()).unwrap();
                assert_eq!(report["args"], serde_json::json!(args));
            }
            response => {
                assert_eq!(error_code(response), ErrorCode::Invalid);
                assert!(!r.path("report.json").exists());
                assert_eq!(r.app.prompt_count(), 0, "prompted for a refused command");
            }
        }
    });
}

/// Windows runs `.bat` files through `cmd.exe`; arguments must not become commands.
#[cfg(windows)]
#[test]
fn batch_file_arguments_do_not_become_commands() {
    isolated("batch_file_arguments_do_not_become_commands", || {
        let mut r = Runner::new();
        std::fs::write(r.path("tool.bat"), "@echo off\r\necho %1\r\n").unwrap();
        let script = r.path("tool.bat");
        for argument in [
            "a&echo x>injected.txt",
            "a\" & echo x>injected.txt & \"",
            "|echo x>injected.txt",
            "%CMDCMDLINE:~-1%&echo x>injected.txt",
            "a\necho x>injected.txt",
        ] {
            // Refusing to run it is as good as passing it through literally.
            let _ = r.call(r.app.allow, &script, &[argument]);
            assert!(
                !r.path("injected.txt").exists(),
                "{argument:?} was executed"
            );
        }
    });
}

#[test]
fn what_the_prompt_shows_is_what_runs() {
    isolated("what_the_prompt_shows_is_what_runs", || {
        let mut r = Runner::new();
        // A program in the working folder with the name of a system one.
        let name = if cfg!(windows) { "whoami" } else { "id" };
        let planted = r.path(&format!("{name}{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(probe(), &planted).unwrap();
        let out = r.run(r.app.allow, name, &[]);
        let ApprovalAction::RunCommand { program, cwd, .. } = r.app.last_prompt().action else {
            panic!("wrong action")
        };
        assert!(program.is_absolute(), "{program:?}");
        assert_eq!(
            cwd.canonicalize().unwrap(),
            r.dir.path().canonicalize().unwrap()
        );
        let shown_is_planted = program.canonicalize().unwrap() == planted.canonicalize().unwrap();
        let ran_planted = out.stdout.contains("PLANTED-PROGRAM-RAN");
        assert_eq!(
            shown_is_planted, ran_planted,
            "prompt showed {program:?} but the output was {:?}",
            out.stdout
        );
        assert!(
            !ran_planted,
            "a bare program name picked up a file from the client's working folder"
        );

        // A relative path is shown in full.
        std::fs::copy(
            probe(),
            r.path(&format!("local{}", std::env::consts::EXE_SUFFIX)),
        )
        .unwrap();
        let relative = format!(
            ".{}local{}",
            std::path::MAIN_SEPARATOR,
            std::env::consts::EXE_SUFFIX
        );
        match r.call(r.app.allow, &relative, &["ignore"]) {
            Response::RunResult(_) => {
                let ApprovalAction::RunCommand { program, .. } = r.app.last_prompt().action else {
                    panic!("wrong action")
                };
                assert!(program.is_absolute() && program.is_file(), "{program:?}");
            }
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::Invalid),
            other => panic!("{other:?}"),
        }
    });
}

#[test]
fn bad_programs_and_folders_are_errors() {
    isolated("bad_programs_and_folders_are_errors", || {
        let mut r = Runner::new();
        let dir = r.dir.path().to_path_buf();
        for program in [
            PathBuf::from("no-such-program-loki"),
            r.path("missing.exe"),
            dir,
            PathBuf::new(),
        ] {
            let response = r.call(r.app.allow, &program, &[]);
            assert!(
                matches!(response, Response::Error { .. }),
                "{program:?}: {response:?}"
            );
        }
        let response = r.raw.call(&Request::RunWithSecret {
            id: r.app.allow,
            program: probe().to_str().unwrap().into(),
            args: vec!["ignore".into()],
            cwd: r.path("no-such-folder").to_str().unwrap().into(),
        });
        assert!(matches!(response, Response::Error { .. }), "{response:?}");
        assert_eq!(
            error_code(r.call(Uuid::new_v4(), probe(), &["ignore"])),
            ErrorCode::NotFound
        );
    });
}

#[test]
fn exit_codes_are_returned_and_stdin_may_be_ignored() {
    isolated("exit_codes_are_returned_and_stdin_may_be_ignored", || {
        let mut r = Runner::new();
        assert_eq!(
            r.run(r.app.allow, probe(), &["exit", "7"]).exit_code,
            Some(7)
        );
        assert_eq!(r.run(r.app.allow, probe(), &["ignore"]).exit_code, Some(0));
        // A password larger than a pipe buffer, never read.
        let id = r.entry_with_password(&"k".repeat(300_000));
        assert_eq!(r.run(id, probe(), &["ignore"]).exit_code, Some(0));
    });
}

#[test]
fn output_is_limited() {
    isolated("output_is_limited", || {
        let mut r = Runner::new();
        let started = Instant::now();
        let out = r.run(r.app.allow, probe(), &["flood", "4000000"]);
        assert!(out.truncated, "not marked as truncated");
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.stdout.is_empty());
        assert!(
            out.stdout.len() <= LIMIT,
            "stdout {} bytes",
            out.stdout.len()
        );
        assert!(
            out.stderr.len() <= LIMIT,
            "stderr {} bytes",
            out.stderr.len()
        );
        assert!(started.elapsed() < Duration::from_secs(30));
    });
}

#[test]
fn a_command_is_stopped_after_sixty_seconds() {
    isolated("a_command_is_stopped_after_sixty_seconds", || {
        let mut r = Runner::new();
        let started = Instant::now();
        let out = r.run(r.app.allow, probe(), &["sleep", "80", "finished.txt"]);
        let took = started.elapsed();
        assert!(
            (Duration::from_secs(58)..Duration::from_secs(72)).contains(&took),
            "took {took:?}"
        );
        assert!(out.timed_out, "{out:?}");
        assert!(
            out.stdout.contains("started"),
            "output so far is lost: {out:?}"
        );
        thread::sleep(Duration::from_secs(90).saturating_sub(started.elapsed()));
        assert!(
            !r.path("finished.txt").exists(),
            "the command was not killed"
        );
    });
}

#[test]
fn a_leftover_child_cannot_stall_the_reply() {
    isolated("a_leftover_child_cannot_stall_the_reply", || {
        let mut r = Runner::new();
        let started = Instant::now();
        let response = r.call(r.app.allow, probe(), &["orphan", "85"]);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(72), "reply took {took:?}");
        assert!(matches!(response, Response::RunResult(_)), "{response:?}");
    });
}

/// The plan's example, when `qpdf` happens to be installed.
#[test]
fn decrypts_a_pdf_with_qpdf() {
    let qpdf = |args: &[&str], dir: &Path| {
        std::process::Command::new("qpdf")
            .args(args)
            .current_dir(dir)
            .output()
    };
    if qpdf(&["--version"], Path::new(".")).is_err() {
        eprintln!("SKIPPED decrypts_a_pdf_with_qpdf: qpdf is not installed");
        return;
    }
    isolated("decrypts_a_pdf_with_qpdf", || {
        let mut r = Runner::new();
        let dir = r.dir.path().to_path_buf();
        assert!(
            qpdf(&["--empty", "plain.pdf"], &dir)
                .unwrap()
                .status
                .success()
        );
        assert!(
            qpdf(
                &[
                    "--encrypt",
                    ALLOW_PW,
                    ALLOW_PW,
                    "256",
                    "--",
                    "plain.pdf",
                    "locked.pdf"
                ],
                &dir
            )
            .unwrap()
            .status
            .success()
        );
        let out = r.run(
            r.app.allow,
            "qpdf",
            &["--password-file=-", "--decrypt", "locked.pdf", "out.pdf"],
        );
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(r.path("out.pdf").is_file());
    });
}

/// Nothing may be run, or even asked about, for a path that is not an ordinary
/// local one.
#[cfg(windows)]
#[test]
fn network_and_device_paths_are_refused_before_any_prompt() {
    isolated(
        "network_and_device_paths_are_refused_before_any_prompt",
        || {
            let mut r = Runner::new();
            let probe = probe();
            let local = probe.to_str().unwrap();
            let dir = r.dir.path().to_str().unwrap().to_string();
            let marker = r.path("ran.txt").to_str().unwrap().to_string();
            let share = |p: &str| p.replacen(':', "$", 1);
            let programs = [
                format!(r"\\?\{local}"),
                format!(r"\\.\{local}"),
                format!("//?/{}", local.replace('\\', "/")),
                format!(r"\\localhost\{}", share(local)),
                format!(r"\\127.0.0.1\{}", share(local)),
                format!("//localhost/{}", share(local).replace('\\', "/")),
                format!(r"\\?\UNC\localhost\{}", share(local)),
                r"\\127.0.0.1\loki-no-such-share\tool.exe".to_string(),
                r"\\.\pipe\loki-no-such-pipe".to_string(),
            ];
            let folders = [
                format!(r"\\?\{dir}"),
                format!(r"\\.\{dir}"),
                format!("//?/{}", dir.replace('\\', "/")),
                format!(r"\\localhost\{}", share(&dir)),
                r"\\127.0.0.1\loki-no-such-share".to_string(),
            ];
            let cases = programs
                .iter()
                .map(|p| (p.as_str(), dir.as_str()))
                .chain(folders.iter().map(|d| (local, d.as_str())));
            let mut wrong = Vec::new();
            for (program, cwd) in cases {
                let prompts = r.app.prompt_count();
                let response = r.raw.call(&Request::RunWithSecret {
                    id: r.app.allow,
                    program: program.into(),
                    args: vec!["mark".into(), marker.clone()],
                    cwd: cwd.into(),
                });
                if !matches!(response, Response::Error { .. }) || r.app.prompt_count() != prompts {
                    wrong.push(format!(
                        "program {program} cwd {cwd}: prompted {}, {response:?}",
                        r.app.prompt_count() != prompts
                    ));
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
            assert!(!r.path("ran.txt").exists());
        },
    );
}

#[cfg(windows)]
#[test]
fn only_exe_programs_are_run() {
    isolated("only_exe_programs_are_run", || {
        let mut r = Runner::new();
        // Real executables under other names, and scripts.
        for name in ["tool.com", "tool.scr", "tool.dat", "tool", "tool.exe.txt"] {
            std::fs::copy(probe(), r.path(name)).unwrap();
        }
        for name in ["run.bat", "run.cmd"] {
            std::fs::write(r.path(name), "@echo off\r\necho x>ran.txt\r\n").unwrap();
        }
        std::fs::write(r.path("run.ps1"), "'x' > ran.txt").unwrap();
        std::fs::write(r.path("run.vbs"), "WScript.Quit").unwrap();
        let mut wrong = Vec::new();
        for name in [
            "tool.com",
            "tool.scr",
            "tool.dat",
            "tool",
            "tool.exe.txt",
            "run.bat",
            "run.cmd",
            "run.ps1",
            "run.vbs",
            "RUN.BAT",
            "run.bat.",
            "run.bat ",
            "run.cmd::$DATA",
        ] {
            let prompts = r.app.prompt_count();
            let program = r.path(name);
            let response = r.call(r.app.allow, &program, &["mark", "ran.txt"]);
            if !matches!(response, Response::Error { .. }) || r.app.prompt_count() != prompts {
                wrong.push(format!("{name:?}: {response:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert!(!r.path("ran.txt").exists());
        // The ending is what counts, in any case of letters.
        std::fs::copy(probe(), r.path("UPPER.EXE")).unwrap();
        let program = r.path("UPPER.EXE");
        assert_eq!(r.run(r.app.allow, program, &["ignore"]).exit_code, Some(0));
    });
}

#[test]
fn hanging_up_withdraws_the_prompt_and_nothing_runs() {
    isolated("hanging_up_withdraws_the_prompt_and_nothing_runs", || {
        let r = Runner::new();
        let request = r.request(r.app.allow, probe(), &["mark", "ran.txt"]);
        let id = r.app.hang_up_during_prompt(&request);
        // An answer that comes too late starts nothing.
        r.app.session.resolve(id, true);
        thread::sleep(Duration::from_secs(2));
        assert!(!r.path("ran.txt").exists());
    });
}
