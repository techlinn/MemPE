#[cfg(not(windows))]
compile_error!("mempe reads and starts windows processes, so it builds only for windows");

macro_rules! counters {
    ($name:ident $(($nested:ident: $kind:ident))? { $($field:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Default)]
        pub(crate) struct $name {
            $(pub(crate) $nested: $kind,)?
            $(pub(crate) $field: usize,)*
        }

        impl $name {
            pub(crate) fn add(&mut self, other: &Self) {
                $(self.$nested.add(&other.$nested);)?
                $(self.$field = self.$field.saturating_add(other.$field);)*
            }
        }
    };
}

mod capture;
mod cli;
mod console;
mod detect;
mod dump;
mod error;
mod import_recovery;
mod launch;
mod packers;
mod pe;
mod process;
mod rebuild;
mod report;
mod unpack;

use std::process::ExitCode;
use std::time::Duration;

use cli::{Command, Request};
use console::Console;
use dump::DumpOutcome;
use dump::output_folder::{self, OutputFolder};
pub(crate) use error::{AppError, AppResult, win32_status, windows_error};
use launch::Session;
use packers::LayoutBasis;
use process::{ProcessId, TargetProcess};
use report::{
    render_analysis, render_capture, render_detect, render_findings, render_launch, render_output,
    render_target, render_verdict,
};

#[repr(u8)]
enum Exit {
    Usage = 1,
    Failed = 2,
    Partial = 3,
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit as u8)
    }
}

fn main() -> ExitCode {
    let (console, code) = start();

    console.hold_if_alone();
    code
}

fn start() -> (Console, ExitCode) {
    match cli::parse(std::env::args_os()) {
        Ok(None) => {
            print!("{}", cli::HELP);
            (Console::new(false), ExitCode::SUCCESS)
        }
        Ok(Some(request)) => {
            let console = Console::new(request.debug);
            console.banner();

            let code = match &request.command {
                Command::Detect(path) => detect_file(&console, path),
                _ => {
                    process::enable_debug_privilege();
                    run(&console, request)
                }
            };
            (console, code)
        }
        Err(error) => {
            let console = Console::new(false);
            console.error(format_args!("{error}"));
            eprintln!("\n{}", cli::HELP);
            (console, Exit::Usage.into())
        }
    }
}

fn detect_file(console: &Console, path: &std::path::Path) -> ExitCode {
    match detect::inspect(path) {
        Ok(found) => {
            render_detect(console, path, &found);
            ExitCode::SUCCESS
        }
        Err(error) => {
            console.error(format_args!("{error}"));
            Exit::Failed.into()
        }
    }
}

fn run(console: &Console, request: Request) -> ExitCode {
    let Request {
        command,
        entry_point,
        raw_regions,
        only,
        timeout,
        folder,
        debug: _,
    } = request;

    let watched = matches!(&command, Command::Watch(_));
    let mut output = match output_folder::prepare(folder) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            console.info(format_args!("cancelled"));
            return Exit::Usage.into();
        }
        Err(error) => {
            console.error(format_args!("{error}"));
            return Exit::Failed.into();
        }
    };

    let (target, session) = match find_target(console, command, timeout) {
        Ok(found) => found,
        Err(error) => {
            console.error(format_args!("{error}"));
            return Exit::Failed.into();
        }
    };

    render_target(console, &target);

    let target = match watched {
        true => {
            render_stability(console, &target);
            let fresh = process::query(target.pid).ok();
            fresh
                .filter(|fresh| fresh.created == target.created)
                .unwrap_or(target)
        }
        false => target,
    };

    let capture = match capture::capture(&target, raw_regions) {
        Ok(capture) => capture,
        Err(error) => {
            console.error(format_args!("capture: {error}"));
            return Exit::Failed.into();
        }
    };

    render_capture(console, &capture, session.is_some());

    let mut outcome = dump::build(
        &target,
        capture,
        entry_point.or_else(|| session.as_ref().and_then(Session::entry_point)),
        only.as_ref(),
        &mut output,
    )
    .finish();
    outcome.stopped_without_packer = session
        .as_ref()
        .is_some_and(|session| session.basis == LayoutBasis::NoPacker);

    report_dump(console, &output, &outcome)
}

fn render_stability(console: &Console, target: &TargetProcess) {
    match capture::wait_until_stable(target) {
        Ok(info) => console.debug(
            "stable",
            &[
                format!("settled={}", u8::from(info.settled)),
                format!("ms={}", info.elapsed.as_millis()),
            ],
        ),
        Err(error) => console.warn(&[format!("stability_check=failed:{error}")]),
    }
}

fn report_dump(console: &Console, output: &OutputFolder, outcome: &DumpOutcome) -> ExitCode {
    render_output(console, output, outcome);
    render_analysis(console, outcome);
    render_findings(console, outcome);
    render_verdict(console, outcome);

    match outcome.is_complete() {
        true => ExitCode::SUCCESS,
        false if outcome.artifacts.is_empty() => Exit::Failed.into(),
        false => Exit::Partial.into(),
    }
}

fn find_target(
    console: &Console,
    command: Command,
    timeout: Duration,
) -> AppResult<(TargetProcess, Option<Session>)> {
    match command {
        Command::Launch(path) => {
            let session = launch::launch(&path, timeout)?;
            render_launch(console, &path, &session);

            let target = session.target()?;
            Ok((target, Some(session)))
        }
        Command::Pid(pid) => Ok((process::query(ProcessId::from(pid))?, None)),
        Command::Watch(name) => {
            console.info(format_args!("waiting for {name}"));
            console.debug("watch", &[format!("name={name}")]);

            let target = process::watch(&name, &mut |pid, error| {
                console.info(format_args!("watch_unreachable={}:{error}", pid.get()));
            })?;
            Ok((target, None))
        }
        Command::Detect(_) => Err(AppError::new(
            "--detect reads a file and does not start or attach to a process",
        )),
    }
}
