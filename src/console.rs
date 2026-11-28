use std::fmt::{Arguments, Display};
use std::io::{IsTerminal, Write, stderr, stdin, stdout}; // writeln: a closed pipe must not panic

use windows::Win32::System::Console::{
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleProcessList, GetStdHandle,
    STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const GRAY: &str = "\x1b[90m";

const INFO: &str = "[*]";
const GOOD: &str = "[+]";
const WARN: &str = "[!]";
const FAIL: &str = "[-]";

const TAG_WIDTH: usize = 10;
const DEBUG_WIDTH: usize = 110;

pub(crate) struct Console {
    debug: bool,
    stdout_color: bool,
    stderr_color: bool,
}

impl Console {
    pub(crate) fn new(debug: bool) -> Self {
        Self {
            debug,
            stdout_color: stdout().is_terminal() && enable_color(STD_OUTPUT_HANDLE),
            stderr_color: stderr().is_terminal() && enable_color(STD_ERROR_HANDLE),
        }
    }

    pub(crate) fn is_debug(&self) -> bool {
        self.debug
    }

    pub(crate) fn banner(&self) {
        let version = format!("mempe {}", env!("CARGO_PKG_VERSION"));
        match self.stdout_color {
            true => self.print(format_args!("{BOLD}{version}{RESET}")),
            false => self.print(format_args!("{version}")),
        }
    }

    pub(crate) fn info(&self, message: Arguments<'_>) {
        if !self.debug {
            self.marked(CYAN, INFO, message);
        }
    }

    pub(crate) fn good(&self, message: Arguments<'_>) {
        if !self.debug {
            self.marked(GREEN, GOOD, message);
        }
    }

    pub(crate) fn done(&self) {
        self.marked(GREEN, GOOD, format_args!("done"));
    }

    pub(crate) fn partial(&self, reasons: &[String]) {
        let plain = |reason: &String| match reason.split_once('=') {
            Some((what, count)) => format!("{} ({count})", what.replace('_', " ")),
            None => reason.replace('_', " "),
        };
        let reasons = match self.debug {
            true => reasons.join(" "),
            false => reasons.iter().map(plain).collect::<Vec<_>>().join(", "),
        };
        self.marked(YELLOW, WARN, format_args!("partial: {reasons}"));
    }

    pub(crate) fn error(&self, message: Arguments<'_>) {
        let message = printable(message);
        if self.stderr_color {
            let _ = writeln!(stderr(), "{RED}{FAIL}{RESET} {message}");
        } else {
            let _ = writeln!(stderr(), "{FAIL} {message}");
        }
    }

    pub(crate) fn debug(&self, tag: &str, fields: &[String]) {
        self.tagged(GRAY, tag, fields);
    }

    pub(crate) fn warn(&self, fields: &[String]) {
        self.tagged(YELLOW, "warn", fields);
    }

    pub(crate) fn hold_if_alone(&self) {
        let mut processes = [0u32; 2];
        let alone = unsafe { GetConsoleProcessList(&mut processes) } == 1; // own console: the window closes with mempe
        if alone && stdin().is_terminal() {
            let _ = writeln!(stdout(), "\nPress Enter to close");
            let _ = stdin().read_line(&mut String::new());
        }
    }

    fn tagged(&self, color: &str, tag: &str, fields: &[String]) {
        if !self.debug || fields.is_empty() {
            return;
        }

        let tag = format!("[{tag}]");
        let tag = format!("{tag:<TAG_WIDTH$}");
        let mut line = String::new();
        for field in fields {
            if !line.is_empty() && line.len() + field.len() + 1 > DEBUG_WIDTH {
                self.marked(color, &tag, format_args!("{line}"));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(field);
        }
        self.marked(color, &tag, format_args!("{line}"));
    }

    fn marked(&self, color: &str, marker: &str, message: Arguments<'_>) {
        let message = printable(message);
        match self.stdout_color {
            true => self.print(format_args!("{color}{marker}{RESET} {message}")),
            false => self.print(format_args!("{marker} {message}")),
        }
    }

    fn print(&self, line: Arguments<'_>) {
        let _ = writeln!(stdout(), "{line}");
    }
}

fn printable(message: impl Display) -> String {
    message
        .to_string()
        .replace(|c: char| c.is_control() && c != '\n' && c != '\t', "?") // the target's text: no escape sequences
}

fn enable_color(handle_name: windows::Win32::System::Console::STD_HANDLE) -> bool {
    let Ok(handle) = (unsafe { GetStdHandle(handle_name) }) else {
        return false;
    };

    let mut mode = Default::default();

    if unsafe { GetConsoleMode(handle, &mut mode) }.is_err() {
        return false;
    }

    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) }.is_ok()
}
