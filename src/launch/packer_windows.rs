use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    BM_CLICK, DC_HASDEFID, DM_GETDEFID, EnumWindows, GetClassNameW, GetClientRect, GetDlgItem,
    GetWindowThreadProcessId, IDOK, IsWindowVisible, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
    WM_LBUTTONDOWN, WM_LBUTTONUP,
};
use windows::core::BOOL;

const DIALOG_CLASS: &str = "#32770";
const MK_LBUTTON: usize = 1;
const ANSWER_MS: u32 = 100;
const POLL: Duration = Duration::from_millis(100);
const CLASS_CHARS: usize = 64;

pub(super) struct PackerWindows {
    pid: u32,
    next: Instant,
    answered: BTreeSet<isize>,
}

impl PackerWindows {
    pub(super) fn new(pid: u32) -> Self {
        Self {
            pid,
            next: Instant::now(),
            answered: BTreeSet::new(),
        }
    }

    pub(super) fn count(&self) -> usize {
        self.answered.len()
    }

    pub(super) fn answer(&mut self) {
        let now = Instant::now();
        if now < self.next {
            return;
        }

        self.next = now + POLL;
        for window in visible_windows(self.pid) {
            match is_dialog(window) {
                true => press_default_button(window),
                false => click(window),
            }
            self.answered.insert(window.0 as isize);
        }
    }
}

struct Search {
    pid: u32,
    found: Vec<HWND>,
}

fn visible_windows(pid: u32) -> Vec<HWND> {
    let mut search = Search {
        pid,
        found: Vec::new(),
    };
    let _ = unsafe { EnumWindows(Some(visit), LPARAM(&raw mut search as isize)) };
    search.found
}

unsafe extern "system" fn visit(window: HWND, search: LPARAM) -> BOOL {
    let search = unsafe { &mut *(search.0 as *mut Search) };
    let mut owner = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&raw mut owner)) };

    if owner == search.pid && unsafe { IsWindowVisible(window) }.as_bool() {
        search.found.push(window);
    }
    BOOL(1)
}

fn is_dialog(window: HWND) -> bool {
    let mut class = [0u16; CLASS_CHARS];
    let length = unsafe { GetClassNameW(window, &mut class) };
    let length = usize::try_from(length).unwrap_or_default();

    String::from_utf16_lossy(&class[..length.min(CLASS_CHARS)]) == DIALOG_CLASS
}

fn send(window: HWND, message: u32, wparam: usize, lparam: isize) -> usize {
    let mut result = 0usize;
    unsafe {
        SendMessageTimeoutW(
            window,
            message,
            WPARAM(wparam),
            LPARAM(lparam),
            SMTO_ABORTIFHUNG,
            ANSWER_MS,
            Some(&raw mut result),
        )
    };
    result
}

fn press_default_button(dialog: HWND) {
    let answer = send(dialog, DM_GETDEFID, 0, 0);
    let id = match (answer >> 16) as u32 == DC_HASDEFID {
        true => (answer & 0xFFFF) as i32,
        false => IDOK.0,
    };

    if let Ok(button) = unsafe { GetDlgItem(Some(dialog), id) } {
        send(button, BM_CLICK, 0, 0);
    }
}

fn click(window: HWND) {
    let mut client = RECT::default();
    if unsafe { GetClientRect(window, &raw mut client) }.is_err() {
        return;
    }

    let x = (client.right / 2) as isize & 0xFFFF;
    let y = (client.bottom / 2) as isize & 0xFFFF;
    send(window, WM_LBUTTONDOWN, MK_LBUTTON, y << 16 | x);
    send(window, WM_LBUTTONUP, 0, y << 16 | x);
}
