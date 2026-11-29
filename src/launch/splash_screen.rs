use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetClientRect, GetWindowThreadProcessId, IsWindowVisible,
    SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_LBUTTONDOWN,
};
use windows::core::BOOL;

const SPLASH_CLASS: &str = "SplashClassName"; // oreans splash window
const MOUSE_LEFT: usize = 1; // MK_LBUTTON
const ANSWER_MS: u32 = 100;
const POLL: Duration = Duration::from_millis(100);
const CLASS_CHARS: usize = 64;

// the oreans boot waits for a click on its splash
pub(super) struct Splash {
    pid: u32,
    next: Instant,
    pub(super) clicked: bool,
}

impl Splash {
    pub(super) fn new(pid: u32) -> Self {
        Self {
            pid,
            next: Instant::now(),
            clicked: false,
        }
    }

    pub(super) fn poke(&mut self) {
        let now = Instant::now();
        if now < self.next {
            return;
        }

        self.next = now + POLL;
        for window in splash_windows(self.pid) {
            click(window);
            self.clicked = true;
        }
    }
}

struct Search {
    pid: u32,
    found: Vec<HWND>,
}

fn splash_windows(pid: u32) -> Vec<HWND> {
    let mut search = Search {
        pid,
        found: Vec::new(),
    };
    let _ = unsafe { EnumWindows(Some(visit), LPARAM(&raw mut search as isize)) };
    search.found
}

unsafe extern "system" fn visit(window: HWND, search: LPARAM) -> BOOL {
    // SAFETY: lparam is the &mut Search splash_windows lent EnumWindows for this call
    let search = unsafe { &mut *(search.0 as *mut Search) };
    let mut owner = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&raw mut owner)) };

    if owner == search.pid && unsafe { IsWindowVisible(window) }.as_bool() && is_splash(window) {
        search.found.push(window);
    }
    BOOL(1)
}

fn is_splash(window: HWND) -> bool {
    let mut class = [0u16; CLASS_CHARS];
    let length = unsafe { GetClassNameW(window, &mut class) };
    let length = usize::try_from(length).unwrap_or_default();

    String::from_utf16_lossy(&class[..length.min(CLASS_CHARS)]) == SPLASH_CLASS
}

// timed, the target may sit at a debug event
fn click(window: HWND) {
    let mut client = RECT::default();
    if unsafe { GetClientRect(window, &raw mut client) }.is_err() {
        return;
    }

    let x = (client.right / 2) as isize & 0xFFFF;
    let y = (client.bottom / 2) as isize & 0xFFFF;
    unsafe {
        SendMessageTimeoutW(
            window,
            WM_LBUTTONDOWN,
            WPARAM(MOUSE_LEFT),
            LPARAM(y << 16 | x),
            SMTO_ABORTIFHUNG,
            ANSWER_MS,
            None,
        )
    };
}
