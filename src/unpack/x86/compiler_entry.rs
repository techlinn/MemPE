use std::ops::Range;

use iced_x86::{FlowControl, Instruction, Mnemonic};

use super::branches::{fixed_address, instructions, rel32_target, set_rel32_target};
use crate::pe::bytes::read_u32;
use crate::pe::{PeKind, PeModel};
use crate::unpack::tables::{Search, sole};
use crate::unpack::x86::opcodes::PUSH_IMM32;
use crate::unpack::{find_patterns, hex, pattern_at};

// msvc 2005+
const MSVC_ENTRY_X64: &str = hex("48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??"); // msvc mainCRTStartup
const MSVC_CALL_X64: usize = 4; // after sub rsp, 28h
const MSVC_STUB_X86: &str = hex("E8 ?? ?? ?? ?? E9 ?? ?? ?? ??"); // __security_init_cookie, jmp __scrt_common_main_seh
const MSVC_INLINED_X86: &str = hex("E8 ?? ?? ?? ?? 6A ?? 68 ?? ?? ?? ?? E8"); // windows builds: cookie, then the body in place
const MSVC_JUMP_X64: usize = 13; // to __scrt_common_main_seh
const MSVC_JUMP_X86: usize = 5;
const MSVC_MAIN_REACH: usize = 0x400;
// _DllMainCRTStartup
const MSVC_DLL_ENTRY_X64: &str = hex(concat!(
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B F8 8B DA 48 8B F1 83 FA 01 75 05 ",
    "E8 ?? ?? ?? ?? 4C 8B C7 8B D3 48 8B CE 48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F ",
    "E9 ?? ?? ?? ??",
));
const MSVC_DLL_CALL_X64: usize = 0x1C;
const MSVC_DLL_DISPATCH_X64: usize = 0x38;
const MSVC_DLL_ENTRY_X86: &str = hex(concat!(
    "55 8B EC 83 7D 0C 01 75 05 E8 ?? ?? ?? ?? FF 75 10 FF 75 0C FF 75 08 E8 ?? ?? ?? ?? ",
    "83 C4 0C 5D C2 0C 00",
));
const MSVC_DLL_CALL_X86: usize = 9;
const MSVC_DLL_DISPATCH_X86: usize = 0x17;
pub(crate) const MSVC_STARTUP_IMPORTS: &[&str] = &[
    "_cexit",
    "_c_exit",
    "_exit",
    "exit",
    "_get_initial_narrow_environment",
    "_get_initial_wide_environment",
    "_initterm",
    "_initterm_e",
    "_register_thread_local_exe_atexit_callback",
    "__p___argc",
    "__p___argv",
    "__p___wargv",
];
const COOKIE_X86: [u8; 4] = 0xBB40_E64E_u32.to_le_bytes(); // msvc's default security cookie
const COOKIE_X64: [u8; 8] = 0x0000_2B99_2DDF_A232_u64.to_le_bytes();
const COOKIE_REACH: usize = 0x80;

// mingw-w64: store __mingw_app_type, then __tmainCRTStartup
const MINGW_X64: &str =
    hex("48 83 EC 28 48 8B 05 ?? ?? ?? ?? C7 00 ?? 00 00 00 E8 ?? ?? ?? ?? 90 90 48 83 C4 28 C3");
const MINGW_APP_TYPE_X64: usize = 13;
const MINGW_X86: &str = hex("C7 05 ?? ?? ?? ?? ?? 00 00 00 E9 ?? ?? ?? ??");
const MINGW_APP_TYPE_X86: usize = 6;
const MINGW_JUMP_X86: usize = 10;
const MINGW_CONSOLE: u8 = 0; // __mingw_app_type values
const MINGW_GUI: u8 = 1;
const TEB_SELF_X86: [u8; 6] = [0x64, 0xA1, 0x18, 0x00, 0x00, 0x00]; // mov eax, fs:[18h]
const LOCK_CMPXCHG: [u8; 3] = [0xF0, 0x0F, 0xB1];
const STARTUP_LOCK_REACH: usize = 0x60;

// other runtimes
const GO_RT0_X64: &str = hex("48 8B 3C 24 48 8D 74 24 08 E9"); // go _rt0_amd64
const GO_RT0_X86: &str = hex("83 EC 08 8B 44 24 08 8D 5C 24 0C 89 04 24 89 5C 24 04 E9");
const JUMP: &str = hex("E9 ?? ?? ?? ??");
const VB6_ENTRY: &str = hex("68 ?? ?? ?? ?? E8 ?? ?? ?? ??"); // push VBHeader / call ThunRTMain
const VB6_HEADER_MAGIC: &[u8; 4] = b"VB5!";
const VB6_PROJECT: usize = 0x30; // pointer to project info
const VB6_PROJECT_DATA: usize = 0x20;
const DELPHI_INIT: &str = hex("B8 ?? ?? ?? ?? E8"); // mov eax, InitTable / call @InitExe
const DELPHI_FRAME: &str = hex("55 8B EC");
const DELPHI_FRAME_REACH: usize = 0x20; // c++builder opens a try frame first
const MAX_DELPHI_UNITS: u32 = 100_000;
const DELPHI_UNIT: usize = 8; // init and finalise pointers
const DELPHI_UNITS_CHECKED: usize = 16;

// older msvc and its msvcrt.dll startups
const VC6_FRAME: &str = hex(concat!(
    "55 8B EC 6A FF 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 25 00 00 00 00 ",
    "83 EC ?? 53 56 57 89 65 E8",
)); // mainCRTStartup's seh frame
const VC6_FRAME_LEN: usize = 38;
const VC6_OS_VERSION: &str = hex("FF 15 ?? ?? ?? ?? 33 D2 8A D4"); // static crt: GetVersion into _osver
const VC6_TRY_STARTS: [&str; 2] = [hex("83 65 FC 00"), hex("33 DB 89 5D FC")];
const SET_APP_TYPE: [&str; 2] = [hex("6A ?? FF 15"), hex("6A ?? 5F 57 FF 15")]; // msvcrt __set_app_type
const SEH_PROLOG_START: &str = hex("6A ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ??"); // frame size, scope table, __SEH_prolog
const SEH_PROLOG_CALL: usize = 7;
const SEH_PROLOG_LEN: usize = 12;
const VC71_OS_VERSION: &str = hex("BF 94 00 00 00 8B C7 E8"); // sizeof(OSVERSIONINFOA) for GetVersionExA
const MANAGED_CHECK_REACH: usize = 0x30;
const MZ_THROUGH_EAX: [u8; 5] = [0x66, 0x81, 0x38, 0x4D, 0x5A]; // cmp word [eax], 'MZ'
const CMP_WORD_ADDRESS: [u8; 3] = [0x66, 0x81, 0x3D]; // cmp word [abs32], imm16
const MZ: [u8; 2] = [0x4D, 0x5A];
const BORLAND_HOOK: &str = hex("EB 10 66 62 3A 43 2B 2B 48 4F 4F 4B"); // jmp over "fb:C++HOOK"
const MINGW_ORG_ENTRY: &str = hex("55 89 E5 83 EC 08 C7 04 24 ?? 00 00 00 FF 15");
const MINGW_ORG_APP_TYPE: usize = 9;
const TINY_CRT_ENTRY: &str = hex("55 8B EC 83 EC 44 56 FF 15 ?? ?? ?? ?? 8B F0 8A 06 3C 22"); // startupinfo frame, GetCommandLine, quoted name
const SUBSYSTEM_GUI: u16 = 2;
const SUBSYSTEM_CONSOLE: u16 = 3;
const CONSOLE_APP: u8 = 1; // _set_app_type values
const GUI_APP: u8 = 2;

pub(crate) fn compiler_entry(
    bytes: &[u8],
    model: &PeModel,
    code: &[Range<usize>],
    base: usize,
) -> Option<usize> {
    let x64 = model.kind == PeKind::Pe32Plus;
    let mut recognised = vec![msvc_entry(bytes, code, x64), go_entry(bytes, code, x64)];
    if model.is_dll {
        recognised.push(msvc_dll_entry(bytes, code, x64));
    }

    if x64 {
        recognised.push(mingw_entry_x64(bytes, code, model.subsystem));
    } else {
        let app = app_type(model.subsystem);
        recognised.extend([
            mingw_entry_x86(bytes, code, model.subsystem),
            vb6_entry(bytes, code, base),
            delphi_entry(bytes, code, base),
            vc6_entry(bytes, code, app),
            seh_prolog_entry(bytes, code, base),
            msvc_inlined_entry(bytes, code),
            sole(hits(bytes, code, BORLAND_HOOK)),
            mingw_org_entry(bytes, code, app),
            sole(hits(bytes, code, TINY_CRT_ENTRY)),
        ]);
    }
    settled(recognised)
}

fn settled(recognised: impl IntoIterator<Item = Search<usize>>) -> Option<usize> {
    let mut found = Vec::new();
    for search in recognised {
        match search {
            Search::One(entry) => found.push(entry),
            Search::None => {}
            Search::Several => return None, // one runtime seen twice settles nothing
        }
    }

    let first = *found.first()?;
    found.iter().all(|other| *other == first).then_some(first)
}

fn hits(bytes: &[u8], code: &[Range<usize>], pattern: &str) -> Vec<usize> {
    code.iter()
        .flat_map(|range| {
            let code = bytes.get(range.clone()).unwrap_or_default();
            find_patterns(code, pattern).map(move |offset| range.start + offset)
        })
        .collect()
}

fn msvc_entry(bytes: &[u8], code: &[Range<usize>], x64: bool) -> Search<usize> {
    let (pattern, skip) = if x64 {
        (MSVC_ENTRY_X64, 0)
    } else {
        (MSVC_STUB_X86, 0)
    };
    let in_code = |at: usize| code.iter().any(|range| range.contains(&at));

    sole(
        hits(bytes, code, pattern)
            .into_iter()
            .map(|at| at + skip)
            .filter(|&entry| cookie_initialiser(bytes, entry, x64).is_some_and(in_code)),
    )
}

fn msvc_dll_entry(bytes: &[u8], code: &[Range<usize>], x64: bool) -> Search<usize> {
    let (pattern, call, _) = startup_stub(x64, true);
    let in_code = |at: usize| code.iter().any(|range| range.contains(&at));

    sole(hits(bytes, code, pattern).into_iter().filter(|&entry| {
        rel32_target(bytes, entry + call)
            .is_some_and(|seeds| in_code(seeds) && sets_cookie(bytes, seeds, x64))
    }))
}

fn cookie_initialiser(bytes: &[u8], entry: usize, x64: bool) -> Option<usize> {
    let (stub, call) = match x64 {
        true => (MSVC_ENTRY_X64, MSVC_CALL_X64),
        false => (MSVC_STUB_X86, 0),
    };
    let initialiser =
        rel32_target(bytes, entry + call).filter(|_| pattern_at(bytes, entry, stub))?;

    sets_cookie(bytes, initialiser, x64).then_some(initialiser)
}

fn startup_stub(x64: bool, dll: bool) -> (&'static str, usize, usize) {
    match (x64, dll) {
        (true, false) => (MSVC_ENTRY_X64, MSVC_CALL_X64, MSVC_JUMP_X64),
        (false, false) => (MSVC_STUB_X86, 0, MSVC_JUMP_X86),
        (true, true) => (MSVC_DLL_ENTRY_X64, MSVC_DLL_CALL_X64, MSVC_DLL_DISPATCH_X64),
        (false, true) => (MSVC_DLL_ENTRY_X86, MSVC_DLL_CALL_X86, MSVC_DLL_DISPATCH_X86),
    }
}

pub(crate) fn msvc_startup_stub(
    entry: usize,
    initialiser: usize,
    main: usize,
    x64: bool,
    dll: bool,
) -> Option<Vec<u8>> {
    let (pattern, call, onward) = startup_stub(x64, dll);
    let mut stub: Vec<u8> = pattern
        .split_whitespace()
        .map(|token| u8::from_str_radix(token, 16).unwrap_or_default()) // ?? is a rel32 byte
        .collect();

    let from_entry = |target: usize| target.wrapping_sub(entry);
    set_rel32_target(&mut stub, call, from_entry(initialiser))?;
    set_rel32_target(&mut stub, onward, from_entry(main))?;
    Some(stub)
}

pub(crate) fn msvc_startup_slots(bytes: &[u8], entry: usize, x64: bool, base: usize) -> Vec<usize> {
    let jump = if x64 { MSVC_JUMP_X64 } else { MSVC_JUMP_X86 };
    let Some(main) =
        cookie_initialiser(bytes, entry, x64).and_then(|_| rel32_target(bytes, entry + jump))
    else {
        return Vec::new();
    };

    let bits = if x64 { 64 } else { 32 };
    let decode = |at: usize| {
        let reach = at..at.saturating_add(MSVC_MAIN_REACH).min(bytes.len());
        instructions(bytes, base as u64, bits, &reach)
    };
    let through_thunk = |call: &Instruction| {
        let target = usize::try_from(call.near_branch_target())
            .ok()?
            .checked_sub(base)?;
        let jump = decode(target).next()?;
        (jump.mnemonic() == Mnemonic::Jmp).then(|| memory_slot(&jump, base))? // the linker's import thunk
    };

    decode(main)
        .take_while(|insn| !insn.is_invalid() && insn.mnemonic() != Mnemonic::Int3) // padding ends it
        .filter_map(|insn| match insn.flow_control() {
            FlowControl::IndirectCall => memory_slot(&insn, base),
            FlowControl::Call => through_thunk(&insn),
            _ => None,
        })
        .collect()
}

fn memory_slot(insn: &Instruction, base: usize) -> Option<usize> {
    usize::try_from(fixed_address(insn)?)
        .ok()?
        .checked_sub(base)
}

pub(crate) fn sets_cookie(bytes: &[u8], function: usize, x64: bool) -> bool {
    let cookie: &[u8] = if x64 { &COOKIE_X64 } else { &COOKIE_X86 };
    let end = function.saturating_add(COOKIE_REACH).min(bytes.len());
    bytes
        .get(function..end)
        .is_some_and(|body| body.windows(cookie.len()).any(|window| window == cookie))
}

fn mingw_app_type(subsystem: u16) -> Option<u8> {
    match subsystem {
        SUBSYSTEM_CONSOLE => Some(MINGW_CONSOLE),
        SUBSYSTEM_GUI => Some(MINGW_GUI),
        _ => None,
    }
}

fn mingw_entry_x64(bytes: &[u8], code: &[Range<usize>], subsystem: u16) -> Search<usize> {
    let Some(app) = mingw_app_type(subsystem) else {
        return Search::None;
    };

    sole(
        hits(bytes, code, MINGW_X64)
            .into_iter()
            .filter(|&entry| bytes.get(entry + MINGW_APP_TYPE_X64) == Some(&app)),
    )
}

fn mingw_entry_x86(bytes: &[u8], code: &[Range<usize>], subsystem: u16) -> Search<usize> {
    let Some(app) = mingw_app_type(subsystem) else {
        return Search::None;
    };
    let in_code = |at: usize| code.iter().any(|range| range.contains(&at));

    sole(hits(bytes, code, MINGW_X86).into_iter().filter(|&entry| {
        bytes.get(entry + MINGW_APP_TYPE_X86) == Some(&app)
            && rel32_target(bytes, entry + MINGW_JUMP_X86)
                .is_some_and(|main| in_code(main) && takes_startup_lock(bytes, main))
    }))
}

// mingw-w64 __tmainCRTStartup spins on __native_startup_lock with the teb
fn takes_startup_lock(bytes: &[u8], function: usize) -> bool {
    let end = function.saturating_add(STARTUP_LOCK_REACH).min(bytes.len());
    let Some(body) = bytes.get(function..end) else {
        return false;
    };

    let has = |needle: &[u8]| body.windows(needle.len()).any(|window| window == needle);
    has(&TEB_SELF_X86) && has(&LOCK_CMPXCHG)
}

fn app_type(subsystem: u16) -> Option<u8> {
    match subsystem {
        SUBSYSTEM_CONSOLE => Some(CONSOLE_APP),
        SUBSYSTEM_GUI => Some(GUI_APP),
        _ => None,
    }
}

fn vc6_entry(bytes: &[u8], code: &[Range<usize>], app: Option<u8>) -> Search<usize> {
    sole(hits(bytes, code, VC6_FRAME).into_iter().filter(|&entry| {
        let body = entry + VC6_FRAME_LEN;
        pattern_at(bytes, body, VC6_OS_VERSION) || sets_app_type(bytes, body, app)
    }))
}

// the type must match the subsystem the linker wrote
fn sets_app_type(bytes: &[u8], body: usize, app: Option<u8>) -> bool {
    let Some(app) = app else {
        return false;
    };

    VC6_TRY_STARTS
        .iter()
        .filter(|start| pattern_at(bytes, body, start))
        .any(|start| {
            let call = body + start.split_whitespace().count();
            SET_APP_TYPE
                .iter()
                .any(|shape| pattern_at(bytes, call, shape))
                && bytes.get(call + 1) == Some(&app)
        })
}

// vc7+ __tmainCRTStartup: GetVersionExA, or the managed-app check on its own header
fn seh_prolog_entry(bytes: &[u8], code: &[Range<usize>], base: usize) -> Search<usize> {
    let in_code = |at: usize| code.iter().any(|range| range.contains(&at));

    sole(
        hits(bytes, code, SEH_PROLOG_START)
            .into_iter()
            .filter(|&entry| {
                let body = entry + SEH_PROLOG_LEN;
                rel32_target(bytes, entry + SEH_PROLOG_CALL).is_some_and(in_code)
                    && (pattern_at(bytes, body, VC71_OS_VERSION)
                        || checks_managed(bytes, body, base))
            }),
    )
}

fn checks_managed(bytes: &[u8], body: usize, base: usize) -> bool {
    let end = body.saturating_add(MANAGED_CHECK_REACH).min(bytes.len());
    let Some(window) = bytes.get(body..end) else {
        return false;
    };
    let Ok(base) = u32::try_from(base) else {
        return false;
    };

    let at_base = [&CMP_WORD_ADDRESS[..], &base.to_le_bytes(), &MZ].concat(); // cmp word [__ImageBase], 'MZ'
    let has = |needle: &[u8]| window.windows(needle.len()).any(|at| at == needle);
    has(&MZ_THROUGH_EAX) || has(&at_base)
}

fn msvc_inlined_entry(bytes: &[u8], code: &[Range<usize>]) -> Search<usize> {
    let in_code = |at: usize| code.iter().any(|range| range.contains(&at));

    sole(
        hits(bytes, code, MSVC_INLINED_X86)
            .into_iter()
            .filter(|&entry| {
                rel32_target(bytes, entry)
                    .is_some_and(|cookie| in_code(cookie) && sets_cookie(bytes, cookie, false))
            }),
    )
}

// mingw.org crt: mov [esp], app type; call [__set_app_type]
fn mingw_org_entry(bytes: &[u8], code: &[Range<usize>], app: Option<u8>) -> Search<usize> {
    let Some(app) = app else {
        return Search::None;
    };

    sole(
        hits(bytes, code, MINGW_ORG_ENTRY)
            .into_iter()
            .filter(|&entry| bytes.get(entry + MINGW_ORG_APP_TYPE) == Some(&app)),
    )
}

fn go_entry(bytes: &[u8], code: &[Range<usize>], x64: bool) -> Search<usize> {
    let pattern = if x64 { GO_RT0_X64 } else { GO_RT0_X86 };

    sole(hits(bytes, code, pattern)).and_then(|body| {
        sole(
            hits(bytes, code, JUMP)
                .into_iter()
                .filter(|&at| rel32_target(bytes, at) == Some(body)),
        )
    })
}

fn vb6_entry(bytes: &[u8], code: &[Range<usize>], base: usize) -> Search<usize> {
    sole(
        hits(bytes, code, VB6_ENTRY)
            .into_iter()
            .filter(|&at| vb6_header(bytes, at, base).is_some()),
    )
}

pub(crate) fn vb6_data_start(bytes: &[u8], entry: usize, base: usize) -> Option<usize> {
    let header = vb6_header(bytes, entry, base)?;
    let project = absolute_rva(bytes, header + VB6_PROJECT, base)?;
    absolute_rva(bytes, project + VB6_PROJECT_DATA, base) // runtime's .data start
}

fn vb6_header(bytes: &[u8], push: usize, base: usize) -> Option<usize> {
    (*bytes.get(push)? == PUSH_IMM32).then_some(())?;

    let header = absolute_rva(bytes, push + 1, base)?;
    (bytes.get(header..header + VB6_HEADER_MAGIC.len())? == VB6_HEADER_MAGIC).then_some(header)
}

fn delphi_entry(bytes: &[u8], code: &[Range<usize>], base: usize) -> Search<usize> {
    let tables = hits(bytes, code, DELPHI_INIT).into_iter().filter(|&at| {
        absolute_rva(bytes, at + 1, base).is_some_and(|table| init_table(bytes, code, table, base))
    });

    sole(tables).and_then(|init| {
        let reach = init.saturating_sub(DELPHI_FRAME_REACH)..init;
        let before = bytes.get(reach.clone()).unwrap_or_default();
        sole(find_patterns(before, DELPHI_FRAME).map(|offset| reach.start + offset))
    })
}

fn init_table(bytes: &[u8], code: &[Range<usize>], table: usize, base: usize) -> bool {
    let Ok(count) = read_u32(bytes, table) else {
        return false;
    };
    let Some(units) = absolute_rva(bytes, table + 4, base) else {
        return false;
    };
    if !(1..=MAX_DELPHI_UNITS).contains(&count)
        || units + count as usize * DELPHI_UNIT > bytes.len()
    {
        return false;
    }

    let in_code = |rva: usize| code.iter().any(|range| range.contains(&rva));
    let (mut pointers, mut into_code) = (0usize, 0usize);
    for index in 0..(count as usize).min(DELPHI_UNITS_CHECKED) {
        for half in 0..2 {
            let Ok(pointer) = read_u32(bytes, units + index * DELPHI_UNIT + half * 4) else {
                return false;
            };
            if pointer == 0 {
                continue;
            }
            match (pointer as usize).checked_sub(base) {
                Some(rva) if rva < bytes.len() => {
                    pointers += 1;
                    into_code += usize::from(in_code(rva));
                }
                _ => return false,
            }
        }
    }
    into_code >= 2 && into_code * 2 >= pointers
}

fn absolute_rva(bytes: &[u8], at: usize, base: usize) -> Option<usize> {
    let rva = (read_u32(bytes, at).ok()? as usize).checked_sub(base)?;
    (rva < bytes.len()).then_some(rva)
}
