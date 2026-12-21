use std::fmt::Display;
use std::path::Path;

use crate::capture::{AcquisitionMode, Capture};
use crate::console::Console;
use crate::detect::Detection;
use crate::dump::output_folder::{OutputFolder, WrittenFile};
use crate::dump::{self, DumpOutcome, DumpSummary};
use crate::launch::{Method, Reached, Session};
use crate::packers::LayoutBasis;
use crate::pe::PeKind;
use crate::process::TargetProcess;
use crate::unpack::{PackerId, PackerReport, State};

fn kv(key: &str, value: impl Display) -> String {
    format!("{key}={value}")
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn render_launch(console: &Console, path: &Path, session: &Session) {
    let stop = match (session.stop.reached, session.basis) {
        (Reached::EntryPoint, LayoutBasis::NoPacker) => "header_entry",
        (Reached::EntryPoint, LayoutBasis::NotPacked) => "entry",
        (Reached::EntryPoint, _) => "oep",
        (Reached::ThroughPacker, _) => "program_code",
    };
    let basis = match session.basis {
        LayoutBasis::KnownPacker => "packer",
        LayoutBasis::StubSection => "stub_section",
        LayoutBasis::NotPacked => "not_packed",
        LayoutBasis::NoPacker => "none",
    };
    let method = match session.method {
        Method::Debugger => "debugger",
        Method::InjectedHandler => "injected_handler",
    };
    let elapsed = session.elapsed.as_millis();

    console.info(format_args!(
        "stopped at {} 0x{:08X} ({elapsed} ms)",
        stop.replace('_', " "),
        session.stop.rva
    ));
    let mut fields = vec![
        kv("file", path.display()),
        kv("stop", stop),
        kv("rva", format_args!("0x{:08X}", session.stop.rva)),
        kv("basis", basis),
        kv("method", method),
    ];
    if session.windows_answered > 0 {
        fields.push(kv("windows_answered", session.windows_answered));
    }
    fields.push(kv("ms", elapsed));
    console.debug("launch", &fields);
}

pub(crate) fn render_target(console: &Console, target: &TargetProcess) {
    console.info(format_args!(
        "{} pid {} {}",
        target.name,
        target.pid.get(),
        target.architecture
    ));

    let mut fields = vec![
        kv("name", &target.name),
        kv("pid", target.pid.get()),
        kv("arch", &target.architecture),
    ];
    if let Some(module) = &target.main_module {
        fields.push(kv("base", format_args!("0x{:X}", module.base)));
        fields.push(kv("size", format_args!("0x{:X}", module.size)));
    }
    console.debug("target", &fields);

    let mut warnings = Vec::new();
    if let Some(error) = &target.module_listing_error {
        warnings.push(kv("module_list", format_args!("unreadable:{error}")));
    }
    if target.main_module_unlisted {
        warnings.push(kv("main_module", "unlisted"));
    }
    console.warn(&warnings);
}

pub(crate) fn render_capture(console: &Console, capture: &Capture, launched: bool) {
    let method = match capture.mode {
        AcquisitionMode::PssClone => "pss",
        AcquisitionMode::LiveRead => "live",
    };
    console.debug(
        "capture",
        &[
            kv("method", method),
            kv("images", capture.images.len()),
            kv("setup_ms", capture.setup_elapsed.as_millis()),
        ],
    );

    if let Some(reason) = &capture.fallback_reason
        && !launched
    {
        console.warn(&[kv("pss", format_args!("unavailable:{reason}"))]);
    }
}

pub(crate) fn render_verdict(console: &Console, outcome: &DumpOutcome) {
    let shortfalls = outcome.shortfalls();
    match shortfalls.is_empty() {
        true => console.done(),
        false => console.partial(&shortfalls),
    }
}

pub(crate) fn render_detect(console: &Console, path: &Path, found: &Detection) {
    let role = if found.is_dll { "dll" } else { "exe" };
    let arch = match found.kind {
        PeKind::Pe32 => "x86",
        PeKind::Pe32Plus => "x64",
    };
    let kind = found.kind.to_string().to_ascii_lowercase();

    console.info(format_args!("{} {kind} {arch} {role}", file_name(path)));
    if found.managed {
        console.info(format_args!(".NET"));
    }

    match &found.packer {
        Some(packer) if packer.packer != PackerId::Unidentified => {
            console.good(format_args!("detected {packer}"));
        }
        _ => console.info(format_args!("no packer detected")),
    }

    console.debug(
        "detect",
        &[
            kv("file", path.display()),
            kv("kind", kind),
            kv("arch", arch),
            kv("role", role),
            kv("managed", u8::from(found.managed)),
        ],
    );
    match &found.packer {
        Some(packer) => {
            let mut fields = vec![kv("id", packer.packer.key())];
            if let Some(version) = &packer.version {
                fields.push(kv("version", version));
            }
            if !packer.evidence.is_empty() {
                fields.push(kv("evidence", packer.evidence.join("+")));
            }
            console.debug("packer", &fields);
        }
        None => console.debug("packer", &[kv("id", "none")]),
    }
    console.done();
}

pub(crate) fn render_output(console: &Console, output: &OutputFolder, outcome: &DumpOutcome) {
    let main = outcome
        .artifacts
        .iter()
        .find(|artifact| artifact.context.is_main);
    if let Some(main) = main {
        render_image(console, main);
    }
    for artifact in outcome
        .artifacts
        .iter()
        .filter(|artifact| !artifact.context.is_main && artifact.context.rebuild.packer.is_some())
    {
        render_image(console, artifact);
    }

    let summary = &outcome.summary;
    let mut fields = vec![
        kv("dlls", summary.dlls),
        kv("hidden", summary.hidden_images),
        kv("embedded", summary.embedded_pes),
    ];
    if summary.other_images > 0 {
        fields.push(kv("other", summary.other_images));
    }
    if summary.raw_regions > 0 {
        fields.push(kv("raw_regions", summary.raw_regions));
    }
    fields.push(kv("folder", output.directory().display()));
    console.debug("output", &fields);

    match main {
        Some(main) => console.good(format_args!("dumped to {}", main.path.display())),
        None => console.good(format_args!("dumped to {}", output.directory().display())),
    }
}

fn render_image(console: &Console, image: &WrittenFile<dump::FileReport>) {
    let report = &image.context;
    let rebuild = &report.rebuild;

    let mut fields = vec![
        kv("file", file_name(&image.path)),
        kv("base", format_args!("0x{:X}", report.base)),
    ];
    if let Some(kind) = report.kind {
        fields.push(kv("kind", kind.to_string().to_ascii_lowercase()));
    }
    fields.extend([
        kv("sections", rebuild.sections),
        kv("wx", rebuild.write_execute_sections),
        kv("entry", format_args!("0x{:08X}", rebuild.entry_point)),
        kv(
            "entry_section",
            rebuild.entry_section.as_deref().unwrap_or("none"),
        ),
    ]);
    if let Some(covered) = rebuild.entry_unwind_covered {
        fields.push(kv("unwind", u8::from(covered)));
    }
    if rebuild.declared_iat_slots > 0 {
        fields.push(kv("iat_slots", rebuild.declared_iat_slots));
    }
    if rebuild.managed {
        fields.push(kv("managed", 1));
    }
    match report.pages_measured {
        true => fields.extend([
            kv("pages_resident", report.resident_pages),
            kv("pages_private", report.private_pages),
        ]),
        false => fields.push(kv("pages", "unmeasured")),
    }
    console.debug("image", &fields);

    match &rebuild.packer {
        Some(packer) => render_packer(console, packer, report.is_main),
        None if report.is_main => {
            console.info(format_args!("no packer detected"));
            console.debug("packer", &[kv("id", "none"), kv("path", "generic")]);
        }
        None => {}
    }
}

fn render_packer(console: &Console, packer: &PackerReport, is_main: bool) {
    let restored = packer.listed(State::Restored);
    let generic = packer.packer == PackerId::Unidentified;
    if is_main && generic {
        console.info(format_args!("no packer detected"));
    }
    if is_main && !generic {
        console.good(format_args!("detected {packer}"));
        let parts: Vec<String> = restored
            .iter()
            .chain(&packer.listed(State::Inferred))
            .map(|part| {
                part.split([':', '~'])
                    .next()
                    .unwrap_or(part)
                    .replace('_', " ")
            })
            .collect();
        if !parts.is_empty() {
            console.good(format_args!("restored {}", parts.join(", ")));
        }
    }

    let mut fields = vec![kv("id", packer.packer.key())];
    if let Some(version) = &packer.version {
        fields.push(kv("version", version));
    }
    if !packer.evidence.is_empty() {
        fields.push(kv("evidence", packer.evidence.join("+")));
    }
    fields.push(kv("path", if generic { "generic" } else { "module" }));
    console.debug("packer", &fields);

    console.debug("restored", &restored);
    console.debug("inferred", &packer.listed(State::Inferred));
    console.debug("failed", &packer.listed(State::Failed));
    console.debug("lost", &packer.listed(State::Lost));

    let facts: Vec<String> = packer
        .facts
        .iter()
        .map(|(key, value)| kv(key, value))
        .collect();
    console.debug("fact", &facts);
}

pub(crate) fn render_analysis(console: &Console, outcome: &DumpOutcome) {
    let program = program_summary(outcome);
    let imports = &program.counts.imports;

    let mut fields = vec![
        kv("rebuilt", program.counts.imports_rebuilt),
        kv("images", program.rebuilt_images),
        kv("attested", imports.recovered_attested),
        kv("scanned", imports.recovered_scanned),
        kv("delay", imports.recovered_delayed),
        kv("inferred", imports.recovered_inferred),
        kv("packer", imports.recovered_packer),
    ];
    let tabled = imports
        .recovered_attested
        .saturating_add(imports.recovered_scanned)
        .saturating_add(imports.recovered_packer);
    if tabled > 0 {
        fields.push(kv(
            "call_sites",
            format_args!("{}/{tabled}", imports.slots_with_call_sites),
        ));
    }
    if imports.mixed_module_runs > 0 {
        fields.push(kv("mixed_runs", imports.mixed_module_runs));
    }
    if imports.unresolved_delay > 0 {
        fields.push(kv("delay_unresolved", imports.unresolved_delay));
    }
    fields.push(kv("tls_callbacks", program.counts.tls_callbacks));
    console.debug("imports", &fields);

    console.debug(
        "regions",
        &[
            kv(
                "exec_non_image",
                outcome.capture.executable_non_image_allocations,
            ),
            kv("no_pe", outcome.capture.unmatched_non_image()),
        ],
    );
}

#[derive(Clone, Copy)]
enum Level {
    Warn,
    Note,
}

#[derive(Default)]
struct Findings {
    warnings: Vec<String>,
    notes: Vec<String>,
}

impl Findings {
    fn push(&mut self, level: Level, field: String) {
        match level {
            Level::Warn => self.warnings.push(field),
            Level::Note => self.notes.push(field),
        }
    }

    fn counts(&mut self, counts: &[(usize, Level, &str)]) {
        for (count, level, key) in counts {
            if *count > 0 {
                self.push(*level, kv(key, count));
            }
        }
    }
}

pub(crate) fn render_findings(console: &Console, outcome: &DumpOutcome) {
    if !console.is_debug() {
        return;
    }

    let Findings { warnings, notes } = findings(outcome);
    console.warn(&warnings);
    console.debug("note", &notes);

    let modules = module_summary(outcome);
    let stats = &outcome.export_stats;
    console.debug(
        "modules",
        &[
            kv("images", modules.rebuilt_images),
            kv("export_modules", stats.modules),
            kv("export_addresses", stats.addresses),
            kv("forwarders", stats.forwarders),
            kv("forwarders_unresolved", stats.unresolved_forwarders),
            kv("imports_rebuilt", modules.counts.imports_rebuilt),
        ],
    );

    let mut findings = Findings::default();
    image_findings(&mut findings, &modules);
    console.debug("modules.w", &findings.warnings);
    console.debug("modules.n", &findings.notes);
}

fn findings(outcome: &DumpOutcome) -> Findings {
    let mut findings = Findings::default();

    if outcome.capture.main_image_missing {
        findings.push(Level::Warn, kv("main_image", "missing"));
    }

    for artifact in &outcome.artifacts {
        if let Some(rva) = artifact.context.rebuild.unusable_observed_entry {
            findings.push(
                Level::Warn,
                kv(
                    "entry_outside_code",
                    format_args!("{}:0x{rva:08X}", file_name(&artifact.path)),
                ),
            );
        }
    }

    image_findings(&mut findings, &program_summary(outcome));

    for failure in &outcome.failures {
        findings.push(
            Level::Warn,
            kv(
                "not_written",
                format_args!("{}@0x{:X}:{}", failure.name, failure.base, failure.error),
            ),
        );
    }

    if outcome.summary.resource_protection > 0 {
        findings.push(Level::Warn, kv("vmp_resource_hooks", 1));
    }

    capture_findings(&mut findings, &outcome.capture);
    findings
}

fn program_summary(outcome: &DumpOutcome) -> DumpSummary {
    DumpSummary::from_artifacts(
        outcome
            .artifacts
            .iter()
            .filter(|artifact| !artifact.context.is_plain_module()),
    )
}

fn module_summary(outcome: &DumpOutcome) -> DumpSummary {
    DumpSummary::from_artifacts(
        outcome
            .artifacts
            .iter()
            .filter(|artifact| artifact.context.is_plain_module()),
    )
}

fn capture_findings(findings: &mut Findings, capture: &dump::CaptureCounts) {
    let skipped = capture.skipped;
    findings.counts(&[
        (skipped.over_image_cap, Level::Warn, "skipped_image_cap"),
        (skipped.oversized, Level::Warn, "skipped_oversized"),
        (skipped.over_budget, Level::Warn, "skipped_memory_budget"),
        (skipped.unreadable, Level::Warn, "skipped_unreadable"),
        (
            capture.unknown_protection_images,
            Level::Note,
            "protection_unknown_images",
        ),
        (
            capture.unconfirmed_backing,
            Level::Warn,
            "backing_unconfirmed",
        ),
        (
            capture.raw_bytes_skipped,
            Level::Warn,
            "raw_bytes_over_budget",
        ),
        (capture.unscanned_bytes, Level::Warn, "unscanned_bytes"),
        (capture.locked_bytes, Level::Note, "no_access_bytes"),
    ]);

    if let Some(conflict) = capture.main_base_conflict {
        findings.push(
            Level::Warn,
            kv(
                "main_base_conflict",
                format_args!(
                    "loader:0x{:X},peb:0x{:X}",
                    conflict.loader_list, conflict.peb
                ),
            ),
        );
    }

    if !capture.headerless_live_code_bases.is_empty() {
        let bases = capture
            .headerless_live_code_bases
            .iter()
            .map(|base| format!("0x{base:X}"))
            .collect::<Vec<_>>()
            .join(",");
        findings.push(Level::Warn, kv("headerless_thread_code", bases));
    }
}

fn image_findings(findings: &mut Findings, summary: &dump::DumpSummary) {
    let counts = &summary.counts;
    let imports = &counts.imports;
    findings.counts(&[
        (summary.partly_unpacked, Level::Warn, "packed_unrestored"),
        (
            counts.never_decrypted_sections,
            Level::Warn,
            "high_entropy_unwritten_sections",
        ),
        (counts.absent_sections, Level::Warn, "zero_code_sections"),
        (counts.unemitted_imports, Level::Warn, "imports_unemitted"),
        (imports.lost_import_slots, Level::Warn, "import_slots_lost"),
        (imports.ambiguous_imports, Level::Warn, "imports_ambiguous"),
        (
            imports.unresolved_unknown_stub,
            Level::Warn,
            "calls_own_code_untraced",
        ),
        (
            imports.unresolved_other_module,
            Level::Warn,
            "calls_other_module_no_export",
        ),
        (
            imports.unresolved_outside_image,
            Level::Warn,
            "calls_outside_images",
        ),
        (
            imports.unresolved_chain_exhausted,
            Level::Warn,
            "thunk_chain_exhausted",
        ),
        (
            imports.rival_import_tables,
            Level::Warn,
            "rival_import_tables",
        ),
        (
            imports.descriptor_scan_truncated,
            Level::Warn,
            "descriptor_scan_truncated",
        ),
        (
            imports.code_scan_truncated,
            Level::Warn,
            "code_scan_truncated",
        ),
        (summary.overlays_left, Level::Warn, "overlay_not_carried"),
        (
            summary.unreadable_pages,
            Level::Warn,
            "unreadable_pages_zeroed",
        ),
        (summary.path_mismatches, Level::Warn, "path_mismatch"),
        (summary.unlinked_images, Level::Warn, "unlinked_images"),
        (summary.overlays_unchecked, Level::Note, "overlay_unchecked"),
        (
            summary.raw_region_unreadable_pages,
            Level::Note,
            "raw_region_pages_zeroed",
        ),
        (counts.invalid_pdata_sections, Level::Note, "pdata_invalid"),
        (
            summary.disk_header_repairs,
            Level::Note,
            "headers_from_disk",
        ),
        (summary.repaired_headers, Level::Note, "headers_repaired"),
        (summary.fixed_image_bases, Level::Note, "aslr_removed"),
        (imports.aliased_names, Level::Note, "import_name_aliases"),
        (imports.tied_module_runs, Level::Note, "tied_module_runs"),
        (
            imports.slots_outside_data_sections,
            Level::Note,
            "slots_outside_data",
        ),
        (
            imports.runtime_lookup_slots,
            Level::Note,
            "runtime_lookup_slots",
        ),
        (
            imports.packer_slots_skipped,
            Level::Note,
            "packer_slots_skipped",
        ),
        (imports.non_import_slots, Level::Note, "non_import_slots"),
        (
            imports.skipped_delay_descriptors,
            Level::Note,
            "delay_descriptors_skipped",
        ),
        (
            imports.table_located_by_scan,
            Level::Note,
            "import_table_by_scan",
        ),
        (
            imports.unreliable_section_flags,
            Level::Note,
            "all_sections_wx",
        ),
        (
            counts.invalid_unwind_entries,
            Level::Note,
            "unwind_entries_removed",
        ),
        (
            counts.cleared_directories,
            Level::Note,
            "directories_cleared",
        ),
        (
            counts.repaired_debug_entries,
            Level::Note,
            "debug_entries_repointed",
        ),
        (counts.renamed_sections, Level::Note, "sections_renamed"),
        (
            counts.named_empty_sections,
            Level::Note,
            "empty_names_filled",
        ),
        (
            counts.unreplaced_section_names,
            Level::Note,
            "names_unreplaced",
        ),
        (
            counts.patched_section_headers,
            Level::Note,
            "section_flags_patched",
        ),
        (
            counts.clamped_directories,
            Level::Note,
            "directories_clamped",
        ),
        (
            summary.executable_flags_added,
            Level::Note,
            "exec_flag_added",
        ),
    ]);

    if !summary.notable_cleared_directories.is_empty() {
        let names = summary
            .notable_cleared_directories
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        findings.push(
            Level::Warn,
            kv("notable_directories_cleared", names.replace(' ', "_")),
        );
    }
}
