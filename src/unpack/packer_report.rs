use std::fmt::{Display, Formatter};

use super::tables::Restoration;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum PackerId {
    Upx,
    AsPack,
    Mpress,
    PeCompact,
    Fsg,
    Mew,
    Petite,
    Themida,
    WinLicense,
    VmProtect,
    CodeVirtualizer,
    Unidentified,
}

impl PackerId {
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Upx => "upx",
            Self::AsPack => "aspack",
            Self::Mpress => "mpress",
            Self::PeCompact => "pecompact",
            Self::Fsg => "fsg",
            Self::Mew => "mew",
            Self::Petite => "petite",
            Self::Themida => "themida",
            Self::WinLicense => "winlicense",
            Self::VmProtect => "vmprotect",
            Self::CodeVirtualizer => "code_virtualizer",
            Self::Unidentified => "none",
        }
    }
}

impl Display for PackerId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Upx => "UPX",
            Self::AsPack => "ASPack",
            Self::Mpress => "MPRESS",
            Self::PeCompact => "PECompact",
            Self::Fsg => "FSG",
            Self::Mew => "MEW",
            Self::Petite => "Petite",
            Self::Themida => "Themida",
            Self::WinLicense => "WinLicense",
            Self::VmProtect => "VMProtect",
            Self::CodeVirtualizer => "Code Virtualizer",
            Self::Unidentified => "no packer",
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Part {
    Image,
    Headers,
    EntryPoint,
    EntryCode,
    Imports,
    Relocations,
    Resources,
    ResourceLayout,
    ResourceData,
    IconGroups,
    Exports,
    ExportForwarders,
    Tls,
    TlsPointers,
    Exceptions,
    LoadConfig,
    DelayImports,
    DebugDirectory,
    DebugEntries,
    GuardFlags,
    BuildTimestamp,
    SectionTable,
    SectionSplit,
    SectionNames,
    SectionFlags,
    Code,
    CodeAndData,
    Unwind,
    Overlay,
    MutatedCode,
    VirtualizedCode,
    EncryptedStrings,
    EngineCalls,
    VmCalls,
    PackerSections,
}

impl Part {
    fn key(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Headers => "headers",
            Self::EntryPoint => "oep",
            Self::EntryCode => "entry_code",
            Self::Imports => "imports",
            Self::Relocations => "relocations",
            Self::Resources => "resources",
            Self::ResourceLayout => "resource_layout",
            Self::ResourceData => "resource_data",
            Self::IconGroups => "icon_groups",
            Self::Exports => "exports",
            Self::ExportForwarders => "export_forwarders",
            Self::Tls => "tls",
            Self::TlsPointers => "tls_pointers",
            Self::Exceptions => "exceptions",
            Self::LoadConfig => "load_config",
            Self::DelayImports => "delay_imports",
            Self::DebugDirectory => "debug_dir",
            Self::DebugEntries => "debug_entries",
            Self::GuardFlags => "guard_flags",
            Self::BuildTimestamp => "timestamp",
            Self::SectionTable => "section_table",
            Self::SectionSplit => "section_split",
            Self::SectionNames => "section_names",
            Self::SectionFlags => "section_flags",
            Self::Code => "code",
            Self::CodeAndData => "code_data",
            Self::Unwind => "unwind",
            Self::Overlay => "overlay",
            Self::MutatedCode => "mutated_code",
            Self::VirtualizedCode => "virtualized_code",
            Self::EncryptedStrings => "encrypted_strings",
            Self::EngineCalls => "engine_calls",
            Self::VmCalls => "vm_calls",
            Self::PackerSections => "packer_sections",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum State {
    Restored,
    Inferred,
    Failed,
    Lost,
}

impl State {
    fn rewrote(self) -> bool {
        matches!(self, Self::Restored | Self::Inferred)
    }
}

#[derive(Clone)]
pub(crate) struct Finding {
    part: Part,
    state: State,
    partly: bool,
    detail: Option<&'static str>,
}

impl Display for Finding {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.part.key())?;
        if self.partly {
            formatter.write_str("~")?;
        }
        match self.detail {
            Some(detail) => write!(formatter, ":{detail}"),
            None => Ok(()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct PackerReport {
    pub(crate) packer: PackerId,
    pub(crate) version: Option<String>,
    findings: Vec<Finding>,
    pub(crate) facts: Vec<(&'static str, String)>,
    pub(crate) evidence: Vec<&'static str>,
}

impl PackerReport {
    pub(crate) fn new(packer: PackerId, version: Option<String>) -> Self {
        Self {
            packer,
            version,
            findings: Vec::new(),
            facts: Vec::new(),
            evidence: Vec::new(),
        }
    }

    pub(crate) fn recognised_by(&mut self, basis: &'static str) {
        if !self.evidence.contains(&basis) {
            self.evidence.push(basis);
        }
    }

    pub(crate) fn fact(&mut self, key: &'static str, value: impl Display) {
        self.facts.push((key, value.to_string()));
    }

    pub(crate) fn restored(&mut self, part: Part) {
        self.add(part, State::Restored, false, None);
    }

    pub(crate) fn restored_with(&mut self, part: Part, detail: &'static str) {
        self.add(part, State::Restored, false, Some(detail));
    }

    pub(crate) fn inferred(&mut self, part: Part, detail: &'static str) {
        self.add(part, State::Inferred, false, Some(detail));
    }

    pub(crate) fn failed(&mut self, part: Part) {
        self.add(part, State::Failed, false, None);
    }

    pub(crate) fn failed_with(&mut self, part: Part, detail: &'static str) {
        self.add(part, State::Failed, false, Some(detail));
    }

    pub(crate) fn partly_failed(&mut self, part: Part, detail: &'static str) {
        self.add(part, State::Failed, true, Some(detail));
    }

    pub(crate) fn lost(&mut self, part: Part) {
        self.add(part, State::Lost, false, None);
    }

    pub(crate) fn lost_with(&mut self, part: Part, detail: &'static str) {
        self.add(part, State::Lost, false, Some(detail));
    }

    pub(crate) fn record(&mut self, part: Part, state: Restoration) {
        match state {
            Restoration::Restored => self.restored(part),
            Restoration::Inferred(detail) => self.inferred(part, detail),
            Restoration::Failed => self.failed(part),
            Restoration::Lost => self.lost(part),
            Restoration::Absent => {}
        }
    }

    pub(crate) fn entry_state(&self) -> Option<State> {
        self.findings
            .iter()
            .find(|finding| finding.part == Part::EntryPoint && finding.state.rewrote())
            .map(|finding| finding.state)
    }

    pub(crate) fn restored_anything(&self) -> bool {
        self.findings.iter().any(|finding| finding.state.rewrote())
    }

    pub(crate) fn has(&self, state: State) -> bool {
        self.findings.iter().any(|finding| finding.state == state)
    }

    pub(crate) fn listed(&self, state: State) -> Vec<String> {
        self.findings
            .iter()
            .filter(|finding| finding.state == state)
            .map(ToString::to_string)
            .collect()
    }

    pub(crate) fn withdraw(&mut self, part: Part) {
        self.findings
            .retain(|finding| finding.part != part || !finding.state.rewrote());
    }

    pub(crate) fn refuse_image(&mut self, detail: &'static str) {
        self.findings.clear();
        self.facts.clear();
        self.failed_with(Part::Image, detail);
    }

    fn add(&mut self, part: Part, state: State, partly: bool, detail: Option<&'static str>) {
        self.findings.push(Finding {
            part,
            state,
            partly,
            detail,
        });
    }
}

impl Display for PackerReport {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.version {
            Some(version) => write!(formatter, "{} {version}", self.packer),
            None => write!(formatter, "{}", self.packer),
        }
    }
}
