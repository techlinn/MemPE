pub(crate) mod codecs;
pub(crate) mod packer_report;
pub(crate) mod tables;
pub(crate) mod wrapped_imports;
pub(crate) mod x86;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::ops::Range;
use std::path::Path;

pub(crate) use packer_report::{PackerId, PackerReport, Part, State};

use crate::pe::PeModel;
use crate::pe::ProcessMemory;
use crate::pe::bytes::read_pointer;
use crate::pe::exports::ExportIndex;
pub(crate) use crate::pe::import_list::{ImportedFunction, ModuleImports, NameHint, NameHints};
use crate::pe::parse::{parse_disk_image, parse_memory_image};

pub(crate) use x86::{find_pattern, find_patterns, hex, pattern_at};

const MAX_PACKED_FILE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum HeaderSource {
    Memory,
    Disk,
}

pub(crate) struct Origin<'a> {
    pub(crate) base: usize,
    pub(crate) headers: HeaderSource,
    pub(crate) file: Option<&'a Path>,
    pub(crate) exports: &'a ExportIndex,
    pub(crate) memory: &'a ProcessMemory<'a>,
    pub(crate) disk: OnceCell<Option<Vec<u8>>>,
    pub(crate) program_start: Option<usize>, // launch stop, rva
    pub(crate) hooked_exports: OnceCell<HashMap<u64, Option<u64>>>, // hook landing to the export it hooks
}

pub(crate) fn file_base(file: &[u8], model: &PeModel) -> Option<usize> {
    read_pointer(file, model.image_base_offset, model.kind).ok()
}

impl Origin<'_> {
    // last resort for a packer that found no entry: no runtime shape vouches for it
    pub(crate) fn launch_entry(&self, code: &[Range<usize>]) -> Option<usize> {
        self.program_start
            .filter(|start| code.iter().any(|range| range.contains(start)))
    }

    pub(crate) fn read_file(&self) -> Option<&[u8]> {
        let read = || {
            let file = File::open(self.file?).ok()?;
            let fits = file.metadata().ok()?.len() <= MAX_PACKED_FILE;
            fits.then_some(())?; // a cut file would parse as a different one

            let mut bytes = Vec::new();
            file.take(MAX_PACKED_FILE).read_to_end(&mut bytes).ok()?;
            Some(bytes)
        };
        self.disk.get_or_init(read).as_deref()
    }

    pub(crate) fn linked_base(&self) -> Option<usize> {
        let file = self.read_file()?;
        let disk = parse_disk_image(file).ok()?;
        file_base(file, disk.model())
    }

    // packers may rewrite section flags after mapping
    pub(crate) fn writable_sections(&self, memory: &PeModel) -> Vec<Range<usize>> {
        let file = self
            .read_file()
            .and_then(|file| parse_disk_image(file).ok());
        let mapped = file
            .as_ref()
            .filter(|disk| disk.model().image_size == memory.image_size)
            .map(|disk| disk.model().writable_ranges())
            .unwrap_or_default();

        let mut sections = memory.writable_ranges();
        sections.extend(mapped);
        sections
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Refusal(pub(crate) &'static str);

pub(crate) type Step<T> = Result<T, Refusal>;

pub(crate) fn need<T>(value: Option<T>, why: &'static str) -> Step<T> {
    value.ok_or(Refusal(why))
}

pub(crate) struct Unpacked {
    pub(crate) image: Option<Vec<u8>>,
    pub(crate) findings: PackerFindings,
}

impl Unpacked {
    pub(crate) fn refused(packer: PackerId, version: Option<String>, refusal: Refusal) -> Self {
        Self::detected_only(packer, version, refusal.0)
    }

    pub(crate) fn recognised_by(mut self, basis: &'static str) -> Self {
        self.findings.report.recognised_by(basis);
        self
    }

    pub(crate) fn restored(
        image: Vec<u8>,
        report: PackerReport,
        imports: Option<PackerImports>,
    ) -> Step<Self> {
        need(parse_memory_image(&image).ok(), "restored_unparsed")?;

        Ok(Self {
            image: Some(image),
            findings: PackerFindings {
                report,
                imports: imports.unwrap_or(PackerImports::Unknown),
                packer_ranges: Vec::new(),
            },
        })
    }

    pub(crate) fn detected_only(
        packer: PackerId,
        version: Option<String>,
        reason: &'static str,
    ) -> Self {
        let mut report = PackerReport::new(packer, version);
        report.failed_with(Part::Image, reason);
        Self {
            image: None,
            findings: PackerFindings {
                report,
                imports: PackerImports::Unknown,
                packer_ranges: Vec::new(),
            },
        }
    }
}

#[derive(Clone)]
pub(crate) struct PackerFindings {
    pub(crate) report: PackerReport,
    pub(crate) imports: PackerImports,
    pub(crate) packer_ranges: Vec<Range<usize>>,
}

#[derive(Clone)]
pub(crate) enum PackerImports {
    Intact,
    Listed(Vec<ModuleImports>),
    FilledIat {
        rva: u32,
        size: u32,
        names: NameHints,
    },
    Unknown,
}
