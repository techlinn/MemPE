use std::cell::OnceCell;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::packers;
use crate::pe::exports::ExportIndex;
use crate::pe::parse::{map_disk_image, parse_disk_image, parse_memory_image};
use crate::pe::{CLR_DIRECTORY, PeKind, ProcessMemory};
use crate::unpack::{HeaderSource, Origin, PackerReport, file_base};
use crate::{AppError, AppResult};

const MAX_DETECT_FILE: u64 = 512 * 1024 * 1024;

pub(crate) struct Detection {
    pub(crate) kind: PeKind,
    pub(crate) is_dll: bool,
    pub(crate) managed: bool,
    pub(crate) packer: Option<PackerReport>,
}

pub(crate) fn inspect(path: &Path) -> AppResult<Detection> {
    let file = read_file(path)?;
    let disk = parse_disk_image(&file)
        .map_err(|error| AppError::new(format!("not a Windows PE: {error}")))?;
    let model = disk.model();
    let kind = model.kind;
    let is_dll = model.is_dll;
    let managed = model.directory(&file, CLR_DIRECTORY).is_some();
    let image_size = model.image_size as usize;
    let base = file_base(&file, model).unwrap_or(0);

    let mapped = map_disk_image(&file, image_size)
        .ok_or_else(|| AppError::new("could not map the PE into memory layout"))?;
    let image = parse_memory_image(&mapped)?;

    let exports = ExportIndex::default();
    let memory = ProcessMemory::new([(base, mapped.as_slice())]);
    let origin = Origin {
        base,
        headers: HeaderSource::Disk,
        file: Some(path),
        exports: &exports,
        memory: &memory,
        disk: OnceCell::new(),
        program_start: None,
        hooked_exports: OnceCell::new(),
    };

    Ok(Detection {
        kind,
        is_dll,
        managed,
        packer: packers::detect(&image, &origin),
    })
}

fn read_file(path: &Path) -> AppResult<Vec<u8>> {
    let file = File::open(path)
        .map_err(|error| AppError::new(format!("could not read {}: {error}", path.display())))?;
    let length = file
        .metadata()
        .map_err(|error| AppError::new(format!("could not read {}: {error}", path.display())))?
        .len();
    if length > MAX_DETECT_FILE {
        return Err(AppError::new(format!(
            "{} is larger than {MAX_DETECT_FILE} bytes",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    file.take(MAX_DETECT_FILE)
        .read_to_end(&mut bytes)
        .map_err(|error| AppError::new(format!("could not read {}: {error}", path.display())))?;
    Ok(bytes)
}
