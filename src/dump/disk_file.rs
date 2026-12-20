use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::capture::CapturedImage;
use crate::pe::{PeKind, Process};
use crate::process::system_folder;
use crate::rebuild::EntryPointRva;
use crate::rebuild::{self, DiskImage, OverlayStart, RebuiltFile};
use crate::unpack::{PackerReport, Part};
use crate::{AppError, AppResult};

pub(super) const MAX_OVERLAY_BYTES: u64 = 1024 * 1024 * 1024;

pub(super) const CRT_API_SET_PREFIX: &str = "api-ms-win-crt-";

pub(super) const MAX_API_SET_BYTES: u64 = 1024 * 1024;

const DISK_HEADER_READ: u64 = 1024 * 1024;

#[derive(Default)]
pub(super) struct OverlayOutcome {
    pub(super) left: bool,
    pub(super) unchecked: bool,
}

pub(super) fn crt_api_sets() -> Vec<Vec<u8>> {
    let Some(folder) = system_folder(PeKind::Pe32Plus) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(folder.join("downlevel")) else {
        return Vec::new();
    };

    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            name.starts_with(CRT_API_SET_PREFIX) && name.ends_with(".dll")
        })
        .filter(|entry| {
            entry
                .metadata()
                .is_ok_and(|meta| meta.len() <= MAX_API_SET_BYTES)
        })
        .filter_map(|entry| std::fs::read(entry.path()).ok())
        .collect()
}

pub(super) fn rebuild_with_disk_headers(
    image: &CapturedImage,
    process: Process<'_>,
    entry_point: Option<EntryPointRva>,
    memory_error: AppError,
) -> AppResult<RebuiltFile> {
    let Some(path) = packed_file(image) else {
        return Err(memory_error);
    };

    let disk_headers = read_disk_headers(path).map_err(|disk_error| {
        AppError::new(format!(
            "{memory_error}; could not read disk headers from {}: {disk_error}",
            path.display()
        ))
    })?;

    rebuild::rebuild(
        captured(image),
        DiskImage {
            headers: Some(&disk_headers),
            file: Some(path),
        },
        process,
        entry_point,
    )
}

pub(super) fn with_overlay(
    image: &CapturedImage,
    mut rebuilt: RebuiltFile,
) -> (RebuiltFile, OverlayOutcome) {
    let mut outcome = OverlayOutcome::default();
    let Some(path) = packed_file(image) else {
        return (rebuilt, outcome);
    };

    let unpacked = rebuilt
        .info
        .packer
        .as_ref()
        .is_some_and(PackerReport::restored_anything);

    if !unpacked {
        match has_overlay(path) {
            Ok(left) => outcome.left = left,
            Err(_) => outcome.unchecked = true,
        }

        return (rebuilt, outcome);
    }

    let appended = match read_overlay(path) {
        Ok(None) => return (rebuilt, outcome),
        Ok(Some(overlay)) => rebuild::append_overlay(&mut rebuilt.bytes, &overlay),
        Err(error) => Err(error),
    };

    if let Some(report) = &mut rebuilt.info.packer {
        match appended {
            Ok(()) => report.restored(Part::Overlay),
            Err(error) => {
                report.failed(Part::Overlay);
                report.fact("overlay_copy", format!("failed:{error}"));
            }
        }
    }

    (rebuilt, outcome)
}

pub(super) fn packed_file(image: &CapturedImage) -> Option<&Path> {
    image
        .path
        .as_deref()
        .filter(|_| image.image_backed && !image.path_mismatch)
}

fn read_overlay(path: &Path) -> AppResult<Option<Vec<u8>>> {
    let Some((file, start)) = open_overlay(path)? else {
        return Ok(None);
    };

    let mut overlay = Vec::new();
    file.take(MAX_OVERLAY_BYTES)
        .read_to_end(&mut overlay)
        .map_err(unreadable(path))?;

    let overlay = start.without_padding(overlay);
    Ok((!overlay.is_empty()).then_some(overlay))
}

fn has_overlay(path: &Path) -> AppResult<bool> {
    let Some((file, start)) = open_overlay(path)? else {
        return Ok(false);
    };

    let mut head = Vec::new();
    file.take((start.padding as u64).saturating_add(1))
        .read_to_end(&mut head)
        .map_err(unreadable(path))?;

    Ok(!start.without_padding(head).is_empty())
}

fn open_overlay(path: &Path) -> AppResult<Option<(File, OverlayStart)>> {
    let headers = read_disk_headers(path)?;
    let start = rebuild::overlay_offset(&headers)?;
    let mut file = File::open(path).map_err(unreadable(path))?;

    let length = file.metadata().map_err(unreadable(path))?.len();
    if length <= start.offset {
        return Ok(None);
    }

    if length - start.offset > MAX_OVERLAY_BYTES {
        return Err(AppError::new(format!(
            "the file's overlay is {} bytes, more than the {MAX_OVERLAY_BYTES} mempe copies",
            length - start.offset
        )));
    }

    file.seek(SeekFrom::Start(start.offset))
        .map_err(unreadable(path))?;
    Ok(Some((file, start)))
}

fn unreadable(path: &Path) -> impl Fn(std::io::Error) -> AppError + '_ {
    move |error| AppError::new(format!("cannot read {}: {error}", path.display()))
}

pub(super) fn read_disk_headers(path: &Path) -> AppResult<Vec<u8>> {
    let file = File::open(path)
        .map_err(|error| AppError::new(format!("cannot open {}: {error}", path.display())))?;

    let mut bytes = Vec::new();
    file.take(DISK_HEADER_READ)
        .read_to_end(&mut bytes)
        .map_err(unreadable(path))?;

    Ok(bytes)
}

pub(super) fn captured(image: &CapturedImage) -> rebuild::Captured<'_> {
    rebuild::Captured {
        memory: &image.bytes,
        regions: &image.regions,
        base: image.base,
        page_flags: &image.page_flags,
    }
}
