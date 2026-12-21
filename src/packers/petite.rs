use std::ops::Range;

use super::Packer;
use crate::pe::bytes::{read_u32, write_u16, write_u32};
use crate::pe::parse::{map_disk_image, parse_disk_image, parse_memory_image};
use crate::pe::{
    BASERELOC_DIRECTORY, BOUND_IMPORT_DIRECTORY, EXPORT_DIRECTORY, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, MAX_IMPORT_DESCRIPTORS, MAX_IMPORTS, MAX_NAME_LENGTH,
    MAX_RELOCATIONS, PeImage, PeKind, PeModel, RELOCATION_HIGHLOW, RESOURCE_DIRECTORY,
    SECTION_CHARACTERISTICS_OFFSET, SECTION_COUNT_OFFSET, SECTION_HEADER_SIZE, SECTION_NAME_SIZE,
    SECTION_RAW_POINTER_OFFSET, SECTION_RAW_SIZE_OFFSET, SECTION_RVA_OFFSET,
    SECTION_VIRTUAL_SIZE_OFFSET, TLS_CALLBACKS_FIELD, TLS_DIRECTORY, TLS_DIRECTORY_PE32,
    TLS_INDEX_FIELD,
};
use crate::unpack::codecs::petite::{decompress, unfilter_calls};
use crate::unpack::tables::{
    Restoration, apply_listed_imports, linked_export_directory, read_c_string, relocation_blocks,
    resources_intact, restore_linked_exports, restore_moved_resources, restore_program_tables,
};
use crate::unpack::{
    ImportedFunction, ModuleImports, Origin, PackerId, PackerReport, Part, Refusal, Step, Unpacked,
    find_pattern, find_patterns, hex, need, pattern_at,
};

const NAME: PackerId = PackerId::Petite;
const VERSION: &str = "2.4";
const STAGE1_PATTERN: &str = hex(
    "B8 ?? ?? ?? ?? 60 8D A8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 6A 40 68 00 30 00 00 68 ?? ?? ?? ?? 6A 00 FF 90 ?? ?? ?? ?? 89 44 24 1C BB ?? ?? ?? ?? 8D B5 ?? ?? ?? ?? 8B F8 50 E8 0A 00 00 00 74 07 8B 44 24 24 FF 50 10 C3",
);
const STAGE1_PETITE_VA: usize = 0x01;
const STAGE1_PETITE_RVA: usize = 0x08;
const STAGE1_STAGE2_SIZE: usize = 0x2a;
const STAGE1_STAGE2_RVA: usize = 0x30;
const STAGE2_IAT_DIR: usize = 0x02;
const STAGE2_BLOCK_TABLE: usize = 0x14;
const BLOCK_ENTRY: usize = 0x15;
const BLOCK_SRC: usize = 0x00;
const BLOCK_SIZE: usize = 0x04;
const BLOCK_DST: usize = 0x08;
const BLOCK_VS_FLAG: usize = 0x0c;
const BLOCK_PROTECT: usize = 0x14;
const MAX_BLOCKS: usize = 256;
const MARKER_PATTERN: &str = hex("66 3D E8");
const MARKER_OFFSET: usize = 3;
const OEP_SEED_PATTERN: &str = hex("C7 44 24 18 ?? ?? ?? ?? 57 8D B5");
const OEP_SEED_OFFSET: usize = 4;
const IMPORT_RVA_OFFSET: usize = 11;
const RELOC_PATTERN: &str = hex("8D 8D ?? ?? ?? ?? 8B F9 8B D5 8B 01 85 C0");
const RELOC_RVA_OFFSET: usize = 2;
const TLS_PATCH: &str = hex("66 C7 83 57 00 00 00 90 90");
const TLS_INDEX_PATTERN: &str = hex("89 85");
const TLS_CALLBACK_PATTERN: &str = hex("BE");
const TLS_TRAMPOLINE: usize = 0x57;
const WRAPPER_LEN: usize = 10;
const WRAPPER_RET: usize = 9;
const MAX_IMPORT_NAME_BYTES: usize = 1 << 20;
const PAGE_READONLY: u8 = 0x02;
const PAGE_READWRITE: u8 = 0x04;
const PAGE_EXECUTE_READ: u8 = 0x20;
const PAGE_EXECUTE_READWRITE: u8 = 0x40;
const LOADER_IMPORTS: [&str; 9] = [
    "VirtualAlloc",
    "VirtualFree",
    "VirtualProtect",
    "GetProcAddress",
    "LoadLibraryA",
    "GetModuleHandleA",
    "ExitProcess",
    "MessageBoxA",
    "wsprintfA",
];

struct Stage1 {
    petite_rva: usize,
    stage2_size: usize,
    stage2_rva: usize,
}

struct Block {
    src_rva: usize,
    decoded_size: usize,
    dst_rva: usize,
    virtual_size: usize,
    filtered: bool,
    protect: u8,
}

struct Metadata {
    marker: u8,
    oep_seed: u32,
    import_rva: usize,
    reloc_rva: Option<usize>,
    pet_iat_rva: usize,
    blocks: Vec<Block>,
    tls_replaced: bool,
    tls_index_rva: Option<usize>,
}

struct Recovered {
    image: Vec<u8>,
    modules: Vec<ModuleImports>,
    relocs: Vec<u32>,
    blocks: Vec<Block>,
    oep: usize,
}

fn unpack(image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Unpacked> {
    let model = image.model();
    (model.kind == PeKind::Pe32 && model.sections.len() >= 2).then_some(())?;

    let detected = detect(image, origin);
    detected.then_some(())?;

    if packed_bytes(image, origin).is_none() {
        return Some(Unpacked::detected_only(
            NAME,
            Some(VERSION.to_owned()),
            "disk_image_required",
        ));
    }

    match restore(image, origin) {
        Ok(unpacked) => Some(unpacked.recognised_by("stub")),
        Err(refusal) => Some(Unpacked::refused(NAME, Some(VERSION.to_owned()), refusal)),
    }
}

fn original_code(image: &PeImage<'_>, _base: usize) -> Option<Vec<Range<usize>>> {
    let model = image.model();
    (model.kind == PeKind::Pe32 && model.sections.len() >= 2).then_some(())?;
    stub_section(image)?;

    Some(
        model
            .sections
            .iter()
            .take(model.sections.len().saturating_sub(1))
            .map(|section| section.range())
            .collect(),
    )
}

fn detect(image: &PeImage<'_>, origin: &Origin<'_>) -> bool {
    packed_stage1(origin).is_some() || memory_stage1(image).is_some()
}

fn restore(image: &PeImage<'_>, origin: &Origin<'_>) -> Step<Unpacked> {
    let packed = need(packed_bytes(image, origin), "disk_image_required")?;
    let packed_image = need(parse_memory_image(&packed).ok(), "packed_image_unparsed")?;
    let stage1 = need(
        parse_stage1(&packed, packed_image.model()),
        "stage1_unreadable",
    )?;
    let recovered = need(
        recover(&packed, packed_image.model(), &stage1, origin.base),
        "packed_data_corrupt",
    )?;

    let model = image.model();
    let mut restored = image.bytes().to_vec();
    let unpacked = already_unpacked(image.bytes(), &recovered);
    if !unpacked {
        overlay_unmatched_blocks(&mut restored, &recovered)?;
    }

    unwrap_mangled_iat(&mut restored, origin, &recovered.modules);
    write_headers(
        &mut restored,
        model,
        packed_image.model(),
        &stage1,
        &recovered,
    )?;

    let mut report = PackerReport::new(NAME, Some(VERSION.to_owned()));
    report.restored(Part::Headers);
    report.restored(Part::EntryPoint);
    report.restored(Part::SectionTable);
    if unpacked {
        report.fact("image_source", "memory");
    } else {
        report.restored_with(Part::CodeAndData, "packed_file");
    }

    let listed = apply_listed_imports(&mut restored, model, recovered.modules.clone());
    match listed {
        Some(_) => report.restored(Part::Imports),
        None => report.failed(Part::Imports),
    }

    let relocations = restore_relocations(&mut restored, model, &recovered.relocs, &packed_image);
    if matches!(relocations, Restoration::Failed) {
        return Err(Refusal("relocation_table_unwritable"));
    }
    report.record(Part::Relocations, relocations);

    restore_tls_directory(&mut restored, model, &packed, &stage1, origin.base);
    let original_end = stage1.petite_rva;
    restore_program_tables(
        &mut restored,
        model,
        origin.base,
        original_end,
        &origin.writable_sections(model),
        None,
        &mut report,
    );

    // The shared TLS pass can leave a lost directory in the discarded tail.
    validate_tls(&restored, model, original_end)?;

    let exports = restore_exports(&mut restored, model, original_end);
    report.record(Part::Exports, exports);
    let resources = restore_resources(&mut restored, model, original_end);
    report.record(Part::Resources, resources);

    model.clear_directory(&mut restored, BOUND_IMPORT_DIRECTORY);
    Unpacked::restored(restored, report, listed)
}

fn packed_bytes(image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Vec<u8>> {
    if let Some(file) = origin.read_file() {
        let disk = parse_disk_image(file).ok()?;
        return map_disk_image(file, disk.model().image_size as usize);
    }

    memory_stage1(image).map(|_| image.bytes().to_vec())
}

fn packed_stage1(origin: &Origin<'_>) -> Option<Stage1> {
    let file = origin.read_file()?;
    let disk = parse_disk_image(file).ok()?;
    let mapped = map_disk_image(file, disk.model().image_size as usize)?;
    parse_stage1(&mapped, disk.model())
}

fn memory_stage1(image: &PeImage<'_>) -> Option<Stage1> {
    parse_stage1(image.bytes(), image.model())
}

fn parse_stage1(bytes: &[u8], model: &PeModel) -> Option<Stage1> {
    let entry = read_u32(bytes, model.entry_point_offset).ok()? as usize;
    let at = stage1_offset(bytes, model, entry)?;
    let petite_va = read_u32(bytes, at.checked_add(STAGE1_PETITE_VA)?).ok()?;
    let displacement = read_u32(bytes, at.checked_add(STAGE1_PETITE_RVA)?).ok()?;
    let petite_rva = displacement.wrapping_neg() as usize;
    let last = model.sections.last()?;
    (last.virtual_address().as_usize() == petite_rva).then_some(())?;
    let image_base = read_u32(bytes, model.image_base_offset).ok()?;
    (petite_va.wrapping_sub(image_base) as usize == petite_rva).then_some(())?;

    Some(Stage1 {
        petite_rva,
        stage2_size: read_u32(bytes, at.checked_add(STAGE1_STAGE2_SIZE)?).ok()? as usize,
        stage2_rva: read_u32(bytes, at.checked_add(STAGE1_STAGE2_RVA)?).ok()? as usize,
    })
}

fn stage1_offset(bytes: &[u8], model: &PeModel, entry: usize) -> Option<usize> {
    if pattern_at(bytes, entry, STAGE1_PATTERN) {
        return Some(entry);
    }

    let last = model.sections.last()?;
    let start = last.virtual_address().as_usize();
    pattern_at(bytes, start.checked_add(4)?, STAGE1_PATTERN).then_some(start.checked_add(4)?)
}

fn recover(packed: &[u8], model: &PeModel, stage1: &Stage1, base: usize) -> Option<Recovered> {
    let stage2 = decompress(packed.get(stage1.stage2_rva..)?, stage1.stage2_size).ok()?;
    let metadata = parse_stage2(packed, &stage2)?;
    let mut image = packed.to_vec();
    if image.len() < model.image_size as usize {
        image.resize(model.image_size as usize, 0);
    }

    for block in &metadata.blocks {
        write_block(&mut image, packed, block, metadata.marker)?;
    }

    let (modules, thunks) = parse_imports(&image, packed, &metadata)?;
    let oep = recover_oep(stage1.petite_rva, metadata.oep_seed, &thunks)?;
    oep_in_code(&metadata.blocks, oep).then_some(())?;
    let relocs = match metadata.reloc_rva {
        Some(rva) => parse_relocations(&image, rva)?,
        None => Vec::new(),
    };
    if !relocs.is_empty() {
        unswap_relocations(&mut image, &relocs, base)?;
    }

    Some(Recovered {
        image,
        modules,
        relocs,
        blocks: metadata.blocks,
        oep,
    })
}

fn parse_stage2(packed: &[u8], stage2: &[u8]) -> Option<Metadata> {
    let iat_dir = read_u32(stage2, STAGE2_IAT_DIR).ok()? as usize;
    let pet_iat_rva = read_u32(packed, iat_dir).ok()? as usize;
    let table = read_u32(stage2, STAGE2_BLOCK_TABLE).ok()? as usize;
    let blocks = parse_blocks(stage2, table)?;
    let marker_at = find_pattern(stage2, MARKER_PATTERN)?;
    let marker = *stage2.get(marker_at.checked_add(MARKER_OFFSET)?)?;
    let seed_at = unique_pattern(stage2, OEP_SEED_PATTERN)?;
    let oep_seed = read_u32(stage2, seed_at.checked_add(OEP_SEED_OFFSET)?).ok()?;
    let import_rva = read_u32(stage2, seed_at.checked_add(IMPORT_RVA_OFFSET)?).ok()? as usize;
    let reloc_rva = find_pattern(stage2, RELOC_PATTERN)
        .and_then(|at| read_u32(stage2, at.checked_add(RELOC_RVA_OFFSET)?).ok())
        .map(|rva| rva as usize);
    let tls_replaced = find_pattern(stage2, TLS_PATCH).is_some();
    let tls_index_rva = tls_replaced.then(|| find_last_tls_index(stage2)).flatten();

    Some(Metadata {
        marker,
        oep_seed,
        import_rva,
        reloc_rva,
        pet_iat_rva,
        blocks,
        tls_replaced,
        tls_index_rva,
    })
}

fn parse_blocks(stage2: &[u8], table: usize) -> Option<Vec<Block>> {
    let mut blocks = Vec::new();
    for index in 0..MAX_BLOCKS {
        let entry = table.checked_add(index.checked_mul(BLOCK_ENTRY)?)?;
        let src_rva = read_u32(stage2, entry.checked_add(BLOCK_SRC)?).ok()? as usize;
        if src_rva == 0 {
            return (!blocks.is_empty()).then_some(blocks);
        }

        let decoded_size = read_u32(stage2, entry.checked_add(BLOCK_SIZE)?).ok()? as usize;
        let dst_rva = read_u32(stage2, entry.checked_add(BLOCK_DST)?).ok()? as usize;
        let vs_flag = read_u32(stage2, entry.checked_add(BLOCK_VS_FLAG)?).ok()?;
        let protect = *stage2.get(entry.checked_add(BLOCK_PROTECT)?)?;
        blocks.push(Block {
            src_rva,
            decoded_size,
            dst_rva,
            virtual_size: (vs_flag >> 1) as usize,
            filtered: vs_flag & 1 != 0,
            protect,
        });
    }

    None
}

fn write_block(image: &mut [u8], packed: &[u8], block: &Block, marker: u8) -> Option<()> {
    if block.decoded_size == 0 {
        let end = block.dst_rva.checked_add(block.virtual_size)?;
        image.get_mut(block.dst_rva..end.min(image.len()))?.fill(0);
        return Some(());
    }

    let mut decoded = decompress(packed.get(block.src_rva..)?, block.decoded_size).ok()?;
    if block.filtered {
        unfilter_calls(&mut decoded, marker);
    }
    let end = block.dst_rva.checked_add(decoded.len())?;
    image.get_mut(block.dst_rva..end)?.copy_from_slice(&decoded);
    Some(())
}

fn parse_imports(
    image: &[u8],
    packed: &[u8],
    metadata: &Metadata,
) -> Option<(Vec<ModuleImports>, Vec<u32>)> {
    let mut modules = Vec::new();
    let mut thunks = Vec::new();
    let mut name_bytes = 0usize;
    let mut at = metadata.import_rva;

    for _ in 0..MAX_IMPORT_DESCRIPTORS {
        let thunk_rva = read_u32(image, at).ok()? as usize;
        let dll_off = read_u32(image, at.checked_add(4)?).ok()? as usize;
        at = at.checked_add(8)?;
        if thunk_rva == 0 {
            return (!modules.is_empty()).then_some((modules, thunks));
        }

        let name_at = metadata.pet_iat_rva.checked_add(dll_off)?;
        let module = read_c_string(packed, name_at)?.0;
        name_bytes = name_bytes.checked_add(module.len())?;
        (name_bytes <= MAX_IMPORT_NAME_BYTES && module.len() <= MAX_NAME_LENGTH).then_some(())?;
        let mut functions = Vec::new();
        let mut slot = thunk_rva;
        let mut terminated = false;
        for _ in 0..MAX_IMPORTS {
            let entry = read_u32(image, slot).ok()?;
            slot = slot.checked_add(4)?;
            if entry >> 1 == 0 {
                terminated = true;
                break;
            }
            if thunks.len() >= MAX_IMPORTS {
                return None;
            }
            thunks.push(entry);
            let function = decode_import(image, entry)?;
            if let ImportedFunction::Name(name) = &function {
                name_bytes = name_bytes.checked_add(name.len())?;
                (name_bytes <= MAX_IMPORT_NAME_BYTES).then_some(())?;
            }
            functions.push(function);
        }
        terminated.then_some(())?;

        modules.push(ModuleImports {
            module: Some(module),
            first_thunk: u32::try_from(thunk_rva).ok()?,
            functions,
        });
    }

    None
}

fn decode_import(image: &[u8], entry: u32) -> Option<ImportedFunction> {
    let signed = entry as i32 >> 1;
    if signed < 0 {
        let ordinal = u16::try_from((signed >> 1) & 0xffff).ok()?;
        return Some(ImportedFunction::Ordinal(ordinal));
    }

    let rva = (entry >> 1) as usize;
    let name = read_c_string(image, rva)?.0;
    Some(ImportedFunction::Name(name))
}

fn recover_oep(petite_rva: usize, seed: u32, thunks: &[u32]) -> Option<usize> {
    let mut edx = seed;
    for entry in thunks {
        let sub = if entry & 1 != 0 { 2 } else { 1 };
        edx = edx.wrapping_sub(sub).rotate_right(3);
    }

    let oep = (petite_rva as u32).wrapping_add(edx).wrapping_add(9);
    Some(oep as usize)
}

fn oep_in_code(blocks: &[Block], oep: usize) -> bool {
    blocks.iter().any(|block| {
        matches!(block.protect, PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)
            && (block.dst_rva..block.dst_rva.saturating_add(block.virtual_size)).contains(&oep)
    })
}

fn parse_relocations(image: &[u8], mut at: usize) -> Option<Vec<u32>> {
    let mut rvas = Vec::new();
    let mut rva = 0u32;

    for _ in 0..MAX_RELOCATIONS {
        let value = read_u32(image, at).ok()?;
        if value == 0 {
            return Some(rvas);
        }

        let delta = if value & 0xff == 0 {
            at = at.checked_add(4)?;
            value >> 8
        } else {
            at = at.checked_add(1)?;
            value & 0xff
        };
        rva = rva.checked_add(delta)?;
        rvas.push(rva);
    }

    None
}

fn unswap_relocations(image: &mut [u8], relocs: &[u32], base: usize) -> Option<()> {
    let base = u32::try_from(base).ok()?;
    for rva in relocs {
        let at = *rva as usize;
        let stored = image.get(at..at.checked_add(4)?)?;
        let value = u32::from_be_bytes(stored.try_into().ok()?).wrapping_add(base);
        image
            .get_mut(at..at.checked_add(4)?)?
            .copy_from_slice(&value.to_le_bytes());
    }
    Some(())
}

fn already_unpacked(memory: &[u8], recovered: &Recovered) -> bool {
    let mut saw_code = false;
    for block in &recovered.blocks {
        if !matches!(block.protect, PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)
            || block.decoded_size == 0
        {
            continue;
        }
        saw_code = true;
        if !block_matches(memory, recovered, block) {
            return false;
        }
    }
    saw_code
}

fn block_span(block: &Block) -> usize {
    if block.decoded_size == 0 {
        block.virtual_size
    } else {
        block.decoded_size
    }
}

fn block_matches(memory: &[u8], recovered: &Recovered, block: &Block) -> bool {
    let end = block.dst_rva.saturating_add(block_span(block));
    memory.get(block.dst_rva..end) == recovered.image.get(block.dst_rva..end)
}

fn overlay_unmatched_blocks(restored: &mut [u8], recovered: &Recovered) -> Step<()> {
    for block in &recovered.blocks {
        let span = block_span(block);
        if span == 0 || block_matches(restored, recovered, block) {
            continue;
        }
        let end = block
            .dst_rva
            .checked_add(span)
            .ok_or(Refusal("decoded_image_truncated"))?;
        let source = need(
            recovered.image.get(block.dst_rva..end),
            "decoded_image_truncated",
        )?;
        need(
            restored
                .get_mut(block.dst_rva..end)
                .map(|slot| slot.copy_from_slice(source)),
            "restored_image_truncated",
        )?;
    }
    Ok(())
}

fn unwrap_mangled_iat(restored: &mut [u8], origin: &Origin<'_>, modules: &[ModuleImports]) {
    for module in modules {
        for index in 0..module.functions.len() {
            let slot = (module.first_thunk as usize).saturating_add(index.saturating_mul(4));
            let Some(target) = read_u32(restored, slot).ok().map(|value| value as usize) else {
                continue;
            };
            if target < origin.base.saturating_add(restored.len()) && target >= origin.base {
                continue;
            }
            let Some(wrapper) = origin.memory.slice(target, WRAPPER_LEN) else {
                continue;
            };
            if let Some(api) = unwrap_wrapper(wrapper, origin.base.saturating_add(slot)) {
                let _ = write_u32(restored, slot, api);
            }
        }
    }
}

fn unwrap_wrapper(wrapper: &[u8], slot_va: usize) -> Option<u32> {
    let push = *wrapper.first()?;
    let rol = wrapper.get(1 + 4..1 + 4 + 4)?;
    let ret = *wrapper.get(WRAPPER_RET)?;
    (push == 0x68 && rol == [0xc1, 0x04, 0x24, ((slot_va + 1) & 0xff) as u8] && ret == 0xc3)
        .then_some(())?;
    let stored = u32::from_le_bytes(wrapper.get(1..5)?.try_into().ok()?);
    Some(stored.rotate_left(((slot_va + 1) & 0xff) as u32))
}

fn write_headers(
    restored: &mut [u8],
    model: &PeModel,
    packed: &PeModel,
    stage1: &Stage1,
    recovered: &Recovered,
) -> Step<()> {
    let sections = planned_sections(packed, stage1, recovered)?;
    write_section_table(restored, model, &sections)?;
    write_u32(
        restored,
        model.entry_point_offset,
        u32::try_from(recovered.oep).map_err(|_| Refusal("entry_over_32_bits"))?,
    )
    .map_err(|_| Refusal("entry_unwritable"))?;
    write_u32(
        restored,
        model.size_of_image_offset,
        u32::try_from(stage1.petite_rva).map_err(|_| Refusal("image_size_over_32_bits"))?,
    )
    .map_err(|_| Refusal("image_size_unwritable"))?;
    Ok(())
}

struct Planned {
    name: [u8; 8],
    rva: usize,
    virtual_size: usize,
    characteristics: u32,
}

fn planned_sections(
    packed: &PeModel,
    stage1: &Stage1,
    recovered: &Recovered,
) -> Step<Vec<Planned>> {
    let mut sections = Vec::new();

    let mut blocks = recovered.blocks.iter().collect::<Vec<_>>();
    blocks.sort_by_key(|block| block.dst_rva);

    for block in blocks {
        if packed.sections.iter().any(|section| {
            let start = section.virtual_address().as_usize();
            start != 0
                && !section.name().iter().all(|byte| *byte == 0)
                && section.name() != b"petite\0\0"
                && (start..start.saturating_add(section.span() as usize)).contains(&block.dst_rva)
        }) {
            continue;
        }
        if sections.iter().any(|section: &Planned| {
            (section.rva..section.rva.saturating_add(section.virtual_size)).contains(&block.dst_rva)
        }) {
            continue;
        }

        sections.push(Planned {
            name: section_name(block.protect),
            rva: block.dst_rva,
            virtual_size: block.virtual_size.max(block.decoded_size),
            characteristics: characteristics(block.protect, block.decoded_size == 0),
        });
    }

    for section in &packed.sections {
        let rva = section.virtual_address().as_usize();
        if rva >= stage1.petite_rva {
            continue;
        }
        if section.name().iter().all(|byte| *byte == 0) {
            continue;
        }
        if sections.iter().any(|planned| planned.rva == rva) {
            continue;
        }
        sections.push(Planned {
            name: *section.name(),
            rva,
            virtual_size: section.mapped_size() as usize,
            characteristics: section.characteristics(),
        });
    }

    sections.sort_by_key(|section| section.rva);
    validate_layout(&sections, &recovered.blocks, stage1.petite_rva)?;
    Ok(sections)
}

fn validate_layout(sections: &[Planned], blocks: &[Block], image_end: usize) -> Step<()> {
    if sections.is_empty() {
        return Err(Refusal("no_original_sections"));
    }
    let mut previous_end = 0;
    for section in sections {
        if section.rva < previous_end {
            return Err(Refusal("overlapping_sections"));
        }
        previous_end = section
            .rva
            .checked_add(section.virtual_size)
            .filter(|end| *end <= image_end)
            .ok_or(Refusal("section_outside_image"))?;
    }
    // A block skipped because its start was already covered must fit in full.
    for block in blocks {
        let index = sections.partition_point(|s| s.rva <= block.dst_rva);
        let section = need(sections[..index].last(), "block_outside_sections")?;
        let available = (section.rva + section.virtual_size).saturating_sub(block.dst_rva);
        if block.virtual_size.max(block.decoded_size) > available {
            return Err(Refusal("block_outside_sections"));
        }
    }
    Ok(())
}

fn section_name(protect: u8) -> [u8; 8] {
    match protect {
        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE => *b".text\0\0\0",
        PAGE_READWRITE => *b".data\0\0\0",
        _ => *b".rdata\0\0",
    }
}

fn characteristics(protect: u8, uninitialized: bool) -> u32 {
    match protect {
        PAGE_READONLY => IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA,
        PAGE_READWRITE if uninitialized => {
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_UNINITIALIZED_DATA
        }
        PAGE_READWRITE => IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_INITIALIZED_DATA,
        PAGE_EXECUTE_READ => IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE,
        PAGE_EXECUTE_READWRITE => {
            IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE
                | IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_CNT_INITIALIZED_DATA
        }
        _ => IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA,
    }
}

fn write_section_table(restored: &mut [u8], model: &PeModel, sections: &[Planned]) -> Step<()> {
    let first = need(model.sections.first(), "no_sections")?;
    let table = first.header_offset;
    let needed = sections
        .len()
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(Refusal("section_table_overflow"))?;
    let first_rva = first
        .virtual_address()
        .as_usize()
        .min(need(sections.first(), "no_original_sections")?.rva);
    need(
        table.checked_add(needed).filter(|end| *end <= first_rva),
        "section_table_outside_headers",
    )?;

    let old = model
        .sections
        .len()
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(Refusal("section_table_overflow"))?;
    restored
        .get_mut(table..table.saturating_add(old.max(needed)))
        .ok_or(Refusal("section_table_unwritable"))?
        .fill(0);

    for (index, section) in sections.iter().enumerate() {
        let header = table
            .checked_add(
                index
                    .checked_mul(SECTION_HEADER_SIZE)
                    .ok_or(Refusal("section_table_overflow"))?,
            )
            .ok_or(Refusal("section_table_overflow"))?;
        write_section_header(restored, header, section)?;
    }

    write_u16(
        restored,
        model
            .nt_offset
            .checked_add(SECTION_COUNT_OFFSET)
            .ok_or(Refusal("section_count_unwritable"))?,
        u16::try_from(sections.len()).map_err(|_| Refusal("too_many_sections"))?,
    )
    .map_err(|_| Refusal("section_count_unwritable"))?;

    let headers_end = table
        .checked_add(needed)
        .ok_or(Refusal("section_table_overflow"))?;
    let aligned = headers_end
        .checked_next_multiple_of(model.file_alignment as usize)
        .ok_or(Refusal("section_table_overflow"))?;
    let declared = read_u32(restored, model.size_of_headers_offset)
        .map_err(|_| Refusal("headers_unreadable"))? as usize;
    if aligned > declared && aligned <= first_rva {
        write_u32(
            restored,
            model.size_of_headers_offset,
            u32::try_from(aligned).map_err(|_| Refusal("headers_over_32_bits"))?,
        )
        .map_err(|_| Refusal("headers_unwritable"))?;
    }

    Ok(())
}

fn write_section_header(restored: &mut [u8], header: usize, section: &Planned) -> Step<()> {
    restored
        .get_mut(header..header.saturating_add(SECTION_NAME_SIZE))
        .ok_or(Refusal("section_table_unwritable"))?
        .copy_from_slice(&section.name);
    let raw_size = if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
        0
    } else {
        section.virtual_size
    };
    for (offset, value) in [
        (SECTION_VIRTUAL_SIZE_OFFSET, section.virtual_size),
        (SECTION_RVA_OFFSET, section.rva),
        (SECTION_RAW_SIZE_OFFSET, raw_size),
        (SECTION_RAW_POINTER_OFFSET, section.rva),
        (
            SECTION_CHARACTERISTICS_OFFSET,
            section.characteristics as usize,
        ),
    ] {
        write_u32(
            restored,
            header
                .checked_add(offset)
                .ok_or(Refusal("section_table_overflow"))?,
            u32::try_from(value).map_err(|_| Refusal("section_field_over_32_bits"))?,
        )
        .map_err(|_| Refusal("section_table_unwritable"))?;
    }
    Ok(())
}

fn restore_relocations(
    restored: &mut [u8],
    model: &PeModel,
    relocs: &[u32],
    packed: &PeImage<'_>,
) -> Restoration {
    if relocs.is_empty() {
        model.clear_directory(restored, BASERELOC_DIRECTORY);
        return if packed.model().relocatable(restored) {
            Restoration::Lost
        } else {
            Restoration::Absent
        };
    }

    let entries: Vec<_> = relocs
        .iter()
        .map(|&rva| (rva, RELOCATION_HIGHLOW))
        .collect();
    if relocation_blocks(&entries)
        .and_then(|table| write_relocation_table(restored, model, packed, &table))
        .is_some()
    {
        Restoration::Restored
    } else {
        model.clear_directory(restored, BASERELOC_DIRECTORY);
        Restoration::Failed
    }
}

// The compact stream identifies input bytes, not capacity for an expanded table.
// Only reuse an unchanged, explicitly reserved directory in a retained .reloc.
fn write_relocation_table(
    restored: &mut [u8],
    model: &PeModel,
    packed: &PeImage<'_>,
    table: &[u8],
) -> Option<()> {
    let reserved = packed
        .model()
        .directory(packed.bytes(), BASERELOC_DIRECTORY)?
        .range();
    let start = reserved.start;
    let slot = start..start.checked_add(table.len())?;
    let rebuilt = parse_memory_image(restored).ok()?;
    let output = rebuilt.model();
    if output.salvaged
        || output.nt_offset != model.nt_offset
        || output.directory(restored, BASERELOC_DIRECTORY)?.range() != reserved
        || slot.end > reserved.end
        || output.header_bytes_in_use(restored, &slot, Some(BASERELOC_DIRECTORY))
        || !output.sections.iter().any(|section| {
            let at = section.virtual_address().as_usize();
            section.name() == b".reloc\0\0"
                && section.characteristics()
                    & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_UNINITIALIZED_DATA)
                    == 0
                && at <= start
                && reserved.end <= at.saturating_add(section.mapped_size() as usize)
        })
        || restored.get(slot.clone())? != packed.bytes().get(slot.clone())?
    {
        return None;
    }

    model.set_directory(restored, BASERELOC_DIRECTORY, start, table.len())?;
    restored.get_mut(slot)?.copy_from_slice(table);
    Some(())
}

fn validate_tls(bytes: &[u8], model: &PeModel, end: usize) -> Step<()> {
    let Some(offset) = model.directory_offset(TLS_DIRECTORY) else {
        return Ok(());
    };
    // PeModel::directory treats half-empty entries as absent.
    let rva = read_u32(bytes, offset).map_err(|_| Refusal("tls_unreadable"))? as usize;
    let size = read_u32(bytes, offset + 4).map_err(|_| Refusal("tls_unreadable"))? as usize;
    if rva == 0 && size == 0 {
        return Ok(());
    }
    if rva == 0 || size < TLS_DIRECTORY_PE32 || rva.saturating_add(size) > end.min(bytes.len()) {
        return Err(Refusal("tls_outside_image"));
    }
    Ok(())
}

fn restore_tls_directory(
    restored: &mut [u8],
    model: &PeModel,
    packed: &[u8],
    stage1: &Stage1,
    base: usize,
) {
    let Some(stage2) = packed_stage2(packed, stage1) else {
        return;
    };
    let Some(metadata) = parse_stage2(packed, &stage2) else {
        return;
    };
    if !metadata.tls_replaced {
        return;
    }

    let Some(directory) = model.directory(restored, TLS_DIRECTORY) else {
        return;
    };
    if directory.rva().as_usize() < stage1.petite_rva {
        return;
    }

    let index = metadata.tls_index_rva;
    let callbacks = packed
        .get(
            metadata.pet_iat_rva.saturating_add(TLS_TRAMPOLINE)
                ..metadata
                    .pet_iat_rva
                    .saturating_add(TLS_TRAMPOLINE)
                    .saturating_add(16),
        )
        .and_then(|code| find_pattern(code, TLS_CALLBACK_PATTERN))
        .and_then(|at| {
            read_u32(
                packed,
                metadata
                    .pet_iat_rva
                    .saturating_add(TLS_TRAMPOLINE)
                    .saturating_add(at)
                    .saturating_add(1),
            )
            .ok()
        });

    if let Some(original) = find_tls_directory(restored, index, callbacks, base, stage1.petite_rva)
    {
        let _ = model.set_directory(restored, TLS_DIRECTORY, original, TLS_DIRECTORY_PE32);
    }
}

fn packed_stage2(packed: &[u8], stage1: &Stage1) -> Option<Vec<u8>> {
    decompress(packed.get(stage1.stage2_rva..)?, stage1.stage2_size).ok()
}

fn find_tls_directory(
    restored: &[u8],
    index: Option<usize>,
    callbacks: Option<u32>,
    base: usize,
    end: usize,
) -> Option<usize> {
    let index_va = index.and_then(|rva| u32::try_from(base.checked_add(rva)?).ok());
    (0..end.saturating_sub(TLS_DIRECTORY_PE32))
        .step_by(4)
        .find(|at| {
            let index_ok = index_va.is_none_or(|wanted| {
                read_u32(restored, at.saturating_add(TLS_INDEX_FIELD * 4)).ok() == Some(wanted)
            });
            let callbacks_ok = callbacks.is_none_or(|wanted| {
                read_u32(restored, at.saturating_add(TLS_CALLBACKS_FIELD * 4)).ok() == Some(wanted)
            });
            index_ok && callbacks_ok && index_va.is_some()
        })
}

fn restore_exports(restored: &mut [u8], model: &PeModel, end: usize) -> Restoration {
    let Some(directory) = model.directory(restored, EXPORT_DIRECTORY) else {
        return Restoration::Absent;
    };
    if directory.rva().as_usize() < end {
        return Restoration::Absent;
    }

    let linked = linked_export_directory(restored, directory.range(), 0..end);
    restore_linked_exports(restored, model, end, linked)
}

fn restore_resources(restored: &mut [u8], model: &PeModel, end: usize) -> Restoration {
    let Some(directory) = model.directory(restored, RESOURCE_DIRECTORY) else {
        return Restoration::Absent;
    };
    let rva = directory.rva().as_usize();
    if rva < end && resources_intact(restored, rva) {
        return Restoration::Restored;
    }

    let sections: Vec<Range<usize>> = parse_memory_image(restored)
        .ok()
        .map(|image| {
            image
                .model()
                .sections
                .iter()
                .map(|section| section.range())
                .collect()
        })
        .unwrap_or_default();
    restore_moved_resources(
        restored,
        model,
        &sections,
        end,
        crate::unpack::tables::ResourceLayout::Microsoft,
        None,
    )
}

fn loader_imports(image: &PeImage<'_>) -> bool {
    let Some(last) = image.model().sections.last() else {
        return false;
    };
    let range = last.range();
    let mut found = 0usize;

    for descriptor in image.import_descriptors() {
        if !range.contains(&(descriptor.iat as usize)) {
            continue;
        }
        let mut slot = descriptor.lookup as usize;
        if slot == 0 {
            slot = descriptor.iat as usize;
        }
        for _ in 0..MAX_IMPORTS {
            let Ok(entry) = read_u32(image.bytes(), slot) else {
                break;
            };
            if entry == 0 {
                break;
            }
            if entry & 0x8000_0000 == 0
                && read_c_string(image.bytes(), (entry as usize).saturating_add(2))
                    .is_some_and(|(name, _)| LOADER_IMPORTS.contains(&name.as_str()))
            {
                found += 1;
            }
            slot = slot.saturating_add(4);
        }
    }

    found >= 6
}

fn stub_section(image: &PeImage<'_>) -> Option<usize> {
    let model = image.model();
    let last = model.sections.len().checked_sub(1)?;
    if memory_stage1(image).is_some() || loader_imports(image) {
        return Some(last);
    }

    let first = model.sections.first()?;
    let nameless = first.name().iter().all(|byte| *byte == 0);
    let stub = model.sections.get(last)?;
    (nameless && (stub.is_executable() || stub.is_writable())).then_some(last)
}

fn unique_pattern(bytes: &[u8], pattern: &str) -> Option<usize> {
    let mut found = find_patterns(bytes, pattern);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn find_last_tls_index(stage2: &[u8]) -> Option<usize> {
    let mut last = None;
    let mut at = 0usize;
    while let Some(found) = find_pattern(stage2.get(at..)?, TLS_INDEX_PATTERN) {
        let absolute = at.checked_add(found)?;
        last = read_u32(stage2, absolute.checked_add(2)?)
            .ok()
            .map(|rva| rva as usize);
        at = absolute.checked_add(1)?;
    }
    last
}

pub(super) struct Petite;

impl Packer for Petite {
    fn unpack(&self, image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Unpacked> {
        unpack(image, origin)
    }

    fn original_code(&self, image: &PeImage<'_>, base: usize) -> Option<Vec<Range<usize>>> {
        original_code(image, base)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BLOCK_ENTRY, WRAPPER_LEN, WRAPPER_RET, parse_blocks, parse_relocations, recover_oep,
        unwrap_wrapper,
    };

    use super::{
        BASERELOC_DIRECTORY, Block, Planned, Restoration, TLS_DIRECTORY, TLS_DIRECTORY_PE32,
        parse_memory_image, restore_relocations, validate_layout, validate_tls,
    };

    fn planned(rva: usize, virtual_size: usize) -> Planned {
        Planned {
            name: [0; 8],
            rva,
            virtual_size,
            characteristics: 0,
        }
    }

    #[test]
    fn layout_accepts_adjacent_sections_and_rejects_overlap_or_overflow() {
        let mut sections = [planned(0x1000, 0x1000), planned(0x2000, 0x1000)];
        assert!(validate_layout(&sections, &[], 0x3000).is_ok());
        assert!(validate_layout(&sections, &[], 0x2fff).is_err());
        sections[0].virtual_size += 1;
        assert!(validate_layout(&sections, &[], 0x3000).is_err());
        assert!(validate_layout(&[planned(1, usize::MAX)], &[], usize::MAX).is_err());
    }

    #[test]
    fn covered_block_must_fit_in_one_section() {
        let sections = [planned(0x1000, 0x1000), planned(0x2000, 0x1000)];
        let mut blocks = [Block {
            src_rva: 0,
            dst_rva: 0x1ff0,
            virtual_size: 16,
            decoded_size: 16,
            filtered: false,
            protect: 0,
        }];
        assert!(validate_layout(&sections, &blocks, 0x3000).is_ok());
        blocks[0].decoded_size += 1;
        assert!(validate_layout(&sections, &blocks, 0x3000).is_err());
    }

    // A data-only PE32 memory image with one reserved directory. Never executed.
    fn fixture(capacity: u32) -> Vec<u8> {
        let mut bytes = vec![0; 0x2000];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let optional = 0x98;
        let section = optional + 0xe0;
        let reloc = optional + 96 + BASERELOC_DIRECTORY * 8;
        for (at, value) in [(0x84, 0x14cu16), (0x86, 1), (0x94, 0xe0), (optional, 0x10b)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (0x3c, 0x80),
            (optional + 32, 0x1000),
            (optional + 36, 0x200),
            (optional + 56, 0x2000),
            (optional + 60, 0x200),
            (optional + 92, 16),
            (reloc, 0x1000),
            (reloc + 4, capacity),
            (section + 8, 0x200),
            (section + 12, 0x1000),
            (section + 16, 0x200),
            (section + 20, 0x1000),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[section..section + 6].copy_from_slice(b".reloc");
        bytes
    }

    #[test]
    fn tls_directory_must_fit_before_discarded_tail() -> crate::AppResult<()> {
        let mut bytes = fixture(16);
        let model = parse_memory_image(&bytes)?.into_model();
        assert!(validate_tls(&bytes, &model, 0x1200).is_ok());
        for (at, size, valid) in [
            (0x1200 - TLS_DIRECTORY_PE32, TLS_DIRECTORY_PE32, true),
            (0x1201 - TLS_DIRECTORY_PE32, TLS_DIRECTORY_PE32, false),
            (0x1200, TLS_DIRECTORY_PE32, false),
            (0x1200, 0, false),
            (0, TLS_DIRECTORY_PE32, false),
            (0x1100, TLS_DIRECTORY_PE32 - 1, false),
        ] {
            assert!(
                model
                    .set_directory(&mut bytes, TLS_DIRECTORY, at, size)
                    .is_some()
            );
            assert_eq!(validate_tls(&bytes, &model, 0x1200).is_ok(), valid);
        }
        Ok(())
    }

    #[test]
    fn relocation_failure_preserves_payload() -> crate::AppResult<()> {
        for (capacity, changed, conflict) in [
            (0, false, false),
            (11, false, false),
            (16, true, false),
            (16, false, true),
            (0x201, false, false),
        ] {
            let source = fixture(capacity);
            let packed = parse_memory_image(&source)?;
            let model = packed.model();
            let mut bytes = source.clone();
            if changed {
                bytes[0x100b] = 0xaa;
            }
            if conflict {
                assert!(
                    model
                        .set_directory(&mut bytes, TLS_DIRECTORY, 0x100b, 24)
                        .is_some()
                );
            }
            let before = bytes.clone();
            let result = restore_relocations(&mut bytes, model, &[0x1100], &packed);
            assert!(matches!(result, Restoration::Failed));
            assert_eq!(bytes[0x1000..], before[0x1000..]);
            assert!(model.directory(&bytes, BASERELOC_DIRECTORY).is_none());
        }
        Ok(())
    }

    #[test]
    fn relocation_exact_fit_preserves_neighbor() -> crate::AppResult<()> {
        let source = fixture(12);
        let packed = parse_memory_image(&source)?;
        let mut bytes = source.clone();
        bytes[0x100c] = 0xaa;
        let result = restore_relocations(&mut bytes, packed.model(), &[0x1100], &packed);
        assert!(matches!(result, Restoration::Restored));
        assert_ne!(bytes[0x1000..0x100c], source[0x1000..0x100c]);
        assert_eq!(bytes[0x100c], 0xaa);
        Ok(())
    }

    #[test]
    fn parses_block_table_until_zero_source() {
        let mut stage2 = vec![0u8; BLOCK_ENTRY * 2];
        stage2[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        stage2[4..8].copy_from_slice(&0x200u32.to_le_bytes());
        stage2[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        stage2[12..16].copy_from_slice(&0x0001_2001u32.to_le_bytes());
        stage2[0x14] = 0x20;
        let blocks = parse_blocks(&stage2, 0);
        let blocks = blocks.unwrap_or_default();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks.first().map(|block| block.dst_rva), Some(0x1000));
        assert_eq!(blocks.first().map(|block| block.virtual_size), Some(0x9000));
        assert_eq!(blocks.first().map(|block| block.filtered), Some(true));
        assert_eq!(blocks.first().map(|block| block.protect), Some(0x20));
    }

    #[test]
    fn recovers_oep_from_even_import_thunks() {
        let seed = 0x0000_1000u32;
        let thunks = [0x0000_0002];
        let edx = seed.wrapping_sub(1).rotate_right(3);
        let expected = 0xe000u32.wrapping_add(edx).wrapping_add(9) as usize;
        assert_eq!(recover_oep(0xe000, seed, &thunks), Some(expected));
        assert_eq!(expected, 0xe000_e208);
    }

    #[test]
    fn recovers_oep_from_odd_import_thunks() {
        let seed = 0x0000_1000u32;
        let thunks = [0x0000_0003];
        let edx = seed.wrapping_sub(2).rotate_right(3);
        let expected = 0xe000u32.wrapping_add(edx).wrapping_add(9) as usize;
        assert_eq!(recover_oep(0xe000, seed, &thunks), Some(expected));
        assert_eq!(expected, 0xc000_e208);
    }

    #[test]
    fn unwraps_ten_byte_m1_wrapper() {
        let slot_va = 0x0040_1000usize;
        let rotate = ((slot_va + 1) & 0xff) as u32;
        let api = 0x7c80_1234u32;
        let stored = api.rotate_right(rotate);
        let mut wrapper = vec![0x68];
        wrapper.extend_from_slice(&stored.to_le_bytes());
        wrapper.extend_from_slice(&[0xc1, 0x04, 0x24, rotate as u8, 0xc3]);
        assert_eq!(wrapper.len(), WRAPPER_LEN);
        assert_eq!(wrapper.get(WRAPPER_RET).copied(), Some(0xc3));
        assert_eq!(unwrap_wrapper(&wrapper, slot_va), Some(api));
    }

    #[test]
    fn parses_compact_relocation_stream() {
        let mut image = vec![0u8; 16];
        image[0..4].copy_from_slice(&0x0010_0300u32.to_le_bytes());
        image[4] = 0x0c;
        let relocs = parse_relocations(&image, 0).unwrap_or_default();
        assert_eq!(relocs, vec![0x1003, 0x100f]);
    }
}
