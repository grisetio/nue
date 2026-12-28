use crate::files::sha256_hex;
use std::fmt;
use std::io::{self, Read};
use zstd::stream::read::Decoder;

pub const MAX_IMAGE_BYTES: usize = 512 * 1024 * 1024;

const ZSTD_WINDOW_LOG_MAX: u32 = 27;
const ZSTD_FRAME_MAGIC: [u8; 4] = 0xFD2F_B528_u32.to_le_bytes();
const DECODE_CHUNK_BYTES: usize = 1024 * 1024;

const DOS_MAGIC: &[u8] = b"MZ";
const PE_HEADER_POINTER_OFFSET: usize = 0x3c;
const PE_SIGNATURE: &[u8] = b"PE\0\0";
const PE_MACHINE_OFFSET: usize = 4;
const PE_MACHINE_ARM64: u16 = 0xaa64;
const COFF_SECTION_COUNT_OFFSET: usize = 6;
const COFF_OPTIONAL_HEADER_SIZE_OFFSET: usize = 20;
const COFF_END_OFFSET: usize = 24;
const SECTION_ENTRY_BYTES: usize = 40;
const SECTION_NAME_BYTES: usize = 8;
const SECTION_VIRTUAL_SIZE_OFFSET: usize = 8;
const SECTION_RAW_SIZE_OFFSET: usize = 16;
const SECTION_RAW_POINTER_OFFSET: usize = 20;
const LINUX_SECTION_NAME: &[u8] = b".linux\0\0";

const ZBOOT_MAGIC_OFFSET: usize = 0x04;
const ZBOOT_MAGIC: &[u8] = b"zimg";
const ZBOOT_PAYLOAD_OFFSET: usize = 0x08;
const ZBOOT_PAYLOAD_SIZE: usize = 0x0c;
const ZBOOT_COMPRESSION_START: usize = 0x18;
const ZBOOT_COMPRESSION_END: usize = 0x38;
const ZBOOT_HEADER_BYTES: usize = 64;
const LINUX_PE_MAGIC: [u8; 4] = 0x8182_23cd_u32.to_le_bytes();
const SIZE_TRAILER_BYTES: usize = 4;

const IMAGE_HEADER_BYTES: usize = 64;
const IMAGE_FLAGS_OFFSET: usize = 0x18;
const IMAGE_MAGIC_OFFSET: usize = 0x38;
const IMAGE_MAGIC: &[u8] = b"ARMd";
const FLAG_BIG_ENDIAN: u64 = 1;
const FLAG_PAGE_SIZE_SHIFT: u32 = 1;
const FLAG_PAGE_SIZE_MASK: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    OuterPeZboot,
    OuterPeRaw,
    Zboot,
    Raw,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OuterPeZboot => "outer-pe-zboot",
            Self::OuterPeRaw => "outer-pe-raw",
            Self::Zboot => "zboot",
            Self::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageSize {
    FourKib,
    Unspecified,
}

impl PageSize {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FourKib => "4k",
            Self::Unspecified => "unspecified",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct UnwrappedKernel {
    pub image: Vec<u8>,
    pub source_kind: SourceKind,
    pub flags: u64,
    pub page_size: PageSize,
    pub sha256: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KernelError {
    UnknownFormat,
    OutOfBounds(&'static str),
    MissingPeSignature,
    WrongPeMachine(u16),
    LinuxSectionCount(usize),
    EmptyLinuxSection,
    NestedPe,
    MissingLinuxPeMagic,
    EmptyPayload,
    PayloadOverlapsHeader,
    UnsupportedCompression(String),
    NotZstd,
    Zstd(String),
    TooLarge(usize),
    UnexpectedPayloadBytes(usize),
    PartialSizeTrailer(usize),
    WrongSizeTrailer { recorded: u32, decoded: usize },
    ImageTooShort(usize),
    MissingImageMagic,
    BigEndian,
    UnsupportedPageSize(&'static str),
}

impl fmt::Display for KernelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFormat => write!(
                formatter,
                "not an ARM64 PE, EFI zboot image or raw ARM64 Image"
            ),
            Self::OutOfBounds(field) => write!(formatter, "{field} lies outside the file"),
            Self::MissingPeSignature => write!(formatter, "the PE signature is missing"),
            Self::WrongPeMachine(machine) => {
                write!(formatter, "PE machine {machine:#06x} is not ARM64 (0xaa64)")
            }
            Self::LinuxSectionCount(count) => {
                write!(
                    formatter,
                    "expected exactly one .linux section, found {count}"
                )
            }
            Self::EmptyLinuxSection => write!(formatter, "the .linux section is empty"),
            Self::NestedPe => write!(
                formatter,
                "the .linux section is neither an EFI zboot image nor a raw ARM64 Image"
            ),
            Self::MissingLinuxPeMagic => {
                write!(formatter, "the zboot header has no LINUX_PE_MAGIC at 0x38")
            }
            Self::EmptyPayload => write!(formatter, "the zboot payload is empty"),
            Self::PayloadOverlapsHeader => {
                write!(formatter, "the zboot payload overlaps its header")
            }
            Self::UnsupportedCompression(name) => {
                write!(formatter, "zboot compression {name:?} is not \"zstd\"")
            }
            Self::NotZstd => write!(formatter, "the zboot payload is not a zstd frame"),
            Self::Zstd(reason) => write!(formatter, "the zstd frame is invalid: {reason}"),
            Self::TooLarge(limit) => {
                write!(formatter, "the kernel exceeds the {limit} byte limit")
            }
            Self::UnexpectedPayloadBytes(count) => write!(
                formatter,
                "{count} unexpected bytes follow the zstd frame inside the payload"
            ),
            Self::PartialSizeTrailer(count) => write!(
                formatter,
                "only {count} of 4 size trailer bytes follow the payload"
            ),
            Self::WrongSizeTrailer { recorded, decoded } => write!(
                formatter,
                "the size trailer records {recorded} bytes but the frame decodes to {decoded}"
            ),
            Self::ImageTooShort(length) => write!(
                formatter,
                "the kernel image has {length} bytes, fewer than its 64 byte header"
            ),
            Self::MissingImageMagic => {
                write!(formatter, "the kernel image has no ARMd magic at 0x38")
            }
            Self::BigEndian => write!(formatter, "the kernel image is big-endian"),
            Self::UnsupportedPageSize(size) => {
                write!(formatter, "the kernel image uses {size} pages, not 4k")
            }
        }
    }
}

pub fn unwrap_kernel(bytes: &[u8]) -> Result<UnwrappedKernel, KernelError> {
    unwrap_with_limit(bytes, MAX_IMAGE_BYTES)
}

fn unwrap_with_limit(bytes: &[u8], limit: usize) -> Result<UnwrappedKernel, KernelError> {
    match detect_container(bytes) {
        Container::Zboot => finish_image(decompress_zboot(bytes, limit)?, SourceKind::Zboot, limit),
        Container::Raw => finish_image(bytes.to_vec(), SourceKind::Raw, limit),
        Container::OtherDos => {
            let section = linux_section(bytes)?;
            match detect_container(section) {
                Container::Zboot => finish_image(
                    decompress_zboot(section, limit)?,
                    SourceKind::OuterPeZboot,
                    limit,
                ),
                Container::Raw => finish_image(section.to_vec(), SourceKind::OuterPeRaw, limit),
                Container::OtherDos | Container::Unknown => Err(KernelError::NestedPe),
            }
        }
        Container::Unknown => Err(KernelError::UnknownFormat),
    }
}

enum Container {
    Zboot,
    Raw,
    OtherDos,
    Unknown,
}

fn detect_container(bytes: &[u8]) -> Container {
    let has_dos_magic = has_bytes_at(bytes, 0, DOS_MAGIC);
    if has_dos_magic && has_bytes_at(bytes, ZBOOT_MAGIC_OFFSET, ZBOOT_MAGIC) {
        Container::Zboot
    } else if has_bytes_at(bytes, IMAGE_MAGIC_OFFSET, IMAGE_MAGIC) {
        Container::Raw
    } else if has_dos_magic {
        Container::OtherDos
    } else {
        Container::Unknown
    }
}

fn linux_section(bytes: &[u8]) -> Result<&[u8], KernelError> {
    let header = arm64_pe_header(bytes)?;
    let section_count = usize::from(read_u16(
        bytes,
        header,
        COFF_SECTION_COUNT_OFFSET,
        "the PE section count",
    )?);
    let optional_header_size = usize::from(read_u16(
        bytes,
        header,
        COFF_OPTIONAL_HEADER_SIZE_OFFSET,
        "the PE optional header size",
    )?);
    let table_error = KernelError::OutOfBounds("the PE section table");
    let table = header
        .checked_add(COFF_END_OFFSET + optional_header_size)
        .and_then(|start| bytes.get(start..start.checked_add(section_count * SECTION_ENTRY_BYTES)?))
        .ok_or(table_error)?;

    let (entries, _) = table.as_chunks::<SECTION_ENTRY_BYTES>();
    let matches: Vec<&[u8; SECTION_ENTRY_BYTES]> = entries
        .iter()
        .filter(|entry| &entry[..SECTION_NAME_BYTES] == LINUX_SECTION_NAME)
        .collect();
    let [entry] = matches.as_slice() else {
        return Err(KernelError::LinuxSectionCount(matches.len()));
    };

    let field = "the .linux section header";
    let virtual_size = read_u32(*entry, 0, SECTION_VIRTUAL_SIZE_OFFSET, field)?;
    let raw_size = read_u32(*entry, 0, SECTION_RAW_SIZE_OFFSET, field)?;
    let raw_pointer = read_u32(*entry, 0, SECTION_RAW_POINTER_OFFSET, field)?;
    let length = if virtual_size > 0 {
        raw_size.min(virtual_size)
    } else {
        raw_size
    };
    if length == 0 {
        return Err(KernelError::EmptyLinuxSection);
    }
    raw_pointer
        .checked_add(length)
        .and_then(|end| bytes.get(raw_pointer..end))
        .ok_or(KernelError::OutOfBounds("the .linux section"))
}

fn arm64_pe_header(bytes: &[u8]) -> Result<usize, KernelError> {
    let header = read_u32(bytes, 0, PE_HEADER_POINTER_OFFSET, "the PE header pointer")?;
    let signature = header
        .checked_add(PE_SIGNATURE.len())
        .and_then(|end| bytes.get(header..end))
        .ok_or(KernelError::OutOfBounds("the PE header"))?;
    if signature != PE_SIGNATURE {
        return Err(KernelError::MissingPeSignature);
    }
    let machine = read_u16(bytes, header, PE_MACHINE_OFFSET, "the PE machine")?;
    if machine != PE_MACHINE_ARM64 {
        return Err(KernelError::WrongPeMachine(machine));
    }
    Ok(header)
}

fn decompress_zboot(section: &[u8], limit: usize) -> Result<Vec<u8>, KernelError> {
    if section.len() < ZBOOT_HEADER_BYTES {
        return Err(KernelError::OutOfBounds("the zboot header"));
    }
    if !has_bytes_at(section, IMAGE_MAGIC_OFFSET, &LINUX_PE_MAGIC) {
        return Err(KernelError::MissingLinuxPeMagic);
    }
    arm64_pe_header(section)?;

    let start = read_u32(section, 0, ZBOOT_PAYLOAD_OFFSET, "the zboot payload offset")?;
    let size = read_u32(section, 0, ZBOOT_PAYLOAD_SIZE, "the zboot payload size")?;
    if size == 0 {
        return Err(KernelError::EmptyPayload);
    }
    if start < ZBOOT_HEADER_BYTES {
        return Err(KernelError::PayloadOverlapsHeader);
    }
    let end = start
        .checked_add(size)
        .filter(|end| *end <= section.len())
        .ok_or(KernelError::OutOfBounds("the zboot payload"))?;

    let compression = &section[ZBOOT_COMPRESSION_START..ZBOOT_COMPRESSION_END];
    let compression = compression
        .split(|byte| *byte == 0)
        .next()
        .unwrap_or(compression);
    if compression != b"zstd" {
        let name = String::from_utf8_lossy(compression).into_owned();
        return Err(KernelError::UnsupportedCompression(name));
    }

    let (image, unconsumed) = decode_single_frame(&section[start..end], limit)?;
    let trailer = match unconsumed.len() {
        0 => &section[end..section.len().min(end + SIZE_TRAILER_BYTES)],
        SIZE_TRAILER_BYTES => unconsumed,
        count => return Err(KernelError::UnexpectedPayloadBytes(count)),
    };
    check_size_trailer(trailer, image.len())?;
    Ok(image)
}

fn check_size_trailer(trailer: &[u8], decoded: usize) -> Result<(), KernelError> {
    if trailer.is_empty() {
        return Ok(());
    }
    let trailer: [u8; SIZE_TRAILER_BYTES] = trailer
        .try_into()
        .map_err(|_| KernelError::PartialSizeTrailer(trailer.len()))?;
    let recorded = u32::from_le_bytes(trailer);
    if usize::try_from(recorded) == Ok(decoded) {
        Ok(())
    } else {
        Err(KernelError::WrongSizeTrailer { recorded, decoded })
    }
}

fn decode_single_frame(payload: &[u8], limit: usize) -> Result<(Vec<u8>, &[u8]), KernelError> {
    if !payload.starts_with(&ZSTD_FRAME_MAGIC) {
        return Err(KernelError::NotZstd);
    }
    let invalid = |error: io::Error| KernelError::Zstd(error.to_string());
    let mut decoder = Decoder::with_buffer(payload)
        .map_err(invalid)?
        .single_frame();
    decoder
        .window_log_max(ZSTD_WINDOW_LOG_MAX)
        .map_err(invalid)?;

    let mut image = Vec::new();
    let mut chunk = vec![0; DECODE_CHUNK_BYTES];
    loop {
        let count = decoder.read(&mut chunk).map_err(invalid)?;
        if count == 0 {
            return Ok((image, decoder.finish()));
        }
        if count > limit - image.len() {
            return Err(KernelError::TooLarge(limit));
        }
        image.extend_from_slice(&chunk[..count]);
    }
}

fn finish_image(
    image: Vec<u8>,
    source_kind: SourceKind,
    limit: usize,
) -> Result<UnwrappedKernel, KernelError> {
    if image.len() > limit {
        return Err(KernelError::TooLarge(limit));
    }
    if image.len() < IMAGE_HEADER_BYTES {
        return Err(KernelError::ImageTooShort(image.len()));
    }
    if !has_bytes_at(&image, IMAGE_MAGIC_OFFSET, IMAGE_MAGIC) {
        return Err(KernelError::MissingImageMagic);
    }
    let flags = image[IMAGE_FLAGS_OFFSET..]
        .first_chunk()
        .copied()
        .map(u64::from_le_bytes)
        .ok_or(KernelError::ImageTooShort(image.len()))?;
    if flags & FLAG_BIG_ENDIAN != 0 {
        return Err(KernelError::BigEndian);
    }
    let page_size = match (flags >> FLAG_PAGE_SIZE_SHIFT) & FLAG_PAGE_SIZE_MASK {
        0 => PageSize::Unspecified,
        1 => PageSize::FourKib,
        2 => return Err(KernelError::UnsupportedPageSize("16k")),
        _ => return Err(KernelError::UnsupportedPageSize("64k")),
    };
    let sha256 = sha256_hex(&image);
    Ok(UnwrappedKernel {
        image,
        source_kind,
        flags,
        page_size,
        sha256,
    })
}

fn has_bytes_at(bytes: &[u8], offset: usize, expected: &[u8]) -> bool {
    bytes
        .get(offset..)
        .is_some_and(|tail| tail.starts_with(expected))
}

fn read_u16(
    bytes: &[u8],
    base: usize,
    offset: usize,
    field: &'static str,
) -> Result<u16, KernelError> {
    read_array(bytes, base, offset, field).map(u16::from_le_bytes)
}

fn read_u32(
    bytes: &[u8],
    base: usize,
    offset: usize,
    field: &'static str,
) -> Result<usize, KernelError> {
    read_array(bytes, base, offset, field)
        .map(u32::from_le_bytes)
        .and_then(|value| usize::try_from(value).map_err(|_| KernelError::OutOfBounds(field)))
}

fn read_array<const N: usize>(
    bytes: &[u8],
    base: usize,
    offset: usize,
    field: &'static str,
) -> Result<[u8; N], KernelError> {
    base.checked_add(offset)
        .and_then(|start| bytes.get(start..))
        .and_then(|tail| tail.first_chunk().copied())
        .ok_or(KernelError::OutOfBounds(field))
}

#[cfg(test)]
pub mod fixtures {
    use super::*;
    use std::io::Write;

    pub const FLAGS_4K: u64 = 0b1010;

    pub fn raw_image(flags: u64, length: usize) -> Vec<u8> {
        let mut image: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        image[..2].copy_from_slice(DOS_MAGIC);
        image[2..8].copy_from_slice(&[0x40, 0xfa, 0xff, 0x3f, 0x5c, 0x14]);
        image[IMAGE_FLAGS_OFFSET..IMAGE_FLAGS_OFFSET + 8].copy_from_slice(&flags.to_le_bytes());
        image[IMAGE_MAGIC_OFFSET..IMAGE_MAGIC_OFFSET + 4].copy_from_slice(IMAGE_MAGIC);
        image[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        image
    }

    pub fn compress(bytes: &[u8]) -> Vec<u8> {
        zstd::encode_all(bytes, 3).expect("zstd encodes")
    }

    pub fn compress_with_ultra_window(bytes: &[u8], window_log: u32) -> Vec<u8> {
        let mut encoder = zstd::Encoder::new(Vec::new(), 1).expect("encoder");
        encoder.window_log(window_log).expect("window log");
        encoder.write_all(bytes).expect("encode");
        encoder.finish().expect("finish")
    }

    pub struct Zboot {
        pub payload: Vec<u8>,
        pub payload_size: usize,
        pub after_payload: Vec<u8>,
        pub compression: &'static [u8],
        pub linux_pe_magic: [u8; 4],
        pub machine: u16,
    }

    impl Zboot {
        pub fn with_payload(payload: Vec<u8>) -> Self {
            Self {
                payload_size: payload.len(),
                payload,
                after_payload: Vec::new(),
                compression: b"zstd",
                linux_pe_magic: LINUX_PE_MAGIC,
                machine: PE_MACHINE_ARM64,
            }
        }

        pub fn canonical(image: &[u8]) -> Self {
            let mut zboot = Self::with_payload(compress(image));
            zboot.after_payload = (image.len() as u32).to_le_bytes().to_vec();
            zboot
        }

        pub fn build(&self) -> Vec<u8> {
            const PE_HEADER: usize = 0x40;
            const PAYLOAD_START: usize = 0x80;
            let mut bytes = vec![0; PAYLOAD_START];
            bytes[..2].copy_from_slice(DOS_MAGIC);
            bytes[4..8].copy_from_slice(ZBOOT_MAGIC);
            bytes[0x08..0x0c].copy_from_slice(&(PAYLOAD_START as u32).to_le_bytes());
            bytes[0x0c..0x10].copy_from_slice(&(self.payload_size as u32).to_le_bytes());
            bytes[0x18..0x18 + self.compression.len()].copy_from_slice(self.compression);
            bytes[0x38..0x3c].copy_from_slice(&self.linux_pe_magic);
            bytes[0x3c..0x40].copy_from_slice(&(PE_HEADER as u32).to_le_bytes());
            bytes[PE_HEADER..PE_HEADER + 4].copy_from_slice(PE_SIGNATURE);
            bytes[PE_HEADER + 4..PE_HEADER + 6].copy_from_slice(&self.machine.to_le_bytes());
            bytes.extend_from_slice(&self.payload);
            bytes.extend_from_slice(&self.after_payload);
            bytes
        }
    }

    pub struct Section {
        pub name: &'static [u8; 8],
        pub virtual_size: Option<u32>,
        pub data: Vec<u8>,
    }

    impl Section {
        pub fn linux(data: Vec<u8>) -> Self {
            Self::named(b".linux\0\0", data)
        }

        pub fn named(name: &'static [u8; 8], data: Vec<u8>) -> Self {
            Self {
                name,
                virtual_size: None,
                data,
            }
        }
    }

    pub fn outer_pe(machine: u16, sections: &[Section]) -> Vec<u8> {
        const PE_HEADER: usize = 0x40;
        const OPTIONAL_HEADER_BYTES: usize = 240;
        const TABLE: usize = PE_HEADER + COFF_END_OFFSET + OPTIONAL_HEADER_BYTES;
        let mut bytes = vec![0; TABLE + sections.len() * SECTION_ENTRY_BYTES];
        bytes[..2].copy_from_slice(DOS_MAGIC);
        bytes[0x3c..0x40].copy_from_slice(&(PE_HEADER as u32).to_le_bytes());
        bytes[PE_HEADER..PE_HEADER + 4].copy_from_slice(PE_SIGNATURE);
        bytes[PE_HEADER + 4..PE_HEADER + 6].copy_from_slice(&machine.to_le_bytes());
        bytes[PE_HEADER + 6..PE_HEADER + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        bytes[PE_HEADER + 20..PE_HEADER + 22]
            .copy_from_slice(&(OPTIONAL_HEADER_BYTES as u16).to_le_bytes());
        for (index, section) in sections.iter().enumerate() {
            let pointer = bytes.len() as u32;
            let raw_size = section.data.len() as u32;
            let entry = TABLE + index * SECTION_ENTRY_BYTES;
            bytes[entry..entry + 8].copy_from_slice(section.name);
            bytes[entry + 8..entry + 12]
                .copy_from_slice(&section.virtual_size.unwrap_or(raw_size).to_le_bytes());
            bytes[entry + 16..entry + 20].copy_from_slice(&raw_size.to_le_bytes());
            bytes[entry + 20..entry + 24].copy_from_slice(&pointer.to_le_bytes());
            bytes.extend_from_slice(&section.data);
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    const IMAGE_LENGTH: usize = 300_000;

    fn image_4k() -> Vec<u8> {
        raw_image(FLAGS_4K, IMAGE_LENGTH)
    }

    #[track_caller]
    fn assert_unwraps(container: &[u8], expected: &[u8], kind: SourceKind) {
        let kernel = unwrap_kernel(container).expect("kernel unwraps");
        assert!(kernel.image == expected, "the image bytes differ");
        assert_eq!(kernel.source_kind, kind);
        assert_eq!(kernel.page_size, PageSize::FourKib);
        assert_eq!(kernel.flags, FLAGS_4K);
    }

    #[test]
    fn outer_pe_with_a_trailer_and_unrelated_section_data() {
        let image = image_4k();
        let mut zboot = Zboot::canonical(&image);
        zboot
            .after_payload
            .extend_from_slice(b"\x013ERROR: unrelated PE data");
        let container = outer_pe(
            PE_MACHINE_ARM64,
            &[
                Section::named(b".text\0\0\0", vec![1; 64]),
                Section::linux(zboot.build()),
                Section::named(b".sbat\0\0\0", vec![2; 64]),
            ],
        );
        assert_unwraps(&container, &image, SourceKind::OuterPeZboot);
    }

    #[test]
    fn outer_pe_ignores_raw_padding_beyond_the_virtual_size() {
        let image = image_4k();
        let zboot = Zboot::with_payload(compress(&image)).build();
        let mut section = Section::linux(zboot.clone());
        section.virtual_size = Some(zboot.len() as u32);
        section.data.extend_from_slice(&[0; 512]);
        let container = outer_pe(PE_MACHINE_ARM64, &[section]);
        assert_unwraps(&container, &image, SourceKind::OuterPeZboot);
    }

    #[test]
    fn outer_pe_uses_the_raw_size_without_a_virtual_size() {
        let image = image_4k();
        let mut section = Section::linux(Zboot::canonical(&image).build());
        section.virtual_size = Some(0);
        let container = outer_pe(PE_MACHINE_ARM64, &[section]);
        assert_unwraps(&container, &image, SourceKind::OuterPeZboot);
    }

    #[test]
    fn outer_pe_with_a_raw_image() {
        let image = image_4k();
        let container = outer_pe(PE_MACHINE_ARM64, &[Section::linux(image.clone())]);
        assert_unwraps(&container, &image, SourceKind::OuterPeRaw);
    }

    #[test]
    fn direct_zboot_with_the_trailer_after_the_payload() {
        let image = image_4k();
        assert_unwraps(&Zboot::canonical(&image).build(), &image, SourceKind::Zboot);
    }

    #[test]
    fn direct_zboot_with_the_trailer_inside_the_payload() {
        let image = image_4k();
        let mut payload = compress(&image);
        payload.extend_from_slice(&(image.len() as u32).to_le_bytes());
        let mut zboot = Zboot::with_payload(payload);
        zboot.after_payload = b"unrelated PE data".to_vec();
        assert_unwraps(&zboot.build(), &image, SourceKind::Zboot);
    }

    #[test]
    fn direct_zboot_without_a_trailer() {
        let image = image_4k();
        let container = Zboot::with_payload(compress(&image)).build();
        assert_unwraps(&container, &image, SourceKind::Zboot);
    }

    #[test]
    fn raw_image_with_an_efi_stub_is_not_an_outer_pe() {
        let image = image_4k();
        assert!(image.starts_with(DOS_MAGIC));
        assert_unwraps(&image, &image, SourceKind::Raw);
    }

    #[test]
    fn raw_image_without_an_efi_stub() {
        let mut image = image_4k();
        image[..2].copy_from_slice(&[0, 0]);
        assert_unwraps(&image, &image, SourceKind::Raw);
    }

    #[test]
    fn zstd_frames_with_a_128_mib_window_decode() {
        let image = image_4k();
        let mut zboot = Zboot::with_payload(compress_with_ultra_window(&image, 27));
        zboot.after_payload = (image.len() as u32).to_le_bytes().to_vec();
        assert_unwraps(&zboot.build(), &image, SourceKind::Zboot);
    }

    #[test]
    fn zstd_frames_above_the_window_limit_fail() {
        let zboot = Zboot::with_payload(compress_with_ultra_window(&image_4k(), 28));
        let error = unwrap_kernel(&zboot.build()).expect_err("window is too large");
        assert!(matches!(error, KernelError::Zstd(_)), "{error}");
    }

    #[test]
    fn metadata_reports_the_digest_and_page_size() {
        let kernel = unwrap_kernel(&raw_image(0, 64)).expect("minimal image");
        assert_eq!(kernel.page_size, PageSize::Unspecified);
        assert_eq!(kernel.image.len(), 64);
        assert_eq!(kernel.sha256, sha256_hex(&raw_image(0, 64)));
    }

    #[test]
    fn unknown_and_empty_inputs_fail() {
        for bytes in [&b""[..], b"MZ", b"\x1f\x8b\x08", &[0; 4096]] {
            unwrap_kernel(bytes).expect_err("not a kernel");
        }
        assert_eq!(unwrap_kernel(&[0; 4096]), Err(KernelError::UnknownFormat));
    }

    #[test]
    fn the_linux_section_must_be_unique() {
        let zboot = Zboot::canonical(&image_4k()).build();
        let none = outer_pe(
            PE_MACHINE_ARM64,
            &[Section::named(b".linuxx\0", zboot.clone())],
        );
        assert_eq!(unwrap_kernel(&none), Err(KernelError::LinuxSectionCount(0)));
        let two = outer_pe(
            PE_MACHINE_ARM64,
            &[Section::linux(zboot.clone()), Section::linux(zboot)],
        );
        assert_eq!(unwrap_kernel(&two), Err(KernelError::LinuxSectionCount(2)));
    }

    #[test]
    fn malformed_outer_pe_headers_fail() {
        let zboot = Zboot::canonical(&image_4k()).build();
        let valid = outer_pe(PE_MACHINE_ARM64, &[Section::linux(zboot.clone())]);

        let foreign = outer_pe(0x8664, &[Section::linux(zboot)]);
        assert_eq!(
            unwrap_kernel(&foreign),
            Err(KernelError::WrongPeMachine(0x8664))
        );

        let mut unsigned = valid.clone();
        unsigned[0x40] = b'X';
        assert_eq!(
            unwrap_kernel(&unsigned),
            Err(KernelError::MissingPeSignature)
        );

        let mut far_header = valid.clone();
        far_header[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            unwrap_kernel(&far_header),
            Err(KernelError::OutOfBounds("the PE header"))
        );

        let mut huge_table = valid.clone();
        huge_table[0x46..0x48].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            unwrap_kernel(&huge_table),
            Err(KernelError::OutOfBounds("the PE section table"))
        );

        let truncated = &valid[..valid.len() - 1];
        assert_eq!(
            unwrap_kernel(truncated),
            Err(KernelError::OutOfBounds("the .linux section"))
        );
    }

    #[test]
    fn an_empty_or_nested_linux_section_fails() {
        let empty = outer_pe(PE_MACHINE_ARM64, &[Section::linux(Vec::new())]);
        assert_eq!(unwrap_kernel(&empty), Err(KernelError::EmptyLinuxSection));
        let inner = outer_pe(PE_MACHINE_ARM64, &[Section::linux(image_4k())]);
        let nested = outer_pe(PE_MACHINE_ARM64, &[Section::linux(inner)]);
        assert_eq!(unwrap_kernel(&nested), Err(KernelError::NestedPe));
    }

    #[test]
    fn malformed_zboot_headers_fail() {
        let image = image_4k();

        let mut zboot = Zboot::canonical(&image);
        zboot.linux_pe_magic = *b"ARMd";
        assert_eq!(
            unwrap_kernel(&zboot.build()),
            Err(KernelError::MissingLinuxPeMagic)
        );

        let mut zboot = Zboot::canonical(&image);
        zboot.machine = 0x8664;
        assert_eq!(
            unwrap_kernel(&zboot.build()),
            Err(KernelError::WrongPeMachine(0x8664))
        );

        let mut zboot = Zboot::canonical(&image);
        zboot.compression = b"gzip";
        assert_eq!(
            unwrap_kernel(&zboot.build()),
            Err(KernelError::UnsupportedCompression("gzip".into()))
        );

        let mut zboot = Zboot::canonical(&image);
        zboot.payload_size = 0;
        assert_eq!(
            unwrap_kernel(&zboot.build()),
            Err(KernelError::EmptyPayload)
        );

        let mut zboot = Zboot::canonical(&image);
        zboot.payload_size = u32::MAX as usize;
        assert_eq!(
            unwrap_kernel(&zboot.build()),
            Err(KernelError::OutOfBounds("the zboot payload"))
        );

        let mut overlapping = Zboot::canonical(&image).build();
        overlapping[0x08..0x0c].copy_from_slice(&8_u32.to_le_bytes());
        assert_eq!(
            unwrap_kernel(&overlapping),
            Err(KernelError::PayloadOverlapsHeader)
        );

        assert_eq!(
            unwrap_kernel(&Zboot::canonical(&image).build()[..40]),
            Err(KernelError::OutOfBounds("the zboot header"))
        );
    }

    #[test]
    fn wrong_or_partial_size_trailers_fail() {
        let image = image_4k();
        let wrong = (image.len() as u32 + 1).to_le_bytes();

        let mut after = Zboot::with_payload(compress(&image));
        after.after_payload = wrong.to_vec();
        let expected = KernelError::WrongSizeTrailer {
            recorded: IMAGE_LENGTH as u32 + 1,
            decoded: IMAGE_LENGTH,
        };
        assert_eq!(unwrap_kernel(&after.build()), Err(expected));

        let mut payload = compress(&image);
        payload.extend_from_slice(&wrong);
        let inside = Zboot::with_payload(payload).build();
        assert!(matches!(
            unwrap_kernel(&inside),
            Err(KernelError::WrongSizeTrailer { .. })
        ));

        let mut partial = Zboot::with_payload(compress(&image));
        partial.after_payload = vec![0; 3];
        assert_eq!(
            unwrap_kernel(&partial.build()),
            Err(KernelError::PartialSizeTrailer(3))
        );
    }

    #[test]
    fn unexpected_bytes_inside_the_payload_fail() {
        let image = image_4k();
        for extra in [1, 3, 5, 64] {
            let mut payload = compress(&image);
            payload.extend(vec![0; extra]);
            assert_eq!(
                unwrap_kernel(&Zboot::with_payload(payload).build()),
                Err(KernelError::UnexpectedPayloadBytes(extra))
            );
        }
        let mut two_frames = compress(&image);
        two_frames.extend(compress(&image));
        assert!(matches!(
            unwrap_kernel(&Zboot::with_payload(two_frames).build()),
            Err(KernelError::UnexpectedPayloadBytes(_))
        ));
    }

    #[test]
    fn truncated_and_corrupt_zstd_streams_fail() {
        let payload = compress(&image_4k());
        for length in [4, payload.len() / 2, payload.len() - 1] {
            let zboot = Zboot::with_payload(payload[..length].to_vec()).build();
            let error = unwrap_kernel(&zboot).expect_err("truncated frame");
            assert!(matches!(error, KernelError::Zstd(_)), "{length}: {error}");
        }
        let garbage = Zboot::with_payload(vec![7; 4096]).build();
        assert_eq!(unwrap_kernel(&garbage), Err(KernelError::NotZstd));
    }

    #[test]
    fn the_output_cap_stops_a_decompression_bomb() {
        assert_eq!(MAX_IMAGE_BYTES, 536_870_912);
        let image = image_4k();
        let container = Zboot::canonical(&image).build();
        assert!(unwrap_with_limit(&container, IMAGE_LENGTH).is_ok());
        assert_eq!(
            unwrap_with_limit(&container, IMAGE_LENGTH - 1),
            Err(KernelError::TooLarge(IMAGE_LENGTH - 1))
        );
        assert_eq!(
            unwrap_with_limit(&image, IMAGE_LENGTH - 1),
            Err(KernelError::TooLarge(IMAGE_LENGTH - 1))
        );
        let bomb = Zboot::with_payload(compress(&vec![0; 64 * 1024 * 1024])).build();
        assert!(bomb.len() < 64 * 1024);
        assert_eq!(
            unwrap_with_limit(&bomb, 1024 * 1024),
            Err(KernelError::TooLarge(1024 * 1024))
        );
    }

    #[test]
    fn invalid_decoded_images_fail() {
        for (image, expected) in [
            (vec![0; 63], KernelError::ImageTooShort(63)),
            (vec![0; 4096], KernelError::MissingImageMagic),
            (raw_image(FLAGS_4K | 1, 4096), KernelError::BigEndian),
            (
                raw_image(0b100, 4096),
                KernelError::UnsupportedPageSize("16k"),
            ),
            (
                raw_image(0b110, 4096),
                KernelError::UnsupportedPageSize("64k"),
            ),
        ] {
            let wrapped = Zboot::canonical(&image).build();
            assert_eq!(unwrap_kernel(&wrapped), Err(expected));
        }
        assert_eq!(
            unwrap_kernel(&raw_image(0b110, 4096)),
            Err(KernelError::UnsupportedPageSize("64k"))
        );
    }
}
