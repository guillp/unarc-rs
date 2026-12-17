//! LHA/LZH archive reader
//!
//! Uses the delharc crate for decompression.

use std::io::{Read, Seek};

use delharc::header::LhaHeader;
use delharc::LhaDecodeReader;

use crate::date_time::DosDateTime;
use crate::error::{ArchiveError, Result};

/// Header information for an LHA entry
#[derive(Debug, Clone)]
pub struct LhaFileHeader {
    /// File name (may include a path with `/` separators)
    pub name: String,
    /// Compressed size in bytes
    pub compressed_size: u64,
    /// Original (uncompressed) size in bytes
    pub original_size: u64,
    /// Compression method identifier (e.g., "-lh5-", "-lh6-", "-lzs-")
    pub compression_method: String,
    /// Modification date/time
    pub date_time: Option<DosDateTime>,
    /// CRC16 checksum
    pub crc16: u16,
    /// Whether compression is supported by the decoder
    pub is_supported: bool,
    /// Whether this entry is a directory
    pub is_directory: bool,
}

impl LhaFileHeader {
    /// Create header from delharc's LhaHeader
    pub fn from_lha_header(header: &LhaHeader) -> Self {
        let name = header.parse_pathname_to_str();
        let date_time = parse_modified(header);

        LhaFileHeader {
            name,
            compressed_size: header.compressed_size,
            original_size: header.original_size,
            compression_method: match header.compression_method() {
                Ok(m) => format!("{:?}", m),
                Err(e) => e.to_string(),
            },
            date_time,
            crc16: header.file_crc,
            is_supported: true, // Will be updated when reading
            is_directory: header.is_directory(),
        }
    }
}

/// Parses the modification time from an LHA header into a DOS datetime.
///
/// Handles extra headers (Unix time, Windows FILETIME) and falls back to the
/// raw `last_modified` field, which is MS-DOS format for level 0/1 and a Unix
/// timestamp for level 2/3.
fn parse_modified(header: &LhaHeader) -> Option<DosDateTime> {
    use delharc::header::ext::{EXT_HEADER_UNIX_TIME, EXT_HEADER_WINDOWS_TIME};

    for extra in header.iter_extra() {
        match extra {
            [EXT_HEADER_UNIX_TIME, data @ ..] if data.len() >= 4 => {
                let ts = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                return unix_to_dos(i64::from(ts));
            }
            [EXT_HEADER_WINDOWS_TIME, data @ ..] if data.len() == 24 => {
                let filetime = u64::from_le_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]);
                return windows_filetime_to_dos(filetime);
            }
            _ => {}
        }
    }

    if header.level < 2 {
        // Level 0/1: last_modified is already in MS-DOS datetime format.
        parse_msdos_dos_datetime(header.last_modified)
    } else {
        // Level 2/3: last_modified is a Unix timestamp.
        unix_to_dos(i64::from(header.last_modified))
    }
}

/// Validates an MS-DOS datetime and returns it as a `DosDateTime`.
fn parse_msdos_dos_datetime(ts: u32) -> Option<DosDateTime> {
    let sec = (ts & 0x1F) * 2;
    let min = (ts >> 5) & 0x3F;
    let hour = (ts >> 11) & 0x1F;
    let day = (ts >> 16) & 0x1F;
    let mon = (ts >> 21) & 0xF;
    let year = 1980 + ((ts >> 25) & 0x7F) as i32;

    if hour > 23 || min > 59 || sec > 59 || mon == 0 || mon > 12 || day == 0 || day > 31 {
        return None;
    }
    jiff::civil::Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(mon).ok()?,
        i8::try_from(day).ok()?,
    ).ok()?;
    Some(DosDateTime::new(ts))
}

/// Converts a Unix timestamp to a DOS datetime (UTC).
fn unix_to_dos(unix_secs: i64) -> Option<DosDateTime> {
    let ts = jiff::Timestamp::from_second(unix_secs).ok()?;
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let year = dt.year();
    if !(1980..=2107).contains(&year) {
        return None;
    }
    let dos_date = (((year - 1980) as u32) << 9) | (u32::from(dt.month() as u8) << 5) | u32::from(dt.day() as u8);
    let dos_time = (u32::from(dt.hour() as u8) << 11) | (u32::from(dt.minute() as u8) << 5) | (u32::from(dt.second() as u8) / 2);
    Some(DosDateTime::new((dos_date << 16) | dos_time))
}

/// Converts a Windows FILETIME to a DOS datetime (UTC).
fn windows_filetime_to_dos(filetime: u64) -> Option<DosDateTime> {
    let secs = i64::try_from(filetime).ok()?.checked_sub(116_444_736_000_000_000)? / 10_000_000;
    unix_to_dos(secs)
}

/// LHA/LZH archive reader
pub struct LhaArchive<T: Read> {
    reader: Option<LhaDecodeReader<T>>,
    current_header: Option<LhaFileHeader>,
    finished: bool,
}

impl<T: Read> LhaArchive<T> {
    fn entry_metadata(&self) -> crate::unified::EntryMetadata {
        use crate::unified::{ArchiveEntryKind, EntryMetadata};
        let Some(reader) = &self.reader else {
            return EntryMetadata {
                kind: ArchiveEntryKind::Unknown,
                link_target: None,
            };
        };
        let header = reader.header();
        let kind = header
            .parse_unix_permissions()
            .and_then(|permissions| ArchiveEntryKind::from_unix_mode(u32::from(permissions.bits())))
            .unwrap_or(if header.is_directory() {
                ArchiveEntryKind::Directory
            } else {
                ArchiveEntryKind::File
            });
        let link_target = if kind == ArchiveEntryKind::SymbolicLink {
            let filename = header
                .iter_extra()
                .find_map(|extra| extra.strip_prefix(&[delharc::header::ext::EXT_HEADER_FILENAME]))
                .unwrap_or(&header.filename);
            std::str::from_utf8(filename)
                .ok()
                .and_then(|name| name.split_once('|').map(|(_, target)| target.to_owned()))
        } else {
            None
        };
        EntryMetadata { kind, link_target }
    }

    /// Create a new LHA archive reader
    pub fn new(reader: T) -> Result<Self> {
        let lha_reader = LhaDecodeReader::new(reader)?;

        // Get the first header
        let header = LhaFileHeader::from_lha_header(lha_reader.header());
        let is_supported = lha_reader.is_decoder_supported();

        Ok(Self {
            reader: Some(lha_reader),
            current_header: Some(LhaFileHeader { is_supported, ..header }),
            finished: false,
        })
    }

    /// Get the next entry in the archive
    pub fn get_next_entry(&mut self) -> Result<Option<LhaFileHeader>> {
        if self.finished {
            return Ok(None);
        }

        // Return the current header if we have one queued
        if let Some(header) = self.current_header.take() {
            return Ok(Some(header));
        }

        // Try to advance to next file
        if let Some(ref mut reader) = self.reader {
            if reader.next_file()? {
                let header = LhaFileHeader::from_lha_header(reader.header());
                let is_supported = reader.is_decoder_supported();
                return Ok(Some(LhaFileHeader { is_supported, ..header }));
            }
        }

        self.finished = true;
        Ok(None)
    }

    /// Skip the current entry without reading its data
    pub fn skip(&mut self, _header: &LhaFileHeader) -> Result<()> {
        // In LHA, we just need to advance to the next file
        // The next call to get_next_entry will handle this
        if let Some(ref mut reader) = self.reader {
            if !reader.next_file()? {
                self.finished = true;
            } else {
                // Queue up the next header
                let header = LhaFileHeader::from_lha_header(reader.header());
                let is_supported = reader.is_decoder_supported();
                self.current_header = Some(LhaFileHeader { is_supported, ..header });
            }
        }
        Ok(())
    }

    /// Read and decompress the current entry's data
    pub fn read(&mut self, header: &LhaFileHeader) -> Result<Vec<u8>> {
        if header.is_directory {
            return Ok(Vec::new());
        }

        if !header.is_supported {
            return Err(ArchiveError::unsupported_method("LHA", &header.compression_method));
        }

        if let Some(ref mut reader) = self.reader {
            let mut data = Vec::with_capacity(crate::limits::capacity_hint(header.original_size));
            reader.read_to_end(&mut data)?;

            // Verify CRC
            reader.crc_check()?;

            // Advance to next file
            if !reader.next_file()? {
                self.finished = true;
            } else {
                // Queue up the next header
                let next_header = LhaFileHeader::from_lha_header(reader.header());
                let is_supported = reader.is_decoder_supported();
                self.current_header = Some(LhaFileHeader { is_supported, ..next_header });
            }

            Ok(data)
        } else {
            Err(ArchiveError::decompression_failed(&header.name, "Archive reader not available"))
        }
    }
}

/// Wrapper for LHA archive that supports Seek (needed for unified API)
pub struct LhaArchiveSeekable<T: Read + Seek> {
    inner: LhaArchive<T>,
}

impl<T: Read + Seek> LhaArchiveSeekable<T> {
    pub(crate) fn entry_metadata(&self) -> crate::unified::EntryMetadata {
        self.inner.entry_metadata()
    }

    /// Create a new seekable LHA archive reader
    pub fn new(reader: T) -> Result<Self> {
        Ok(Self {
            inner: LhaArchive::new(reader)?,
        })
    }

    /// Get the next entry in the archive
    pub fn get_next_entry(&mut self) -> Result<Option<LhaFileHeader>> {
        self.inner.get_next_entry()
    }

    /// Skip the current entry without reading its data
    pub fn skip(&mut self, header: &LhaFileHeader) -> Result<()> {
        self.inner.skip(header)
    }

    /// Read and decompress the current entry's data
    pub fn read(&mut self, header: &LhaFileHeader) -> Result<Vec<u8>> {
        self.inner.read(header)
    }
}
