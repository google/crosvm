// Copyright 2019 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::cmp::max;
use std::cmp::min;
use std::collections::HashSet;
use std::convert::TryInto;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::ops::Range;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use base::AsRawDescriptors;
use base::FileAllocate;
use base::FileReadWriteAtVolatile;
use base::FileSetLen;
use base::RawDescriptor;
use base::VolatileSlice;
use crc32fast::Hasher;
use cros_async::BackingMemory;
use cros_async::Executor;
use cros_async::IoOptions;
use cros_async::MemRegionIter;
use protobuf::Message;
use protos::cdisk_spec;
use protos::cdisk_spec::ComponentDisk;
use protos::cdisk_spec::CompositeDisk;
use protos::cdisk_spec::ReadWriteCapability;
use remain::sorted;
use thiserror::Error;
use uuid::Uuid;

use crate::gpt;
use crate::gpt::write_gpt_header;
use crate::gpt::write_protective_mbr;
use crate::gpt::GptPartitionEntry;
use crate::gpt::GPT_BEGINNING_SIZE;
use crate::gpt::GPT_END_SIZE;
use crate::gpt::GPT_HEADER_SIZE;
use crate::gpt::GPT_NUM_PARTITIONS;
use crate::gpt::GPT_PARTITION_ENTRY_SIZE;
use crate::gpt::SECTOR_SIZE;
use crate::open_disk_file;
use crate::AsyncDisk;
use crate::DiskFile;
use crate::DiskFileParams;
use crate::DiskGetLen;
use crate::ImageType;
use crate::ToAsyncDisk;

/// The amount of padding needed between the last partition entry and the first partition, to align
/// the partition appropriately. The two sectors are for the MBR and the GPT header.
const PARTITION_ALIGNMENT_SIZE: usize = GPT_BEGINNING_SIZE as usize
    - 2 * SECTOR_SIZE as usize
    - GPT_NUM_PARTITIONS as usize * GPT_PARTITION_ENTRY_SIZE as usize;
const HEADER_PADDING_LENGTH: usize = SECTOR_SIZE as usize - GPT_HEADER_SIZE as usize;
// Keep all partitions 4k aligned for performance.
const PARTITION_SIZE_SHIFT: u8 = 12;

// From https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs.
const LINUX_FILESYSTEM_GUID: Uuid = Uuid::from_u128(0x0FC63DAF_8483_4772_8E79_3D69D8477DE4);
const EFI_SYSTEM_PARTITION_GUID: Uuid = Uuid::from_u128(0xC12A7328_F81F_11D2_BA4B_00A0C93EC93B);

#[sorted]
#[derive(Error, Debug)]
pub enum Error {
    #[error("failed to use underlying disk: \"{0}\"")]
    DiskError(Box<crate::Error>),
    #[error("duplicate GPT partition label \"{0}\"")]
    DuplicatePartitionLabel(String),
    #[error("failed to write GPT header: \"{0}\"")]
    GptError(gpt::Error),
    #[error("invalid magic header for composite disk format")]
    InvalidMagicHeader,
    #[error("invalid partition path {0:?}")]
    InvalidPath(PathBuf),
    #[error("failed to parse specification proto: \"{0}\"")]
    InvalidProto(protobuf::Error),
    #[error("invalid specification: \"{0}\"")]
    InvalidSpecification(String),
    #[error("no image files for partition {0:?}")]
    NoImageFiles(PartitionInfo),
    #[error("failed to open component file \"{1}\": \"{0}\"")]
    OpenFile(io::Error, String),
    #[error("failed to read specification: \"{0}\"")]
    ReadSpecificationError(io::Error),
    #[error("Read-write partition {0:?} size is not a multiple of {multiple}.", multiple = 1 << PARTITION_SIZE_SHIFT)]
    UnalignedReadWrite(PartitionInfo),
    #[error("unknown version {0} in specification")]
    UnknownVersion(u64),
    #[error("unsupported component disk type \"{0:?}\"")]
    UnsupportedComponent(ImageType),
    #[error("failed to write composite disk header: \"{0}\"")]
    WriteHeader(io::Error),
    #[error("failed to write specification proto: \"{0}\"")]
    WriteProto(protobuf::Error),
    #[error("failed to write zero filler: \"{0}\"")]
    WriteZeroFiller(io::Error),
}

impl From<gpt::Error> for Error {
    fn from(e: gpt::Error) -> Self {
        Self::GptError(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct ComponentDiskPart {
    file: Box<dyn DiskFile>,
    offset: u64, // Location in the block device visible to the guest
    length: u64,
    file_offset: u64, // Location within the host file
    // Whether there have been any writes since the last fsync or fdatasync.
    needs_flush: Arc<AtomicBool>,
}

impl ComponentDiskPart {
    fn range(&self) -> Range<u64> {
        self.offset..(self.offset + self.length)
    }

    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            offset: self.offset,
            length: self.length,
            file_offset: self.file_offset,
            needs_flush: Arc::clone(&self.needs_flush),
        })
    }
}

/// Represents a composite virtual disk made out of multiple component files. This is described on
/// disk by a protocol buffer file that lists out the component file locations and their offsets
/// and lengths on the virtual disk. The spaces covered by the component disks must be contiguous
/// and not overlapping.
#[derive(Debug)]
pub struct CompositeDiskFile {
    component_disks: Vec<ComponentDiskPart>,
    // We keep the root composite file open so that the file lock is not dropped.
    _disk_spec_file: File,
}

impl DiskFile for CompositeDiskFile {
    fn try_clone(&self) -> io::Result<Box<dyn DiskFile>> {
        Ok(Box::new(CompositeDiskFile {
            component_disks: self
                .component_disks
                .iter()
                .map(ComponentDiskPart::try_clone)
                .collect::<io::Result<Vec<_>>>()?,
            _disk_spec_file: self._disk_spec_file.try_clone()?,
        }))
    }
}

fn ranges_overlap(a: &Range<u64>, b: &Range<u64>) -> bool {
    range_intersection(a, b).is_some()
}

fn range_intersection(a: &Range<u64>, b: &Range<u64>) -> Option<Range<u64>> {
    let r = Range {
        start: max(a.start, b.start),
        end: min(a.end, b.end),
    };
    if r.is_empty() {
        None
    } else {
        Some(r)
    }
}

/// The version of the composite disk format supported by this implementation.
const COMPOSITE_DISK_VERSION: u64 = 2;

/// A magic string placed at the beginning of a composite disk file to identify it.
pub const CDISK_MAGIC: &str = "composite_disk\x1d";

impl CompositeDiskFile {
    fn new(mut disks: Vec<ComponentDiskPart>, disk_spec_file: File) -> Result<CompositeDiskFile> {
        disks.sort_by(|d1, d2| d1.offset.cmp(&d2.offset));
        for s in disks.windows(2) {
            if s[0].offset == s[1].offset {
                return Err(Error::InvalidSpecification(format!(
                    "Two disks at offset {}",
                    s[0].offset
                )));
            }
        }
        Ok(CompositeDiskFile {
            component_disks: disks,
            _disk_spec_file: disk_spec_file,
        })
    }

    /// Set up a composite disk by reading the specification from a file. The file must consist of
    /// the CDISK_MAGIC string followed by one binary instance of the CompositeDisk protocol
    /// buffer. Returns an error if it could not read the file or if the specification was invalid.
    pub fn from_file(mut file: File, params: DiskFileParams) -> Result<CompositeDiskFile> {
        file.seek(SeekFrom::Start(0))
            .map_err(Error::ReadSpecificationError)?;
        let mut magic_space = [0u8; CDISK_MAGIC.len()];
        file.read_exact(&mut magic_space[..])
            .map_err(Error::ReadSpecificationError)?;
        if magic_space != CDISK_MAGIC.as_bytes() {
            return Err(Error::InvalidMagicHeader);
        }
        let proto: cdisk_spec::CompositeDisk =
            Message::parse_from_reader(&mut file).map_err(Error::InvalidProto)?;
        if proto.version > COMPOSITE_DISK_VERSION {
            return Err(Error::UnknownVersion(proto.version));
        }
        let mut disks: Vec<ComponentDiskPart> = proto
            .component_disks
            .iter()
            .map(|disk| {
                let writable = !params.is_read_only
                    && disk.read_write_capability
                        == cdisk_spec::ReadWriteCapability::READ_WRITE.into();
                let component_path = PathBuf::from(&disk.file_path);
                let path = if component_path.is_relative() || proto.version > 1 {
                    params.path.parent().unwrap().join(component_path)
                } else {
                    component_path
                };

                // Note that a read-only parts of a composite disk should NOT be marked sparse,
                // as the action of marking them sparse is a write. This may seem a little hacky,
                // and it is; however:
                //    (a)  there is not a good way to pass sparseness parameters per composite disk
                //         part (the proto does not have fields for it).
                //    (b)  this override of sorts always matches the correct user intent.
                Ok(ComponentDiskPart {
                    file: open_disk_file(DiskFileParams {
                        path: path.to_owned(),
                        is_read_only: !writable,
                        is_sparse_file: params.is_sparse_file && writable,
                        // TODO: Should pass `params.is_overlapped` through here. Needs testing.
                        // is_overlapped: false,
                        is_direct: params.is_direct,
                        lock: params.lock,
                        depth: params.depth + 1,
                        ..Default::default()
                    })
                    .map_err(|e| Error::DiskError(Box::new(e)))?,
                    offset: disk.offset,
                    length: 0, // Assigned later
                    file_offset: disk.file_offset,
                    needs_flush: Arc::new(AtomicBool::new(false)),
                })
            })
            .collect::<Result<Vec<ComponentDiskPart>>>()?;
        disks.sort_by(|d1, d2| d1.offset.cmp(&d2.offset));
        for i in 0..(disks.len() - 1) {
            let length = disks[i + 1].offset - disks[i].offset;
            if length == 0 {
                let text = format!("Two disks at offset {}", disks[i].offset);
                return Err(Error::InvalidSpecification(text));
            }
            if let Some(disk) = disks.get_mut(i) {
                disk.length = length;
            } else {
                let text = format!("Unable to set disk length {length}");
                return Err(Error::InvalidSpecification(text));
            }
        }
        if let Some(last_disk) = disks.last_mut() {
            if proto.length <= last_disk.offset {
                let text = format!(
                    "Full size of disk doesn't match last offset. {} <= {}",
                    proto.length, last_disk.offset
                );
                return Err(Error::InvalidSpecification(text));
            }
            last_disk.length = proto.length - last_disk.offset;
        } else {
            let text = format!("Unable to set last disk length to end at {}", proto.length);
            return Err(Error::InvalidSpecification(text));
        }

        CompositeDiskFile::new(disks, file)
    }

    fn length(&self) -> u64 {
        if let Some(disk) = self.component_disks.last() {
            disk.offset + disk.length
        } else {
            0
        }
    }

    fn disk_at_offset(&self, offset: u64) -> io::Result<&ComponentDiskPart> {
        self.component_disks
            .iter()
            .find(|disk| disk.range().contains(&offset))
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    format!("no disk at offset {offset}"),
                )
            })
    }
}

impl DiskGetLen for CompositeDiskFile {
    fn get_len(&self) -> io::Result<u64> {
        Ok(self.length())
    }
}

impl FileSetLen for CompositeDiskFile {
    fn set_len(&self, _len: u64) -> io::Result<()> {
        Err(io::Error::other("unsupported operation"))
    }
}

// Implements Read and Write targeting volatile storage for composite disks.
//
// Note that reads and writes will return early if crossing component disk boundaries.
// This is allowed by the read and write specifications, which only say read and write
// have to return how many bytes were actually read or written. Use read_exact_volatile
// or write_all_volatile to make sure all bytes are received/transmitted.
//
// If one of the component disks does a partial read or write, that also gets passed
// transparently to the parent.
impl FileReadWriteAtVolatile for CompositeDiskFile {
    fn read_at_volatile(&self, slice: VolatileSlice, offset: u64) -> io::Result<usize> {
        let cursor_location = offset;
        let disk = self.disk_at_offset(cursor_location)?;
        let subslice = if cursor_location + slice.size() as u64 > disk.offset + disk.length {
            let new_size = disk.offset + disk.length - cursor_location;
            slice
                .sub_slice(0, new_size as usize)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?
        } else {
            slice
        };
        disk.file
            .read_at_volatile(subslice, cursor_location - disk.offset + disk.file_offset)
    }
    fn write_at_volatile(&self, slice: VolatileSlice, offset: u64) -> io::Result<usize> {
        let cursor_location = offset;
        let disk = self.disk_at_offset(cursor_location)?;
        let subslice = if cursor_location + slice.size() as u64 > disk.offset + disk.length {
            let new_size = disk.offset + disk.length - cursor_location;
            slice
                .sub_slice(0, new_size as usize)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?
        } else {
            slice
        };

        let bytes = disk
            .file
            .write_at_volatile(subslice, cursor_location - disk.offset + disk.file_offset)?;
        disk.needs_flush.store(true, Ordering::SeqCst);
        Ok(bytes)
    }
}

impl AsRawDescriptors for CompositeDiskFile {
    fn as_raw_descriptors(&self) -> Vec<RawDescriptor> {
        self.component_disks
            .iter()
            .flat_map(|d| d.file.as_raw_descriptors())
            .collect()
    }
}

struct AsyncComponentDiskPart {
    file: Box<dyn AsyncDisk>,
    offset: u64, // Location in the block device visible to the guest
    length: u64,
    file_offset: u64, // Location within the host file
    needs_flush: Arc<AtomicBool>,
}

pub struct AsyncCompositeDiskFile {
    component_disks: Vec<AsyncComponentDiskPart>,
}

impl DiskGetLen for AsyncCompositeDiskFile {
    fn get_len(&self) -> io::Result<u64> {
        Ok(self.length())
    }
}

impl FileSetLen for AsyncCompositeDiskFile {
    fn set_len(&self, _len: u64) -> io::Result<()> {
        Err(io::Error::other("unsupported operation"))
    }
}

impl FileAllocate for AsyncCompositeDiskFile {
    fn allocate(&self, offset: u64, length: u64) -> io::Result<()> {
        let range = offset..(offset + length);
        let disks = self
            .component_disks
            .iter()
            .filter(|disk| ranges_overlap(&disk.range(), &range));
        for disk in disks {
            if let Some(intersection) = range_intersection(&range, &disk.range()) {
                disk.file.allocate(
                    intersection.start - disk.offset + disk.file_offset,
                    intersection.end - intersection.start,
                )?;
                disk.needs_flush.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

impl ToAsyncDisk for CompositeDiskFile {
    fn to_async_disk(self: Box<Self>, ex: &Executor) -> crate::Result<Box<dyn AsyncDisk>> {
        Ok(Box::new(AsyncCompositeDiskFile {
            component_disks: self
                .component_disks
                .into_iter()
                .map(|disk| -> crate::Result<_> {
                    Ok(AsyncComponentDiskPart {
                        file: disk.file.to_async_disk(ex)?,
                        offset: disk.offset,
                        length: disk.length,
                        file_offset: disk.file_offset,
                        needs_flush: disk.needs_flush,
                    })
                })
                .collect::<crate::Result<Vec<_>>>()?,
        }))
    }
}

impl AsyncComponentDiskPart {
    fn range(&self) -> Range<u64> {
        self.offset..(self.offset + self.length)
    }

    fn set_needs_flush(&self) {
        self.needs_flush.store(true, Ordering::SeqCst);
    }
}

impl AsyncCompositeDiskFile {
    fn length(&self) -> u64 {
        if let Some(disk) = self.component_disks.last() {
            disk.offset + disk.length
        } else {
            0
        }
    }

    fn disk_at_offset(&self, offset: u64) -> io::Result<&AsyncComponentDiskPart> {
        self.component_disks
            .iter()
            .find(|disk| disk.range().contains(&offset))
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    format!("no disk at offset {offset}"),
                )
            })
    }

    fn disks_in_range<'a>(&'a self, range: &Range<u64>) -> Vec<&'a AsyncComponentDiskPart> {
        self.component_disks
            .iter()
            .filter(|disk| ranges_overlap(&disk.range(), range))
            .collect()
    }
}

#[async_trait(?Send)]
impl AsyncDisk for AsyncCompositeDiskFile {
    async fn flush(&self) -> crate::Result<()> {
        futures::future::try_join_all(self.component_disks.iter().map(|c| c.file.flush())).await?;
        Ok(())
    }

    async fn fsync(&self) -> crate::Result<()> {
        // NOTE: The fsync implementation isn't really async, so no point in adding concurrency
        // here unless we introduce a blocking threadpool.
        for disk in self.component_disks.iter() {
            if disk.needs_flush.fetch_and(false, Ordering::SeqCst) {
                if let Err(e) = disk.file.fsync().await {
                    disk.set_needs_flush();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn fdatasync(&self) -> crate::Result<()> {
        // NOTE: The fdatasync implementation isn't really async, so no point in adding concurrency
        // here unless we introduce a blocking threadpool.
        for disk in self.component_disks.iter() {
            if disk.needs_flush.fetch_and(false, Ordering::SeqCst) {
                if let Err(e) = disk.file.fdatasync().await {
                    disk.set_needs_flush();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn read_to_mem<'a>(
        &'a self,
        file_offset: u64,
        mem: Arc<dyn BackingMemory + Send + Sync>,
        mem_offsets: MemRegionIter<'a>,
        options: IoOptions,
    ) -> crate::Result<usize> {
        let disk = self
            .disk_at_offset(file_offset)
            .map_err(crate::Error::ReadingData)?;
        let remaining_disk = disk.offset + disk.length - file_offset;
        disk.file
            .read_to_mem(
                file_offset - disk.offset + disk.file_offset,
                mem,
                mem_offsets.take_bytes(remaining_disk.try_into().unwrap_or(usize::MAX)),
                options,
            )
            .await
    }

    async fn write_from_mem<'a>(
        &'a self,
        file_offset: u64,
        mem: Arc<dyn BackingMemory + Send + Sync>,
        mem_offsets: MemRegionIter<'a>,
        options: IoOptions,
    ) -> crate::Result<usize> {
        let disk = self
            .disk_at_offset(file_offset)
            .map_err(crate::Error::ReadingData)?;
        let remaining_disk = disk.offset + disk.length - file_offset;
        let n = disk
            .file
            .write_from_mem(
                file_offset - disk.offset + disk.file_offset,
                mem,
                mem_offsets.take_bytes(remaining_disk.try_into().unwrap_or(usize::MAX)),
                options,
            )
            .await?;
        disk.set_needs_flush();
        Ok(n)
    }

    async fn punch_hole(&self, file_offset: u64, length: u64) -> crate::Result<()> {
        let range = file_offset..(file_offset + length);
        let disks = self.disks_in_range(&range);
        for disk in disks {
            if let Some(intersection) = range_intersection(&range, &disk.range()) {
                disk.file
                    .punch_hole(
                        intersection.start - disk.offset + disk.file_offset,
                        intersection.end - intersection.start,
                    )
                    .await?;
                disk.set_needs_flush();
            }
        }
        Ok(())
    }

    async fn write_zeroes_at(&self, file_offset: u64, length: u64) -> crate::Result<()> {
        let range = file_offset..(file_offset + length);
        let disks = self.disks_in_range(&range);
        for disk in disks {
            if let Some(intersection) = range_intersection(&range, &disk.range()) {
                disk.file
                    .write_zeroes_at(
                        intersection.start - disk.offset + disk.file_offset,
                        intersection.end - intersection.start,
                    )
                    .await?;
                disk.set_needs_flush();
            }
        }
        Ok(())
    }
}

/// Information about a partition to create.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionInfo {
    pub label: String,
    pub path: PathBuf,
    pub partition_type: ImagePartitionType,
    pub writable: bool,
    pub size: u64,
    pub part_guid: Option<Uuid>,
}

impl PartitionInfo {
    fn aligned_size(&self) -> u64 {
        self.size.next_multiple_of(1 << PARTITION_SIZE_SHIFT)
    }
}

/// The type of partition.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ImagePartitionType {
    LinuxFilesystem,
    EfiSystemPartition,
}

impl ImagePartitionType {
    fn guid(self) -> Uuid {
        match self {
            Self::LinuxFilesystem => LINUX_FILESYSTEM_GUID,
            Self::EfiSystemPartition => EFI_SYSTEM_PARTITION_GUID,
        }
    }
}

/// Write protective MBR and primary GPT table.
fn write_beginning(
    file: &mut impl Write,
    disk_guid: Uuid,
    partitions: &[u8],
    partition_entries_crc32: u32,
    secondary_table_offset: u64,
    disk_size: u64,
) -> Result<()> {
    // Write the protective MBR to the first sector.
    write_protective_mbr(file, disk_size)?;

    // Write the GPT header, and pad out to the end of the sector.
    write_gpt_header(
        file,
        disk_guid,
        partition_entries_crc32,
        secondary_table_offset,
        false,
    )?;
    file.write_all(&[0; HEADER_PADDING_LENGTH])
        .map_err(Error::WriteHeader)?;

    // Write partition entries, including unused ones.
    file.write_all(partitions).map_err(Error::WriteHeader)?;

    // Write zeroes to align the first partition appropriately.
    file.write_all(&[0; PARTITION_ALIGNMENT_SIZE])
        .map_err(Error::WriteHeader)?;

    Ok(())
}

/// Write secondary GPT table.
fn write_end(
    file: &mut impl Write,
    disk_guid: Uuid,
    partitions: &[u8],
    partition_entries_crc32: u32,
    secondary_table_offset: u64,
) -> Result<()> {
    // Write partition entries, including unused ones.
    file.write_all(partitions).map_err(Error::WriteHeader)?;

    // Write the GPT header, and pad out to the end of the sector.
    write_gpt_header(
        file,
        disk_guid,
        partition_entries_crc32,
        secondary_table_offset,
        true,
    )?;
    file.write_all(&[0; HEADER_PADDING_LENGTH])
        .map_err(Error::WriteHeader)?;

    Ok(())
}

/// Create the `GptPartitionEntry` for the given partition.
fn create_gpt_entry(partition: &PartitionInfo, offset: u64) -> GptPartitionEntry {
    let mut partition_name: Vec<u16> = partition.label.encode_utf16().collect();
    partition_name.resize(36, 0);

    GptPartitionEntry {
        partition_type_guid: partition.partition_type.guid(),
        unique_partition_guid: partition.part_guid.unwrap_or(Uuid::new_v4()),
        first_lba: offset / SECTOR_SIZE,
        last_lba: (offset + partition.aligned_size()) / SECTOR_SIZE - 1,
        attributes: 0,
        partition_name: partition_name.try_into().unwrap(),
    }
}

/// Create one or more `ComponentDisk` proto messages for the given partition.
fn create_component_disks(
    partition: &PartitionInfo,
    offset: u64,
    zero_filler_path: &str,
) -> Result<Vec<ComponentDisk>> {
    let aligned_size = partition.aligned_size();

    let mut component_disks = vec![ComponentDisk {
        offset,
        file_path: partition
            .path
            .to_str()
            .ok_or_else(|| Error::InvalidPath(partition.path.to_owned()))?
            .to_string(),
        read_write_capability: if partition.writable {
            ReadWriteCapability::READ_WRITE.into()
        } else {
            ReadWriteCapability::READ_ONLY.into()
        },
        ..ComponentDisk::new()
    }];

    if partition.size != aligned_size {
        if partition.writable {
            return Err(Error::UnalignedReadWrite(partition.to_owned()));
        } else {
            // Fill in the gap by reusing the zero filler file, because we know it is always bigger
            // than the alignment size. Its size is 1 << PARTITION_SIZE_SHIFT (4k).
            component_disks.push(ComponentDisk {
                offset: offset + partition.size,
                file_path: zero_filler_path.to_owned(),
                read_write_capability: ReadWriteCapability::READ_ONLY.into(),
                ..ComponentDisk::new()
            });
        }
    }

    Ok(component_disks)
}

/// Create a new composite disk image containing the given partitions, and write it out to the given
/// files.
pub fn create_composite_disk(
    partitions: &[PartitionInfo],
    zero_filler_path: &Path,
    header_path: &Path,
    header_file: &mut impl Write,
    footer_path: &Path,
    footer_file: &mut impl Write,
    output_composite: &mut File,
) -> Result<()> {
    let zero_filler_path = zero_filler_path
        .to_str()
        .ok_or_else(|| Error::InvalidPath(zero_filler_path.to_owned()))?
        .to_string();
    let header_path = header_path
        .to_str()
        .ok_or_else(|| Error::InvalidPath(header_path.to_owned()))?
        .to_string();
    let footer_path = footer_path
        .to_str()
        .ok_or_else(|| Error::InvalidPath(footer_path.to_owned()))?
        .to_string();

    let mut composite_proto = CompositeDisk::new();
    composite_proto.version = COMPOSITE_DISK_VERSION;
    composite_proto.component_disks.push(ComponentDisk {
        file_path: header_path,
        offset: 0,
        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
        ..ComponentDisk::new()
    });

    // Write partitions to a temporary buffer so that we can calculate the CRC, and construct the
    // ComponentDisk proto messages at the same time.
    let mut partitions_buffer =
        [0u8; GPT_NUM_PARTITIONS as usize * GPT_PARTITION_ENTRY_SIZE as usize];
    let mut writer: &mut [u8] = &mut partitions_buffer;
    let mut next_disk_offset = GPT_BEGINNING_SIZE;
    let mut labels = HashSet::with_capacity(partitions.len());
    for partition in partitions {
        let gpt_entry = create_gpt_entry(partition, next_disk_offset);
        if !labels.insert(gpt_entry.partition_name) {
            return Err(Error::DuplicatePartitionLabel(partition.label.clone()));
        }
        gpt_entry.write_bytes(&mut writer)?;

        for component_disk in
            create_component_disks(partition, next_disk_offset, &zero_filler_path)?
        {
            composite_proto.component_disks.push(component_disk);
        }

        next_disk_offset += partition.aligned_size();
    }
    // The secondary GPT needs to be at the very end of the file, but its size (0x4200) is not
    // aligned to the chosen partition size (0x1000). We compensate for that by writing some
    // padding to the start of the footer file.
    const FOOTER_PADDING: u64 =
        GPT_END_SIZE.next_multiple_of(1 << PARTITION_SIZE_SHIFT) - GPT_END_SIZE;
    let footer_file_offset = next_disk_offset;
    let secondary_table_offset = footer_file_offset + FOOTER_PADDING;
    let disk_size = secondary_table_offset + GPT_END_SIZE;
    composite_proto.component_disks.push(ComponentDisk {
        file_path: footer_path,
        offset: footer_file_offset,
        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
        ..ComponentDisk::new()
    });

    // Calculate CRC32 of partition entries.
    let mut hasher = Hasher::new();
    hasher.update(&partitions_buffer);
    let partition_entries_crc32 = hasher.finalize();

    let disk_guid = Uuid::new_v4();
    write_beginning(
        header_file,
        disk_guid,
        &partitions_buffer,
        partition_entries_crc32,
        secondary_table_offset,
        disk_size,
    )?;

    footer_file
        .write_all(&[0; FOOTER_PADDING as usize])
        .map_err(Error::WriteHeader)?;
    write_end(
        footer_file,
        disk_guid,
        &partitions_buffer,
        partition_entries_crc32,
        secondary_table_offset,
    )?;

    composite_proto.length = disk_size;
    output_composite
        .write_all(CDISK_MAGIC.as_bytes())
        .map_err(Error::WriteHeader)?;
    composite_proto
        .write_to_writer(output_composite)
        .map_err(Error::WriteProto)?;

    Ok(())
}

/// Create a zero filler file which can be used to fill the gaps between partition files.
/// The filler is sized to be big enough to fill the gaps. (1 << PARTITION_SIZE_SHIFT)
pub fn create_zero_filler<P: AsRef<Path>>(zero_filler_path: P) -> Result<()> {
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(zero_filler_path.as_ref())
        .map_err(Error::WriteZeroFiller)?;
    f.set_len(1 << PARTITION_SIZE_SHIFT)
        .map_err(Error::WriteZeroFiller)
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::matches;

    use base::AsRawDescriptor;
    use tempfile::tempfile;

    use super::*;

    fn new_from_components(disks: Vec<ComponentDiskPart>) -> Result<CompositeDiskFile> {
        CompositeDiskFile::new(disks, tempfile().unwrap())
    }

    #[test]
    fn block_duplicate_offset_disks() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        assert!(new_from_components(vec![disk_part1, disk_part2]).is_err());
    }

    #[test]
    fn get_len() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2]).unwrap();
        let len = composite.get_len().unwrap();
        assert_eq!(len, 200);
    }

    #[test]
    fn async_get_len() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2]).unwrap();

        let ex = Executor::new().unwrap();
        let composite = Box::new(composite).to_async_disk(&ex).unwrap();
        let len = composite.get_len().unwrap();
        assert_eq!(len, 200);
    }

    #[test]
    fn single_file_passthrough() {
        let file = tempfile().unwrap();
        let disk_part = ComponentDiskPart {
            file: Box::new(file),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part]).unwrap();
        let mut input_memory = [55u8; 5];
        let input_volatile_memory = VolatileSlice::new(&mut input_memory[..]);
        composite
            .write_all_at_volatile(input_volatile_memory, 0)
            .unwrap();
        let mut output_memory = [0u8; 5];
        let output_volatile_memory = VolatileSlice::new(&mut output_memory[..]);
        composite
            .read_exact_at_volatile(output_volatile_memory, 0)
            .unwrap();
        assert_eq!(input_memory, output_memory);
    }

    #[test]
    fn single_file_passthrough_file_offset() {
        let file = tempfile().unwrap();
        let mut input_memory = [55u8, 56u8, 57u8, 58u8, 59u8];
        let input_volatile_memory = VolatileSlice::new(&mut input_memory[..]);
        file.write_all_at_volatile(input_volatile_memory, 0)
            .unwrap();

        let disk_part = ComponentDiskPart {
            file: Box::new(file),
            offset: 0,
            length: 100,
            file_offset: 2,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part]).unwrap();
        let mut output_memory = [0u8; 3];
        let output_volatile_memory = VolatileSlice::new(&mut output_memory[..]);
        composite
            .read_exact_at_volatile(output_volatile_memory, 0)
            .unwrap();
        assert_eq!(input_memory[2..], output_memory);
    }

    #[test]
    fn async_single_file_passthrough() {
        let file = tempfile().unwrap();
        let disk_part = ComponentDiskPart {
            file: Box::new(file),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();
            let expected = [55u8; 5];
            assert_eq!(
                composite.write_double_buffered(0, &expected).await.unwrap(),
                5
            );
            let mut buf = [0u8; 5];
            assert_eq!(
                composite
                    .read_double_buffered(0, &mut buf[..])
                    .await
                    .unwrap(),
                5
            );
            assert_eq!(buf, expected);
        })
        .unwrap();
    }

    #[test]
    fn async_single_file_passthrough_offset() {
        let file = tempfile().unwrap();
        let mut input_memory = [55u8, 56u8, 57u8, 58u8, 59u8];
        let input_volatile_memory = VolatileSlice::new(&mut input_memory[..]);
        file.write_all_at_volatile(input_volatile_memory, 0)
            .unwrap();

        let disk_part = ComponentDiskPart {
            file: Box::new(file),
            offset: 0,
            length: 100,
            file_offset: 2,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();
            let mut buf = [0u8; 3];
            assert_eq!(
                composite
                    .read_double_buffered(0, &mut buf[..])
                    .await
                    .unwrap(),
                3
            );
            assert_eq!(input_memory[2..], buf);
        })
        .unwrap();
    }

    #[test]
    fn triple_file_descriptors() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let file3 = tempfile().unwrap();
        let mut in_descriptors = vec![
            file1.as_raw_descriptor(),
            file2.as_raw_descriptor(),
            file3.as_raw_descriptor(),
        ];
        in_descriptors.sort_unstable();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part3 = ComponentDiskPart {
            file: Box::new(file3),
            offset: 200,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2, disk_part3]).unwrap();
        let mut out_descriptors = composite.as_raw_descriptors();
        out_descriptors.sort_unstable();
        assert_eq!(in_descriptors, out_descriptors);
    }

    #[test]
    fn triple_file_passthrough() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let file3 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part3 = ComponentDiskPart {
            file: Box::new(file3),
            offset: 200,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2, disk_part3]).unwrap();
        let mut input_memory = [55u8; 200];
        let input_volatile_memory = VolatileSlice::new(&mut input_memory[..]);
        composite
            .write_all_at_volatile(input_volatile_memory, 50)
            .unwrap();
        let mut output_memory = [0u8; 200];
        let output_volatile_memory = VolatileSlice::new(&mut output_memory[..]);
        composite
            .read_exact_at_volatile(output_volatile_memory, 50)
            .unwrap();
        assert!(input_memory.iter().eq(output_memory.iter()));
    }

    #[test]
    fn async_triple_file_passthrough() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let file3 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part3 = ComponentDiskPart {
            file: Box::new(file3),
            offset: 200,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2, disk_part3]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();

            let expected = [55u8; 200];
            assert_eq!(
                composite.write_double_buffered(0, &expected).await.unwrap(),
                100
            );
            assert_eq!(
                composite
                    .write_double_buffered(100, &expected[100..])
                    .await
                    .unwrap(),
                100
            );

            let mut buf = [0u8; 200];
            assert_eq!(
                composite
                    .read_double_buffered(0, &mut buf[..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .read_double_buffered(100, &mut buf[100..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(buf, expected);
        })
        .unwrap();
    }

    #[test]
    fn async_triple_file_punch_hole() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let file3 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part3 = ComponentDiskPart {
            file: Box::new(file3),
            offset: 200,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2, disk_part3]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();

            let input = [55u8; 300];
            assert_eq!(
                composite.write_double_buffered(0, &input).await.unwrap(),
                100
            );
            assert_eq!(
                composite
                    .write_double_buffered(100, &input[100..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .write_double_buffered(200, &input[200..])
                    .await
                    .unwrap(),
                100
            );

            composite.punch_hole(50, 200).await.unwrap();

            let mut buf = [0u8; 300];
            assert_eq!(
                composite
                    .read_double_buffered(0, &mut buf[..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .read_double_buffered(100, &mut buf[100..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .read_double_buffered(200, &mut buf[200..])
                    .await
                    .unwrap(),
                100
            );

            let mut expected = input;
            expected[50..250].iter_mut().for_each(|x| *x = 0);
            assert_eq!(buf, expected);
        })
        .unwrap();
    }

    #[test]
    fn async_triple_file_write_zeroes() {
        let file1 = tempfile().unwrap();
        let file2 = tempfile().unwrap();
        let file3 = tempfile().unwrap();
        let disk_part1 = ComponentDiskPart {
            file: Box::new(file1),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part2 = ComponentDiskPart {
            file: Box::new(file2),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let disk_part3 = ComponentDiskPart {
            file: Box::new(file3),
            offset: 200,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![disk_part1, disk_part2, disk_part3]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();

            let input = [55u8; 300];
            assert_eq!(
                composite.write_double_buffered(0, &input).await.unwrap(),
                100
            );
            assert_eq!(
                composite
                    .write_double_buffered(100, &input[100..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .write_double_buffered(200, &input[200..])
                    .await
                    .unwrap(),
                100
            );

            composite.write_zeroes_at(50, 200).await.unwrap();

            let mut buf = [0u8; 300];
            assert_eq!(
                composite
                    .read_double_buffered(0, &mut buf[..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .read_double_buffered(100, &mut buf[100..])
                    .await
                    .unwrap(),
                100
            );
            assert_eq!(
                composite
                    .read_double_buffered(200, &mut buf[200..])
                    .await
                    .unwrap(),
                100
            );

            let mut expected = input;
            expected[50..250].iter_mut().for_each(|x| *x = 0);
            assert_eq!(buf, expected);
        })
        .unwrap();
    }

    // TODO: fsync on a RO file is legal, this test doesn't work as expected. Consider using a mock
    // DiskFile to detect the fsync calls.
    #[test]
    fn async_fsync_skips_unchanged_parts() {
        let mut rw_file = tempfile().unwrap();
        rw_file.write_all(&[0u8; 100]).unwrap();
        rw_file.seek(SeekFrom::Start(0)).unwrap();
        let mut ro_disk_image = tempfile::NamedTempFile::new().unwrap();
        ro_disk_image.write_all(&[0u8; 100]).unwrap();
        let ro_file = OpenOptions::new()
            .read(true)
            .open(ro_disk_image.path())
            .unwrap();

        let rw_part = ComponentDiskPart {
            file: Box::new(rw_file),
            offset: 0,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let ro_part = ComponentDiskPart {
            file: Box::new(ro_file),
            offset: 100,
            length: 100,
            file_offset: 0,
            needs_flush: Arc::new(AtomicBool::new(false)),
        };
        let composite = new_from_components(vec![rw_part, ro_part]).unwrap();
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let composite = Box::new(composite).to_async_disk(&ex).unwrap();

            // Write to the RW part so that some fsync operation will occur.
            composite.write_zeroes_at(0, 20).await.unwrap();

            // This is the test's assert. fsyncing should NOT touch a read-only disk part. On
            // Windows, this would be an error.
            composite.fsync().await.expect(
                "Failed to fsync composite disk. \
                     This can happen if the disk writable state is wrong.",
            );
        })
        .unwrap();
    }

    #[test]
    fn beginning_size() {
        let mut buffer = vec![];
        let partitions = [0u8; GPT_NUM_PARTITIONS as usize * GPT_PARTITION_ENTRY_SIZE as usize];
        let disk_size = 1000 * SECTOR_SIZE;
        write_beginning(
            &mut buffer,
            Uuid::from_u128(0x12345678_1234_5678_abcd_12345678abcd),
            &partitions,
            42,
            disk_size - GPT_END_SIZE,
            disk_size,
        )
        .unwrap();

        assert_eq!(buffer.len(), GPT_BEGINNING_SIZE as usize);
    }

    #[test]
    fn end_size() {
        let mut buffer = vec![];
        let partitions = [0u8; GPT_NUM_PARTITIONS as usize * GPT_PARTITION_ENTRY_SIZE as usize];
        let disk_size = 1000 * SECTOR_SIZE;
        write_end(
            &mut buffer,
            Uuid::from_u128(0x12345678_1234_5678_abcd_12345678abcd),
            &partitions,
            42,
            disk_size - GPT_END_SIZE,
        )
        .unwrap();

        assert_eq!(buffer.len(), GPT_END_SIZE as usize);
    }

    /// Creates a composite disk image with no partitions.
    #[test]
    fn create_composite_disk_empty() {
        let mut header_image = tempfile().unwrap();
        let mut footer_image = tempfile().unwrap();
        let mut composite_image = tempfile().unwrap();

        create_composite_disk(
            &[],
            Path::new("/zero_filler.img"),
            Path::new("/header_path.img"),
            &mut header_image,
            Path::new("/footer_path.img"),
            &mut footer_image,
            &mut composite_image,
        )
        .unwrap();
    }

    /// Creates a composite disk image with two partitions.
    #[test]
    #[allow(clippy::unnecessary_to_owned)] // false positives
    fn create_composite_disk_success() {
        fn tmpfile(prefix: &str) -> tempfile::NamedTempFile {
            tempfile::Builder::new().prefix(prefix).tempfile().unwrap()
        }

        let mut header_image = tmpfile("header");
        let mut footer_image = tmpfile("footer");
        let mut composite_image = tmpfile("composite");

        // The test doesn't read these, just needs to be able to open them.
        let partition1 = tmpfile("partition1");
        let partition2 = tmpfile("partition1");
        let zero_filler = tmpfile("zero");

        create_composite_disk(
            &[
                PartitionInfo {
                    label: "partition1".to_string(),
                    path: partition1.path().to_path_buf(),
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: false,
                    // Needs small amount of padding.
                    size: 4000,
                    part_guid: None,
                },
                PartitionInfo {
                    label: "partition2".to_string(),
                    path: partition2.path().to_path_buf(),
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: true,
                    // Needs no padding.
                    size: 4096,
                    part_guid: Some(Uuid::from_u128(0x4049C8DC_6C2B_C740_A95A_BDAA629D4378)),
                },
            ],
            zero_filler.path(),
            &header_image.path().to_path_buf(),
            header_image.as_file_mut(),
            &footer_image.path().to_path_buf(),
            footer_image.as_file_mut(),
            composite_image.as_file_mut(),
        )
        .unwrap();

        // Check magic.
        composite_image.rewind().unwrap();
        let mut magic_space = [0u8; CDISK_MAGIC.len()];
        composite_image.read_exact(&mut magic_space[..]).unwrap();
        assert_eq!(magic_space, CDISK_MAGIC.as_bytes());
        // Check proto.
        let proto = CompositeDisk::parse_from_reader(&mut composite_image).unwrap();
        assert_eq!(
            proto,
            CompositeDisk {
                version: 2,
                component_disks: vec![
                    ComponentDisk {
                        file_path: header_image.path().to_str().unwrap().to_string(),
                        offset: 0,
                        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
                        ..ComponentDisk::new()
                    },
                    ComponentDisk {
                        file_path: partition1.path().to_str().unwrap().to_string(),
                        offset: 0x5000, // GPT_BEGINNING_SIZE,
                        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
                        ..ComponentDisk::new()
                    },
                    ComponentDisk {
                        file_path: zero_filler.path().to_str().unwrap().to_string(),
                        offset: 0x5fa0, // GPT_BEGINNING_SIZE + 4000,
                        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
                        ..ComponentDisk::new()
                    },
                    ComponentDisk {
                        file_path: partition2.path().to_str().unwrap().to_string(),
                        offset: 0x6000, // GPT_BEGINNING_SIZE + 4096,
                        read_write_capability: ReadWriteCapability::READ_WRITE.into(),
                        ..ComponentDisk::new()
                    },
                    ComponentDisk {
                        file_path: footer_image.path().to_str().unwrap().to_string(),
                        offset: 0x7000, // GPT_BEGINNING_SIZE + 4096 + 4096,
                        read_write_capability: ReadWriteCapability::READ_ONLY.into(),
                        ..ComponentDisk::new()
                    },
                ],
                length: 0xc000,
                ..CompositeDisk::new()
            }
        );

        // Open the file as a composite disk and do some basic GPT header/footer validation.
        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let disk = Box::new(
                CompositeDiskFile::from_file(
                    composite_image.into_file(),
                    DiskFileParams {
                        path: "/foo".into(),
                        is_read_only: true,
                        lock: false,
                        ..Default::default()
                    },
                )
                .unwrap(),
            )
            .to_async_disk(&ex)
            .unwrap();

            let header_offset = SECTOR_SIZE;
            let footer_offset = disk.get_len().unwrap() - SECTOR_SIZE;

            let mut header_bytes = [0u8; SECTOR_SIZE as usize];
            assert_eq!(
                disk.read_double_buffered(header_offset, &mut header_bytes[..])
                    .await
                    .unwrap(),
                SECTOR_SIZE as usize
            );

            let mut footer_bytes = [0u8; SECTOR_SIZE as usize];
            assert_eq!(
                disk.read_double_buffered(footer_offset, &mut footer_bytes[..])
                    .await
                    .unwrap(),
                SECTOR_SIZE as usize
            );

            // Check the header and footer fields point to each other correctly.
            let header_current_lba = u64::from_le_bytes(header_bytes[24..32].try_into().unwrap());
            assert_eq!(header_current_lba * SECTOR_SIZE, header_offset);
            let header_backup_lba = u64::from_le_bytes(header_bytes[32..40].try_into().unwrap());
            assert_eq!(header_backup_lba * SECTOR_SIZE, footer_offset);

            let footer_current_lba = u64::from_le_bytes(footer_bytes[24..32].try_into().unwrap());
            assert_eq!(footer_current_lba * SECTOR_SIZE, footer_offset);
            let footer_backup_lba = u64::from_le_bytes(footer_bytes[32..40].try_into().unwrap());
            assert_eq!(footer_backup_lba * SECTOR_SIZE, header_offset);

            // Header and footer should be equal if we zero the pointers and CRCs.
            header_bytes[16..20].fill(0);
            header_bytes[24..40].fill(0);
            footer_bytes[16..20].fill(0);
            footer_bytes[24..40].fill(0);
            assert_eq!(header_bytes, footer_bytes);
        })
        .unwrap();
    }

    /// Attempts to create a composite disk image with two partitions with the same label.
    #[test]
    fn create_composite_disk_duplicate_label() {
        let mut header_image = tempfile().unwrap();
        let mut footer_image = tempfile().unwrap();
        let mut composite_image = tempfile().unwrap();

        let result = create_composite_disk(
            &[
                PartitionInfo {
                    label: "label".to_string(),
                    path: "/partition1.img".to_string().into(),
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: false,
                    size: 0,
                    part_guid: None,
                },
                PartitionInfo {
                    label: "label".to_string(),
                    path: "/partition2.img".to_string().into(),
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: true,
                    size: 0,
                    part_guid: None,
                },
            ],
            Path::new("/zero_filler.img"),
            Path::new("/header_path.img"),
            &mut header_image,
            Path::new("/footer_path.img"),
            &mut footer_image,
            &mut composite_image,
        );
        assert!(matches!(result, Err(Error::DuplicatePartitionLabel(label)) if label == "label"));
    }

    /// Creates a composite disk image larger than 2 TiB and verifies protective MBR clamping,
    /// 64-bit GPT headers/entries, and async read/write on a >4 GiB component.
    #[test]
    fn create_composite_disk_over_2tib() {
        const FOUR_TIB: u64 = 4 * (1u64 << 40);
        const PART_PATTERN: [u8; 16] = [0xAB; 16];

        let tmp_dir = tempfile::tempdir().unwrap();
        let part1_path = tmp_dir.path().join("part1.img");
        File::create(&part1_path).unwrap().set_len(4096).unwrap();

        let zero_filler_path = tmp_dir.path().join("zero_filler.img");

        let header_path = tmp_dir.path().join("header.img");
        let mut header_image = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&header_path)
            .unwrap();
        let footer_path = tmp_dir.path().join("footer.img");
        let mut footer_image = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&footer_path)
            .unwrap();
        let composite_path = tmp_dir.path().join("composite.img");
        let mut composite_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&composite_path)
            .unwrap();

        create_composite_disk(
            &[PartitionInfo {
                label: "rootfs".to_string(),
                path: part1_path,
                partition_type: ImagePartitionType::LinuxFilesystem,
                writable: true,
                size: FOUR_TIB,
                part_guid: None,
            }],
            &zero_filler_path,
            &header_path,
            &mut header_image,
            &footer_path,
            &mut footer_image,
            &mut composite_file,
        )
        .unwrap();
        drop(header_image);
        drop(footer_image);

        let ex = Executor::new().unwrap();
        ex.run_until(async {
            let disk = Box::new(
                CompositeDiskFile::from_file(
                    composite_file,
                    DiskFileParams {
                        path: composite_path,
                        is_read_only: false,
                        lock: false,
                        ..Default::default()
                    },
                )
                .unwrap(),
            )
            .to_async_disk(&ex)
            .unwrap();

            const FOOTER_PADDING: u64 =
                GPT_END_SIZE.next_multiple_of(1 << PARTITION_SIZE_SHIFT) - GPT_END_SIZE;
            let secondary_table_offset = GPT_BEGINNING_SIZE + FOUR_TIB + FOOTER_PADDING;
            let expected_len = secondary_table_offset + GPT_END_SIZE;
            assert_eq!(disk.get_len().unwrap(), expected_len);

            // Protective MBR at LBA 0 must clamp SizeInLBA to u32::MAX.
            let mut mbr = [0u8; SECTOR_SIZE as usize];
            assert_eq!(
                disk.read_double_buffered(0, &mut mbr[..]).await.unwrap(),
                SECTOR_SIZE as usize
            );
            assert_eq!(mbr[450], 0xEE);
            assert_eq!(u32::from_le_bytes(mbr[454..458].try_into().unwrap()), 1);
            assert_eq!(
                u32::from_le_bytes(mbr[458..462].try_into().unwrap()),
                u32::MAX
            );
            assert_eq!(&mbr[510..512], &[0x55, 0xAA]);

            // Primary and secondary GPT headers must encode full 64-bit LBAs beyond u32::MAX.
            let header_offset = SECTOR_SIZE;
            let footer_offset = expected_len - SECTOR_SIZE;
            let mut header_bytes = [0u8; SECTOR_SIZE as usize];
            let mut footer_bytes = [0u8; SECTOR_SIZE as usize];
            assert_eq!(
                disk.read_double_buffered(header_offset, &mut header_bytes[..])
                    .await
                    .unwrap(),
                SECTOR_SIZE as usize
            );
            assert_eq!(
                disk.read_double_buffered(footer_offset, &mut footer_bytes[..])
                    .await
                    .unwrap(),
                SECTOR_SIZE as usize
            );

            let expected_backup_lba = expected_len / SECTOR_SIZE - 1;
            let expected_first_usable_lba = GPT_BEGINNING_SIZE / SECTOR_SIZE;
            let expected_last_usable_lba = secondary_table_offset / SECTOR_SIZE - 1;
            assert!(expected_backup_lba > u64::from(u32::MAX));
            assert!(expected_last_usable_lba > u64::from(u32::MAX));

            assert_eq!(&header_bytes[0..8], b"EFI PART");
            assert_eq!(
                u64::from_le_bytes(header_bytes[24..32].try_into().unwrap()),
                1
            );
            assert_eq!(
                u64::from_le_bytes(header_bytes[32..40].try_into().unwrap()),
                expected_backup_lba
            );
            assert_eq!(
                u64::from_le_bytes(header_bytes[40..48].try_into().unwrap()),
                expected_first_usable_lba
            );
            assert_eq!(
                u64::from_le_bytes(header_bytes[48..56].try_into().unwrap()),
                expected_last_usable_lba
            );

            assert_eq!(&footer_bytes[0..8], b"EFI PART");
            assert_eq!(
                u64::from_le_bytes(footer_bytes[24..32].try_into().unwrap()),
                expected_backup_lba
            );
            assert_eq!(
                u64::from_le_bytes(footer_bytes[32..40].try_into().unwrap()),
                1
            );
            assert_eq!(
                u64::from_le_bytes(footer_bytes[40..48].try_into().unwrap()),
                expected_first_usable_lba
            );
            assert_eq!(
                u64::from_le_bytes(footer_bytes[48..56].try_into().unwrap()),
                expected_last_usable_lba
            );

            // Header and footer should be equal if we zero the pointers and CRCs.
            header_bytes[16..20].fill(0);
            header_bytes[24..40].fill(0);
            footer_bytes[16..20].fill(0);
            footer_bytes[24..40].fill(0);
            assert_eq!(header_bytes, footer_bytes);

            // Primary GPT partition entry 0 at LBA 2 must encode 64-bit first_lba and last_lba.
            let mut entry_bytes = [0u8; GPT_PARTITION_ENTRY_SIZE as usize];
            assert_eq!(
                disk.read_double_buffered(2 * SECTOR_SIZE, &mut entry_bytes[..])
                    .await
                    .unwrap(),
                GPT_PARTITION_ENTRY_SIZE as usize
            );
            let first_lba = u64::from_le_bytes(entry_bytes[32..40].try_into().unwrap());
            let last_lba = u64::from_le_bytes(entry_bytes[40..48].try_into().unwrap());
            assert_eq!(first_lba, expected_first_usable_lba);
            assert_eq!(last_lba, (GPT_BEGINNING_SIZE + FOUR_TIB) / SECTOR_SIZE - 1);
            assert!(last_lba > u64::from(u32::MAX));

            // Async write and read on the >4 GiB component must succeed (also exercises
            // take_bytes clamping on 32-bit targets).
            assert_eq!(
                disk.write_double_buffered(GPT_BEGINNING_SIZE, &PART_PATTERN)
                    .await
                    .unwrap(),
                PART_PATTERN.len()
            );
            let mut part_head = [0u8; PART_PATTERN.len()];
            assert_eq!(
                disk.read_double_buffered(GPT_BEGINNING_SIZE, &mut part_head[..])
                    .await
                    .unwrap(),
                PART_PATTERN.len()
            );
            assert_eq!(part_head, PART_PATTERN);
        })
        .unwrap();
    }

    #[test]
    fn clone_composite_disk() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let part1_path = tmp_dir.path().join("part1.img");
        let part1 = File::create(&part1_path).unwrap();
        part1.set_len(4096).unwrap();
        let part2_path = tmp_dir.path().join("part2.img");
        let part2 = File::create(&part2_path).unwrap();
        part2.set_len(4096).unwrap();

        let zero_filler_path = tmp_dir.path().join("zero_filler.img");
        File::create(&zero_filler_path)
            .unwrap()
            .set_len(4096 * 16)
            .unwrap();
        let header_path = tmp_dir.path().join("header.img");
        let mut header_image = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&header_path)
            .unwrap();
        let footer_path = tmp_dir.path().join("footer.img");
        let mut footer_image = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&footer_path)
            .unwrap();
        let composite_path = tmp_dir.path().join("composite.img");
        let mut composite_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&composite_path)
            .unwrap();

        create_composite_disk(
            &[
                PartitionInfo {
                    label: "part1".to_string(),
                    path: part1_path,
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: true,
                    size: 4096,
                    part_guid: None,
                },
                PartitionInfo {
                    label: "part2".to_string(),
                    path: part2_path,
                    partition_type: ImagePartitionType::LinuxFilesystem,
                    writable: true,
                    size: 4096,
                    part_guid: None,
                },
            ],
            &zero_filler_path,
            &header_path,
            &mut header_image,
            &footer_path,
            &mut footer_image,
            &mut composite_file,
        )
        .unwrap();

        let composite = CompositeDiskFile::from_file(
            composite_file,
            DiskFileParams {
                path: composite_path,
                is_read_only: false,
                is_sparse_file: false,
                is_direct: false,
                depth: 0,
                ..Default::default()
            },
        )
        .unwrap();
        let cloned = composite.try_clone().unwrap();
        assert_eq!(cloned.get_len().unwrap(), composite.get_len().unwrap());

        let mut input = [0xA5u8; 16];
        let mut output = [0u8; 16];
        let offset = composite.component_disks[2].offset;
        composite
            .write_all_at_volatile(VolatileSlice::new(&mut input), offset)
            .unwrap();
        cloned
            .read_exact_at_volatile(VolatileSlice::new(&mut output), offset)
            .unwrap();
        assert_eq!(output, input);
    }
}
