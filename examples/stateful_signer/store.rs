// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A state record kept in a file: write the state, then sign.
//!
//! [`FileStateStore::reserve`] writes the record to a temporary file, flushes it, renames it over the
//! record and flushes the directory, and only then returns the reservation. A crash after that loses
//! one leaf, never reuses one; a crash before it leaves the record as it was, and no signature.
//! An exclusive lock beside the record keeps a second signer out while the store lives.
//!
//! To flush, the standard library asks macOS for `F_FULLFSYNC`, which reaches the disk itself, and for nothing
//! else. On a volume that does not know this call, the store gives no reservation; the example of the C library goes
//! on there with `fsync`, which may leave the record in the memory of the disk.
//!
//! A file is not safe from a rollback: a backup put back, a disk image, a virtual machine rolled back
//! can each make a leaf sign twice. Never restore it.

use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use bitcoin2050_shrincs::{
    KeyError, STATE_RECORD_SIZE_BYTES, SecretKey, StateError, StateRecord, StateReservation,
};

/// Why the store gives no reservation. Nothing is reserved then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoreError {
    /// The storage failed.
    Storage {
        /// What the store was doing.
        operation: &'static str,
        /// The system's error kind.
        kind: io::ErrorKind,
    },
    /// Something bears the record's name already: a counter is never set back to zero.
    RecordExists {
        /// The record's path.
        path: PathBuf,
    },
    /// There is no record to open.
    RecordMissing {
        /// The record's path.
        path: PathBuf,
    },
    /// The record is a link, symbolic or hard. Each name would have a lock of its own, and soon a counter of its own:
    /// two of them would give the same leaf.
    RecordIsALink {
        /// The link's path.
        path: PathBuf,
    },
    /// The file does not hold exactly one record.
    WrongLength,
    /// Another signer holds the record.
    Locked,
    /// The record refuses: damaged, of another key, or used up.
    Record(StateError),
    /// The key is not the one its seed gives: it gets no record.
    Key(KeyError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Storage { operation, kind } => {
                write!(formatter, "cannot {operation}: {kind}")
            }
            StoreError::RecordExists { path } => {
                write!(formatter, "there is a record already: {}", path.display())
            }
            StoreError::RecordMissing { path } => {
                write!(formatter, "the record is missing: {}", path.display())
            }
            StoreError::RecordIsALink { path } => {
                write!(formatter, "the record is a link: {}", path.display())
            }
            StoreError::WrongLength => formatter.write_str("the record file has the wrong length"),
            StoreError::Locked => formatter.write_str("another signer holds the record"),
            StoreError::Record(error) => write!(formatter, "{error}"),
            StoreError::Key(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The steps of a reservation, in their order. Each one is announced before it is done: a test notes them, stops the
/// process there, or refuses one as a full disk does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskStep {
    /// The bytes of the record go to the temporary file.
    Write,
    /// The temporary file is flushed to the disk: a name given before would be that of an empty file after a power cut.
    FlushRecord,
    /// The temporary file takes the name of the record.
    Rename,
    /// The directory is flushed: the new name lasts.
    FlushDirectory,
    /// The record is safe on the disk, and the reservation goes to the caller.
    GiveReservation,
}

/// Announces a step, then does it.
fn take_step<Done>(
    before_step: &mut dyn FnMut(DiskStep) -> io::Result<()>,
    step: DiskStep,
    operation: &'static str,
    action: impl FnOnce() -> io::Result<Done>,
) -> Result<Done, StoreError> {
    before_step(step)
        .and_then(|()| action())
        .map_err(|error| storage(operation, error.kind()))
}

/// A state record kept in a file, with an exclusive lock for the store's lifetime.
#[derive(Debug)]
pub(crate) struct FileStateStore {
    record_path: PathBuf,
    /// The lock on `<record>.lock`, released when the store is dropped.
    lock: File,
}

impl FileStateStore {
    /// Creates the record of a key that has never signed. Refuses a record that exists: a counter
    /// is never reset.
    ///
    /// # Errors
    ///
    /// [`StoreError::Key`], [`StoreError::RecordExists`], [`StoreError::Locked`] or
    /// [`StoreError::Storage`].
    pub(crate) fn create(
        record_path: &Path,
        secret_key: &SecretKey,
    ) -> Result<FileStateStore, StoreError> {
        let lock = lock_record(record_path)?;
        if entry_at(record_path)?.is_some() {
            return Err(StoreError::RecordExists {
                path: record_path.to_path_buf(),
            });
        }
        let store = FileStateStore {
            record_path: record_path.to_path_buf(),
            lock,
        };
        let first_record = StateRecord::new(secret_key).map_err(StoreError::Key)?;
        store.write_record(&first_record, &mut |_step| Ok(()))?;
        Ok(store)
    }

    /// Opens the record of a key, and checks it.
    ///
    /// # Errors
    ///
    /// [`StoreError::RecordMissing`], [`StoreError::RecordIsALink`], [`StoreError::Locked`],
    /// [`StoreError::WrongLength`], [`StoreError::Record`] or [`StoreError::Storage`].
    pub(crate) fn open(
        record_path: &Path,
        secret_key: &SecretKey,
    ) -> Result<FileStateStore, StoreError> {
        let lock = lock_record(record_path)?;
        let store = FileStateStore {
            record_path: record_path.to_path_buf(),
            lock,
        };
        store.read_next_counter(secret_key)?;
        Ok(store)
    }

    /// Reserves the next leaf, stores the record durably, and only then returns the reservation.
    ///
    /// # Errors
    ///
    /// The [`StoreError`] that stopped it: then nothing is reserved.
    pub(crate) fn reserve(
        &mut self,
        secret_key: &SecretKey,
    ) -> Result<StateReservation, StoreError> {
        self.reserve_step_by_step(secret_key, &mut |_step| Ok(()))
    }

    /// The same, calling `before_step` before each step: the tests stop the process there, or refuse the step.
    ///
    /// # Errors
    ///
    /// The [`StoreError`] that stopped it: then nothing is reserved.
    pub(crate) fn reserve_step_by_step(
        &mut self,
        secret_key: &SecretKey,
        before_step: &mut dyn FnMut(DiskStep) -> io::Result<()>,
    ) -> Result<StateReservation, StoreError> {
        let mut record = self.read_record()?;
        let reservation = record.reserve(secret_key).map_err(StoreError::Record)?;
        self.write_record(&record, before_step)?;
        take_step(
            before_step,
            DiskStep::GiveReservation,
            "give the reservation",
            || Ok(reservation),
        )
    }

    /// The counter the next reservation will get, after checking the record.
    ///
    /// # Errors
    ///
    /// [`StoreError::RecordMissing`], [`StoreError::RecordIsALink`], [`StoreError::WrongLength`],
    /// [`StoreError::Record`] or [`StoreError::Storage`].
    pub(crate) fn read_next_counter(&self, secret_key: &SecretKey) -> Result<u64, StoreError> {
        let record = self.read_record()?;
        record.next_counter(secret_key).map_err(StoreError::Record)
    }

    /// A second handle on the lock's open file, as a child process holds one for an instant
    /// between its creation and its `exec`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Storage`] when the handle cannot be duplicated.
    #[allow(
        dead_code,
        reason = "the tests of the store use it, the example does not"
    )]
    pub(crate) fn duplicate_lock_handle(&self) -> Result<File, StoreError> {
        self.lock
            .try_clone()
            .map_err(|error| storage("duplicate the lock's handle", error.kind()))
    }

    fn read_record(&self) -> Result<StateRecord, StoreError> {
        let path = &self.record_path;
        let Some(entry) = entry_at(path)? else {
            return Err(StoreError::RecordMissing { path: path.clone() });
        };
        let has_another_name = has_another_name(path, &entry)
            .map_err(|error| storage("count the names of the record", error.kind()))?;
        if has_another_name {
            return Err(StoreError::RecordIsALink { path: path.clone() });
        }
        let mut file =
            File::open(path).map_err(|error| storage("open the record", error.kind()))?;
        let mut bytes = Vec::with_capacity(STATE_RECORD_SIZE_BYTES);
        // One byte more than a record, to see that a file is too long without reading all of it.
        let read_limit = u64::try_from(STATE_RECORD_SIZE_BYTES + 1).unwrap_or(u64::MAX);
        (&mut file)
            .take(read_limit)
            .read_to_end(&mut bytes)
            .map_err(|error| storage("read the record", error.kind()))?;
        let record_bytes = <[u8; STATE_RECORD_SIZE_BYTES]>::try_from(bytes)
            .map_err(|_| StoreError::WrongLength)?;
        Ok(StateRecord::from_bytes(record_bytes))
    }

    /// Temporary file, flush, rename, directory flush.
    fn write_record(
        &self,
        record: &StateRecord,
        before_step: &mut dyn FnMut(DiskStep) -> io::Result<()>,
    ) -> Result<(), StoreError> {
        let temporary_path = beside(&self.record_path, ".tmp");
        // The lock of the record is held: nobody else writes to this file.
        let mut temporary = for_the_owner_alone()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary_path)
            .map_err(|error| storage("create the temporary record", error.kind()))?;
        take_step(
            before_step,
            DiskStep::Write,
            "write the temporary record",
            || temporary.write_all(&record.to_bytes()),
        )?;
        take_step(
            before_step,
            DiskStep::FlushRecord,
            "flush the temporary record",
            || temporary.sync_all(),
        )?;
        take_step(before_step, DiskStep::Rename, "rename the record", || {
            fs::rename(&temporary_path, &self.record_path)
        })?;
        take_step(
            before_step,
            DiskStep::FlushDirectory,
            "flush the record's directory",
            || open_directory(directory_of(&self.record_path))?.sync_all(),
        )
    }
}

/// Stores a secret in a new file, for its owner alone, so that it survives a crash. A file that is there is never
/// replaced.
///
/// # Errors
///
/// [`StoreError::Storage`]; its kind is `AlreadyExists` when something bears this name.
pub(crate) fn store_new_secret(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = for_the_owner_alone()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| storage("create the file of the key", error.kind()))?;
    // Before the secret is in it.
    keep_for_the_owner(path)
        .map_err(|error| storage("keep the file of the key for its owner", error.kind()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| open_directory(directory_of(path))?.sync_all())
        .map_err(|error| storage("write the file of the key", error.kind()))
}

/// How to open a file that only its owner reads.
fn for_the_owner_alone() -> OpenOptions {
    #[cfg_attr(
        not(unix),
        expect(unused_mut, reason = "the rights are given here on Unix alone")
    )]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

/// The rights were given when the file was opened.
#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "on Windows, a program does it, and it can fail"
)]
fn keep_for_the_owner(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// A new file has the rights of its directory, which other users may read. `icacls`, a program of Windows, takes these
/// away, and gives the file to its owner, to the system and to the administrators.
#[cfg(windows)]
fn keep_for_the_owner(path: &Path) -> io::Result<()> {
    use std::process::{Command, Stdio};

    /// By their numbers: their names change with the language of the system.
    const OWNER_SYSTEM_AND_ADMINISTRATORS: [&str; 3] =
        ["*S-1-3-4:F", "*S-1-5-18:F", "*S-1-5-32-544:F"];
    let system_directory = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let status = Command::new(Path::new(&system_directory).join("System32\\icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .args(OWNER_SYSTEM_AND_ADMINISTRATORS)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// Releases the lock before its file closes. A lock belongs to the open file, which a child
/// process spawned meanwhile shares until its `exec`: closing alone would leave the record locked
/// that long, while an unlock releases it at once.
impl Drop for FileStateStore {
    fn drop(&mut self) {
        // An unlock that fails leaves the lock to the file's close, the release this replaces:
        // nothing is lost.
        self.lock.unlock().ok();
    }
}

/// What bears this name, a link itself and not what it leads to, or `None`. `Path::exists` also says no
/// for a link whose file is away, on a disk not mounted for instance: a key that has signed would then
/// pass for a new one.
pub(crate) fn entry_at(path: &Path) -> Result<Option<Metadata>, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(entry) => Ok(Some(entry)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage("look for a file of the signer", error.kind())),
    }
}

/// Whether this file has another name: this one is a symbolic link, or a hard link gave it a second one, as `ln` and
/// `cp -al` do.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "on Windows, the file is opened to count its names, and that can fail"
)]
fn has_another_name(_path: &Path, entry: &Metadata) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(entry.is_symlink() || entry.nlink() != 1)
}

/// The standard library does not count the names of a file on Windows.
#[cfg(windows)]
fn has_another_name(path: &Path, entry: &Metadata) -> io::Result<bool> {
    if entry.is_symlink() {
        return Ok(true);
    }
    let names = winapi_util::file::information(File::open(path)?)?.number_of_links();
    Ok(names != 1)
}

#[cfg(not(windows))]
fn open_directory(directory: &Path) -> io::Result<File> {
    File::open(directory)
}

/// Windows opens a directory as a file only when told so, and flushes only what is open for writing.
#[cfg(windows)]
fn open_directory(directory: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    /// `CreateFileW`'s flag for a directory.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(directory)
}

/// The directory that holds a file. A name alone is in the current directory: its parent is the empty
/// path, which cannot be opened.
fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The path of a file that goes with the record: the whole name of the record, then `suffix`, so that two
/// records of one directory never share a file.
fn beside(record_path: &Path, suffix: &str) -> PathBuf {
    let mut name = record_path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The exclusive lock beside the record, `<record>.lock`. It belongs to the file opened here (`flock` on
/// Unix, `LockFileEx` on Windows): it stops another thread of this program, which opens its own, as it
/// stops another program.
fn lock_record(record_path: &Path) -> Result<File, StoreError> {
    let lock_path = beside(record_path, ".lock");
    let lock = for_the_owner_alone()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|error| storage("open the lock file", error.kind()))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(StoreError::Locked),
        Err(TryLockError::Error(error)) => Err(storage("lock the record", error.kind())),
    }
}

fn storage(operation: &'static str, kind: io::ErrorKind) -> StoreError {
    StoreError::Storage { operation, kind }
}
