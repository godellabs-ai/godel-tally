//! Opens a browser database from memory. The database and its write-ahead log are read into
//! a buffer that is zeroed when dropped; nothing is written to disk and the browser's lock is
//! never taken. Committed frames in the log are applied so recent visits are included.
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use rusqlite::{Connection, OpenFlags};
use zeroize::Zeroizing;

/// History databases larger than this are reported as incomplete rather than read.
const MAX_DATABASE_BYTES: u64 = 1024 * 1024 * 1024;
const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SqliteError {
    #[error("database file could not be read")]
    Io(#[from] io::Error),
    #[error("database file is too large")]
    TooLarge,
    #[error("database file is not SQLite")]
    NotSqlite,
    #[error("database could not be opened")]
    Sqlite(#[from] rusqlite::Error),
}

impl SqliteError {
    pub(crate) fn access_denied(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::PermissionDenied)
    }
}

pub(crate) fn open_in_memory(path: &Path) -> Result<Connection, SqliteError> {
    let image = read_bounded(path)?;
    let wal = match read_bounded(&sidecar(path, "-wal")) {
        Ok(wal) => Some(wal),
        Err(SqliteError::Io(error)) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    from_parts(image, wal.as_deref().map(Vec::as_slice))
}

fn from_parts(
    mut image: Zeroizing<Vec<u8>>,
    wal: Option<&[u8]>,
) -> Result<Connection, SqliteError> {
    if image.len() < 100 || !image.starts_with(b"SQLite format 3\0") {
        return Err(SqliteError::NotSqlite);
    }
    if let Some(wal) = wal {
        apply_wal(&mut image, wal);
    }
    // In-memory databases cannot use a write-ahead log; mark the image as a rollback database.
    image[18] = 1;
    image[19] = 1;
    let mut connection = Connection::open_with_flags(
        ":memory:",
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // SQLite copies the image into its own buffer, which it frees when the connection closes.
    connection.deserialize_read_exact("main", image.as_slice(), image.len(), true)?;
    connection.pragma_update(None, "query_only", true)?;
    Ok(connection)
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn read_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>, SqliteError> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_DATABASE_BYTES {
        return Err(SqliteError::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_DATABASE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_DATABASE_BYTES {
        return Err(SqliteError::TooLarge);
    }
    Ok(bytes)
}

/// Applies every frame up to the last valid commit. Frames from an older log generation, a torn
/// write or a checksum mismatch end replay, as SQLite's own recovery does.
fn apply_wal(image: &mut Zeroizing<Vec<u8>>, wal: &[u8]) {
    if wal.len() < WAL_HEADER {
        return;
    }
    let magic = be32(wal, 0);
    let big_endian = match magic {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return,
    };
    let page_size = match be32(wal, 8) {
        1 => 65_536,
        size if size.is_power_of_two() && (512..=65_536).contains(&size) => size as usize,
        _ => return,
    };
    let salts = (be32(wal, 16), be32(wal, 20));
    let mut sum = checksum(big_endian, (0, 0), &wal[..24]);
    if sum != (be32(wal, 24), be32(wal, 28)) {
        return;
    }
    let mut pending = Vec::new();
    let mut offset = WAL_HEADER;
    while offset + FRAME_HEADER + page_size <= wal.len() {
        let header = &wal[offset..offset + FRAME_HEADER];
        let page = &wal[offset + FRAME_HEADER..offset + FRAME_HEADER + page_size];
        if (be32(header, 8), be32(header, 12)) != salts {
            break;
        }
        sum = checksum(big_endian, sum, &header[..8]);
        sum = checksum(big_endian, sum, page);
        if sum != (be32(header, 16), be32(header, 20)) {
            break;
        }
        let page_number = be32(header, 0) as usize;
        if page_number == 0 {
            break;
        }
        pending.push((page_number, offset + FRAME_HEADER));
        let database_pages = be32(header, 4) as usize;
        if database_pages > 0 {
            image.resize(database_pages * page_size, 0);
            for (number, start) in pending.drain(..) {
                if number <= database_pages {
                    let at = (number - 1) * page_size;
                    image[at..at + page_size].copy_from_slice(&wal[start..start + page_size]);
                }
            }
        }
        offset += FRAME_HEADER + page_size;
    }
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn checksum(big_endian: bool, (mut s0, mut s1): (u32, u32), data: &[u8]) -> (u32, u32) {
    let (pairs, _) = data.as_chunks::<8>();
    for pair in pairs {
        let word = |at: usize| {
            let bytes = [pair[at], pair[at + 1], pair[at + 2], pair[at + 3]];
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        s0 = s0.wrapping_add(word(0)).wrapping_add(s1);
        s1 = s1.wrapping_add(word(4)).wrapping_add(s0);
    }
    (s0, s1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_log_frames_are_read_while_the_writer_holds_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("History");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE visits(url TEXT);
                 INSERT INTO visits VALUES ('https://chatgpt.com/');",
            )
            .unwrap();
        writer
            .execute("INSERT INTO visits VALUES ('https://claude.ai/')", [])
            .unwrap();
        assert!(sidecar(&path, "-wal").metadata().unwrap().len() > 0);

        let reader = open_in_memory(&path).unwrap();
        let count: i64 = reader
            .query_row("SELECT count(*) FROM visits", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
        assert!(reader.execute("DELETE FROM visits", []).is_err());
        drop(writer);
    }

    #[test]
    fn a_corrupt_tail_ends_replay_at_the_previous_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("places.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(v); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        writer.execute("INSERT INTO t VALUES (2)", []).unwrap();
        let count = |wal: &[u8]| -> Option<i64> {
            let image = Zeroizing::new(fs::read(&path).unwrap());
            from_parts(image, Some(wal))
                .unwrap()
                .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
                .ok()
        };
        let mut wal = fs::read(sidecar(&path, "-wal")).unwrap();
        assert_eq!(count(&wal), Some(2));
        let last = wal.len() - 1;
        wal[last] ^= 0xff;
        assert_eq!(count(&wal), Some(1));
        wal[8..12].copy_from_slice(&3u32.to_be_bytes());
        // An invalid header leaves only the checkpointed image, which predates the table.
        assert_eq!(count(&wal), None);
        drop(writer);
    }

    #[test]
    fn non_sqlite_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("History");
        fs::write(&path, vec![b'x'; 200]).unwrap();
        assert!(matches!(open_in_memory(&path), Err(SqliteError::NotSqlite)));
        assert!(matches!(
            open_in_memory(&dir.path().join("missing")),
            Err(SqliteError::Io(_))
        ));
    }
}
