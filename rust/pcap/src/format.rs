//! Streaming pcap file codec — the byte contract from reading
//! `utils/packetcraft.py`'s parse→reserialize round-trip (which is a byte
//! no-op for libpcap-format files, so the Rust writer can lay frames down
//! directly):
//!
//! - 24-byte global header (LE): magic `d4 c3 b2 a1`, version 2.4,
//!   thiszone 0, sigfigs 0, snaplen 262144 (libpcap MAXIMUM_SNAPLEN),
//!   network 1 = LINKTYPE_ETHERNET
//! - per-packet 16-byte record: ts_sec, ts_usec, incl_len, orig_len, bytes
//!
//! Reader accepts the big-endian magic too (superset), refuses pcapng
//! (different container, out of scope), sanity-caps `incl_len` at
//! MAXIMUM_SNAPLEN, and stops cleanly on a truncated tail (the classic
//! tcpdump'd-under-pressure file) instead of erroring the whole read.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::dissect::LINKTYPE_ETHERNET;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Refusal messages for a wrong magic: pcapng gets the convert-with-editcap
/// hint, unknown files do NOT echo raw bytes back (avoids a 4-byte prefix
/// disclosure oracle on arbitrary paths).
fn bad_magic(magic: &[u8; 4]) -> PcapFormatError {
    if *magic == PCAPNG_MAGIC {
        PcapFormatError::BadMagic(
            "pcapng is not supported; use tcpdump/tshark or convert with editcap -F pcap"
                .to_string(),
        )
    } else {
        PcapFormatError::BadMagic(
            "expected a1b2c3d4/d4c3b2a1 (pcap) or a1b23c4d/4d3cb2a1 (nanosecond pcap)".to_string(),
        )
    }
}

fn short_magic(got: usize) -> PcapFormatError {
    PcapFormatError::BadMagic(format!("file too short: read {got} of 4 magic bytes"))
}

fn short_header(got: usize) -> PcapFormatError {
    PcapFormatError::BadMagic(format!(
        "file too short: read {got} of {GLOBAL_HEADER_SIZE} header bytes"
    ))
}

pub const GLOBAL_HEADER_SIZE: usize = 24;
pub const RECORD_HEADER_SIZE: usize = 16;
/// libpcap MAXIMUM_SNAPLEN — also the incl_len sanity cap.
pub const MAX_SNAPLEN: u32 = 262_144;

const LE_MAGIC: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const BE_MAGIC: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
// Nanosecond-precision siblings (ts sub-second field carries NANOSECONDS);
// same container otherwise, so they are parsed, not refused.
const NANO_LE_MAGIC: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
const NANO_BE_MAGIC: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Decode a 4-byte pcap magic into `(big_endian, nanosecond)`.
fn decode_magic(magic: &[u8; 4]) -> Result<(bool, bool), PcapFormatError> {
    if *magic == LE_MAGIC {
        Ok((false, false))
    } else if *magic == BE_MAGIC {
        Ok((true, false))
    } else if *magic == NANO_LE_MAGIC {
        Ok((false, true))
    } else if *magic == NANO_BE_MAGIC {
        Ok((true, true))
    } else {
        Err(bad_magic(magic))
    }
}

/// Read as much of `buf` as the stream offers. Returns the byte count:
/// full `buf.len()`, or fewer at stream EOF.
fn read_available_from<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match reader.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn build_global_header(linktype: u32) -> [u8; GLOBAL_HEADER_SIZE] {
    let mut hdr = [0u8; GLOBAL_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&LE_MAGIC);
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // v2.4
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
    // [8..16): thiszone 0, sigfigs 0
    hdr[16..20].copy_from_slice(&MAX_SNAPLEN.to_le_bytes());
    hdr[20..24].copy_from_slice(&linktype.to_le_bytes());
    hdr
}

fn encode_record_header(
    ts_sec: u32,
    ts_usec: u32,
    data_len: usize,
) -> std::io::Result<[u8; RECORD_HEADER_SIZE]> {
    let len = u32::try_from(data_len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("record length {data_len} exceeds u32::MAX"),
        )
    })?;
    if len > MAX_SNAPLEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("record length {len} exceeds MAX_SNAPLEN ({MAX_SNAPLEN})"),
        ));
    }
    let mut hdr = [0u8; RECORD_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    hdr[8..12].copy_from_slice(&len.to_le_bytes());
    hdr[12..16].copy_from_slice(&len.to_le_bytes());
    Ok(hdr)
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(mut self) -> std::io::Result<(W, u64, [u8; 32])> {
        self.inner.flush()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok((self.inner, self.bytes, digest))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Write a pcap file atomically (same-dir temp file + fsync + rename) while
/// hashing SHA-256 incrementally. Returns `(file_size_bytes, sha256_digest)`.
pub(crate) fn write_pcap_atomic<'a, P, I>(
    out_path: P,
    linktype: u32,
    records: I,
) -> std::io::Result<(u64, [u8; 32])>
where
    P: AsRef<Path>,
    I: IntoIterator<Item = (u32, u32, &'a [u8])>,
{
    let out_path = out_path.as_ref();
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = out_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cap.pcap".to_string());
    let pid = std::process::id();
    let (tmp_path, file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{fname}.{pid}.{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };

    let result = (|| -> std::io::Result<(u64, [u8; 32])> {
        let mut hw = HashingWriter::new(BufWriter::new(file));
        hw.write_all(&build_global_header(linktype))?;
        for (ts_sec, ts_usec, data) in records {
            let hdr = encode_record_header(ts_sec, ts_usec, data.len())?;
            hw.write_all(&hdr)?;
            hw.write_all(data)?;
        }
        let (buf, bytes, digest) = hw.finish()?;
        let file = buf.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, out_path)?;
        Ok((bytes, digest))
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

#[derive(Debug, Clone)]
pub struct GlobalHeader {
    pub version_major: u16,
    pub version_minor: u16,
    pub thiszone: i32,
    pub sigfigs: u32,
    /// As stored (byte order normalized).
    pub snaplen: u32,
    pub network: u32,
    /// True when the file was written big-endian.
    pub big_endian: bool,
    /// Nanosecond-magic file: each record's sub-second field carried
    /// nanoseconds; the reader normalizes `ts_usec` to microseconds
    /// (truncating below the microsecond).
    pub nanosecond: bool,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum PcapFormatError {
    Io(std::io::Error),
    /// Not a libpcap container (pcapng / garbage).
    BadMagic(String),
    /// incl_len beyond MAX_SNAPLEN.
    OversizedRecord {
        incl_len: u32,
    },
}

impl std::fmt::Display for PcapFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "pcap io error: {e}"),
            Self::BadMagic(m) => write!(f, "not a pcap file: {m}"),
            Self::OversizedRecord { incl_len } => {
                write!(
                    f,
                    "corrupt pcap record: incl_len {incl_len} exceeds {MAX_SNAPLEN}"
                )
            }
        }
    }
}
impl std::error::Error for PcapFormatError {}
impl From<std::io::Error> for PcapFormatError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug)]
pub struct PcapWriter {
    file: BufWriter<File>,
    count: usize,
}

impl PcapWriter {
    /// Ethernet-linktype capture (our crafted/saved frames).
    pub fn create<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        Self::create_with_linktype(path, LINKTYPE_ETHERNET)
    }

    /// Capture file whose frames are of `linktype` (e.g. the live capture's
    /// `pcap_datalink`: an `any`-interface sniff is LINUX_SLL, not Ethernet —
    /// stamping it Ethernet would make every reader misparse it).
    pub fn create_with_linktype<P: AsRef<Path>>(path: P, linktype: u32) -> std::io::Result<Self> {
        let mut file = BufWriter::new(File::create(path.as_ref())?);
        file.write_all(&build_global_header(linktype))?;
        Ok(Self { file, count: 0 })
    }

    /// incl_len == orig_len == data.len(). Rejects lengths > MAX_SNAPLEN so
    /// PcapWriter cannot emit files that PcapReader/count_records refuse.
    pub fn write_record(&mut self, ts_sec: u32, ts_usec: u32, data: &[u8]) -> std::io::Result<()> {
        let hdr = encode_record_header(ts_sec, ts_usec, data.len())?;
        self.file.write_all(&hdr)?;
        self.file.write_all(data)?;
        self.count += 1;
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }

    // TODO: unused public API — confirm before removing.
    pub fn into_inner(self) -> std::io::Result<File> {
        self.file.into_inner().map_err(|e| e.into_error())
    }
}

#[derive(Debug)]
pub struct PcapReader<R: Read> {
    inner: R,
    header: GlobalHeader,
    truncated: bool,
}

impl PcapReader<BufReader<File>> {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PcapFormatError> {
        Self::from_reader(BufReader::new(File::open(path.as_ref())?))
    }
}

impl<R: Read> PcapReader<R> {
    pub fn from_reader(mut inner: R) -> Result<Self, PcapFormatError> {
        let mut magic = [0u8; 4];
        let got = read_available_from(&mut inner, &mut magic)?;
        if got < magic.len() {
            // empty / 1-3 byte file: not a pcap container
            return Err(short_magic(got));
        }
        let (big_endian, nanosecond) = decode_magic(&magic)?;
        let mut buf = [0u8; GLOBAL_HEADER_SIZE - 4];
        let got_hdr = read_available_from(&mut inner, &mut buf)?;
        if got_hdr < buf.len() {
            return Err(short_header(4 + got_hdr));
        }
        let (major, minor) = if big_endian {
            (
                u16::from_be_bytes([buf[0], buf[1]]),
                u16::from_be_bytes([buf[2], buf[3]]),
            )
        } else {
            (
                u16::from_le_bytes([buf[0], buf[1]]),
                u16::from_le_bytes([buf[2], buf[3]]),
            )
        };
        let word = |start: usize, be: bool| -> u32 {
            let b: [u8; 4] = buf[start..start + 4].try_into().unwrap();
            if be {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        // `buf` starts AFTER the 4-byte magic: [0..4) version major/minor,
        // [4..8) thiszone, [8..12) sigfigs, [12..16) snaplen, [16..20) network.
        let thiszone = word(4, big_endian) as i32;
        let sigfigs = word(8, big_endian);
        let snaplen = word(12, big_endian);
        let network = word(16, big_endian);
        Ok(Self {
            inner,
            header: GlobalHeader {
                version_major: major,
                version_minor: minor,
                thiszone,
                sigfigs,
                snaplen,
                network,
                big_endian,
                nanosecond,
            },
            truncated: false,
        })
    }

    pub fn header(&self) -> &GlobalHeader {
        &self.header
    }

    /// True once a clean stop happened on a truncated record header/payload.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Read as much of `buf` as the stream offers. Returns the byte count:
    /// full `buf.len()`, or fewer at stream EOF (the truncated-tail signal).
    fn read_available(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_available_from(&mut self.inner, buf)
    }

    /// Next record, or None at clean EOF. A partial record header or partial
    /// payload stops cleanly and flips `truncated`. Oversized incl_len is a
    /// hard error.
    pub fn next_record(&mut self) -> Result<Option<Record>, PcapFormatError> {
        if self.truncated {
            return Ok(None);
        }
        let mut hdr = [0u8; RECORD_HEADER_SIZE];
        let got = self.read_available(&mut hdr)?;
        if got == 0 {
            return Ok(None); // clean EOF
        }
        if got < RECORD_HEADER_SIZE {
            self.truncated = true;
            return Ok(None);
        }
        let (mut ts_sec, ts_subsec, incl_len, orig_len) = if self.header.big_endian {
            (
                u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
                u32::from_be_bytes(hdr[4..8].try_into().unwrap()),
                u32::from_be_bytes(hdr[8..12].try_into().unwrap()),
                u32::from_be_bytes(hdr[12..16].try_into().unwrap()),
            )
        } else {
            (
                u32::from_le_bytes(hdr[0..4].try_into().unwrap()),
                u32::from_le_bytes(hdr[4..8].try_into().unwrap()),
                u32::from_le_bytes(hdr[8..12].try_into().unwrap()),
                u32::from_le_bytes(hdr[12..16].try_into().unwrap()),
            )
        };
        if incl_len > MAX_SNAPLEN {
            return Err(PcapFormatError::OversizedRecord { incl_len });
        }
        // Normalize sub-second timestamps so Record.ts_usec stays < 1_000_000;
        // carry whole overflow seconds into ts_sec (saturating).
        let ts_usec = if self.header.nanosecond {
            ts_sec = ts_sec.saturating_add(ts_subsec / 1_000_000_000);
            (ts_subsec % 1_000_000_000) / 1_000
        } else {
            ts_sec = ts_sec.saturating_add(ts_subsec / 1_000_000);
            ts_subsec % 1_000_000
        };
        let want = incl_len as usize;
        let mut data = Vec::new();
        if want > 0 {
            let got = self
                .inner
                .by_ref()
                .take(want as u64)
                .read_to_end(&mut data)?;
            if got < want {
                self.truncated = true;
                return Ok(None);
            }
        }
        Ok(Some(Record {
            ts_sec,
            ts_usec,
            orig_len,
            data,
        }))
    }
}

/// Frame count without materializing payload bytes (seek-walk).
pub fn count_records<P: AsRef<Path>>(path: P) -> Result<usize, PcapFormatError> {
    let mut f = File::open(path.as_ref())?;
    let mut header = [0u8; GLOBAL_HEADER_SIZE];
    let got_hdr = read_available_from(&mut f, &mut header)?;
    if got_hdr < 4 {
        return Err(short_magic(got_hdr));
    }
    let magic: [u8; 4] = header[0..4].try_into().unwrap();
    let (big_endian, _nano) = decode_magic(&magic)?;
    if got_hdr < GLOBAL_HEADER_SIZE {
        return Err(short_header(got_hdr));
    }
    let mut pos: u64 = GLOBAL_HEADER_SIZE as u64;
    let len = f.metadata()?.len();
    let mut count = 0usize;
    loop {
        if pos + RECORD_HEADER_SIZE as u64 > len {
            break; // truncated tail (or clean EOF)
        }
        let mut hdr = [0u8; RECORD_HEADER_SIZE];
        f.read_exact(&mut hdr)?;
        let incl_len = if big_endian {
            u32::from_be_bytes(hdr[8..12].try_into().unwrap())
        } else {
            u32::from_le_bytes(hdr[8..12].try_into().unwrap())
        };
        if incl_len > MAX_SNAPLEN {
            return Err(PcapFormatError::OversizedRecord { incl_len });
        }
        pos += RECORD_HEADER_SIZE as u64 + incl_len as u64;
        if pos > len {
            break; // truncated payload
        }
        f.seek(SeekFrom::Current(incl_len as i64))?;
        count += 1;
    }
    Ok(count)
}

/// Dissect every frame per the file's linktype, preserving 0-based
/// position — the shared walk both the search pipeline and tests use.
// TODO: unused public API — confirm before removing.
pub fn dissected_frames<P: AsRef<Path>>(
    path: P,
) -> Result<Vec<(usize, crate::dissect::FrameView, u32, u32)>, PcapFormatError> {
    let mut reader = PcapReader::open(path)?;
    let linktype = reader.header().network;
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(rec) = reader.next_record()? {
        out.push((
            idx,
            crate::dissect::dissect_frame_linktype(&rec.data, linktype),
            rec.ts_sec,
            rec.ts_usec,
        ));
        idx += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn golden_frame(ts_sec: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ts_sec.to_le_bytes());
        v.extend_from_slice(&42u32.to_le_bytes());
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn global_header_is_le_golden() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("g.pcap");
        PcapWriter::create(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            Sha256::digest(&bytes).to_vec(),
            Sha256::digest([
                0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0
            ])
            .to_vec()
        );
    }

    #[test]
    fn global_header_fields_read_back() {
        // Regression: fields were read one slot early (snaplen came back as
        // sigfigs, network as snaplen).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.pcap");
        PcapWriter::create(&path).unwrap();
        let r = PcapReader::open(&path).unwrap();
        let h = r.header();
        assert_eq!((h.version_major, h.version_minor), (2, 4));
        assert_eq!(h.thiszone, 0);
        assert_eq!(h.sigfigs, 0);
        assert_eq!(h.snaplen, MAX_SNAPLEN);
        assert_eq!(h.network, LINKTYPE_ETHERNET);

        let path = dir.path().join("sll.pcap");
        PcapWriter::create_with_linktype(&path, 113).unwrap();
        assert_eq!(PcapReader::open(&path).unwrap().header().network, 113);
    }

    #[test]
    fn write_read_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.pcap");
        let mut w = PcapWriter::create(&path).unwrap();
        w.write_record(1700000000, 1234, &[0x01, 0x02, 0x03])
            .unwrap();
        w.write_record(1700000001, 4321, &[0xff; 60]).unwrap();
        w.flush().unwrap();
        std::mem::drop(w);

        assert_eq!(count_records(&path).unwrap(), 2);
        let mut r = PcapReader::open(&path).unwrap();
        let reca = r.next_record().unwrap().unwrap();
        assert_eq!((reca.ts_sec, reca.ts_usec), (1700000000, 1234));
        assert_eq!(reca.data, vec![1, 2, 3]);
        assert_eq!(reca.orig_len, 3);
        let recb = r.next_record().unwrap().unwrap();
        assert_eq!(recb.ts_sec, 1700000001);
        assert_eq!(recb.data, [0xffu8; 60].to_vec());
        assert!(r.next_record().unwrap().is_none());
        assert!(!r.is_truncated());
    }

    #[test]
    fn big_endian_magic_accepted() {
        // Hand-build a BE global header + record.
        let mut bytes = vec![0xa1, 0xb2, 0xc3, 0xd4];
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&0i32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&262144u32.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&1700000000u32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&[0xde, 0xad]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("be.pcap");
        std::fs::write(&path, &bytes).unwrap();
        let mut r = PcapReader::open(&path).unwrap();
        assert!(r.header().big_endian);
        assert_eq!(r.header().snaplen, 262_144);
        assert_eq!(r.header().network, 1);
        let rec = r.next_record().unwrap().unwrap();
        assert_eq!(rec.data, vec![0xde, 0xad]);
    }

    #[test]
    fn truncated_tail_stops_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.pcap");
        let mut w = PcapWriter::create(&path).unwrap();
        w.write_record(1, 0, &[0u8; 10]).unwrap();
        w.write_record(2, 0, &[0u8; 100]).unwrap();
        w.flush().unwrap();
        std::mem::drop(w);
        // Cut the file in half: header + full first record + partial second.
        let bytes = std::fs::read(&path).unwrap();
        let cut = &bytes[..(24 + 16 + 10 + 8)];
        std::fs::write(&path, cut).unwrap();

        assert_eq!(count_records(&path).unwrap(), 1);
        let mut r = PcapReader::open(&path).unwrap();
        assert!(r.next_record().unwrap().is_some());
        assert!(r.next_record().unwrap().is_none());
        assert!(r.is_truncated());
    }

    #[test]
    fn pcapng_magic_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.pcap");
        std::fs::write(&path, [0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0]).unwrap();
        let err = PcapReader::open(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("pcapng"), "{msg}");
        assert!(msg.contains("editcap"), "{msg}");
    }

    #[test]
    fn oversized_incl_len_refused() {
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1];
        bytes.extend_from_slice(&[2, 0, 4, 0]);
        bytes.extend_from_slice(&[0; 16]);
        // ts_sec, ts_usec, incl_len = 0x7fffffff, orig_len = 0x7fffffff
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(&[2, 0, 0, 0]);
        bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0x7f]);
        bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0x7f]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.pcap");
        std::fs::write(&path, &bytes).unwrap();
        let mut r = PcapReader::open(&path).unwrap();
        let err = r.next_record().unwrap_err();
        assert!(err.to_string().contains("exceeds 262144"), "{err}");
    }

    #[test]
    fn golden_frame_bytes_match_writer_layout() {
        // writer layout == golden_frame manual layout (record prefix)
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.pcap");
        let payload = [0x11u8, 0x22];
        let mut w = PcapWriter::create(&path).unwrap();
        w.write_record(77, 42, &payload).unwrap();
        std::mem::drop(w);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            &bytes[24..],
            &golden_frame(77, &payload)[..],
            "record prefix must equal the hand-built golden frame"
        );
    }

    #[test]
    fn nanosecond_le_magic_parsed_and_normalized() {
        // LE nanosecond pcap: magic 4d 3c b2 a1, sub-second field = ns.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nano_le.pcap");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0]).unwrap();
        f.write_all(&[0; 16]).unwrap(); // thiszone..network
        let magic_ts = 1_700_000_000u32;
        let nanos = [123_456_789u32, 0, 999_999_999];
        for ns in nanos {
            f.write_all(&magic_ts.to_le_bytes()).unwrap();
            f.write_all(&ns.to_le_bytes()).unwrap();
            f.write_all(&3u32.to_le_bytes()).unwrap();
            f.write_all(&3u32.to_le_bytes()).unwrap();
            f.write_all(&[0xde, 0xad, 0xbe]).unwrap();
        }
        drop(f);

        let mut r = PcapReader::open(&path).unwrap();
        assert!(r.header().nanosecond, "nano magic must set the nano flag");
        assert!(!r.header().big_endian);
        assert_eq!(
            r.next_record().unwrap().map(|x| (x.ts_sec, x.ts_usec)),
            Some((magic_ts, 123_456))
        ); // truncates below the microsecond
        assert_eq!(r.next_record().unwrap().map(|x| x.ts_usec), Some(0));
        assert_eq!(
            r.next_record().unwrap().map(|x| x.ts_usec),
            Some(999_999) // 999_999_999 ns → 999_999 µs, not 1_000_000
        );
        assert!(r.next_record().unwrap().is_none());
        assert_eq!(
            count_records(&path).unwrap(),
            3,
            "seek-walk must accept nano magic"
        );
    }

    #[test]
    fn nanosecond_be_magic_parsed_and_normalized() {
        // BE nanosecond pcap: magic a1 b2 3c 4d, sub-second field = ns BE.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nano_be.pcap");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4]).unwrap();
        f.write_all(&[0; 16]).unwrap();
        f.write_all(&1_700_000_005u32.to_be_bytes()).unwrap();
        f.write_all(&1_500_000_000u32.to_be_bytes()).unwrap(); // sub-second ns
        f.write_all(&4u32.to_be_bytes()).unwrap();
        f.write_all(&4u32.to_be_bytes()).unwrap();
        f.write_all(&[0x01, 0x02, 0x03, 0x04]).unwrap();
        drop(f);

        let mut r = PcapReader::open(&path).unwrap();
        assert!(r.header().nanosecond);
        assert!(r.header().big_endian);
        // 1.5e9 ns is not a valid sub-second value: the whole second carries
        // into ts_sec, ts_usec stays < 1_000_000.
        let rec = r.next_record().unwrap().unwrap();
        assert_eq!((rec.ts_sec, rec.ts_usec), (1_700_000_006, 500_000));
    }

    #[test]
    fn nanosecond_overflow_carries_and_saturates() {
        // u32::MAX ns = 4.294967295 s: carry 4 s, keep 294_967 us; and a
        // ts_sec already at u32::MAX saturates instead of wrapping to 1970.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nano_ovf.pcap");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0]).unwrap();
        f.write_all(&[0; 16]).unwrap();
        for sec in [1_700_000_000u32, u32::MAX] {
            f.write_all(&sec.to_le_bytes()).unwrap();
            f.write_all(&u32::MAX.to_le_bytes()).unwrap();
            f.write_all(&1u32.to_le_bytes()).unwrap();
            f.write_all(&1u32.to_le_bytes()).unwrap();
            f.write_all(&[0xaa]).unwrap();
        }
        drop(f);
        let mut r = PcapReader::open(&path).unwrap();
        let a = r.next_record().unwrap().unwrap();
        assert_eq!((a.ts_sec, a.ts_usec), (1_700_000_004, 294_967));
        let b = r.next_record().unwrap().unwrap();
        assert_eq!((b.ts_sec, b.ts_usec), (u32::MAX, 294_967));
    }

    #[test]
    fn garbage_magic_gets_its_own_message() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("g.pcap");
        std::fs::write(&path, [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]).unwrap();
        let msg = PcapReader::open(&path).unwrap_err().to_string();
        assert!(msg.contains("a1b2c3d4"), "{msg}");
        assert!(msg.contains("nanosecond"), "{msg}");
        assert!(!msg.contains("pcapng"), "{msg}");
        assert!(!msg.contains("deadbeef"), "{msg}");
    }

    #[test]
    fn writer_rejects_oversized_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.pcap");
        let mut w = PcapWriter::create(&path).unwrap();
        let data = vec![0u8; MAX_SNAPLEN as usize + 1];
        let err = w.write_record(1, 0, &data).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn short_files_report_exact_byte_count_as_bad_magic() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..4 {
            let path = dir.path().join(format!("short_{n}.pcap"));
            std::fs::write(&path, vec![0xd4u8; n]).unwrap();
            let err = PcapReader::open(&path).unwrap_err();
            assert!(
                matches!(err, PcapFormatError::BadMagic(ref m) if m.contains(&format!("read {n} of 4"))),
                "n={n}: {err}"
            );
            let cerr = count_records(&path).unwrap_err();
            assert!(
                matches!(cerr, PcapFormatError::BadMagic(ref m) if m.contains(&format!("read {n} of 4"))),
                "count n={n}: {cerr}"
            );
        }
        let partial_hdr = dir.path().join("short_12.pcap");
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1];
        bytes.extend_from_slice(&[0u8; 8]);
        std::fs::write(&partial_hdr, &bytes).unwrap();
        assert!(matches!(
            PcapReader::open(&partial_hdr).unwrap_err(),
            PcapFormatError::BadMagic(ref m) if m.contains("read 12 of 24")
        ));
        assert!(matches!(
            count_records(&partial_hdr).unwrap_err(),
            PcapFormatError::BadMagic(ref m) if m.contains("read 12 of 24")
        ));
    }

    #[test]
    fn microsecond_overflow_carries_and_saturates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("us_ovf.pcap");
        let mut w = PcapWriter::create(&path).unwrap();
        w.write_record(1_700_000_000, 2_500_123, &[0xaa]).unwrap();
        w.write_record(u32::MAX, 2_500_123, &[0xbb]).unwrap();
        w.flush().unwrap();
        drop(w);
        let mut r = PcapReader::open(&path).unwrap();
        let a = r.next_record().unwrap().unwrap();
        assert_eq!((a.ts_sec, a.ts_usec), (1_700_000_002, 500_123));
        let b = r.next_record().unwrap().unwrap();
        assert_eq!((b.ts_sec, b.ts_usec), (u32::MAX, 500_123));
    }

    #[test]
    fn truncated_reader_short_circuits_subsequent_calls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trunc_twice.pcap");
        let mut w = PcapWriter::create(&path).unwrap();
        w.write_record(1, 0, &[1, 2, 3, 4]).unwrap();
        w.flush().unwrap();
        drop(w);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() - 2]).unwrap();
        let mut r = PcapReader::open(&path).unwrap();
        assert!(r.next_record().unwrap().is_none());
        assert!(r.is_truncated());
        // Calling again must stay Ok(None) without re-reading.
        assert!(r.next_record().unwrap().is_none());
        assert!(r.is_truncated());
    }

    #[test]
    fn write_pcap_atomic_hashes_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atomic.pcap");
        let p1 = [0x01u8, 0x02, 0x03];
        let p2 = [0x04u8, 0x05];
        let (size, digest) = write_pcap_atomic(
            &path,
            LINKTYPE_ETHERNET,
            [(10, 20, &p1[..]), (11, 21, &p2[..])],
        )
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(digest.as_slice(), Sha256::digest(&bytes).as_slice());
        assert_eq!(count_records(&path).unwrap(), 2);
    }
}
