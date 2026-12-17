//! Just enough ELF to find a program's interpreter (`PT_INTERP`).
//!
//! Landlock checks the execute right on the dynamic loader as well as on the
//! program itself, so a profile that allows `/usr/bin/php` would otherwise
//! fail to start it. The launcher grants execute on the loader named by each
//! allowed program instead of asking operators to know its path.
//!
//! The parser trusts nothing: every offset and size is bounded, and anything
//! that is not a well-formed ELF file simply has no interpreter.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const PT_INTERP: u32 = 3;
const MAX_PHDRS: u64 = 512;
const MAX_INTERP_LEN: u64 = 4096;

/// Returns the interpreter path of the ELF file at `path`; `None` for
/// statically linked programs, scripts and anything that is not ELF.
pub fn interp_of(path: &Path) -> io::Result<Option<PathBuf>> {
    let mut f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Ok(None);
    }
    Ok(interp_from(&mut f)?.map(PathBuf::from))
}

/// Parser over any seekable reader (unit-tested with in-memory images).
pub fn interp_from<R: Read + Seek>(r: &mut R) -> io::Result<Option<String>> {
    let mut ident = [0u8; 64];
    if !read_fully(r, 0, &mut ident)? {
        return Ok(None);
    }
    if &ident[..4] != b"\x7fELF" {
        return Ok(None);
    }
    let is64 = match ident[4] {
        1 => false,
        2 => true,
        _ => return Ok(None),
    };
    let le = match ident[5] {
        1 => true,
        2 => false,
        _ => return Ok(None),
    };
    let u16_at = |b: &[u8], o: usize| -> u64 {
        let v = [b[o], b[o + 1]];
        u64::from(if le {
            u16::from_le_bytes(v)
        } else {
            u16::from_be_bytes(v)
        })
    };
    let u32_at = |b: &[u8], o: usize| -> u64 {
        let v = [b[o], b[o + 1], b[o + 2], b[o + 3]];
        u64::from(if le {
            u32::from_le_bytes(v)
        } else {
            u32::from_be_bytes(v)
        })
    };
    let u64_at = |b: &[u8], o: usize| -> u64 {
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[o..o + 8]);
        if le {
            u64::from_le_bytes(v)
        } else {
            u64::from_be_bytes(v)
        }
    };

    let (phoff, phentsize, phnum, min_ent) = if is64 {
        (
            u64_at(&ident, 32),
            u16_at(&ident, 54),
            u16_at(&ident, 56),
            56u64,
        )
    } else {
        (
            u32_at(&ident, 28),
            u16_at(&ident, 42),
            u16_at(&ident, 44),
            32u64,
        )
    };
    if phoff == 0 || phentsize < min_ent || phentsize > 256 || phnum == 0 || phnum > MAX_PHDRS {
        return Ok(None);
    }

    let mut ph = [0u8; 56];
    for i in 0..phnum {
        let Some(off) = i.checked_mul(phentsize).and_then(|o| o.checked_add(phoff)) else {
            return Ok(None);
        };
        let ph = &mut ph[..min_ent as usize];
        if !read_fully(r, off, ph)? {
            return Ok(None);
        }
        if u32_at(ph, 0) != u64::from(PT_INTERP) {
            continue;
        }
        let (p_offset, p_filesz) = if is64 {
            (u64_at(ph, 8), u64_at(ph, 32))
        } else {
            (u32_at(ph, 4), u32_at(ph, 16))
        };
        if p_filesz == 0 || p_filesz > MAX_INTERP_LEN {
            return Ok(None);
        }
        let mut raw = vec![0u8; p_filesz as usize];
        if !read_fully(r, p_offset, &mut raw)? {
            return Ok(None);
        }
        // NUL-terminated string; ignore anything after the first NUL.
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        raw.truncate(end);
        return Ok(match String::from_utf8(raw) {
            Ok(s) if s.starts_with('/') => Some(s),
            _ => None,
        });
    }
    Ok(None)
}

/// Reads exactly `buf.len()` bytes at `offset`; `Ok(false)` on a short file.
fn read_fully<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
    if offset > i64::MAX as u64 {
        return Ok(false);
    }
    r.seek(SeekFrom::Start(offset))?;
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Builds a minimal ELF image with one PT_LOAD and (optionally) one
    /// PT_INTERP program header.
    fn image(is64: bool, le: bool, interp: Option<&[u8]>) -> Vec<u8> {
        let w16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let w32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let w64 = |v: u64| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let (ehsize, phentsize) = if is64 { (64usize, 56usize) } else { (52, 32) };
        let phnum = if interp.is_some() { 2 } else { 1 };
        let interp_off = ehsize + phentsize * phnum + 7; // not aligned on purpose
        let mut out = vec![0u8; 64];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = if is64 { 2 } else { 1 };
        out[5] = if le { 1 } else { 2 };
        out[6] = 1;
        if is64 {
            out[32..40].copy_from_slice(&w64(ehsize as u64));
            out[52..54].copy_from_slice(&w16(ehsize as u16));
            out[54..56].copy_from_slice(&w16(phentsize as u16));
            out[56..58].copy_from_slice(&w16(phnum as u16));
        } else {
            out[28..32].copy_from_slice(&w32(ehsize as u32));
            out[40..42].copy_from_slice(&w16(ehsize as u16));
            out[42..44].copy_from_slice(&w16(phentsize as u16));
            out[44..46].copy_from_slice(&w16(phnum as u16));
        }
        out.truncate(ehsize.max(64));
        out.resize(ehsize, 0);
        let mut phdr = |p_type: u32, offset: u64, filesz: u64| {
            let mut ph = vec![0u8; phentsize];
            ph[..4].copy_from_slice(&w32(p_type));
            if is64 {
                ph[8..16].copy_from_slice(&w64(offset));
                ph[32..40].copy_from_slice(&w64(filesz));
            } else {
                ph[4..8].copy_from_slice(&w32(offset as u32));
                ph[16..20].copy_from_slice(&w32(filesz as u32));
            }
            out.extend_from_slice(&ph);
        };
        phdr(1, 0, 4096); // PT_LOAD
        if let Some(s) = interp {
            phdr(PT_INTERP, interp_off as u64, s.len() as u64);
            out.resize(interp_off, 0);
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&[0xAA; 32]);
        out
    }

    fn parse(img: Vec<u8>) -> Option<String> {
        interp_from(&mut Cursor::new(img)).unwrap()
    }

    #[test]
    fn finds_the_interpreter_in_every_flavour() {
        let ld = b"/lib64/ld-linux-x86-64.so.2\0";
        for is64 in [true, false] {
            for le in [true, false] {
                assert_eq!(
                    parse(image(is64, le, Some(ld))).as_deref(),
                    Some("/lib64/ld-linux-x86-64.so.2"),
                    "is64={is64} le={le}"
                );
                assert_eq!(
                    parse(image(is64, le, None)),
                    None,
                    "static is64={is64} le={le}"
                );
            }
        }
    }

    #[test]
    fn not_elf_means_no_interpreter() {
        assert_eq!(parse(b"#!/bin/sh\necho hi\n".to_vec()), None);
        assert_eq!(parse(Vec::new()), None);
        assert_eq!(parse(b"\x7fELF".to_vec()), None);
        let mut bad_class = image(true, true, Some(b"/lib/ld.so\0"));
        bad_class[4] = 9;
        assert_eq!(parse(bad_class), None);
        let mut bad_data = image(true, true, Some(b"/lib/ld.so\0"));
        bad_data[5] = 0;
        assert_eq!(parse(bad_data), None);
    }

    #[test]
    fn hostile_headers_are_bounded() {
        // Relative or non-UTF-8 interpreter: ignored.
        assert_eq!(parse(image(true, true, Some(b"ld.so\0"))), None);
        assert_eq!(parse(image(true, true, Some(b"/lib/\xff\xfe\0"))), None);
        // Unterminated string is taken as is; embedded NUL cuts it.
        assert_eq!(
            parse(image(true, true, Some(b"/lib/ld.so"))).as_deref(),
            Some("/lib/ld.so")
        );
        assert_eq!(
            parse(image(true, true, Some(b"/lib/ld.so\0/etc/shadow"))).as_deref(),
            Some("/lib/ld.so")
        );

        // Program header table beyond the end of the file.
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        img[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse(img), None);
        // Absurd counts and sizes.
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        img[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(parse(img), None);
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        img[54..56].copy_from_slice(&8u16.to_le_bytes());
        assert_eq!(parse(img), None);
        // Interpreter segment claims to be huge / points past the end.
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        let ph = 64 + 56;
        img[ph + 32..ph + 40].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(parse(img), None);
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        img[ph + 8..ph + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(parse(img), None);
        // Truncated in the middle of the program headers.
        let mut img = image(true, true, Some(b"/lib/ld.so\0"));
        img.truncate(64 + 56 + 10);
        assert_eq!(parse(img), None);
    }

    #[test]
    fn reads_real_files() {
        let dir = std::env::temp_dir().join(format!("stit-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("prog");
        std::fs::write(&bin, image(true, true, Some(b"/lib/ld-musl-x86_64.so.1\0"))).unwrap();
        assert_eq!(
            interp_of(&bin).unwrap(),
            Some(PathBuf::from("/lib/ld-musl-x86_64.so.1"))
        );
        let script = dir.join("script");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        assert_eq!(interp_of(&script).unwrap(), None);
        assert_eq!(interp_of(&dir).unwrap_or(None), None);
        assert!(interp_of(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
