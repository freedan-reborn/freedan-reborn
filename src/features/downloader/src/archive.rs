//! Digest checks and archive expansion.

use crate::manifest::ArchiveFormat;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strip `n` leading components from an archive member path. Returns None
/// for entries that vanish, and rejects anything that would escape `dest`.
pub fn member_path(name: &Path, strip: usize) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for (i, comp) in name.components().enumerate() {
        match comp {
            Component::Normal(part) => {
                if i >= strip {
                    out.push(part);
                }
            }
            Component::CurDir => {}
            // Absolute paths and `..` are never allowed.
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Expand `archive` into `dest`, dropping `strip` leading folders.
pub fn expand(archive: &Path, format: ArchiveFormat, dest: &Path, strip: usize) -> io::Result<()> {
    fs::create_dir_all(dest)?;
    match format {
        ArchiveFormat::Zip => expand_zip(archive, dest, strip),
        ArchiveFormat::TarGz => {
            let file = BufReader::new(File::open(archive)?);
            expand_tar(flate2::read::GzDecoder::new(file), dest, strip)
        }
        ArchiveFormat::TarXz => {
            let mut file = BufReader::new(File::open(archive)?);
            let mut raw = Vec::new();
            lzma_rs::xz_decompress(&mut file, &mut raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("xz: {e}")))?;
            expand_tar(io::Cursor::new(raw), dest, strip)
        }
    }
}

fn expand_tar<R: Read>(reader: R, dest: &Path, strip: usize) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.into_owned();
        let Some(rel) = member_path(&name, strip) else { continue };
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        entry.unpack(&target)?;
    }
    Ok(())
}

fn expand_zip(archive: &Path, dest: &Path, strip: usize) -> io::Result<()> {
    let file = File::open(archive)?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("zip: {e}")))?;
    for i in 0..zip.len() {
        let mut member = zip
            .by_index(i)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("zip: {e}")))?;
        let Some(name) = member.enclosed_name() else { continue };
        let Some(rel) = member_path(&name, strip) else { continue };
        let target = dest.join(&rel);
        if member.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&target)?;
        io::copy(&mut member, &mut out)?;
        #[cfg(unix)]
        if let Some(mode) = member.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_matches_the_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("abc");
        fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn strip_drops_leading_folders_and_refuses_escapes() {
        assert_eq!(member_path(Path::new("cmake-3/bin/cmake"), 1), Some(PathBuf::from("bin/cmake")));
        assert_eq!(member_path(Path::new("ninja"), 0), Some(PathBuf::from("ninja")));
        assert_eq!(member_path(Path::new("root/"), 1), None);
        assert_eq!(member_path(Path::new("../etc/passwd"), 0), None);
        assert_eq!(member_path(Path::new("/abs/path"), 0), None);
    }

    fn make_zip(path: &Path) {
        let file = File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = Default::default();
        zip.add_directory("root/", opts).unwrap();
        zip.start_file("root/bin/tool", opts).unwrap();
        zip.write_all(b"tool-bytes").unwrap();
        zip.finish().unwrap();
    }

    fn make_tar_gz(path: &Path) {
        let file = File::create(path).unwrap();
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let data = b"tool-bytes";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "root/bin/tool", &data[..]).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn zip_expands_with_strip_one() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.zip");
        make_zip(&archive);
        let dest = dir.path().join("out");
        expand(&archive, ArchiveFormat::Zip, &dest, 1).unwrap();
        assert_eq!(fs::read(dest.join("bin/tool")).unwrap(), b"tool-bytes");
    }

    #[test]
    fn tar_gz_expands_with_strip_one() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.gz");
        make_tar_gz(&archive);
        let dest = dir.path().join("out");
        expand(&archive, ArchiveFormat::TarGz, &dest, 1).unwrap();
        assert_eq!(fs::read(dest.join("bin/tool")).unwrap(), b"tool-bytes");
    }

    #[test]
    fn corrupt_archive_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("bad.zip");
        fs::write(&archive, b"not a zip").unwrap();
        assert!(expand(&archive, ArchiveFormat::Zip, &dir.path().join("out"), 0).is_err());
    }
}
