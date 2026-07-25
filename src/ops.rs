use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Component, Path, PathBuf};

use mla::ArchiveReader;
use mla::ArchiveWriter;
use mla::TruncatedArchiveReader;
use mla::config::{
    ArchiveReaderConfig, ArchiveWriterConfig, TruncatedReaderConfig, TruncatedReaderDecryptionMode,
};
use mla::crypto::mlakey::{
    MLADecryptionPrivateKey, MLAEncryptionPublicKey, MLAPrivateKey, MLAPublicKey,
    MLASignatureVerificationPublicKey, MLASigningPrivateKey, generate_mla_keypair,
};
use mla::entry::EntryName;
use mla::errors::TruncatedReadError;

/// All errors surfaced to the UI as human-readable strings.
#[derive(Debug)]
pub enum CoreError {
    Io(io::Error),
    Mla(String),
    InvalidKey(PathBuf),
    UnsafeEntryName(String),
    NoInputs,
    EntryMissing(String),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::Io(e) => write!(f, "I/O error: {e}"),
            CoreError::Mla(e) => write!(f, "MLA error: {e}"),
            CoreError::InvalidKey(p) => write!(f, "Invalid MLA key file: {}", p.display()),
            CoreError::UnsafeEntryName(n) => {
                write!(f, "Refusing unsafe entry name/path: {n}")
            }
            CoreError::NoInputs => write!(f, "No input files selected"),
            CoreError::EntryMissing(n) => write!(f, "Entry not found in archive: {n}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<io::Error> for CoreError {
    fn from(e: io::Error) -> Self {
        CoreError::Io(e)
    }
}

fn mla_err(e: mla::errors::Error) -> CoreError {
    use mla::errors::Error as E;
    match e {
        E::NoValidSignatureFound => CoreError::Mla(
            "signature verification FAILED: none of the supplied keys match \
             this archive's signature"
                .to_owned(),
        ),
        E::SignatureVerificationAskedButNoSignatureLayerFound => CoreError::Mla(
            "signature verification was requested but this archive is not signed".to_owned(),
        ),
        other => CoreError::Mla(format!("{other:?}")),
    }
}

/// Whether an archive uses encryption / signature (read without any key).
#[derive(Debug, Clone, Copy)]
pub struct ArchiveInfo {
    pub encryption: bool,
    pub signature: bool,
}

/// One listed archive entry: raw escaped identifier (the extraction key), a
/// path-shaped display string (for the file view), and the decompressed size.
#[derive(Debug, Clone)]
pub struct EntryMeta {
    /// Raw escaped id. Path separators appear as `%2f`. This is the key used
    /// by `extract`'s `selected` set — do not change its format.
    pub id: String,
    /// Path-shaped display string with `/` separators, from
    /// `EntryName::to_pathbuf_escaped_string()`; falls back to `id` for names
    /// that are not valid relative paths.
    pub path: String,
    pub size: u64,
    /// The archive's RECORDED SHA-256 for this entry (from its end-of-entry
    /// block), or `None` when unavailable. This is the stored hash, not a
    /// recomputation over the content.
    pub hash: Option<[u8; 32]>,
}

/// Outcome of signature verification when opening an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// No verification key was supplied; the signature (if any) was not checked.
    NotRequested,
    /// Verification was requested and succeeded.
    /// `matched` of `supplied` keys verified the signature (matched >= 1).
    Verified { matched: usize, supplied: usize },
}

/// Options for creating an archive.
#[derive(Debug, Clone, Default)]
pub struct CreateOptions {
    pub output: PathBuf,
    /// (source file on disk, entry name inside the archive)
    pub inputs: Vec<(PathBuf, String)>,
    /// `.mlapub` files; empty => archive is NOT encrypted.
    pub encryption_keys: Vec<PathBuf>,
    /// `.mlapriv` files; empty => archive is NOT signed.
    pub signing_keys: Vec<PathBuf>,
    /// `Some(level)` compresses at `level` (0..=11); `None` disables compression.
    pub compression_level: Option<u32>,
}

/// Generate a keypair, writing `<prefix>.mlapub` and `<prefix>.mlapriv`.
/// Returns the two written paths.
pub fn generate_keypair(output_prefix: &Path) -> Result<(PathBuf, PathBuf), CoreError> {
    let pub_path = output_prefix.with_extension("mlapub");
    let priv_path = output_prefix.with_extension("mlapriv");

    // NOTE: generate_mla_keypair returns (private, public).
    let (privkey, pubkey) = generate_mla_keypair().map_err(mla_err)?;

    let mut pub_file = File::create(&pub_path)?;
    pubkey
        .serialize_public_key(&mut pub_file)
        .map_err(mla_err)?;

    let mut priv_file = create_private_file(&priv_path)?;
    privkey
        .serialize_private_key(&mut priv_file)
        .map_err(mla_err)?;

    Ok((pub_path, priv_path))
}

/// Create a private key file with restrictive permissions on Unix (0o600).
fn create_private_file(path: &Path) -> Result<File, CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?)
    }
    #[cfg(not(unix))]
    {
        File::create(path).map_err(Into::into)
    }
}

fn load_encryption_public_keys(
    paths: &[PathBuf],
) -> Result<Vec<MLAEncryptionPublicKey>, CoreError> {
    let mut out = Vec::new();
    for p in paths {
        let mut f = File::open(p)?;
        let (enc, _verif) = MLAPublicKey::deserialize_public_key(&mut f)
            .map_err(|_| CoreError::InvalidKey(p.clone()))?
            .get_public_keys();
        out.push(enc);
    }
    Ok(out)
}

fn load_verification_keys(
    paths: &[PathBuf],
) -> Result<Vec<MLASignatureVerificationPublicKey>, CoreError> {
    let mut out = Vec::new();
    for p in paths {
        let mut f = File::open(p)?;
        let (_enc, verif) = MLAPublicKey::deserialize_public_key(&mut f)
            .map_err(|_| CoreError::InvalidKey(p.clone()))?
            .get_public_keys();
        out.push(verif);
    }
    Ok(out)
}

fn load_decryption_keys(paths: &[PathBuf]) -> Result<Vec<MLADecryptionPrivateKey>, CoreError> {
    let mut out = Vec::new();
    for p in paths {
        let mut f = File::open(p)?;
        let (dec, _sign) = MLAPrivateKey::deserialize_private_key(&mut f)
            .map_err(|_| CoreError::InvalidKey(p.clone()))?
            .get_private_keys();
        out.push(dec);
    }
    Ok(out)
}

fn load_signing_keys(paths: &[PathBuf]) -> Result<Vec<MLASigningPrivateKey>, CoreError> {
    let mut out = Vec::new();
    for p in paths {
        let mut f = File::open(p)?;
        let (_dec, sign) = MLAPrivateKey::deserialize_private_key(&mut f)
            .map_err(|_| CoreError::InvalidKey(p.clone()))?
            .get_private_keys();
        out.push(sign);
    }
    Ok(out)
}

/// Read whether an archive is encrypted/signed without needing any key.
pub fn read_archive_info(archive: &Path) -> Result<ArchiveInfo, CoreError> {
    let mut f = BufReader::new(File::open(archive)?);
    let info = mla::info::read_info(&mut f).map_err(mla_err)?;
    Ok(ArchiveInfo {
        encryption: info.is_encryption_enabled(),
        signature: info.is_signature_enabled(),
    })
}

fn build_reader_config(
    decryption_keys: &[PathBuf],
    verification_keys: &[PathBuf],
) -> Result<ArchiveReaderConfig, CoreError> {
    let incomplete = if verification_keys.is_empty() {
        ArchiveReaderConfig::without_signature_verification()
    } else {
        let vk = load_verification_keys(verification_keys)?;
        ArchiveReaderConfig::with_signature_verification(&vk)
    };
    let config = if decryption_keys.is_empty() {
        incomplete.without_encryption()
    } else {
        let dk = load_decryption_keys(decryption_keys)?;
        incomplete.with_encryption_accept_unencrypted(&dk)
    };
    Ok(config)
}

/// Whether `list_entries` reads each entry's recorded SHA-256.
///
/// Reading it is not free: `mla` seeks to the entry's end-of-entry block and
/// deserializes it through the archive's compression/decryption layers, once
/// per entry. Measured on a 2000-entry archive that roughly doubles the time
/// a full listing takes, so the caller asks for it only when it will be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashRead {
    /// Read `EntryMeta.hash` for every entry.
    Recorded,
    /// Skip the read; every `EntryMeta.hash` is `None`.
    Skip,
}

/// List entries with their decompressed sizes, keyed by lossless escaped ids.
/// `hashes` decides whether each entry's recorded SHA-256 is read too — see
/// [`HashRead`].
pub fn list_entries(
    archive: &Path,
    decryption_keys: &[PathBuf],
    verification_keys: &[PathBuf],
    hashes: HashRead,
) -> Result<(Vec<EntryMeta>, Verification), CoreError> {
    let src = BufReader::new(File::open(archive)?);
    let config = build_reader_config(decryption_keys, verification_keys)?;
    let (mut reader, verified) = ArchiveReader::from_config(src, config).map_err(mla_err)?;
    let names: Vec<EntryName> = reader.list_entries().map_err(mla_err)?.cloned().collect();
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let id = name.raw_content_to_escaped_string();
        let path = name
            .to_pathbuf_escaped_string()
            .unwrap_or_else(|_| id.clone());
        let hash = match hashes {
            HashRead::Recorded => reader.get_hash(&name).map_err(mla_err)?,
            HashRead::Skip => None,
        };
        let entry = reader
            .get_entry(name)
            .map_err(mla_err)?
            .ok_or_else(|| CoreError::EntryMissing(id.clone()))?;
        entries.push(EntryMeta {
            id,
            path,
            size: entry.get_size(),
            hash,
        });
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    let verification = if verification_keys.is_empty() {
        Verification::NotRequested
    } else {
        Verification::Verified {
            matched: verified.len(),
            supplied: verification_keys.len(),
        }
    };
    Ok((entries, verification))
}

/// Extract entries to `output_dir`. `selected` holds
/// `raw_content_to_escaped_string()` ids; an empty set means "extract all".
/// Returns the number of entries written.
pub fn extract(
    archive: &Path,
    decryption_keys: &[PathBuf],
    verification_keys: &[PathBuf],
    selected: &HashSet<String>,
    output_dir: &Path,
) -> Result<(usize, Verification), CoreError> {
    fs::create_dir_all(output_dir)?;
    let canonical_out = fs::canonicalize(output_dir)?;

    let src = BufReader::new(File::open(archive)?);
    let config = build_reader_config(decryption_keys, verification_keys)?;
    let (mut reader, verified) = ArchiveReader::from_config(src, config).map_err(mla_err)?;

    let names: Vec<EntryName> = reader.list_entries().map_err(mla_err)?.cloned().collect();

    let mut count = 0usize;
    for name in names {
        let id = name.raw_content_to_escaped_string();
        if !selected.is_empty() && !selected.contains(&id) {
            continue;
        }
        let rel = name
            .to_pathbuf()
            .map_err(|_| CoreError::UnsafeEntryName(id.clone()))?;
        let dest = safe_join(&canonical_out, &rel)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut entry = reader
            .get_entry(name.clone())
            .map_err(mla_err)?
            .ok_or_else(|| CoreError::EntryMissing(id.clone()))?;
        let mut out = BufWriter::new(File::create(&dest)?);
        io::copy(&mut entry.data, &mut out)?;
        count += 1;
    }
    let verification = if verification_keys.is_empty() {
        Verification::NotRequested
    } else {
        Verification::Verified {
            matched: verified.len(),
            supplied: verification_keys.len(),
        }
    };
    Ok((count, verification))
}

/// Join `rel` under `base`, refusing absolute paths, `..`, or anything that
/// escapes `base`. `base` must already be canonicalized.
fn safe_join(base: &Path, rel: &Path) -> Result<PathBuf, CoreError> {
    if rel.is_absolute() {
        return Err(CoreError::UnsafeEntryName(rel.display().to_string()));
    }
    let mut out = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::UnsafeEntryName(rel.display().to_string()));
            }
        }
    }
    if !out.starts_with(base) {
        return Err(CoreError::UnsafeEntryName(rel.display().to_string()));
    }
    Ok(out)
}

/// Recursively collect files under `root` as `(source path, entry name)`
/// pairs for `CreateOptions::inputs`. Entry names are `<root dir name>/<relative
/// path>` joined with `/`. Symlinks are skipped; hidden files are included;
/// empty directories produce nothing. Results are sorted by entry name.
pub fn collect_dir_inputs(root: &Path) -> Result<Vec<(PathBuf, String)>, CoreError> {
    let root_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "dir".to_owned());
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| CoreError::UnsafeEntryName(path.display().to_string()))?;
                let mut name = root_name.clone();
                for comp in rel.components() {
                    name.push('/');
                    name.push_str(&comp.as_os_str().to_string_lossy());
                }
                out.push((path, name));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// Create an archive per `opts`. Returns number of entries added.
pub fn create(opts: &CreateOptions) -> Result<usize, CoreError> {
    if opts.inputs.is_empty() {
        return Err(CoreError::NoInputs);
    }
    let enc = load_encryption_public_keys(&opts.encryption_keys)?;
    let sign = load_signing_keys(&opts.signing_keys)?;

    let base = match (enc.is_empty(), sign.is_empty()) {
        (false, false) => ArchiveWriterConfig::with_encryption_with_signature(&enc, &sign),
        (false, true) => ArchiveWriterConfig::with_encryption_without_signature(&enc),
        (true, false) => ArchiveWriterConfig::without_encryption_with_signature(&sign),
        (true, true) => ArchiveWriterConfig::without_encryption_without_signature(),
    }
    .map_err(|e| CoreError::Mla(format!("{e:?}")))?;

    let config = match opts.compression_level {
        Some(level) => base
            .with_compression_level(level)
            .map_err(|e| CoreError::Mla(format!("{e:?}")))?,
        None => base.without_compression(),
    };

    let out = BufWriter::new(File::create(&opts.output)?);
    let mut writer = ArchiveWriter::from_config(out, config).map_err(mla_err)?;

    let mut count = 0usize;
    for (path, name) in &opts.inputs {
        let entry_name =
            EntryName::from_path(name).map_err(|_| CoreError::UnsafeEntryName(name.clone()))?;
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        writer
            .add_entry(entry_name, size, BufReader::new(file))
            .map_err(mla_err)?;
        count += 1;
    }
    writer.finalize().map_err(mla_err)?;
    Ok(count)
}

/// Outcome of a best-effort archive recovery.
#[derive(Debug, Clone)]
pub struct RepairOutcome {
    /// True when recovery reached the clean end of the original archive data
    /// (`TruncatedReadError::EndOfOriginalArchiveData`) — nothing was lost.
    /// False means a valid archive was still written with whatever could be
    /// salvaged before recovery stopped.
    pub complete: bool,
    /// Human-readable reason recovery stopped (the debug form of the mla
    /// `TruncatedReadError`), for display in the status bar.
    pub stop_reason: String,
}

/// Best-effort recovery of a possibly-truncated/damaged `archive` into a fresh,
/// valid archive at `output`.
///
/// `decryption_keys` describe the INPUT: empty means "treat the input as
/// unencrypted"; non-empty means "the input is encrypted, decrypt with these".
/// `out_encryption_keys` / `out_signing_keys` / `out_compression_level`
/// describe the OUTPUT archive, exactly like `create` (empty key slices ⇒ that
/// layer is absent). The recovered archive is never signed by the original
/// signer: truncated reading cannot verify or reproduce the source signature.
pub fn repair(
    archive: &Path,
    decryption_keys: &[PathBuf],
    output: &Path,
    out_encryption_keys: &[PathBuf],
    out_signing_keys: &[PathBuf],
    out_compression_level: Option<u32>,
) -> Result<RepairOutcome, CoreError> {
    let src = BufReader::new(File::open(archive)?);
    let reader_config = if decryption_keys.is_empty() {
        TruncatedReaderConfig::without_signature_verification_without_encryption()
    } else {
        let dk = load_decryption_keys(decryption_keys)?;
        TruncatedReaderConfig::without_signature_verification_with_encryption(
            &dk,
            TruncatedReaderDecryptionMode::OnlyAuthenticatedData,
        )
    };
    let mut trunc = TruncatedArchiveReader::from_config(src, reader_config).map_err(mla_err)?;

    let enc = load_encryption_public_keys(out_encryption_keys)?;
    let sign = load_signing_keys(out_signing_keys)?;
    let base = match (enc.is_empty(), sign.is_empty()) {
        (false, false) => ArchiveWriterConfig::with_encryption_with_signature(&enc, &sign),
        (false, true) => ArchiveWriterConfig::with_encryption_without_signature(&enc),
        (true, false) => ArchiveWriterConfig::without_encryption_with_signature(&sign),
        (true, true) => ArchiveWriterConfig::without_encryption_without_signature(),
    }
    .map_err(|e| CoreError::Mla(format!("{e:?}")))?;
    let writer_config = match out_compression_level {
        Some(level) => base
            .with_compression_level(level)
            .map_err(|e| CoreError::Mla(format!("{e:?}")))?,
        None => base.without_compression(),
    };

    let out = BufWriter::new(File::create(output)?);
    let writer = ArchiveWriter::from_config(out, writer_config).map_err(mla_err)?;

    // `convert_to_archive` consumes and finalizes `writer` internally; do not
    // call `finalize()` here.
    let stop = trunc.convert_to_archive(writer).map_err(mla_err)?;
    Ok(RepairOutcome {
        complete: matches!(stop, TruncatedReadError::EndOfOriginalArchiveData),
        stop_reason: format!("{stop:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mla's post-quantum crypto uses large stack buffers; in debug builds the
    /// default 2 MiB test-thread stack overflows. Run the body on a big stack.
    fn with_large_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn safe_join_rejects_traversal_and_absolute() {
        let base = Path::new("/tmp/base");
        assert!(safe_join(base, Path::new("../evil")).is_err());
        assert!(safe_join(base, Path::new("a/../../evil")).is_err());
        assert!(safe_join(base, Path::new("/etc/passwd")).is_err());
        let ok = safe_join(base, Path::new("a/b.txt")).unwrap();
        assert_eq!(ok, Path::new("/tmp/base/a/b.txt"));
    }

    #[test]
    fn keygen_create_info_list_extract_roundtrip() {
        with_large_stack(keygen_create_info_list_extract_roundtrip_body);
    }

    fn keygen_create_info_list_extract_roundtrip_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        // Keys: receiver (encryption/decryption) and sender (signing/verify).
        let (recv_pub, recv_priv) = generate_keypair(&d.join("receiver")).unwrap();
        let (send_pub, send_priv) = generate_keypair(&d.join("sender")).unwrap();
        assert!(recv_pub.exists() && recv_priv.exists());

        // Input file.
        let input = d.join("hello.txt");
        fs::write(&input, b"hello mla").unwrap();

        // Create an encrypted + signed + compressed archive.
        let archive = d.join("out.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(input.clone(), "hello.txt".to_string())],
            encryption_keys: vec![recv_pub.clone()],
            signing_keys: vec![send_priv.clone()],
            compression_level: Some(5),
        };
        assert_eq!(create(&opts).unwrap(), 1);

        // Info reflects the chosen layers.
        let info = read_archive_info(&archive).unwrap();
        assert!(info.encryption);
        assert!(info.signature);

        // List with the matching keys.
        let (entries, verification) = list_entries(
            &archive,
            &[recv_priv.clone()],
            &[send_pub.clone()],
            HashRead::Recorded,
        )
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].id.contains("hello.txt"));
        assert_eq!(entries[0].size, "hello mla".len() as u64);
        assert_eq!(
            verification,
            Verification::Verified {
                matched: 1,
                supplied: 1
            }
        );

        // Extract everything and confirm the bytes round-trip.
        let outdir = d.join("extracted");
        let (n, verification) = extract(
            &archive,
            &[recv_priv.clone()],
            &[send_pub.clone()],
            &HashSet::new(),
            &outdir,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            verification,
            Verification::Verified {
                matched: 1,
                supplied: 1
            }
        );
        assert_eq!(fs::read(outdir.join("hello.txt")).unwrap(), b"hello mla");
    }

    #[test]
    fn create_plaintext_then_read_without_keys() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let input = d.join("data.bin");
        fs::write(&input, vec![7u8; 4096]).unwrap();

        let archive = d.join("plain.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(input.clone(), "data.bin".to_string())],
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 1);

        let info = read_archive_info(&archive).unwrap();
        assert!(!info.encryption);
        assert!(!info.signature);

        let (entries, verification) = list_entries(&archive, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, 4096);
        assert_eq!(verification, Verification::NotRequested);

        let outdir = d.join("out");
        let (n, verification) = extract(&archive, &[], &[], &HashSet::new(), &outdir).unwrap();
        assert_eq!(n, 1);
        assert_eq!(verification, Verification::NotRequested);
        assert_eq!(fs::read(outdir.join("data.bin")).unwrap(), vec![7u8; 4096]);
    }

    #[test]
    fn wrong_verification_key_fails() {
        with_large_stack(wrong_verification_key_fails_body);
    }
    #[test]
    fn multi_recipient_open_with_second_key() {
        with_large_stack(multi_recipient_open_with_second_key_body);
    }

    fn multi_recipient_open_with_second_key_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        // Two recipients A and B; the archive is encrypted to both public keys.
        let (a_pub, _a_priv) = generate_keypair(&d.join("recipient_a")).unwrap();
        let (b_pub, b_priv) = generate_keypair(&d.join("recipient_b")).unwrap();

        let input = d.join("hello.txt");
        fs::write(&input, b"hello mla").unwrap();

        let archive = d.join("multi.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(input.clone(), "hello.txt".to_string())],
            encryption_keys: vec![a_pub.clone(), b_pub.clone()],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 1);

        // Opening with ONLY B's private key must succeed — the multi-recipient
        // contract the multi-key UI now exposes.
        let (entries, verification) =
            list_entries(&archive, &[b_priv.clone()], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].id.contains("hello.txt"));
        assert_eq!(entries[0].size, "hello mla".len() as u64);
        assert_eq!(verification, Verification::NotRequested);
    }

    fn wrong_verification_key_fails_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        // Two signers: A signs the archive, B is the wrong verification key.
        let (_sender_a_pub, sender_a_priv) = generate_keypair(&d.join("sender_a")).unwrap();
        let (sender_b_pub, _sender_b_priv) = generate_keypair(&d.join("sender_b")).unwrap();

        let input = d.join("hello.txt");
        fs::write(&input, b"hello mla").unwrap();

        let archive = d.join("signed.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(input.clone(), "hello.txt".to_string())],
            encryption_keys: vec![],
            signing_keys: vec![sender_a_priv.clone()],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 1);

        // Listing with the wrong verification key must fail loudly.
        let err =
            list_entries(&archive, &[], &[sender_b_pub.clone()], HashRead::Recorded).unwrap_err();
        assert!(
            err.to_string().contains("signature verification FAILED"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn collect_dir_inputs_walks_and_names() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("photos");
        fs::create_dir_all(root.join("2024/raw")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("a.txt"), b"a").unwrap();
        fs::write(root.join(".hidden"), b"h").unwrap();
        fs::write(root.join("2024/raw/b.txt"), b"b").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", root.join("etc_link")).unwrap();

        let inputs = collect_dir_inputs(&root).unwrap();
        let names: Vec<&str> = inputs.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["photos/.hidden", "photos/2024/raw/b.txt", "photos/a.txt"]
        );
    }

    #[test]
    fn folder_roundtrip_preserves_tree() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let root = d.join("photos");
        fs::create_dir_all(root.join("2024/raw")).unwrap();
        fs::write(root.join("a.txt"), b"top").unwrap();
        fs::write(root.join("2024/raw/b.txt"), b"nested").unwrap();

        let inputs = collect_dir_inputs(&root).unwrap();
        assert_eq!(inputs.len(), 2);

        let archive = d.join("folder.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs,
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 2);

        let outdir = d.join("out");
        let (n, verification) = extract(&archive, &[], &[], &HashSet::new(), &outdir).unwrap();
        assert_eq!(n, 2);
        assert_eq!(verification, Verification::NotRequested);
        assert_eq!(fs::read(outdir.join("photos/a.txt")).unwrap(), b"top");
        assert_eq!(
            fs::read(outdir.join("photos/2024/raw/b.txt")).unwrap(),
            b"nested"
        );
    }

    #[test]
    fn list_entries_returns_display_path() {
        with_large_stack(list_entries_returns_display_path_body);
    }

    fn list_entries_returns_display_path_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let root = d.join("photos");
        fs::create_dir_all(root.join("2024/raw")).unwrap();
        fs::write(root.join("a.txt"), b"top").unwrap();
        fs::write(root.join("2024/raw/b.txt"), b"nested").unwrap();

        let inputs = collect_dir_inputs(&root).unwrap();
        let archive = d.join("tree.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs,
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 2);

        let (entries, _) = list_entries(&archive, &[], &[], HashRead::Recorded).unwrap();
        let nested = entries
            .iter()
            .find(|e| e.path.ends_with("b.txt"))
            .expect("nested entry present");
        assert_eq!(nested.path, "photos/2024/raw/b.txt");
        assert_eq!(nested.id, "photos%2f2024%2fraw%2fb.txt");
        assert_eq!(nested.size, b"nested".len() as u64);
    }

    #[test]
    fn list_entries_returns_recorded_hash() {
        fn make_archive(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
            let src = dir.join(format!("{name}.src"));
            fs::write(&src, bytes).unwrap();
            let archive = dir.join(format!("{name}.mla"));
            let opts = CreateOptions {
                output: archive.clone(),
                inputs: vec![(src, "file.txt".to_owned())],
                encryption_keys: vec![],
                signing_keys: vec![],
                compression_level: None,
            };
            assert_eq!(create(&opts).unwrap(), 1);
            archive
        }

        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        let archive_a = make_archive(d, "a", b"same content");
        let (entries_a, _) = list_entries(&archive_a, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries_a.len(), 1);
        assert!(
            entries_a[0].hash.is_some(),
            "a freshly created entry must carry its recorded SHA-256"
        );

        let archive_b = make_archive(d, "b", b"same content");
        let (entries_b, _) = list_entries(&archive_b, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(
            entries_a[0].hash, entries_b[0].hash,
            "identical content must yield identical recorded hashes"
        );

        let archive_c = make_archive(d, "c", b"different content");
        let (entries_c, _) = list_entries(&archive_c, &[], &[], HashRead::Recorded).unwrap();
        assert_ne!(
            entries_a[0].hash, entries_c[0].hash,
            "different content must yield a different recorded hash"
        );
    }

    #[test]
    fn list_entries_skips_hashes_when_not_requested() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let src = d.join("file.src");
        fs::write(&src, b"content").unwrap();
        let archive = d.join("skip.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(src, "file.txt".to_owned())],
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 1);

        // The same archive, listed both ways: only the hash differs.
        let (with_hash, _) = list_entries(&archive, &[], &[], HashRead::Recorded).unwrap();
        let (without, _) = list_entries(&archive, &[], &[], HashRead::Skip).unwrap();
        assert_eq!(with_hash.len(), 1);
        assert_eq!(without.len(), 1);
        assert!(with_hash[0].hash.is_some());
        assert!(
            without[0].hash.is_none(),
            "HashRead::Skip must not read the recorded hash"
        );
        // Everything else the UI depends on is unaffected by skipping.
        assert_eq!(with_hash[0].id, without[0].id);
        assert_eq!(with_hash[0].path, without[0].path);
        assert_eq!(with_hash[0].size, without[0].size);
    }

    #[test]
    fn repair_recovers_all_entries_from_a_valid_archive() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        let a = d.join("a.src");
        let b = d.join("b.src");
        fs::write(&a, b"top").unwrap();
        fs::write(&b, b"nested").unwrap();

        let archive = d.join("intact.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![
                (a, "photos/a.txt".to_owned()),
                (b, "photos/b.txt".to_owned()),
            ],
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 2);

        let recovered = d.join("recovered.mla");
        let outcome = repair(&archive, &[], &recovered, &[], &[], None).unwrap();
        assert!(
            outcome.complete,
            "an intact archive must recover cleanly, stopped at {}",
            outcome.stop_reason
        );

        let (entries, _) = list_entries(&recovered, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "photos/a.txt");
        assert_eq!(entries[1].path, "photos/b.txt");

        let outdir = d.join("extracted");
        let (n, _) = extract(&recovered, &[], &[], &HashSet::new(), &outdir).unwrap();
        assert_eq!(n, 2);
        assert_eq!(fs::read(outdir.join("photos/a.txt")).unwrap(), b"top");
        assert_eq!(fs::read(outdir.join("photos/b.txt")).unwrap(), b"nested");
    }

    #[test]
    fn repair_decrypts_encrypted_input() {
        with_large_stack(repair_decrypts_encrypted_input_body);
    }

    fn repair_decrypts_encrypted_input_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        let (recv_pub, recv_priv) = generate_keypair(&d.join("receiver")).unwrap();

        let input = d.join("hello.txt");
        fs::write(&input, b"hello mla").unwrap();

        let archive = d.join("secret.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(input, "hello.txt".to_owned())],
            encryption_keys: vec![recv_pub],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 1);
        assert!(read_archive_info(&archive).unwrap().encryption);

        // Recover the encrypted input into a plaintext output (no output keys).
        let recovered = d.join("recovered.mla");
        let outcome = repair(&archive, &[recv_priv], &recovered, &[], &[], None).unwrap();
        assert!(
            outcome.complete,
            "an intact encrypted archive must recover cleanly, stopped at {}",
            outcome.stop_reason
        );

        let info = read_archive_info(&recovered).unwrap();
        assert!(!info.encryption, "empty output keys must drop encryption");
        assert!(!info.signature);

        let (entries, _) = list_entries(&recovered, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "hello.txt");
        assert_eq!(entries[0].size, "hello mla".len() as u64);

        let outdir = d.join("extracted");
        let (n, _) = extract(&recovered, &[], &[], &HashSet::new(), &outdir).unwrap();
        assert_eq!(n, 1);
        assert_eq!(fs::read(outdir.join("hello.txt")).unwrap(), b"hello mla");
    }

    #[test]
    fn repair_salvages_a_truncated_archive() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();

        let first = vec![b'A'; 4096];
        let second = vec![b'B'; 4096];
        let a = d.join("a.src");
        let b = d.join("b.src");
        fs::write(&a, &first).unwrap();
        fs::write(&b, &second).unwrap();

        let archive = d.join("intact.mla");
        let opts = CreateOptions {
            output: archive.clone(),
            inputs: vec![(a, "one.bin".to_owned()), (b, "two.bin".to_owned())],
            encryption_keys: vec![],
            signing_keys: vec![],
            compression_level: None,
        };
        assert_eq!(create(&opts).unwrap(), 2);

        // Simulate an interrupted write by dropping trailing bytes. The cut
        // size matters: this archive is 8598 bytes and its trailing index is
        // ~100 bytes, so a small cut (e.g. 40) makes the archive unopenable
        // through the normal reader yet still recovers *completely* — every
        // entry's data precedes the index. 2000 bytes reaches into the second
        // entry's 4 KiB of data, which is what makes recovery genuinely
        // partial: `one.bin` survives whole, `two.bin` is cut short.
        const CUT: usize = 2000;
        let bytes = fs::read(&archive).unwrap();
        let truncated = d.join("truncated.mla");
        fs::write(&truncated, &bytes[..bytes.len() - CUT]).unwrap();

        assert!(
            list_entries(&truncated, &[], &[], HashRead::Recorded).is_err(),
            "a truncated archive must not open through the normal reader"
        );

        let recovered = d.join("recovered.mla");
        let outcome = repair(&truncated, &[], &recovered, &[], &[], None).unwrap();
        assert!(
            !outcome.complete,
            "recovery stopped mid-data, so it cannot report a clean end: {}",
            outcome.stop_reason
        );
        assert!(
            outcome.stop_reason.contains("two.bin"),
            "the stop reason must name the entry that was cut short, got {}",
            outcome.stop_reason
        );

        // The salvaged archive must itself be a valid, readable archive.
        let (entries, _) = list_entries(&recovered, &[], &[], HashRead::Recorded).unwrap();
        assert_eq!(entries.len(), 2);
        let survivor = entries
            .iter()
            .find(|e| e.path == "one.bin")
            .expect("the first entry's data precedes the truncation point");
        assert_eq!(
            survivor.size,
            first.len() as u64,
            "an entry written before the cut must be recovered whole"
        );
        let partial = entries.iter().find(|e| e.path == "two.bin").unwrap();
        assert!(
            partial.size > 0 && partial.size < second.len() as u64,
            "the cut entry must be salvaged partially, got {} of {}",
            partial.size,
            second.len()
        );

        let outdir = d.join("extracted");
        extract(&recovered, &[], &[], &HashSet::new(), &outdir).unwrap();
        assert_eq!(
            fs::read(outdir.join("one.bin")).unwrap(),
            first,
            "the surviving entry must round-trip byte-for-byte"
        );
        assert_eq!(
            fs::read(outdir.join("two.bin")).unwrap(),
            second[..partial.size as usize],
            "the salvaged prefix of the cut entry must match the original bytes"
        );
    }
}
