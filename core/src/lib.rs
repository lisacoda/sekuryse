//! Moteur de chiffrement de Sekuryse.
//!
//! Format `.sekury` (version 1) :
//!   en-tête de 199 octets, puis le contenu chiffré par blocs de 64 Kio.
//!
//! - Le contenu (un ou plusieurs fichiers/dossiers) est regroupé en archive tar,
//!   puis chiffré en flux avec XChaCha20-Poly1305 (chaque bloc est authentifié,
//!   l'ordre des blocs et la fin du fichier aussi : toute modification est détectée).
//! - Une clé de fichier aléatoire de 32 octets chiffre le contenu.
//! - Cette clé est « enveloppée » deux fois : par une clé dérivée du mot de passe
//!   (Argon2id) et, si demandé, par une clé de secours aléatoire.
//!
//! Aucune cryptographie maison : uniquement les crates `argon2` et `chacha20poly1305`
//! (RustCrypto). Ce code n'a PAS été audité par un tiers.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{Aead, OsRng, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub mod protect;

pub const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const MAGIC: &[u8; 6] = b"SEKURY";
const VERSION: u8 = 1;
const PREFIX_LEN: usize = 6 + 1 + 1 + 12 + 16 + 19; // 55 : tout sauf les deux enveloppes
const SLOT_LEN: usize = 24 + 32 + TAG; // 72
const HEADER_LEN: usize = PREFIX_LEN + 2 * SLOT_LEN; // 199
const FLAG_RECOVERY: u8 = 1;

// ---------------------------------------------------------------- erreurs

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    NotSekury,
    UnsupportedVersion(u8),
    /// Mauvais mot de passe (ou mauvaise clé de secours).
    WrongSecret,
    /// Fichier modifié, tronqué ou abîmé.
    Corrupted,
    NoRecoveryKey,
    InvalidRecoveryKey,
    /// Un élément du même nom existe déjà à l'endroit de la restauration.
    AlreadyExists(PathBuf),
    InvalidParams,
    /// Erreur de protection native (PDF / Office).
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "erreur de fichier : {e}"),
            Error::NotSekury => write!(f, "ce fichier n'est pas un fichier Sekuryse"),
            Error::UnsupportedVersion(v) => write!(f, "version de format non gérée ({v})"),
            Error::WrongSecret => write!(f, "mot de passe incorrect"),
            Error::Corrupted => write!(f, "fichier abîmé ou modifié"),
            Error::NoRecoveryKey => write!(f, "ce fichier n'a pas de clé de secours"),
            Error::InvalidRecoveryKey => write!(f, "clé de secours invalide"),
            Error::AlreadyExists(p) => write!(f, "existe déjà : {}", p.display()),
            Error::InvalidParams => write!(f, "paramètres de sécurité invalides"),
            Error::Other(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------- options

#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}
impl Default for KdfParams {
    /// 128 Mo de mémoire, 3 passes : environ une demi-seconde sur un PC récent.
    fn default() -> Self {
        KdfParams { m_kib: 128 * 1024, t: 3, p: 4 }
    }
}
impl KdfParams {
    fn valid(&self) -> bool {
        // bornes hautes : empêche un fichier piégé de réclamer des ressources absurdes
        (8..=2 * 1024 * 1024).contains(&self.m_kib)
            && (1..=10).contains(&self.t)
            && (1..=16).contains(&self.p)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LockOptions {
    pub kdf: KdfParams,
    /// Créer une clé de secours (renvoyée par `lock`).
    pub recovery: bool,
}
impl Default for LockOptions {
    fn default() -> Self {
        LockOptions { kdf: KdfParams::default(), recovery: true }
    }
}

pub enum Secret<'a> {
    Password(&'a str),
    Recovery(&'a str),
}

// ---------------------------------------------------------------- en-tête

struct Header {
    flags: u8,
    kdf: KdfParams,
    salt: [u8; 16],
    stream_nonce: [u8; 19],
    pw_slot: [u8; SLOT_LEN],
    rec_slot: [u8; SLOT_LEN],
}

impl Header {
    fn prefix_bytes(&self) -> [u8; PREFIX_LEN] {
        let mut b = [0u8; PREFIX_LEN];
        b[..6].copy_from_slice(MAGIC);
        b[6] = VERSION;
        b[7] = self.flags;
        b[8..12].copy_from_slice(&self.kdf.m_kib.to_le_bytes());
        b[12..16].copy_from_slice(&self.kdf.t.to_le_bytes());
        b[16..20].copy_from_slice(&self.kdf.p.to_le_bytes());
        b[20..36].copy_from_slice(&self.salt);
        b[36..55].copy_from_slice(&self.stream_nonce);
        b
    }

    fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&self.prefix_bytes())?;
        w.write_all(&self.pw_slot)?;
        w.write_all(&self.rec_slot)
    }

    fn read_from(r: &mut impl Read) -> Result<Header> {
        let mut b = [0u8; HEADER_LEN];
        r.read_exact(&mut b).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::NotSekury,
            _ => Error::Io(e),
        })?;
        if &b[..6] != MAGIC {
            return Err(Error::NotSekury);
        }
        if b[6] != VERSION {
            return Err(Error::UnsupportedVersion(b[6]));
        }
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let kdf = KdfParams { m_kib: u32_at(8), t: u32_at(12), p: u32_at(16) };
        if !kdf.valid() {
            return Err(Error::InvalidParams);
        }
        Ok(Header {
            flags: b[7],
            kdf,
            salt: b[20..36].try_into().unwrap(),
            stream_nonce: b[36..55].try_into().unwrap(),
            pw_slot: b[PREFIX_LEN..PREFIX_LEN + SLOT_LEN].try_into().unwrap(),
            rec_slot: b[PREFIX_LEN + SLOT_LEN..].try_into().unwrap(),
        })
    }
}

// ---------------------------------------------------------------- crypto de base

pub fn random_bytes<const N: usize>() -> [u8; N] {
    random()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    use chacha20poly1305::aead::rand_core::RngCore;
    OsRng.fill_bytes(&mut b);
    b
}

fn derive_kek(password: &str, salt: &[u8; 16], k: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(k.m_kib, k.t, k.p, Some(32)).map_err(|_| Error::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut out[..])
        .map_err(|_| Error::InvalidParams)?;
    Ok(out)
}

fn wrap(kek: &[u8; 32], aad: &[u8], file_key: &[u8; 32]) -> Result<[u8; SLOT_LEN]> {
    let nonce: [u8; 24] = random();
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: file_key, aad })
        .map_err(|_| Error::Corrupted)?;
    let mut slot = [0u8; SLOT_LEN];
    slot[..24].copy_from_slice(&nonce);
    slot[24..].copy_from_slice(&ct);
    Ok(slot)
}

fn unwrap_key(kek: &[u8; 32], aad: &[u8], slot: &[u8; SLOT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let pt = cipher
        .decrypt(XNonce::from_slice(&slot[..24]), Payload { msg: &slot[24..], aad })
        .map_err(|_| Error::WrongSecret)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&pt);
    Ok(key)
}

// ---------------------------------------------------------------- clé de secours

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 32 octets -> 52 caractères, groupés par 4 : `ABCD-EFGH-...`
fn recovery_to_string(key: &[u8; 32]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut n = 0;
    for &byte in key.iter() {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if n > 0 && n % 4 == 0 {
                out.push('-');
            }
            out.push(B32[((acc >> bits) & 31) as usize] as char);
            n += 1;
        }
    }
    if bits > 0 {
        if n > 0 && n % 4 == 0 {
            out.push('-');
        }
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn recovery_from_string(s: &str) -> Result<Zeroizing<[u8; 32]>> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|c| !matches!(c, b'-' | b' ' | b'\n' | b'\r' | b'\t'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() != 52 {
        return Err(Error::InvalidRecoveryKey);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let (mut acc, mut bits, mut i) = (0u32, 0u32, 0usize);
    for c in clean {
        let v = B32.iter().position(|&x| x == c).ok_or(Error::InvalidRecoveryKey)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if i < 32 {
                key[i] = ((acc >> bits) & 0xff) as u8;
                i += 1;
            }
        }
    }
    Ok(key)
}

// ---------------------------------------------------------------- flux chiffré

struct EncryptWriter<'a, W: Write> {
    inner: W,
    enc: Option<EncryptorBE32<XChaCha20Poly1305>>,
    aad: [u8; PREFIX_LEN],
    buf: Vec<u8>,
    done: u64,
    progress: &'a mut dyn FnMut(u64),
}

impl<'a, W: Write> EncryptWriter<'a, W> {
    fn flush_chunk(&mut self, last: bool) -> io::Result<()> {
        let payload = Payload { msg: &self.buf, aad: &self.aad };
        let ct = if last {
            self.enc.take().unwrap().encrypt_last(payload)
        } else {
            self.enc.as_mut().unwrap().encrypt_next(payload)
        }
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "chiffrement impossible"))?;
        self.inner.write_all(&ct)?;
        self.done += self.buf.len() as u64;
        (self.progress)(self.done);
        self.buf.clear();
        Ok(())
    }

    /// Termine le flux : le dernier bloc (même vide) est marqué « dernier ».
    fn finish(mut self) -> io::Result<W> {
        self.flush_chunk(true)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<'a, W: Write> Write for EncryptWriter<'a, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // Un bloc plein n'est envoyé que si d'autres données arrivent :
        // ainsi le dernier bloc est toujours traité par `finish`.
        if self.buf.len() == CHUNK {
            self.flush_chunk(false)?;
        }
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DecryptReader<R: BufRead> {
    inner: R,
    dec: Option<DecryptorBE32<XChaCha20Poly1305>>,
    aad: [u8; PREFIX_LEN],
    plain: Vec<u8>,
    pos: usize,
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

impl<R: BufRead> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "corrupted");
        while self.pos >= self.plain.len() {
            if self.dec.is_none() {
                return Ok(0);
            }
            let mut ct = vec![0u8; CHUNK + TAG];
            let n = read_full(&mut self.inner, &mut ct)?;
            ct.truncate(n);
            let is_last = n < CHUNK + TAG || self.inner.fill_buf()?.is_empty();
            let payload = Payload { msg: &ct, aad: &self.aad };
            self.plain = if is_last {
                self.dec.take().unwrap().decrypt_last(payload)
            } else {
                self.dec.as_mut().unwrap().decrypt_next(payload)
            }
            .map_err(|_| bad())?;
            self.pos = 0;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn is_corrupt(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidData
}

// ---------------------------------------------------------------- API publique

fn file_name_of(p: &Path) -> Result<std::ffi::OsString> {
    p.file_name().map(|n| n.to_os_string()).ok_or(Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "nom de fichier invalide",
    )))
}

/// Verrouille un ou plusieurs fichiers/dossiers dans `out` (un seul fichier `.sekury`).
/// Renvoie la clé de secours à montrer à l'utilisateur (si `opts.recovery`).
/// `progress` reçoit le nombre d'octets déjà traités.
/// Les originaux ne sont PAS touchés : c'est à l'appelant d'appeler `shred_path`
/// après avoir lancé `verify` avec succès.
pub fn lock(
    inputs: &[PathBuf],
    out: &Path,
    password: &str,
    opts: &LockOptions,
    mut progress: impl FnMut(u64),
) -> Result<Option<String>> {
    if inputs.is_empty() || password.is_empty() || !opts.kdf.valid() {
        return Err(Error::InvalidParams);
    }
    let salt: [u8; 16] = random();
    let file_key = Zeroizing::new(random::<32>());
    let mut header = Header {
        flags: if opts.recovery { FLAG_RECOVERY } else { 0 },
        kdf: opts.kdf,
        salt,
        stream_nonce: random(),
        pw_slot: [0; SLOT_LEN],
        rec_slot: [0; SLOT_LEN],
    };
    let aad = header.prefix_bytes();

    let kek = derive_kek(password, &salt, opts.kdf)?;
    header.pw_slot = wrap(&kek, &aad, &file_key)?;
    let mut recovery_text = None;
    if opts.recovery {
        let rk = Zeroizing::new(random::<32>());
        header.rec_slot = wrap(&rk, &aad, &file_key)?;
        recovery_text = Some(recovery_to_string(&rk));
    }

    // Écriture dans un fichier temporaire, renommé seulement si tout a réussi.
    let tmp = out.with_extension("sekury.part");
    let result = (|| -> Result<()> {
        let mut w = BufWriter::new(File::create(&tmp)?);
        header.write_to(&mut w)?;
        let enc = EncryptorBE32::<XChaCha20Poly1305>::new(
            Key::from_slice(&file_key[..]),
            GenericArray::from_slice(&header.stream_nonce),
        );
        let ew = EncryptWriter {
            inner: w,
            enc: Some(enc),
            aad,
            buf: Vec::with_capacity(CHUNK),
            done: 0,
            progress: &mut progress,
        };
        let mut tar = tar::Builder::new(ew);
        tar.follow_symlinks(false);
        for p in inputs {
            let name = file_name_of(p)?;
            if p.is_dir() {
                tar.append_dir_all(&name, p)?;
            } else {
                tar.append_path_with_name(p, &name)?;
            }
        }
        let ew = tar.into_inner()?;
        let w = ew.finish()?;
        w.into_inner().map_err(|e| Error::Io(e.into_error()))?.sync_all()?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            fs::rename(&tmp, out)?;
            Ok(recovery_text)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn open_payload(
    path: &Path,
    secret: &Secret,
) -> Result<DecryptReader<BufReader<File>>> {
    let mut f = BufReader::new(File::open(path)?);
    let header = Header::read_from(&mut f)?;
    let aad = header.prefix_bytes();
    let file_key = match secret {
        Secret::Password(pw) => {
            let kek = derive_kek(pw, &header.salt, header.kdf)?;
            unwrap_key(&kek, &aad, &header.pw_slot)?
        }
        Secret::Recovery(text) => {
            if header.flags & FLAG_RECOVERY == 0 {
                return Err(Error::NoRecoveryKey);
            }
            let rk = recovery_from_string(text)?;
            unwrap_key(&rk, &aad, &header.rec_slot)?
        }
    };
    let dec = DecryptorBE32::<XChaCha20Poly1305>::new(
        Key::from_slice(&file_key[..]),
        GenericArray::from_slice(&header.stream_nonce),
    );
    Ok(DecryptReader { inner: f, dec: Some(dec), aad, plain: Vec::new(), pos: 0 })
}

/// Vérifie que le fichier peut être entièrement relu avec ce secret
/// (à faire AVANT de supprimer les originaux).
pub fn verify(path: &Path, secret: &Secret) -> Result<()> {
    let mut r = open_payload(path, secret)?;
    io::copy(&mut r, &mut io::sink()).map_err(|e| if is_corrupt(&e) { Error::Corrupted } else { Error::Io(e) })?;
    Ok(())
}

/// Déverrouille `path` à côté du fichier `.sekury` (dans son dossier parent).
/// Refuse d'écraser un élément existant. Renvoie les éléments restaurés.
pub fn unlock(
    path: &Path,
    secret: &Secret,
    dest_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let r = open_payload(path, secret)?;
    // Extraction dans un dossier temporaire : rien n'apparaît si le fichier est abîmé.
    let tmp = dest_dir.join(format!(".sekury-tmp-{}", hex(&random::<6>())));
    fs::create_dir(&tmp)?;
    let result = (|| -> Result<Vec<PathBuf>> {
        let mut ar = tar::Archive::new(r);
        ar.set_preserve_permissions(false);
        ar.unpack(&tmp).map_err(|e| if is_corrupt(&e) { Error::Corrupted } else { Error::Io(e) })?;
        let mut names = Vec::new();
        for entry in fs::read_dir(&tmp)? {
            let name = entry?.file_name();
            if dest_dir.join(&name).exists() {
                return Err(Error::AlreadyExists(dest_dir.join(&name)));
            }
            names.push(name);
        }
        let mut restored = Vec::new();
        for name in names {
            let to = dest_dir.join(&name);
            fs::rename(tmp.join(&name), &to)?;
            restored.push(to);
        }
        Ok(restored)
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Suppression « au mieux » : écrase les fichiers avec des données aléatoires, puis les supprime.
/// ATTENTION : sur un SSD ou un disque avec journal/sauvegardes (OneDrive, historique des
/// fichiers…), l'effacement n'est pas garanti. L'interface doit le dire clairement.
pub fn shred_path(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for e in fs::read_dir(path)? {
            shred_path(&e?.path())?;
        }
        fs::remove_dir(path)
    } else {
        if meta.is_file() {
            let mut f = fs::OpenOptions::new().write(true).open(path)?;
            let mut left = meta.len();
            let mut buf = vec![0u8; 1 << 16];
            use chacha20poly1305::aead::rand_core::RngCore;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                OsRng.fill_bytes(&mut buf[..n]);
                f.write_all(&buf[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
        }
        fs::remove_file(path)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn fast() -> LockOptions {
        LockOptions { kdf: KdfParams { m_kib: 64, t: 1, p: 1 }, recovery: true }
    }

    fn sample_data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn roundtrip(size: usize) {
        let d = tempdir().unwrap();
        let src = d.path().join("doc.bin");
        fs::write(&src, sample_data(size)).unwrap();
        let out = d.path().join("doc.bin.sekury");
        lock(&[src.clone()], &out, "mot de passe solide", &fast(), |_| {}).unwrap();
        fs::remove_file(&src).unwrap();
        let restored = unlock(&out, &Secret::Password("mot de passe solide"), d.path()).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(fs::read(&src).unwrap(), sample_data(size));
    }

    #[test]
    fn roundtrip_sizes() {
        // 0, petit, juste sous / sur / pile à la taille d'un bloc, plusieurs blocs
        for s in [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17] {
            roundtrip(s);
        }
    }

    #[test]
    fn folder_roundtrip() {
        let d = tempdir().unwrap();
        let dir = d.path().join("Dossier");
        fs::create_dir_all(dir.join("sous")).unwrap();
        fs::write(dir.join("a.txt"), b"bonjour").unwrap();
        fs::write(dir.join("sous/b.bin"), sample_data(200_000)).unwrap();
        let out = d.path().join("Dossier.sekury");
        lock(&[dir.clone()], &out, "pw", &fast(), |_| {}).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        unlock(&out, &Secret::Password("pw"), d.path()).unwrap();
        assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"bonjour");
        assert_eq!(fs::read(dir.join("sous/b.bin")).unwrap(), sample_data(200_000));
    }

    #[test]
    fn wrong_password() {
        let d = tempdir().unwrap();
        let src = d.path().join("x.txt");
        fs::write(&src, b"secret").unwrap();
        let out = d.path().join("x.txt.sekury");
        lock(&[src.clone()], &out, "bon", &fast(), |_| {}).unwrap();
        fs::remove_file(&src).unwrap();
        assert!(matches!(
            unlock(&out, &Secret::Password("mauvais"), d.path()),
            Err(Error::WrongSecret)
        ));
        assert!(!src.exists());
    }

    #[test]
    fn recovery_key_works() {
        let d = tempdir().unwrap();
        let src = d.path().join("x.txt");
        fs::write(&src, b"secret").unwrap();
        let out = d.path().join("x.txt.sekury");
        let key = lock(&[src.clone()], &out, "bon", &fast(), |_| {}).unwrap().unwrap();
        assert_eq!(key.len(), 52 + 12); // 52 caractères + 12 tirets
        fs::remove_file(&src).unwrap();
        // tolère minuscules et espaces
        let sloppy = key.to_lowercase().replace('-', " ");
        unlock(&out, &Secret::Recovery(&sloppy), d.path()).unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"secret");
    }

    #[test]
    fn tampering_is_detected() {
        let d = tempdir().unwrap();
        let src = d.path().join("x.bin");
        fs::write(&src, sample_data(3 * CHUNK)).unwrap();
        let out = d.path().join("x.bin.sekury");
        lock(&[src.clone()], &out, "pw", &fast(), |_| {}).unwrap();
        let good = fs::read(&out).unwrap();
        verify(&out, &Secret::Password("pw")).unwrap();

        // un octet modifié au milieu
        let mut bad = good.clone();
        bad[HEADER_LEN + CHUNK + 100] ^= 1;
        fs::write(&out, &bad).unwrap();
        assert!(matches!(verify(&out, &Secret::Password("pw")), Err(Error::Corrupted)));

        // fichier tronqué pile sur une limite de bloc
        let cut = &good[..HEADER_LEN + 2 * (CHUNK + TAG)];
        fs::write(&out, cut).unwrap();
        assert!(matches!(verify(&out, &Secret::Password("pw")), Err(Error::Corrupted)));

        // en-tête modifié (paramètres) : l'enveloppe ne s'ouvre plus
        let mut bad = good.clone();
        bad[20] ^= 1; // sel
        fs::write(&out, &bad).unwrap();
        assert!(verify(&out, &Secret::Password("pw")).is_err());
    }

    #[test]
    fn refuses_overwrite_and_leaves_nothing() {
        let d = tempdir().unwrap();
        let src = d.path().join("x.txt");
        fs::write(&src, b"a").unwrap();
        let out = d.path().join("x.txt.sekury");
        lock(&[src.clone()], &out, "pw", &fast(), |_| {}).unwrap();
        // x.txt existe encore : la restauration doit refuser
        assert!(matches!(
            unlock(&out, &Secret::Password("pw"), d.path()),
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(fs::read(&src).unwrap(), b"a");
        let leftovers: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".sekury-tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn not_a_sekury_file() {
        let d = tempdir().unwrap();
        let p = d.path().join("y.sekury");
        fs::write(&p, b"coucou").unwrap();
        assert!(matches!(verify(&p, &Secret::Password("pw")), Err(Error::NotSekury)));
    }

    #[test]
    fn recovery_encoding_roundtrip() {
        let k: [u8; 32] = random();
        let s = recovery_to_string(&k);
        assert_eq!(*recovery_from_string(&s).unwrap(), k);
    }

    #[test]
    fn shred_removes() {
        let d = tempdir().unwrap();
        let dir = d.path().join("D");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("f"), sample_data(1000)).unwrap();
        shred_path(&dir).unwrap();
        assert!(!dir.exists());
    }
}
