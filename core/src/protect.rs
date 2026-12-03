//! Protection « native » : le fichier garde son nom et son format, et demande le mot de passe
//! à l'ouverture dans n'importe quel lecteur (Chrome, Edge, Adobe, Word, Excel, PowerPoint…).
//!
//! - PDF : chiffrement AES-256 du standard PDF (via la bibliothèque `lopdf`).
//! - Word / Excel / PowerPoint (.docx .xlsx .pptx) : chiffrement « Agile » d'Office
//!   (AES-256, SHA-512, 100 000 itérations), selon la spécification publique MS-OFFCRYPTO.
//!
//! Limites : pas de clé de secours (le mot de passe est la seule clé), et la sécurité d'un PDF/Office
//! protégé dépend du lecteur qui l'ouvre. Pour tout le reste (photos, .txt, dossiers…), utiliser `.sekury`.

use crate::{random_bytes, Error, Result};
use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NativeKind {
    Pdf,
    Office,
}

/// Type de protection native possible pour ce fichier (d'après son extension).
pub fn native_kind(path: &Path) -> Option<NativeKind> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    match ext.as_str() {
        "pdf" => Some(NativeKind::Pdf),
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" => Some(NativeKind::Office),
        _ => None,
    }
}

/// Crée une copie protégée de `path` dans `out` (même format). L'original n'est pas touché.
pub fn protect_native(path: &Path, out: &Path, password: &str) -> Result<()> {
    protect_native_with(path, out, password, 100_000)
}

pub(crate) fn protect_native_with(path: &Path, out: &Path, password: &str, spin: u32) -> Result<()> {
    if password.is_empty() {
        return Err(Error::InvalidParams);
    }
    let tmp = out.with_extension("part");
    let result = match native_kind(path) {
        Some(NativeKind::Pdf) => protect_pdf(path, &tmp, password),
        Some(NativeKind::Office) => protect_office(path, &tmp, password, spin),
        None => Err(Error::Other("ce type de fichier n'a pas de protection native".into())),
    };
    match result {
        Ok(()) => {
            fs::rename(&tmp, out)?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// ------------------------------------------------------------------ PDF

fn protect_pdf(path: &Path, out: &Path, password: &str) -> Result<()> {
    use lopdf::encryption::crypt_filters::{Aes256CryptFilter, CryptFilter};
    use lopdf::{Document, EncryptionState, EncryptionVersion, Permissions};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let mut doc = Document::load(path).map_err(|e| Error::Other(format!("PDF illisible : {e}")))?;
    if doc.is_encrypted() {
        return Err(Error::Other("ce PDF est déjà protégé par un mot de passe".into()));
    }
    let key = random_bytes::<32>();
    let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
    let version = EncryptionVersion::V5 {
        encrypt_metadata: true,
        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
        file_encryption_key: &key,
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: password,
        user_password: password,
        permissions: Permissions::all(),
    };
    let state = EncryptionState::try_from(version)
        .map_err(|e| Error::Other(format!("chiffrement du PDF impossible : {e}")))?;
    doc.encrypt(&state)
        .map_err(|e| Error::Other(format!("chiffrement du PDF impossible : {e}")))?;
    doc.save(out)?;
    Ok(())
}

// ------------------------------------------------------------------ Office (ECMA-376 « Agile »)

const BLOCK_VERIFIER_INPUT: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const BLOCK_VERIFIER_VALUE: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];
const BLOCK_KEY_VALUE: [u8; 8] = [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6];
const BLOCK_HMAC_KEY: [u8; 8] = [0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6];
const BLOCK_HMAC_VALUE: [u8; 8] = [0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33];
const SEGMENT: usize = 4096;

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// AES-256-CBC sans remplissage ; `data` doit être un multiple de 16 octets.
fn aes_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() % 16 == 0);
    let mut buf = data.to_vec();
    let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, &iv[..16]).expect("clé et IV valides");
    enc.encrypt_padded_mut::<NoPadding>(&mut buf, data.len()).expect("taille multiple de 16");
    buf
}

fn pad16(mut v: Vec<u8>) -> Vec<u8> {
    while v.len() % 16 != 0 {
        v.push(0);
    }
    v
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// Hachage itéré du mot de passe (partagé par les trois clés dérivées).
fn password_hash(password: &str, salt: &[u8; 16], spin: u32) -> [u8; 64] {
    let mut h = sha512(&[salt, &utf16le(password)]);
    for i in 0..spin {
        h = sha512(&[&i.to_le_bytes(), &h]);
    }
    h
}

fn derive(h: &[u8; 64], block_key: &[u8; 8]) -> [u8; 32] {
    let d = sha512(&[h, block_key]);
    d[..32].try_into().unwrap()
}

fn lp4(s: &str) -> Vec<u8> {
    // UNICODE-LP-P4 : longueur (octets) + texte UTF-16 + remplissage à 4 octets
    let mut v = utf16le(s);
    let mut out = (v.len() as u32).to_le_bytes().to_vec();
    while v.len() % 4 != 0 {
        v.push(0);
    }
    out.extend(v);
    out
}

fn data_spaces() -> Vec<(&'static str, Vec<u8>)> {
    let ver = [1u16, 0, 1, 0, 1, 0];
    let ver_bytes: Vec<u8> = ver.iter().flat_map(|x| x.to_le_bytes()).collect();

    let mut version = lp4("Microsoft.Container.DataSpaces");
    version.extend(&ver_bytes);

    // DataSpaceMap : EncryptedPackage -> StrongEncryptionDataSpace
    let mut entry = Vec::new();
    entry.extend(1u32.to_le_bytes()); // nombre de composants
    entry.extend(0u32.to_le_bytes()); // type : flux
    entry.extend(lp4("EncryptedPackage"));
    entry.extend(lp4("StrongEncryptionDataSpace"));
    let mut map = Vec::new();
    map.extend(8u32.to_le_bytes());
    map.extend(1u32.to_le_bytes());
    map.extend(((entry.len() + 4) as u32).to_le_bytes());
    map.extend(&entry);

    // DataSpaceDefinition : StrongEncryptionDataSpace -> StrongEncryptionTransform
    let mut def = Vec::new();
    def.extend(8u32.to_le_bytes());
    def.extend(1u32.to_le_bytes());
    def.extend(lp4("StrongEncryptionTransform"));

    // Transform « Primary »
    let mut head = Vec::new();
    head.extend(1u32.to_le_bytes()); // type
    head.extend(lp4("{FF9A3F03-56EF-4613-BDD5-5A41C1D07246}"));
    let mut primary = Vec::new();
    primary.extend(((head.len() + 4) as u32).to_le_bytes()); // octets avant TransformName
    primary.extend(&head);
    primary.extend(lp4("Microsoft.Container.EncryptionTransform"));
    primary.extend(&ver_bytes);
    primary.extend(0u32.to_le_bytes()); // EncryptionName vide
    primary.extend(0u32.to_le_bytes()); // taille de bloc
    primary.extend(0u32.to_le_bytes()); // mode
    primary.extend(4u32.to_le_bytes()); // réservé

    vec![
        ("/\u{6}DataSpaces/Version", version),
        ("/\u{6}DataSpaces/DataSpaceMap", map),
        ("/\u{6}DataSpaces/DataSpaceInfo/StrongEncryptionDataSpace", def),
        ("/\u{6}DataSpaces/TransformInfo/StrongEncryptionTransform/\u{6}Primary", primary),
    ]
}

fn protect_office(path: &Path, out: &Path, password: &str, spin: u32) -> Result<()> {
    let plain = fs::read(path)?;

    let secret_key: [u8; 32] = random_bytes();
    let key_salt: [u8; 16] = random_bytes();
    let pw_salt: [u8; 16] = random_bytes();
    let verifier_input: [u8; 16] = random_bytes();

    // 1. contenu : segments de 4096 octets, chacun avec son IV
    let mut package = (plain.len() as u64).to_le_bytes().to_vec();
    for (i, chunk) in plain.chunks(SEGMENT).enumerate() {
        let iv = sha512(&[&key_salt, &(i as u32).to_le_bytes()]);
        package.extend(aes_cbc(&secret_key, &iv[..16], &pad16(chunk.to_vec())));
    }

    // 2. intégrité : HMAC-SHA512 de tout le flux chiffré
    let hmac_key: [u8; 64] = random_bytes();
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&hmac_key).expect("clé HMAC");
    mac.update(&package);
    let hmac_value = mac.finalize().into_bytes();
    let iv_k = sha512(&[&key_salt, &BLOCK_HMAC_KEY]);
    let iv_v = sha512(&[&key_salt, &BLOCK_HMAC_VALUE]);
    let enc_hmac_key = aes_cbc(&secret_key, &iv_k[..16], &hmac_key);
    let enc_hmac_value = aes_cbc(&secret_key, &iv_v[..16], &hmac_value);

    // 3. clé protégée par le mot de passe
    let h = password_hash(password, &pw_salt, spin);
    let enc_verifier_input = aes_cbc(&derive(&h, &BLOCK_VERIFIER_INPUT), &pw_salt, &verifier_input);
    let verifier_hash = sha512(&[&verifier_input]);
    let enc_verifier_value = aes_cbc(&derive(&h, &BLOCK_VERIFIER_VALUE), &pw_salt, &verifier_hash);
    let enc_key_value = aes_cbc(&derive(&h, &BLOCK_KEY_VALUE), &pw_salt, &secret_key);

    let xml = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n",
            "<encryption xmlns=\"http://schemas.microsoft.com/office/2006/encryption\" ",
            "xmlns:p=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\" ",
            "xmlns:c=\"http://schemas.microsoft.com/office/2006/keyEncryptor/certificate\">",
            "<keyData saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" ",
            "cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{ks}\"/>",
            "<dataIntegrity encryptedHmacKey=\"{hk}\" encryptedHmacValue=\"{hv}\"/>",
            "<keyEncryptors><keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\">",
            "<p:encryptedKey spinCount=\"{spin}\" saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" ",
            "cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{ps}\" ",
            "encryptedVerifierHashInput=\"{vi}\" encryptedVerifierHashValue=\"{vv}\" encryptedKeyValue=\"{kv}\"/>",
            "</keyEncryptor></keyEncryptors></encryption>"
        ),
        ks = B64.encode(key_salt),
        hk = B64.encode(&enc_hmac_key),
        hv = B64.encode(&enc_hmac_value),
        spin = spin,
        ps = B64.encode(pw_salt),
        vi = B64.encode(&enc_verifier_input),
        vv = B64.encode(&enc_verifier_value),
        kv = B64.encode(&enc_key_value),
    );
    let mut info = vec![0x04, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00];
    info.extend(xml.as_bytes());

    // 4. conteneur OLE (CFB)
    let io_err = |e: std::io::Error| Error::Io(e);
    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).map_err(io_err)?;
    comp.create_stream("/EncryptionInfo").map_err(io_err)?.write_all(&info).map_err(io_err)?;
    comp.create_stream("/EncryptedPackage").map_err(io_err)?.write_all(&package).map_err(io_err)?;
    comp.create_storage("/\u{6}DataSpaces").map_err(io_err)?;
    comp.create_storage("/\u{6}DataSpaces/DataSpaceInfo").map_err(io_err)?;
    comp.create_storage("/\u{6}DataSpaces/TransformInfo").map_err(io_err)?;
    comp.create_storage("/\u{6}DataSpaces/TransformInfo/StrongEncryptionTransform").map_err(io_err)?;
    for (name, bytes) in data_spaces() {
        comp.create_stream(name).map_err(io_err)?.write_all(&bytes).map_err(io_err)?;
    }
    comp.flush().map_err(io_err)?;
    let bytes = comp.into_inner().into_inner();
    fs::write(out, bytes)?;
    Ok(())
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(native_kind(Path::new("a.PDF")), Some(NativeKind::Pdf));
        assert_eq!(native_kind(Path::new("a.docx")), Some(NativeKind::Office));
        assert_eq!(native_kind(Path::new("a.xlsx")), Some(NativeKind::Office));
        assert_eq!(native_kind(Path::new("a.pptx")), Some(NativeKind::Office));
        assert_eq!(native_kind(Path::new("a.txt")), None);
        assert_eq!(native_kind(Path::new("a")), None);
    }

    #[test]
    fn lp4_padding() {
        assert_eq!(lp4("EncryptedPackage").len(), 4 + 32);
        assert_eq!(lp4("StrongEncryptionDataSpace").len(), 4 + 52);
    }

    /// Produit de vrais fichiers protégés pour la vérification indépendante (voir `tools/verify_protect.py`).
    /// Ne fait rien sans les variables d'environnement SEKURY_FIXTURES et SEKURY_OUT.
    #[test]
    fn export_samples() {
        let (Ok(fx), Ok(out)) = (std::env::var("SEKURY_FIXTURES"), std::env::var("SEKURY_OUT")) else {
            return;
        };
        fs::create_dir_all(&out).unwrap();
        let mut n = 0;
        for e in fs::read_dir(&fx).unwrap() {
            let p = e.unwrap().path();
            if native_kind(&p).is_some() {
                let dest = Path::new(&out).join(p.file_name().unwrap());
                protect_native_with(&p, &dest, "Mot de passe é€ 123", 100_000).unwrap();
                n += 1;
            }
        }
        assert!(n >= 4, "moins de 4 fichiers d'exemple trouvés");
    }
}
