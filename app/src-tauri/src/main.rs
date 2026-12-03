#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use sekury_core::protect::{native_kind, protect_native};
use sekury_core::{lock, shred_path, unlock, verify, LockOptions, Secret};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

// ------------------------------------------------------------ utilitaires

/// (taille totale en octets, nombre de fichiers)
fn walk(p: &Path) -> (u64, u64) {
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if md.is_dir() {
        let (mut size, mut count) = (0, 0);
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                let (s, c) = walk(&e.path());
                size += s;
                count += c;
            }
        }
        (size, count)
    } else {
        (md.len(), 1)
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn unique_path(dir: &Path, base: &str, ext: &str) -> PathBuf {
    let mut p = dir.join(format!("{base}.{ext}"));
    let mut i = 2;
    while p.exists() {
        p = dir.join(format!("{base} ({i}).{ext}"));
        i += 1;
    }
    p
}

// ------------------------------------------------------------ coffre (liste locale)

#[derive(Serialize, Deserialize, Clone)]
struct VaultEntry {
    path: String,
    name: String,
    size: u64,
    locked_at: u64,
}

fn vault_file(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("vault.json"))
}

fn vault_load(app: &AppHandle) -> Vec<VaultEntry> {
    vault_file(app)
        .ok()
        .and_then(|f| fs::read_to_string(f).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn vault_save(app: &AppHandle, v: &[VaultEntry]) {
    if let Ok(f) = vault_file(app) {
        if let Ok(s) = serde_json::to_string_pretty(v) {
            let _ = fs::write(f, s);
        }
    }
}

// ------------------------------------------------------------ commandes

#[derive(Serialize)]
struct ItemInfo {
    path: String,
    name: String,
    is_dir: bool,
    size: u64,
    files: u64,
}

#[tauri::command]
fn describe_paths(paths: Vec<String>) -> Vec<ItemInfo> {
    paths
        .into_iter()
        .filter_map(|p| {
            let path = PathBuf::from(&p);
            let md = fs::symlink_metadata(&path).ok()?;
            let (size, files) = walk(&path);
            Some(ItemInfo {
                name: path.file_name()?.to_string_lossy().into_owned(),
                is_dir: md.is_dir(),
                path: p,
                size,
                files,
            })
        })
        .collect()
}

#[derive(Serialize)]
struct LockResult {
    out_path: String,
    recovery_key: Option<String>,
    /// éléments d'origine qui n'ont pas pu être supprimés
    delete_failures: Vec<String>,
}

#[derive(Serialize, Clone)]
struct Progress {
    done: u64,
    total: u64,
}

async fn lock_items(
    app: AppHandle,
    paths: Vec<String>,
    password: String,
    recovery: bool,
    delete_originals: bool,
) -> Result<LockResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let inputs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
        let first = inputs.first().ok_or("Aucun élément à verrouiller")?;
        let parent = first.parent().ok_or("Emplacement invalide")?;
        let out = if inputs.len() == 1 {
            let name = first.file_name().ok_or("Nom invalide")?.to_string_lossy().into_owned();
            unique_path(parent, &name, "sekury")
        } else {
            unique_path(parent, "Sekuryse", "sekury")
        };

        let total: u64 = inputs.iter().map(|p| walk(p).0).sum::<u64>().max(1);
        let emit_app = app.clone();
        let mut last_pct = -1i64;
        let opts = LockOptions { recovery, ..Default::default() };
        let recovery_key = lock(&inputs, &out, &password, &opts, move |done| {
            let pct = (done.min(total) * 100 / total) as i64;
            if pct != last_pct {
                last_pct = pct;
                let _ = emit_app.emit("sekury-progress", Progress { done: done.min(total), total });
            }
        })
        .map_err(|e| e.to_string())?;

        // On relit tout le fichier verrouillé AVANT de toucher aux originaux.
        if let Err(e) = verify(&out, &Secret::Password(&password)) {
            let _ = fs::remove_file(&out);
            return Err(format!("Vérification échouée, vos originaux n'ont pas été touchés ({e})"));
        }

        let mut entries = vault_load(&app);
        entries.retain(|e| e.path != out.to_string_lossy());
        entries.push(VaultEntry {
            path: out.to_string_lossy().into_owned(),
            name: out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size: fs::metadata(&out).map(|m| m.len()).unwrap_or(0),
            locked_at: now_secs(),
        });
        vault_save(&app, &entries);

        let mut delete_failures = Vec::new();
        if delete_originals {
            for p in &inputs {
                if shred_path(p).is_err() {
                    delete_failures.push(p.to_string_lossy().into_owned());
                }
            }
        }
        Ok(LockResult { out_path: out.to_string_lossy().into_owned(), recovery_key, delete_failures })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct NativeResult {
    name: String,
    out_path: Option<String>,
    error: Option<String>,
    deleted: bool,
}

#[derive(Serialize)]
struct ProtectResult {
    natives: Vec<NativeResult>,
    locked: Option<LockResult>,
}

/// Protège les éléments : les PDF et documents Office gardent leur format (si `native`),
/// tout le reste (dossiers, .txt, photos…) va dans un coffre .sekury.
#[tauri::command]
async fn protect_items(
    app: AppHandle,
    paths: Vec<String>,
    password: String,
    recovery: bool,
    delete_originals: bool,
    native: bool,
) -> Result<ProtectResult, String> {
    let (native_paths, rest): (Vec<String>, Vec<String>) = if native {
        paths.into_iter().partition(|p| native_kind(Path::new(p)).is_some())
    } else {
        (Vec::new(), paths)
    };

    let pw = password.clone();
    let natives = tauri::async_runtime::spawn_blocking(move || {
        native_paths
            .iter()
            .map(|p| {
                let src = PathBuf::from(p);
                let name = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let parent = src.parent().unwrap_or(Path::new("."));
                let stem = src.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let ext = src.extension().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let out = unique_path(parent, &format!("{stem} (protégé)"), &ext);
                match protect_native(&src, &out, &pw) {
                    Ok(()) => {
                        let deleted = delete_originals && shred_path(&src).is_ok();
                        NativeResult { name, out_path: Some(out.to_string_lossy().into_owned()), error: None, deleted }
                    }
                    Err(e) => NativeResult { name, out_path: None, error: Some(e.to_string()), deleted: false },
                }
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| e.to_string())?;

    let locked = if rest.is_empty() {
        None
    } else {
        Some(lock_items(app, rest, password, recovery, delete_originals).await?)
    };
    Ok(ProtectResult { natives, locked })
}

#[tauri::command]
async fn unlock_item(
    app: AppHandle,
    path: String,
    use_recovery: bool,
    secret: String,
    delete_container: bool,
) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(&path);
        let dest = p.parent().ok_or("Emplacement invalide")?;
        let s = if use_recovery { Secret::Recovery(&secret) } else { Secret::Password(&secret) };
        let restored = unlock(&p, &s, dest).map_err(|e| e.to_string())?;
        if delete_container {
            let _ = fs::remove_file(&p);
            let mut v = vault_load(&app);
            v.retain(|e| e.path != path);
            vault_save(&app, &v);
        }
        Ok(restored.iter().map(|r| r.to_string_lossy().into_owned()).collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn vault_list(app: AppHandle) -> Vec<VaultEntry> {
    let mut v = vault_load(&app);
    v.retain(|e| Path::new(&e.path).exists());
    for e in v.iter_mut() {
        if let Ok(m) = fs::metadata(&e.path) {
            e.size = m.len();
        }
    }
    vault_save(&app, &v);
    v.sort_by(|a, b| b.locked_at.cmp(&a.locked_at));
    v
}

/// Ajoute un fichier .sekury existant à la liste du coffre.
#[tauri::command]
fn vault_add(app: AppHandle, path: String) -> Result<(), String> {
    let p = Path::new(&path);
    let md = fs::metadata(p).map_err(|e| e.to_string())?;
    let mut v = vault_load(&app);
    if !v.iter().any(|e| e.path == path) {
        v.push(VaultEntry {
            name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            path,
            size: md.len(),
            locked_at: now_secs(),
        });
        vault_save(&app, &v);
    }
    Ok(())
}

/// Retire de la liste (ne supprime PAS le fichier).
#[tauri::command]
fn vault_forget(app: AppHandle, path: String) {
    let mut v = vault_load(&app);
    v.retain(|e| e.path != path);
    vault_save(&app, &v);
}

/// Chemins reçus au lancement (double-clic sur un .sekury, clic droit « Verrouiller avec Sekuryse »).
#[tauri::command]
fn launch_args() -> Vec<String> {
    std::env::args().skip(1).filter(|a| Path::new(a).exists()).collect()
}

/// Ouvre un fichier avec le programme par défaut de Windows (ou un dossier dans l'Explorateur).
#[tauri::command]
fn open_path(path: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer").arg(&path).spawn().map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("non pris en charge sur ce système".into())
    }
}

fn main() {
    tauri::Builder::default()
        // Une seule fenêtre : un second lancement (autre double-clic) envoie ses fichiers à la première.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            let paths: Vec<String> = argv.into_iter().skip(1).filter(|a| Path::new(a).exists()).collect();
            let _ = app.emit("open-paths", paths);
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            describe_paths,
            protect_items,
            unlock_item,
            vault_list,
            vault_add,
            vault_forget,
            launch_args,
            open_path
        ])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de Sekuryse");
}
