"use strict";
const T = window.__TAURI__;
const invoke = T.core.invoke;
const $ = (id) => document.getElementById(id);
const SVG_LOCK = '<svg viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>';
const SVG_FOLDER = '<svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>';
const SVG_FILE = '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/></svg>';
const SVG_EYE = '<svg viewBox="0 0 24 24"><path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const SVG_EYE_OFF = '<svg viewBox="0 0 24 24"><path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6 0 9.5 7 9.5 7a15 15 0 0 1-3 3.8M6.5 6.6C4 8.3 2.5 12 2.5 12S6 19 12 19a9.7 9.7 0 0 0 4.2-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';

// ---------- utilitaires
function el(tag, cls, html) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html != null) e.innerHTML = html;
  return e;
}
function fmtSize(n) {
  if (n < 1024) return n + " o";
  const u = ["Ko", "Mo", "Go", "To"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return (n >= 10 ? Math.round(n) : n.toFixed(1)).toString().replace(".", ",") + " " + u[i];
}
function fmtDate(s) {
  return new Date(s * 1000).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" });
}
function errText(e) { return typeof e === "string" ? e : (e && e.message) || "Une erreur est survenue"; }

// ---------- thème
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  document.querySelectorAll(".seg button").forEach((b) => b.classList.toggle("on", b.dataset.theme === t));
  try { localStorage.setItem("theme", t); } catch (_) {}
}
let saved = null;
try { saved = localStorage.getItem("theme"); } catch (_) {}
setTheme(saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => setTheme(b.dataset.theme)));

// ---------- navigation
function show(view) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("on", v.id === "view-" + view));
  const navView = view === "lock" ? "home" : view;
  document.querySelectorAll(".nav").forEach((n) => n.classList.toggle("on", n.dataset.view === navView));
  if (view === "vault") loadVault();
}
document.querySelectorAll(".nav").forEach((n) =>
  n.addEventListener("click", () => show(n.dataset.view === "home" && items.length ? "lock" : n.dataset.view)));

// ---------- bouton œil
document.querySelectorAll(".eye").forEach((b) => {
  const input = $(b.dataset.eye);
  b.innerHTML = SVG_EYE;
  b.addEventListener("click", () => {
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    b.innerHTML = hidden ? SVG_EYE_OFF : SVG_EYE;
    b.setAttribute("aria-label", hidden ? "Masquer le mot de passe" : "Afficher le mot de passe");
    input.focus();
  });
});

// ---------- sélection des éléments
let items = [];
async function addPaths(paths) {
  if (!paths || !paths.length) return;
  // un fichier .sekury (double-clic ou glissé) : on demande le mot de passe
  const sek = paths.find((p) => p.toLowerCase().endsWith(".sekury"));
  if (sek) {
    try { await invoke("vault_add", { path: sek }); } catch (_) {}
    openUnlock(sek, sek.split(/[\\/]/).pop());
    return;
  }
  const have = new Set(items.map((i) => i.path));
  const infos = await invoke("describe_paths", { paths: paths.filter((p) => !have.has(p)) });
  items = items.concat(infos);
  renderItems();
  show("lock");
}
function renderItems() {
  const box = $("items");
  box.innerHTML = "";
  if (!items.length) { show("home"); return; }
  items.forEach((it, idx) => {
    const row = el("div", "item");
    row.appendChild(el("span", "ico", it.is_dir ? SVG_FOLDER : SVG_FILE));
    const g = el("span", "grow");
    const n = el("div", "name"); n.textContent = it.name; n.title = it.path;
    const d = el("div", "muted small");
    d.textContent = it.is_dir ? `Dossier · ${it.files} fichier${it.files > 1 ? "s" : ""} · ${fmtSize(it.size)}` : `Fichier · ${fmtSize(it.size)}`;
    g.append(n, d);
    const x = el("button", "x", "×"); x.type = "button"; x.setAttribute("aria-label", "Retirer " + it.name);
    x.addEventListener("click", () => { items.splice(idx, 1); renderItems(); });
    row.append(g, x);
    box.appendChild(row);
  });
  updateNativeBox();
  const n = items.length;
  $("lock-btn").textContent = n > 1 ? `Verrouiller ${n} éléments` : "Verrouiller";
}
const NATIVE_RE = /\.(pdf|docx|xlsx|pptx|docm|xlsm|pptm)$/i;
let nativeShown = false;
function updateNativeBox() {
  const has = items.some((i) => !i.is_dir && NATIVE_RE.test(i.name));
  $("native-box").hidden = !has;
  // première apparition : on décoche la suppression des originaux par prudence
  if (has && !nativeShown) { $("opt-delete").checked = false; }
  if (!has) { $("opt-delete").checked = true; }
  nativeShown = has;
}
async function pick(directory) {
  const r = await T.dialog.open({ multiple: true, directory });
  if (r) await addPaths(Array.isArray(r) ? r : [r]);
}
$("pick-files").onclick = () => pick(false);
$("pick-folder").onclick = () => pick(true);
$("add-files").onclick = () => pick(false);
$("add-folder").onclick = () => pick(true);
$("clear-items").onclick = () => { items = []; renderItems(); };

// glisser-déposer
T.webview.getCurrentWebview().onDragDropEvent((e) => {
  const t = e.payload.type;
  if (t === "over" || t === "enter") $("drop").classList.add("over");
  else if (t === "drop") { $("drop").classList.remove("over"); if ($("dlg-unlock").hidden) addPaths(e.payload.paths); }
  else $("drop").classList.remove("over");
});

// ---------- mot de passe
function strength(pw) {
  if (pw.length < 8) return 0;
  let classes = 0;
  if (/[a-z]/.test(pw)) classes++;
  if (/[A-Z]/.test(pw)) classes++;
  if (/[0-9]/.test(pw)) classes++;
  if (/[^A-Za-z0-9]/.test(pw)) classes++;
  const words = pw.trim().split(/\s+/).length;
  let score = 1;
  if (pw.length >= 12 && classes >= 2) score = 2;
  if (pw.length >= 16 || (words >= 3 && pw.length >= 14)) score = 3;
  if (pw.length >= 20 && (classes >= 2 || words >= 4)) score = 4;
  if (/^(.)\1+$/.test(pw) || /^(0123|1234|abcd|azerty|qwerty|password|motdepasse)/i.test(pw)) score = Math.min(score, 1);
  return score;
}
const LABELS = ["Trop court (8 caractères minimum).", "Faible. Allongez-le.", "Correct.", "Solide.", "Très solide."];
$("pw1").addEventListener("input", () => {
  const s = strength($("pw1").value);
  document.querySelectorAll(".meter span").forEach((sp, i) => sp.classList.toggle("on", i < s));
  $("meter-text").innerHTML = "";
  if ($("pw1").value) { const b = el("b"); b.textContent = LABELS[s]; b.style.color = "var(--ink)"; $("meter-text").append(b); }
  else $("meter-text").textContent = "Utilisez une phrase longue : c’est la meilleure protection.";
});

// ---------- verrouillage
function resetLockForm() {
  $("pw1").value = ""; $("pw2").value = "";
  $("pw1").dispatchEvent(new Event("input"));
  $("pw-error").hidden = true;
  nativeShown = false;
  $("native-box").hidden = true;
  $("opt-delete").checked = true;
}
$("lock-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const pw = $("pw1").value;
  const err = $("pw-error");
  err.hidden = false;
  if (pw.length < 8) { err.textContent = "Le mot de passe doit faire au moins 8 caractères."; return; }
  if (pw !== $("pw2").value) { err.textContent = "Les deux mots de passe sont différents."; return; }
  err.hidden = true;

  const dlg = $("dlg-progress");
  $("bar").style.width = "0%";
  $("bar").parentElement.classList.remove("indet");
  $("prog-text").textContent = "Préparation… Ne fermez pas Sekuryse.";
  dlg.hidden = false;
  const unlisten = await T.event.listen("sekury-progress", (e) => {
    const { done, total } = e.payload;
    const pct = Math.round((done * 100) / total);
    $("bar").style.width = pct + "%";
    $("prog-text").textContent = `${pct} % · ${fmtSize(done)} sur ${fmtSize(total)}`;
  });
  try {
    const res = await invoke("protect_items", {
      paths: items.map((i) => i.path),
      password: pw,
      recovery: $("opt-recovery").checked,
      deleteOriginals: $("opt-delete").checked,
      native: $("opt-native").checked && !$("native-box").hidden,
    });
    dlg.hidden = true;
    showDone(res);
    items = [];
    resetLockForm();
    renderItemsSilently();
  } catch (e) {
    dlg.hidden = true;
    err.hidden = false;
    err.textContent = errText(e);
  } finally {
    unlisten();
  }
});
function renderItemsSilently() { $("items").innerHTML = ""; }

let lastHadVault = false;
function showDone(res) {
  const locked = res.locked;
  lastHadVault = !!locked;
  const parts = [];
  if (res.natives.length) parts.push(`${res.natives.filter((n) => n.out_path).length} document(s) protégé(s) en gardant leur format`);
  if (locked) parts.push(`coffre ${locked.out_path.split(/[\\/]/).pop()} créé`);
  $("done-text").textContent = parts.join(" · ") + ". Les nouveaux fichiers sont à côté de vos originaux.";

  const nb = $("done-natives");
  nb.innerHTML = "";
  nb.hidden = !res.natives.length;
  res.natives.forEach((n) => {
    const row = el("div", "vrow");
    row.appendChild(el("span", "ico", SVG_LOCK));
    const g = el("span"); g.style.cssText = "flex:1;min-width:0";
    const t = el("div"); t.style.cssText = "font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap";
    t.textContent = n.out_path ? n.out_path.split(/[\\/]/).pop() : n.name;
    const d = el("div", n.error ? "error small" : "muted small");
    d.textContent = n.error ? n.error : "Protégé. Ouvrez-le pour tester : le code est demandé." + (n.deleted ? " Original supprimé." : "");
    g.append(t, d); row.appendChild(g); nb.appendChild(row);
  });

  const rk = $("done-recovery");
  const key = locked && locked.recovery_key;
  rk.hidden = !key;
  $("rk-noted").checked = false;
  $("copy-ok").textContent = "";
  if (key) $("rk").textContent = key;
  const failures = locked ? locked.delete_failures : [];
  const w = $("done-warn");
  w.hidden = !failures.length;
  if (failures.length) w.textContent = "Certains originaux n’ont pas pu être supprimés. Supprimez-les vous-même : " + failures.join(", ");
  updateDoneBtn();
  $("dlg-done").hidden = false;
  $("done-close").focus();
}
function updateDoneBtn() {
  const need = !$("done-recovery").hidden && !$("rk-noted").checked;
  $("done-close").disabled = need;
}
$("rk-noted").addEventListener("change", updateDoneBtn);
$("copy-rk").onclick = async () => {
  try { await navigator.clipboard.writeText($("rk").textContent); $("copy-ok").textContent = "Copiée. Collez-la dans un endroit sûr, puis videz le presse-papiers."; }
  catch (_) { $("copy-ok").textContent = "Copie impossible : sélectionnez la clé et copiez-la à la main."; }
};
$("done-close").onclick = () => { $("rk").textContent = ""; $("dlg-done").hidden = true; show(lastHadVault ? "vault" : "home"); };

// ---------- coffre
async function loadVault() {
  const list = await invoke("vault_list");
  const box = $("vault-list");
  box.innerHTML = "";
  $("vault-count").textContent = list.length ? `${list.length} élément${list.length > 1 ? "s" : ""} verrouillé${list.length > 1 ? "s" : ""} sur cet ordinateur` : "";
  if (!list.length) { box.appendChild(el("div", "empty", "Rien ici pour l’instant. Les fichiers que vous verrouillez apparaîtront ici.")); return; }
  list.forEach((v) => {
    const row = el("div", "vrow");
    row.appendChild(el("span", "ico", SVG_LOCK));
    const g = el("span", "grow", ""); g.style.flex = "1"; g.style.minWidth = "0";
    const n = el("div", "name"); n.textContent = v.name; n.title = v.path; n.style.cssText = "font-size:17px;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap";
    const d = el("div", "muted small"); d.textContent = `${fmtSize(v.size)} · ${fmtDate(v.locked_at)}`;
    g.append(n, d);
    const forget = el("button", "x", "×"); forget.type = "button";
    forget.title = "Retirer de la liste (le fichier n’est pas supprimé)";
    forget.setAttribute("aria-label", "Retirer de la liste " + v.name);
    forget.onclick = async () => { await invoke("vault_forget", { path: v.path }); loadVault(); };
    const go = el("button", "btn primary sm", "Déverrouiller");
    go.onclick = () => openUnlock(v.path, v.name);
    row.append(g, go, forget);
    box.appendChild(row);
  });
}
$("open-sekury").onclick = async () => {
  const r = await T.dialog.open({ multiple: false, directory: false, filters: [{ name: "Fichiers Sekuryse", extensions: ["sekury"] }] });
  if (!r) return;
  const p = Array.isArray(r) ? r[0] : r;
  await invoke("vault_add", { path: p });
  openUnlock(p, p.split(/[\\/]/).pop());
};

// ---------- déverrouillage
let unlockPath = null;
function openUnlock(path, name) {
  unlockPath = path;
  $("unlock-name").textContent = name;
  $("unlock-secret").value = "";
  $("unlock-secret").type = "password";
  $("use-recovery").checked = false;
  $("del-container").checked = false;
  $("open-after").checked = true;
  $("unlock-error").hidden = true;
  $("unlock-label").textContent = "Mot de passe";
  $("unlock-go").disabled = false;
  $("dlg-unlock").hidden = false;
  $("unlock-secret").focus();
}
$("use-recovery").addEventListener("change", () => {
  $("unlock-label").textContent = $("use-recovery").checked ? "Clé de secours (52 caractères)" : "Mot de passe";
  $("unlock-secret").value = "";
});
$("unlock-cancel").onclick = () => { $("dlg-unlock").hidden = true; $("unlock-secret").value = ""; };
$("unlock-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const err = $("unlock-error");
  err.hidden = true;
  $("unlock-go").disabled = true;
  $("unlock-go").textContent = "Déverrouillage…";
  try {
    const restored = await invoke("unlock_item", {
      path: unlockPath,
      useRecovery: $("use-recovery").checked,
      secret: $("unlock-secret").value,
      deleteContainer: $("del-container").checked,
    });
    $("unlock-secret").value = "";
    $("dlg-unlock").hidden = true;
    if ($("open-after").checked && restored.length) { try { await invoke("open_path", { path: restored[0] }); } catch (_) {} }
    show("vault");
    const names = restored.map((r) => r.split(/[\\/]/).pop()).join(", ");
    $("vault-count").textContent = `Déverrouillé : ${names}`;
  } catch (e) {
    err.hidden = false;
    err.textContent = errText(e);
  } finally {
    $("unlock-go").disabled = false;
    $("unlock-go").textContent = "Déverrouiller";
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("dlg-unlock").hidden) $("unlock-cancel").click();
});

// ---------- fichiers reçus du système (double-clic, clic droit, 2e lancement)
T.event.listen("open-paths", (e) => addPaths(e.payload));
invoke("launch_args").then((p) => { if (p && p.length) addPaths(p); });
