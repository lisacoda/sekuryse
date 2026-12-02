# Sekuryse

Logiciel libre (licence MIT) pour verrouiller des fichiers et dossiers avec un mot de passe.
Windows d'abord, Mac ensuite. Aucun compte, aucun accès internet, aucune télémétrie.

## Principe

Les fichiers sont réellement **chiffrés** (pas simplement cachés) dans un fichier `.sekury`.

- Mot de passe -> clé : Argon2id (128 Mo, 3 passes)
- Chiffrement : XChaCha20-Poly1305, par blocs de 64 Kio, chaque bloc est authentifié
- Clé de secours optionnelle (52 caractères) pour récupérer les fichiers si le mot de passe est oublié
- Tout est fait avec les bibliothèques reconnues RustCrypto : aucune cryptographie maison

## Avertissements honnêtes

- **Ce code n'a pas été audité par un tiers.** Ne pas l'utiliser seul pour des secrets vitaux tant qu'un audit n'a pas eu lieu.
- Mot de passe oublié **et** clé de secours perdue = fichiers définitivement perdus. C'est voulu.
- La suppression sécurisée des originaux est « au mieux » : sur SSD, ou avec OneDrive / historique des fichiers, des copies peuvent subsister.
- Pendant que vous travaillez sur un fichier déverrouillé, Windows peut en garder des traces (fichiers récents, miniatures, indexation).

## Organisation

- `core/` : moteur de chiffrement (Rust) avec tests automatiques
- `app/` : application de bureau (Tauri + interface HTML/CSS/JS) qui utilise le moteur `core/`

## Tester le moteur

    cd core
    cargo test --release
