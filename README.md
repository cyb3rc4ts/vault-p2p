# VAULT (MVP en ligne de commande)

Messagerie P2P entre deux machines, avec historique chiffré sur disque.

## Compilation (Windows et Linux, Rust 1.91+)

    cargo test
    cargo build --release

## Utilisation
Sur chaque machine (binaire dans target/release) :

    vault init            # crée l'identité et affiche l'identifiant public
    vault listen <ID_B>   # machine A
    vault connect <ID_A>  # machine B
    vault history <ID>

Dans la discussion, tape `/quit` pour quitter.

Échangez les identifiants par un canal de confiance. Pour deux identités sur un même PC, définissez des VAULT_DIR différents.

## Code de destruction
`vault duress` enregistre un second code (12 caractères minimum). Saisi à la place du mot de passe, il écrase avec des données aléatoires puis supprime l'identité et les historiques, et affiche « mot de passe incorrect ». Irréversible. Sans effet sur les sauvegardes, les copies et la machine du contact ; sur SSD, l'écrasement physique n'est pas garanti.

## Architecture

### Zones de confiance

```mermaid
flowchart LR
  U((Toi)) -->|mot de passe, identifiant du contact| CLI
  subgraph trusted["Zone de confiance : ta machine, pendant l'exécution"]
    CLI["CLI (main.rs)<br/>session de discussion"] --> CORE["Stockage (store.rs)<br/>Argon2id, XChaCha20-Poly1305,<br/>code de destruction"]
    OS["Système d'exploitation<br/>aléa, verrous de fichiers"] --> CORE
  end
  subgraph untrusted["Zone non fiable : hors du programme"]
    DISQUE[/"Dossier de données<br/>fichiers chiffrés, mais copiables<br/>ou effaçables par un tiers"/]
    RELAIS[/"Relais et découverte iroh<br/>voient les métadonnées,<br/>pas le contenu"/]
    CONTACT[/"Machine du contact<br/>peut envoyer n'importe quoi<br/>et conserver les messages"/]
  end
  CORE <-->|uniquement des données chiffrées| DISQUE
  CLI <-->|QUIC/TLS 1.3 de bout en bout| RELAIS
  RELAIS <--> CONTACT
```

La connexion devient directe entre les deux machines quand le réseau le permet.

Points de conception à retenir :
- seul le contact dont tu as saisi l'identifiant (clé Ed25519) est accepté ;
- le texte reçu est affiché comme du texte, sans caractères de contrôle ni d'inversion, pour éviter la falsification du terminal ;
- chaque message de l'historique est authentifié avec son numéro d'ordre : une modification ou un réordonnancement est détecté, mais pas la suppression des derniers messages.

## Sécurité
- Transport : iroh (QUIC/TLS 1.3), pairs authentifiés par leur clé Ed25519.
- Disque : Argon2id pour le mot de passe, XChaCha20-Poly1305, clé HKDF-SHA-256 par contact.
- Métadonnées observables : les relais et services de découverte d'iroh (préréglage N0) peuvent voir adresses IP, identifiants et horaires, pas le contenu.

## Limites
Non audité. Pas de Double Ratchet (forward secrecy limitée à la session TLS, aucune pour l'historique), pas de trousseau système, pas d'accusé de réception. La suppression d'enregistrements en fin d'historique n'est pas détectée. Les messages en mémoire ne sont pas tous effacés.

## Pas encore fait
Interface Tauri, dead man's switch, rétention, fichiers, groupes, multi-appareils, SQLite.

## Licence

MIT, voir `LICENSE`.
