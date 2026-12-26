//! Stockage chiffré : identité (Argon2id) et historique (une clé HKDF par contact).
use anyhow::{anyhow, ensure, Result};
use argon2::Argon2;
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|e| anyhow!("aléa : {e}"))?;
    Ok(b)
}

fn seal(key: &Key, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<24>()?;
    let ct = XChaCha20Poly1305::new((&**key).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("échec du chiffrement"))?;
    Ok([&nonce[..], &ct].concat())
}

fn open(key: &Key, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(data.len() > 24, "données tronquées");
    let (nonce, ct) = data.split_at(24);
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("mot de passe incorrect ou données altérées"))
}

fn derive(password: &str, salt: &[u8]) -> Result<Key> {
    let mut key = Key::default();
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| anyhow!("Argon2 : {e}"))?;
    Ok(key)
}

pub fn create_identity(dir: &Path, password: &str) -> Result<Key> {
    ensure!(password.chars().count() >= 12, "mot de passe : 12 caractères minimum");
    fs::create_dir_all(dir)?;
    let secret = Zeroizing::new(random::<32>()?);
    let salt = random::<16>()?;
    let sealed = seal(&derive(password, &salt)?, &*secret, b"identity")?;
    // create_new : ne jamais écraser une identité existante
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(dir.join("identity.vault"))?;
    if let Err(e) = f.write_all(&[&salt[..], &sealed].concat()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(dir.join("identity.vault"));
        return Err(e.into());
    }
    Ok(secret)
}

pub fn unlock(dir: &Path, password: &str) -> Result<Key> {
    let result = open_identity(dir, password);
    if result.is_err() && is_duress(dir, password) {
        wipe(dir)?;
        // même message qu'un mot de passe faux
        return Err(anyhow!("mot de passe incorrect ou données altérées"));
    }
    result
}

/// Enregistre le code de destruction (le vrai mot de passe est exigé).
pub fn set_duress(dir: &Path, password: &str, code: &str) -> Result<()> {
    open_identity(dir, password)?;
    ensure!(code.chars().count() >= 12, "code de destruction : 12 caractères minimum");
    ensure!(code != password, "le code doit être différent du mot de passe");
    let salt = random::<16>()?;
    let sealed = seal(&derive(code, &salt)?, b"duress", b"duress")?;
    fs::write(dir.join("duress.vault"), [&salt[..], &sealed].concat())?;
    Ok(())
}

fn is_duress(dir: &Path, code: &str) -> bool {
    let Ok(data) = fs::read(dir.join("duress.vault")) else { return false };
    data.len() > 16 && derive(code, &data[..16]).is_ok_and(|k| open(&k, &data[16..], b"duress").is_ok())
}

/// Écrase avec des bits aléatoires puis supprime les seuls fichiers de VAULT.
fn wipe(dir: &Path) -> Result<()> {
    let mut files = vec![dir.join("identity.vault")]; // la clé d'abord
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let id = name.split('.').next().unwrap_or("");
        let history = id.len() >= 52
            && id.chars().all(|c| c.is_ascii_alphanumeric())
            && [".log", ".lock", ".corrompu"].iter().any(|e| name.ends_with(e));
        if history {
            files.push(path);
        }
    }
    files.push(dir.join("duress.vault"));
    let mut failed = false;
    for path in files {
        // un échec sur un fichier n'arrête pas la destruction des autres
        let _ = overwrite(&path);
        failed |= fs::remove_file(&path).is_err();
    }
    ensure!(!failed, "mot de passe incorrect ou données altérées");
    Ok(())
}

fn overwrite(path: &Path) -> Result<()> {
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    let mut left = f.metadata()?.len() as usize;
    while left > 0 {
        let noise = random::<4096>()?;
        let n = left.min(noise.len());
        f.write_all(&noise[..n])?;
        left -= n;
    }
    f.sync_all()?;
    Ok(())
}

fn open_identity(dir: &Path, password: &str) -> Result<Key> {
    let data = fs::read(dir.join("identity.vault"))?;
    ensure!(data.len() > 16, "identité corrompue");
    let plain = open(&derive(password, &data[..16])?, &data[16..], b"identity")?;
    let mut secret = Key::default();
    ensure!(plain.len() == 32, "identité corrompue");
    secret.copy_from_slice(&plain);
    Ok(secret)
}

pub struct History { path: std::path::PathBuf, key: Key, count: u64, _lock: fs::File }

impl History {
    pub fn load(dir: &Path, secret: &Key, peer: &str) -> Result<(Self, Vec<String>)> {
        ensure!(peer.chars().all(|c| c.is_ascii_alphanumeric()), "identifiant invalide");
        let mut key = Key::default();
        Hkdf::<Sha256>::new(Some(b"vault-history-v1"), &**secret)
            .expand(peer.as_bytes(), &mut *key)
            .map_err(|_| anyhow!("HKDF"))?;
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(format!("{peer}.lock")))?;
        lock.try_lock().map_err(|_| anyhow!("cette discussion est déjà ouverte dans une autre fenêtre"))?;
        let path = dir.join(format!("{peer}.log"));
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
        let (mut rest, mut messages, mut count) = (&data[..], vec![], 0u64);
        while !rest.is_empty() {
            let complete = rest.split_first_chunk::<4>()
                .map(|(len, tail)| (u32::from_be_bytes(*len) as usize, tail))
                .filter(|(len, tail)| *len <= tail.len());
            let Some((len, tail)) = complete else {
                fs::copy(&path, path.with_extension(format!("{}.corrompu", data.len())))?;
                fs::OpenOptions::new().write(true).open(&path)?.set_len((data.len() - rest.len()) as u64)?;
                eprintln!("Fin d'historique incomplète écartée (copie gardée en .corrompu).");
                break;
            };
            let plain = open(&key, &tail[..len], &count.to_be_bytes())?;
            messages.push(String::from_utf8_lossy(&plain).into_owned());
            rest = &tail[len..];
            count += 1;
        }
        Ok((Self { path, key, count, _lock: lock }, messages))
    }

    pub fn append(&mut self, message: &str) -> Result<()> {
        // Le numéro d'ordre est authentifié : un réordonnancement est détecté.
        let sealed = seal(&self.key, message.as_bytes(), &self.count.to_be_bytes())?;
        let record = [&(sealed.len() as u32).to_be_bytes()[..], &sealed].concat();
        fs::OpenOptions::new().create(true).append(true).open(&self.path)?.write_all(&record)?;
        self.count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toute_alteration_donne_une_erreur_ou_un_debut_fidele() {
        let dir = std::env::temp_dir().join(format!("vault-{}", u64::from_le_bytes(random().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let secret = Key::default();
        let sent = ["un", "deux", "trois"];
        let mut h = History::load(&dir, &secret, "p").unwrap().0;
        sent.iter().for_each(|m| h.append(m).unwrap());
        drop(h);
        let path = dir.join("p.log");
        let good = fs::read(&path).unwrap();
        let cuts = (0..good.len()).map(|n| good[..n].to_vec());
        let flips = (0..good.len() * 8).map(|i| {
            let mut bad = good.clone();
            bad[i / 8] ^= 1 << (i % 8);
            bad
        });
        for bad in cuts.chain(flips) {
            fs::write(&path, bad).unwrap();
            if let Ok((_, got)) = History::load(&dir, &secret, "p") {
                assert!(got.len() <= sent.len() && got.iter().zip(sent).all(|(a, b)| a == b));
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn code_de_destruction() {
        let dir = std::env::temp_dir().join(format!("vault-{}", u64::from_le_bytes(random().unwrap())));
        let (pass, code) = ("mot de passe solide", "tout doit disparaitre");
        let secret = create_identity(&dir, pass).unwrap();
        assert!(set_duress(&dir, pass, pass).is_err());
        assert!(set_duress(&dir, pass, "court").is_err());
        assert!(set_duress(&dir, "mauvais mot de passe", code).is_err());
        set_duress(&dir, pass, code).unwrap();
        let peer = "a".repeat(64);
        History::load(&dir, &secret, &peer).unwrap().0.append("secret").unwrap();
        fs::write(dir.join("notes.log"), "à garder").unwrap();
        assert!(unlock(&dir, "mauvais mot de passe").is_err());
        assert!(unlock(&dir, pass).is_ok()); // rien n'a été détruit

        let spy = dir.join("spy"); // lien physique : montre le contenu après écrasement
        fs::hard_link(dir.join("identity.vault"), &spy).unwrap();
        let before = fs::read(&spy).unwrap();
        assert!(unlock(&dir, code).is_err());
        let after = fs::read(&spy).unwrap();
        assert!(after.len() == before.len() && after != before);
        for name in ["identity.vault".into(), "duress.vault".into(), format!("{peer}.log"), format!("{peer}.lock")] {
            assert!(!dir.join(&name).exists(), "{name}");
        }
        assert_eq!(fs::read_to_string(dir.join("notes.log")).unwrap(), "à garder");
        assert!(unlock(&dir, pass).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn chiffrement_mot_de_passe_et_alteration() {
        let dir = std::env::temp_dir().join(format!("vault-{}", u64::from_le_bytes(random().unwrap())));
        let secret = create_identity(&dir, "mot de passe solide").unwrap();
        assert!(create_identity(&dir, "mot de passe solide").is_err());
        assert_eq!(*unlock(&dir, "mot de passe solide").unwrap(), *secret);
        assert!(unlock(&dir, "mauvais mot de passe").is_err());

        let (mut h, _) = History::load(&dir, &secret, "abc").unwrap();
        h.append("très secret").unwrap();
        assert!(History::load(&dir, &secret, "abc").is_err()); // verrouillé
        drop(h);
        // écriture interrompue : le début reste lisible
        fs::OpenOptions::new().append(true).open(dir.join("abc.log")).unwrap().write_all(&[0, 0, 1]).unwrap();
        assert_eq!(History::load(&dir, &secret, "abc").unwrap().1, ["très secret"]);
        let path = dir.join("abc.log");
        let mut raw = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("secret"));
        *raw.last_mut().unwrap() ^= 1;
        fs::write(&path, raw).unwrap();
        assert!(History::load(&dir, &secret, "abc").is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
