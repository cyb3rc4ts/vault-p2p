mod store;

use anyhow::{bail, ensure, Context, Result};
use iroh::{endpoint::{presets, RecvStream, SendStream}, Endpoint, EndpointId, SecretKey};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const ALPN: &[u8] = b"vault/chat/1";
const MAX: usize = 64 * 1024;

async fn send(s: &mut SendStream, msg: &str) -> Result<()> {
    ensure!(msg.len() <= MAX, "message trop long");
    s.write_all(&(msg.len() as u32).to_be_bytes()).await?;
    s.write_all(msg.as_bytes()).await?;
    Ok(())
}

async fn recv(r: &mut RecvStream) -> Result<String> {
    let mut len = [0; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= MAX, "trame trop grande");
    let mut buf = vec![0; len];
    r.read_exact(&mut buf).await?;
    Ok(String::from_utf8(buf)?)
}

/// Empêche un correspondant d'injecter des séquences de contrôle dans le terminal.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(std::env::var("VAULT_DIR").unwrap_or_else(|_| "vault-data".into()));
    let cmd = args.first().map(String::as_str).unwrap_or("");
    if !matches!(cmd, "init" | "id" | "listen" | "connect" | "history" | "duress") {
        bail!("usage : vault init | id | listen <ID> | connect <ID> | history <ID> | duress");
    }
    let peer = match cmd {
        "listen" | "connect" | "history" => {
            let id = args.get(1).context("identifiant du contact manquant")?;
            Some(id.parse::<EndpointId>().context("identifiant du contact invalide")?)
        }
        _ => None,
    };
    let exists = dir.join("identity.vault").exists();
    ensure!(cmd != "init" || !exists, "une identité existe déjà dans {}", dir.display());
    ensure!(cmd == "init" || exists, "aucune identité : lance d'abord `vault init`");
    let password = Zeroizing::new(rpassword::prompt_password("Mot de passe : ")?);
    let secret = if cmd == "init" {
        let again = Zeroizing::new(rpassword::prompt_password("Confirmer : ")?);
        ensure!(*password == *again, "les mots de passe diffèrent");
        store::create_identity(&dir, &password)?
    } else {
        store::unlock(&dir, &password)?
    };
    if cmd == "duress" {
        let code = Zeroizing::new(rpassword::prompt_password("Code de destruction : ")?);
        let again = Zeroizing::new(rpassword::prompt_password("Confirmer : ")?);
        ensure!(*code == *again, "les codes diffèrent");
        store::set_duress(&dir, &password, &code)?;
        println!("Code enregistré. Le saisir à la place du mot de passe détruit tout, sans retour possible.");
        return Ok(());
    }
    let key = SecretKey::from_bytes(&secret);
    let Some(peer) = peer else {
        println!("Ton identifiant public : {}", key.public());
        return Ok(());
    };
    ensure!(peer != key.public(), "c'est ton propre identifiant : utilise celui du contact");
    let (mut history, old) = store::History::load(&dir, &secret, &peer.to_string())?;
    old.iter().for_each(|m| println!("{}", clean(m)));
    if cmd == "history" {
        return Ok(());
    }

    let endpoint = Endpoint::builder(presets::N0).secret_key(key).alpns(vec![ALPN.to_vec()]).bind().await?;
    if tokio::time::timeout(Duration::from_secs(10), endpoint.online()).await.is_err() {
        println!("Aucun relais joignable : la connexion risque d'échouer.");
    }
    let (conn, mut tx, mut rx) = if cmd == "connect" {
        let conn = endpoint.connect(peer, ALPN).await?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        send(&mut tx, "").await?; // rend le flux visible côté récepteur
        recv(&mut rx).await.context("refusé : le contact attend-il bien ton identifiant ?")?;
        (conn, tx, rx)
    } else {
        println!("En attente du contact...");
        loop {
            let incoming = endpoint.accept().await.context("endpoint fermé")?;
            let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), incoming).await else { continue };
            // Authentification : seul le contact attendu est accepté.
            if conn.remote_id() != peer {
                conn.close(1u32.into(), b"refuse");
                continue;
            }
            let hello = async {
                let (mut tx, mut rx) = conn.accept_bi().await?;
                recv(&mut rx).await?;
                send(&mut tx, "").await?;
                anyhow::Ok((tx, rx))
            };
            let Ok(Ok((tx, rx))) = tokio::time::timeout(Duration::from_secs(10), hello).await else { continue };
            break (conn, tx, rx);
        }
    };
    println!("Connecté, chiffré de bout en bout. Tape /quit pour quitter.");

    // La lecture réseau a sa propre tâche : read_exact ne doit pas être annulé.
    let (queue, mut inbox) = tokio::sync::mpsc::channel(32);
    tokio::spawn(async move {
        while let Ok(m) = recv(&mut rx).await {
            if queue.send(m).await.is_err() { break; }
        }
    });
    let (outbox, mut pending) = tokio::sync::mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(m) = pending.recv().await {
            if send(&mut tx, &m).await.is_err() { return false; }
        }
        // vrai seulement si le contact a accusé réception de tout
        tx.finish().is_ok() && matches!(tx.stopped().await, Ok(None))
    });
    let mut quit = false;
    let (typed, mut lines) = tokio::sync::mpsc::channel(32);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            if typed.blocking_send(line).is_err() { break; }
        }
    });
    loop {
        tokio::select! {
            line = lines.recv() => {
                let Some(line) = line else { quit = true; break };
                let line = match line {
                    Ok(l) => l,
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData => { println!("Saisie non UTF-8 ignorée."); continue; }
                    Err(e) => return Err(e.into()),
                };
                if line.is_empty() { continue; }
                if line == "/quit" { quit = true; break; }
                if line.len() > MAX - 16 { println!("Message trop long."); continue; }
                if outbox.send(line.clone()).is_err() {
                    println!("Contact déconnecté, message non envoyé.");
                    break;
                }
                history.append(&format!("moi : {line}"))?;
            }
            _ = tokio::signal::ctrl_c() => { quit = true; break }
            msg = inbox.recv() => {
                let Some(msg) = msg else { println!("Contact déconnecté."); break };
                let entry = format!("contact : {}", clean(&msg));
                println!("{entry}");
                history.append(&entry)?;
            }
        }
    }
    drop(outbox);
    let drain = async {
        while let Some(msg) = inbox.recv().await {
            let entry = format!("contact : {}", clean(&msg));
            println!("{entry}");
            history.append(&entry)?;
        }
        anyhow::Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(5), drain).await {
        Ok(result) => result?,
        Err(_) => println!("Le contact ne répond plus."),
    }
    if !matches!(tokio::time::timeout(Duration::from_secs(5), writer).await, Ok(Ok(true))) {
        println!("Livraison des derniers messages non confirmée.");
    }
    if !quit {
        // celui qui quitte ferme la connexion
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    }
    conn.close(0u32.into(), b"fin");
    endpoint.close().await;
    Ok(())
}
