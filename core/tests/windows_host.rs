//! Run on native Windows with TEMP in a private folder on a local NTFS volume.
#![cfg(windows)]

use omp_core::{sessions, windows_host};
use std::{fs, io, time::Duration};

#[test]
fn stopped_chat_keeps_its_authorized_dos_path_and_transcript() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let home = windows_host::canonicalize(temp.path())?;
    let profile = home.join(".omp").join("agent");
    let primary = profile.join("sessions");
    let managed = profile.join("companion").join("sessions");
    let bucket = managed.join("workspace");
    let journal = bucket.join("chat.jsonl");
    fs::create_dir_all(&bucket)?;
    let header = serde_json::json!({"type":"session","id":"chat","version":3,"cwd":home});
    fs::write(&journal, format!("{header}\n{}\n",
        r#"{"type":"message","id":"answer","message":{"role":"assistant","content":[{"type":"text","text":"Recovered reply"}]}}"#))?;
    let catalog = sessions::list_with_companion(&primary, &managed)?;
    assert_eq!(catalog.len(), 1);
    let chat = &catalog[0];
    assert_eq!(chat.id.as_str(), "chat");
    assert_eq!(chat.path.as_os_str(), journal.as_os_str());
    assert_eq!(sessions::load(chat)?.messages[0].text, "Recovered reply");
    let alias = managed.join("..").join("sessions");
    assert!(sessions::list_with_companion(&primary, &alias)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn administration_requires_one_server_and_a_bounded_reply() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = windows_host::canonicalize(temp.path())?;
    let mut pipe = windows_host::listen(&root, true)?;
    assert!(windows_host::listen(&root, true).is_err());
    let server = async {
        pipe.connect().await?;
        assert_eq!(windows_host::receive(&mut pipe, 16).await?, b"request");
        windows_host::send(&mut pipe, b"too large").await
    };
    let client = async {
        let error = windows_host::request(&root, b"request", 4).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error:?}");
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), async { tokio::try_join!(server, client) }).await??;
    Ok(())
}

#[test]
fn an_uncontested_lock_is_not_proof_of_exclusion() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("clients.lock");
    let client = fs::File::create_new(&path)?;
    assert!(windows_host::require_lock_contention(&path).is_err());
    client.try_lock_shared().unwrap();
    windows_host::require_lock_contention(&path)?;
    drop(client);
    assert!(windows_host::require_lock_contention(&path).is_err());
    Ok(())
}

#[test]
fn private_state_refuses_aliases_and_pins_the_replaced_file() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = windows_host::canonicalize(temp.path())?;
    windows_host::private_directory(&root)?;
    let path = root.join("original.json");
    let staged = root.join("staged.json");
    let alias = root.join("alias.json");
    fs::write(&path, "first")?;
    fs::write(&staged, "other")?;
    // Neither file is open: the destination's existence alone must reject the move.
    let conflict = windows_host::publish_write_through(&staged, &path, false).unwrap_err();
    assert_eq!(conflict.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path)?, b"first");
    let original = windows_host::private_file(&path)?;
    let revision = windows_host::info(&original)?.revision();
    fs::hard_link(&path, &alias)?;
    assert!(windows_host::private_file(&path).is_err());
    fs::remove_file(alias)?;
    let dir = omp_core::files::open_root(&root).ok_or(io::ErrorKind::PermissionDenied)?;
    let incoming = fs::OpenOptions::new().read(true).write(true).open(&staged)?;
    incoming.sync_all()?;
    // Match workspace approval: both the old registry and the staged file stay open.
    dir.rename("staged.json", &dir, "original.json")?;
    assert_eq!(fs::read(&path)?, b"other");
    let replacement = windows_host::inspect(&path, false, true)?;
    assert_ne!(revision, replacement.revision());
    assert_ne!(windows_host::info(&original)?.id, replacement.id);
    assert_eq!(windows_host::info(&incoming)?.id, replacement.id);
    assert_eq!(io::read_to_string(original)?, "first");
    Ok(())
}
