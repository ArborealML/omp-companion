//! Persistent identity for the hub-to-client TLS channel. Call `Identity::load`
//! under the device registry lock, before exposing the hub on the network.
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

#[cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt};

#[cfg(windows)]
use omp_core::windows_host;

use omp_core::verified_transport::{SERVER_NAME, fingerprint};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsAcceptor;

const IDENTITY: &str = "verified-identity.json";
const PIN: &str = "verified-identity.pin";
const MAX_IDENTITY: u64 = 16 * 1024;

#[derive(Deserialize, Serialize)]
struct Stored {
    version: u8,
    cert: Vec<u8>,
    key: Vec<u8>,
}

pub(super) struct Identity {
    pub(super) pin: String,
    pub(super) tls: TlsAcceptor,
}

fn repair(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(unix)]
fn open(path: &Path, limit: u64) -> io::Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > limit {
        return Err(repair("The hub identity files must be private regular files. Restore the original files."));
    }
    File::open(path).map(Some)
}

#[cfg(windows)]
fn open(path: &Path, limit: u64) -> io::Result<Option<File>> {
    match windows_host::private_file(path) {
        Ok(file) if file.metadata()?.len() <= limit => Ok(Some(file)),
        Ok(_) => Err(repair("The hub identity file is too large. Restore the original file.")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn persist(root: &Path, name: &str, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    windows_host::publish_private_file(root, name, false, write)
}

#[cfg(unix)]
fn persist(root: &Path, name: &str, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    // NamedTempFile creates a private file. Publish only a complete, synced
    // record and never overwrite any path, even during interrupted setup.
    let mut temp = tempfile::NamedTempFile::new_in(root)?;
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(root.join(name)).map_err(|error| error.error)?;
    File::open(root)?.sync_all()
}

impl Stored {
    fn generate() -> io::Result<Self> {
        fn generation_error(_: rcgen::Error) -> io::Error {
            io::Error::other("Could not create the hub identity.")
        }
        let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.into()]).map_err(generation_error)?;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().map_err(generation_error)?;
        let cert = params.self_signed(&key).map_err(generation_error)?;
        Ok(Self { version: 1, cert: cert.der().to_vec(), key: key.serialize_der() })
    }

    fn use_identity(self) -> io::Result<Identity> {
        if self.version != 1 {
            return Err(repair("The hub identity file uses an unknown format."));
        }
        let pin = fingerprint(&self.cert);
        let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("ring supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(self.cert)], PrivatePkcs8KeyDer::from(self.key).into())
            .map_err(|_| repair("The hub certificate and private key do not match. Restore the original identity files."))?;
        config.send_tls13_tickets = 0;
        Ok(Identity { pin, tls: TlsAcceptor::from(Arc::new(config)) })
    }
}

impl Identity {
    pub(super) fn load(root: &Path, enrolled: bool) -> io::Result<Self> {
        let marker = open(&root.join(PIN), 64)?;
        let stored = match open(&root.join(IDENTITY), MAX_IDENTITY)? {
            Some(file) => serde_json::from_reader(file.take(MAX_IDENTITY))
                .map_err(|_| repair("The hub identity file is damaged. Restore the original identity files."))?,
            None if enrolled || marker.is_some() => {
                return Err(repair("The hub private identity is missing. Restore the original identity files."));
            }
            None => {
                let stored = Stored::generate()?;
                persist(root, IDENTITY, |file| serde_json::to_writer(file, &stored).map_err(io::Error::other))?;
                stored
            }
        };
        let identity = stored.use_identity()?;
        match marker {
            Some(file) => {
                let mut saved = String::new();
                file.take(64).read_to_string(&mut saved)?;
                if saved != identity.pin {
                    return Err(repair("The hub identity changed. Restore the original identity files."));
                }
            }
            None if enrolled => return Err(repair("The hub fingerprint file is missing. Restore the original identity files.")),
            None => persist(root, PIN, |file| file.write_all(identity.pin.as_bytes()))?,
        }
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(directory: &tempfile::TempDir) -> std::path::PathBuf {
        #[cfg(unix)]
        return directory.path().to_owned();
        #[cfg(windows)]
        {
            let path = windows_host::canonicalize(directory.path()).unwrap().join("identity");
            windows_host::prepare_setup_directory(&path).unwrap();
            path
        }
    }

    #[test]
    fn restarts_keep_the_fingerprint_and_missing_key_is_not_replaced() {
        let fixture_dir = tempfile::tempdir().unwrap();
        let root = fixture(&fixture_dir);
        let pin = Identity::load(&root, false).unwrap().pin;
        assert_eq!(Identity::load(&root, true).unwrap().pin, pin);
        std::fs::remove_file(root.join(IDENTITY)).unwrap();
        assert!(Identity::load(&root, false).is_err());
        std::fs::remove_file(root.join(PIN)).unwrap();
        assert!(Identity::load(&root, true).is_err());
        assert!(!root.join(IDENTITY).exists());
    }

    #[test]
    fn a_replacement_key_does_not_silently_change_the_fingerprint() {
        let fixture_dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let root = fixture(&fixture_dir);
        let other = fixture(&other_dir);
        Identity::load(&root, false).unwrap();
        Identity::load(&other, false).unwrap();
        std::fs::rename(other.join(IDENTITY), root.join(IDENTITY)).unwrap();
        assert!(Identity::load(&root, true).is_err());
    }
}
