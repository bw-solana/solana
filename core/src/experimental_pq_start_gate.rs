//! A one-shot local rollout barrier. It never changes consensus authorization.
use {
    anyhow::{Context, Result, ensure},
    std::{
        fs,
        io::ErrorKind,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{Duration, Instant},
    },
};

pub(super) const MARKER: &[u8] = b"agave-pq-entry-production-v1\n";

pub(super) struct ProductionStartGate {
    path: Option<PathBuf>,
    opened: bool,
    next_poll: Instant,
}

impl ProductionStartGate {
    pub(super) fn new(path: Option<PathBuf>) -> Self {
        Self {
            opened: path.is_none(),
            path,
            next_poll: Instant::now(),
        }
    }

    pub(super) fn configured(&self) -> bool {
        self.path.is_some()
    }

    pub(super) fn is_open(&self) -> bool {
        self.opened
    }

    pub(super) fn poll(&mut self) -> Result<bool> {
        self.poll_at(Instant::now())
    }

    fn poll_at(&mut self, now: Instant) -> Result<bool> {
        if self.opened || now < self.next_poll {
            return Ok(self.opened);
        }
        self.next_poll = now + Duration::from_millis(300);
        let path = self
            .path
            .as_ref()
            .expect("closed production gate has a path");
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("PQ production gate metadata"),
        };
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.permissions().mode() & 0o777 == 0o600
                && metadata.len() == MARKER.len() as u64,
            "PQ production gate must be a private regular marker"
        );
        ensure!(
            fs::read(path).context("PQ production gate read")? == MARKER,
            "PQ production gate marker differs"
        );
        self.opened = true;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::os::unix::fs::symlink};

    fn marker(path: &std::path::Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn production_start_gate_latches_once_without_later_filesystem_dependency() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ready");
        let mut gate = ProductionStartGate::new(Some(path.clone()));
        let now = Instant::now();
        assert!(!gate.poll_at(now).unwrap());
        marker(&path, MARKER);
        assert!(!gate.poll_at(now + Duration::from_millis(100)).unwrap());
        assert!(gate.poll_at(now + Duration::from_secs(1)).unwrap());
        fs::remove_file(&path).unwrap();
        assert!(gate.poll_at(now + Duration::from_secs(2)).unwrap());
        assert!(gate.configured());
    }

    #[test]
    fn production_start_gate_rejects_bad_markers_and_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ready");
        marker(&path, b"wrong");
        assert!(ProductionStartGate::new(Some(path.clone())).poll().is_err());
        marker(&path, MARKER);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ProductionStartGate::new(Some(path.clone())).poll().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(ProductionStartGate::new(Some(link)).poll().is_err());
        assert!(ProductionStartGate::new(None).poll().unwrap());
    }
}
