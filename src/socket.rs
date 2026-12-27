use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

pub struct Socket {
    path: PathBuf,
    _listener: OwnedFd,
}

impl Socket {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        let listener = UnixListener::bind(&path).map_err(|e| format!("binding socket: {e}"))?;
        let _listener = OwnedFd::from(listener);
        Ok(Self { path, _listener })
    }

    pub fn listen_fd(&self) -> RawFd {
        self._listener.as_raw_fd()
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
