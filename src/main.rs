#![allow(improper_ctypes, non_camel_case_types, non_upper_case_globals, non_snake_case)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

mod cli;
mod pw;
mod socket;
mod wl;

use std::os::fd::{AsRawFd, OwnedFd};

use cli::{parse_args, usage, Args, Mode};
use socket::Socket;

fn run(args: Args) -> Result<(), String> {
    let _socket = Socket::new(args.socket_path)?;
    let listen_fd = _socket.listen_fd();

    let (r, w) = std::io::pipe().map_err(|e| format!("creating pipe: {e}"))?;

    match args.mode {
        Mode::Wayland => {
            let close_fd: OwnedFd = r.into();
            let _keep_write = w;
            unsafe {
                wl::run_security_context(
                    listen_fd,
                    close_fd.as_raw_fd(),
                    args.sandbox_engine.as_deref(),
                    args.app_id.as_deref(),
                    args.instance_id.as_deref(),
                )
            }?;
        }
        Mode::PipeWire => {
            let close_fd: OwnedFd = w.into();
            let _keep_read = r;
            unsafe {
                pw::run_security_context(
                    listen_fd,
                    close_fd.as_raw_fd(),
                    args.remote.as_deref(),
                    args.properties.as_deref(),
                    args.sandbox_engine.as_deref(),
                    args.app_id.as_deref(),
                    args.instance_id.as_deref(),
                )
            }?;
        }
    }

    Ok(())
}

fn main() {
    let args = parse_args().unwrap_or_else(|e| {
        usage();
        eprintln!("error: {e}");
        std::process::exit(1);
    });

    if let Err(e) = run(args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
