use std::ffi::CString;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Wayland,
    PipeWire,
}

pub struct Args {
    pub mode: Mode,
    pub socket_path: PathBuf,
    pub sandbox_engine: Option<CString>,
    pub app_id: Option<CString>,
    pub instance_id: Option<CString>,
    pub remote: Option<CString>,
    pub properties: Option<CString>,
}

pub fn usage() {
    eprintln!(
        concat!(
            "Usage: wl-container [OPTIONS] SOCKET_PATH\n\n",
            "Create Wayland or PipeWire security context at SOCKET_PATH\n",
            "\t-w, --wayland             Create Wayland security context (default)\n",
            "\t-p, --pipewire            Create PipeWire security context\n",
            "\t-e, --sandbox-engine ID   Engine ID for security context\n",
            "\t-a, --app-id ID           App ID for security context\n",
            "\t-i, --instance-id ID      Instance ID for security context\n",
            "\t-r, --remote NAME         PipeWire remote daemon name\n",
            "\t-P, --properties PROPS    PipeWire context properties\n",
            "\t-h, --help                Show help and exit\n",
        )
    );
}

pub fn parse_args() -> Result<Args, String> {
    let mut raw: Vec<String> = std::env::args().collect();
    raw.remove(0);

    let mut mode = None;
    let mut sandbox_engine = None;
    let mut app_id = None;
    let mut instance_id = None;
    let mut remote = None;
    let mut properties = None;

    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-w" | "--wayland" => {
                if mode == Some(Mode::PipeWire) {
                    return Err("cannot specify both --wayland and --pipewire".into());
                }
                mode = Some(Mode::Wayland);
            }
            "-p" | "--pipewire" => {
                if mode == Some(Mode::Wayland) {
                    return Err("cannot specify both --wayland and --pipewire".into());
                }
                mode = Some(Mode::PipeWire);
            }
            "-e" | "--sandbox-engine" => {
                i += 1;
                let v = raw.get(i).ok_or("--sandbox-engine requires a value")?;
                sandbox_engine =
                    Some(CString::new(v.as_bytes()).map_err(|_| "engine name contains null byte")?);
            }
            "-a" | "--app-id" => {
                i += 1;
                let v = raw.get(i).ok_or("--app-id requires a value")?;
                app_id =
                    Some(CString::new(v.as_bytes()).map_err(|_| "app-id contains null byte")?);
            }
            "-i" | "--instance-id" => {
                i += 1;
                let v = raw.get(i).ok_or("--instance-id requires a value")?;
                instance_id = Some(
                    CString::new(v.as_bytes()).map_err(|_| "instance-id contains null byte")?,
                );
            }
            "-r" | "--remote" => {
                i += 1;
                let v = raw.get(i).ok_or("--remote requires a value")?;
                remote =
                    Some(CString::new(v.as_bytes()).map_err(|_| "remote name contains null byte")?);
            }
            "-P" | "--properties" => {
                i += 1;
                let v = raw.get(i).ok_or("--properties requires a value")?;
                properties =
                    Some(CString::new(v.as_bytes()).map_err(|_| "properties contains null byte")?);
            }
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            "--" => {
                i += 1;
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!("unexpected argument: {other}"));
            }
            _ => break,
        }
        i += 1;
    }

    let mode = mode.unwrap_or(Mode::Wayland);
    if mode == Mode::Wayland {
        if remote.is_some() {
            return Err("--remote is only valid with --pipewire".into());
        }
        if properties.is_some() {
            return Err("--properties is only valid with --pipewire".into());
        }
    }

    let path = raw.get(i).ok_or("missing SOCKET_PATH")?;
    i += 1;

    if i < raw.len() {
        return Err(format!("unexpected positional argument: {}", raw[i]));
    }

    Ok(Args {
        mode,
        socket_path: PathBuf::from(path),
        sandbox_engine,
        app_id,
        instance_id,
        remote,
        properties,
    })
}
