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

impl Args {
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == Mode::Wayland {
            if self.remote.is_some() {
                return Err("--remote is only valid with --pipewire".into());
            }
            if self.properties.is_some() {
                return Err("--properties is only valid with --pipewire".into());
            }
        }
        Ok(())
    }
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

fn next_cstring(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
    name: &str,
) -> Result<CString, String> {
    let v = args.next().ok_or_else(|| format!("{flag} requires a value"))?;
    CString::new(v).map_err(|_| format!("{name} contains null byte"))
}

pub fn parse_args() -> Result<Args, String> {
    let mut raw = std::env::args().skip(1);

    let mut mode = None;
    let mut sandbox_engine = None;
    let mut app_id = None;
    let mut instance_id = None;
    let mut remote = None;
    let mut properties = None;
    let mut socket_path = None;

    while let Some(arg) = raw.next() {
        match arg.as_str() {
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
                sandbox_engine = Some(next_cstring(&mut raw, "--sandbox-engine", "engine name")?);
            }
            "-a" | "--app-id" => {
                app_id = Some(next_cstring(&mut raw, "--app-id", "app-id")?);
            }
            "-i" | "--instance-id" => {
                instance_id = Some(next_cstring(&mut raw, "--instance-id", "instance-id")?);
            }
            "-r" | "--remote" => {
                remote = Some(next_cstring(&mut raw, "--remote", "remote name")?);
            }
            "-P" | "--properties" => {
                properties = Some(next_cstring(&mut raw, "--properties", "properties")?);
            }
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            "--" => {
                socket_path = raw.next();
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!("unexpected argument: {other}"));
            }
            _ => {
                socket_path = Some(arg);
                break;
            }
        }
    }

    let path = socket_path.ok_or("missing SOCKET_PATH")?;

    if let Some(extra) = raw.next() {
        return Err(format!("unexpected positional argument: {extra}"));
    }

    let args = Args {
        mode: mode.unwrap_or(Mode::Wayland),
        socket_path: PathBuf::from(path),
        sandbox_engine,
        app_id,
        instance_id,
        remote,
        properties,
    };
    args.validate()?;
    Ok(args)
}
