# wl-container

Creates a sandboxed [Wayland security context][secctx] via `wp_security_context_manager_v1` or a sandboxed [PipeWire security context][pwsecctx] via `PipeWire:Interface:SecurityContext`.

[secctx]: https://gitlab.freedesktop.org/wayland/wayland-protocols/-/blob/main/staging/security-context/security-context-v1.xml
[pwsecctx]: https://docs.pipewire.org/group__pw__security__context.html

## Building

**Debian dependencies:**

    apt install libwayland-dev libpipewire-0.3-dev libclang-dev wayland-protocols

**Arch Linux dependencies:**

    pacman -S wayland libpipewire clang wayland-protocols

Then:

    cargo build --release

The binary has no Rust runtime dependencies beyond `libc`. It links dynamically to `libwayland-client.so.0` and `libpipewire-0.3.so.0`.

## How it works

The program binds and listens on a Unix domain socket at `SOCKET_PATH`, then registers it with either:

- the Wayland compositor (`wp_security_context_manager_v1`, default or `-w`/`--wayland`), or
- the PipeWire daemon (`PipeWire:Interface:SecurityContext`, with `-p`/`--pipewire`).

The daemon accepts connections on that socket restricted to the security context's sandbox parameters (`-e`/`--sandbox-engine`, `-a`/`--app-id`, `-i`/`--instance-id`, and for PipeWire also `-r`/`--remote`, `-P`/`--properties`), and the process stays alive until `SIGINT`/`SIGTERM` (or PipeWire disconnect), cleaning up the socket on exit.

## Usage

```
wl-container [OPTIONS] SOCKET_PATH
```

- `-w`, `--wayland` — create a Wayland security context (default)
- `-p`, `--pipewire` — create a PipeWire security context
- `-e`, `--sandbox-engine ENGINE` — engine identifier (PipeWire defaults to `org.flatpak`)
- `-a`, `--app-id APP_ID` — app identifier
- `-i`, `--instance-id INSTANCE` — instance identifier
- `-r`, `--remote NAME` — PipeWire remote daemon name (`--pipewire` only)
- `-P`, `--properties PROPS` — extra PipeWire context properties (`--pipewire` only)
- `-h`, `--help` — show help and exit

