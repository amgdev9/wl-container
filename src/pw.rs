use std::ffi::{c_char, c_int, c_void, CStr};
use std::mem::MaybeUninit;
use std::os::fd::RawFd;

use crate::*;

const PW_TYPE_INTERFACE_SECURITY_CONTEXT: &CStr = c"PipeWire:Interface:SecurityContext";

struct PwData {
    loop_: *mut pw_main_loop,
    registry: *mut pw_registry,
    sec: *mut pw_security_context,
    pending_create: c_int,
    create_result: c_int,
    pending: c_int,
    done: bool,
    aborted: bool,
}

struct PwState {
    data: PwData,
    core: *mut pw_core,
    context: *mut pw_context,
    props: *mut pw_properties,
    core_listener: spa_hook,
    registry_listener: spa_hook,
    core_listening: bool,
    registry_listening: bool,
    inited: bool,
}

impl PwState {
    fn new() -> Box<Self> {
        unsafe {
            Box::new(Self {
                data: PwData {
                    loop_: std::ptr::null_mut(),
                    registry: std::ptr::null_mut(),
                    sec: std::ptr::null_mut(),
                    pending_create: 0,
                    create_result: 0,
                    pending: 0,
                    done: false,
                    aborted: false,
                },
                core: std::ptr::null_mut(),
                context: std::ptr::null_mut(),
                props: std::ptr::null_mut(),
                core_listener: MaybeUninit::zeroed().assume_init(),
                registry_listener: MaybeUninit::zeroed().assume_init(),
                core_listening: false,
                registry_listening: false,
                inited: false,
            })
        }
    }
}

impl Drop for PwState {
    fn drop(&mut self) {
        unsafe {
            if self.registry_listening {
                spa_hook_remove(&mut self.registry_listener);
            }
            if !self.data.sec.is_null() {
                pw_proxy_destroy(self.data.sec as *mut pw_proxy);
            }
            if !self.data.registry.is_null() {
                pw_proxy_destroy(self.data.registry as *mut pw_proxy);
            }
            if self.core_listening {
                spa_hook_remove(&mut self.core_listener);
            }
            if !self.context.is_null() {
                pw_context_destroy(self.context);
            }
            if !self.data.loop_.is_null() {
                pw_main_loop_destroy(self.data.loop_);
            }
            if !self.props.is_null() {
                pw_properties_free(self.props);
            }
            if self.inited {
                pw_deinit();
            }
        }
    }
}

unsafe fn spa_hook_remove(hook: *mut spa_hook) {
    if !(*hook).link.prev.is_null() {
        let prev = (*hook).link.prev;
        let next = (*hook).link.next;
        (*prev).next = next;
        (*next).prev = prev;
    }
    if let Some(removed) = (*hook).removed {
        removed(hook);
    }
}

unsafe fn pw_loop_add_signal(
    loop_ptr: *mut pw_loop,
    signal_number: c_int,
    func: spa_source_signal_func_t,
    data: *mut c_void,
) -> *mut spa_source {
    let utils = (*loop_ptr).utils;
    let iface = &(*utils).iface;
    let funcs = iface.cb.funcs as *const spa_loop_utils_methods;
    if funcs.is_null() {
        return std::ptr::null_mut();
    }
    match (*funcs).add_signal {
        Some(f) => f(iface.cb.data, signal_number, func, data),
        None => std::ptr::null_mut(),
    }
}

unsafe fn pw_core_add_listener(
    core: *mut pw_core,
    listener: *mut spa_hook,
    events: *const pw_core_events,
    data: *mut c_void,
) -> c_int {
    let iface = &*(core as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_core_methods;
    if funcs.is_null() {
        return -(libc::ENOTSUP);
    }
    match (*funcs).add_listener {
        Some(f) => f(iface.cb.data, listener, events, data),
        None => -(libc::ENOTSUP),
    }
}

unsafe fn pw_core_get_registry(
    core: *mut pw_core,
    version: u32,
    user_data_size: usize,
) -> *mut pw_registry {
    let iface = &*(core as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_core_methods;
    if funcs.is_null() {
        return std::ptr::null_mut();
    }
    match (*funcs).get_registry {
        Some(f) => f(iface.cb.data, version, user_data_size),
        None => std::ptr::null_mut(),
    }
}

unsafe fn pw_core_sync(core: *mut pw_core, id: u32, seq: c_int) -> c_int {
    let iface = &*(core as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_core_methods;
    if funcs.is_null() {
        return -(libc::ENOTSUP);
    }
    match (*funcs).sync {
        Some(f) => f(iface.cb.data, id, seq),
        None => -(libc::ENOTSUP),
    }
}

unsafe fn pw_registry_add_listener(
    registry: *mut pw_registry,
    listener: *mut spa_hook,
    events: *const pw_registry_events,
    data: *mut c_void,
) -> c_int {
    let iface = &*(registry as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_registry_methods;
    if funcs.is_null() {
        return -(libc::ENOTSUP);
    }
    match (*funcs).add_listener {
        Some(f) => f(iface.cb.data, listener, events, data),
        None => -(libc::ENOTSUP),
    }
}

unsafe fn pw_registry_bind(
    registry: *mut pw_registry,
    id: u32,
    type_: *const c_char,
    version: u32,
    user_data_size: usize,
) -> *mut c_void {
    let iface = &*(registry as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_registry_methods;
    if funcs.is_null() {
        return std::ptr::null_mut();
    }
    match (*funcs).bind {
        Some(f) => f(iface.cb.data, id, type_, version, user_data_size),
        None => std::ptr::null_mut(),
    }
}

unsafe fn pw_security_context_create(
    sec: *mut pw_security_context,
    listen_fd: c_int,
    close_fd: c_int,
    props: *const spa_dict,
) -> c_int {
    let iface = &*(sec as *const spa_interface);
    let funcs = iface.cb.funcs as *const pw_security_context_methods;
    if funcs.is_null() {
        return -(libc::ENOTSUP);
    }
    match (*funcs).create {
        Some(f) => f(iface.cb.data, listen_fd, close_fd, props),
        None => -(libc::ENOTSUP),
    }
}

fn spa_result_is_async(res: i32) -> bool {
    ((res as u32) & (SPA_ASYNC_MASK as u32)) == (SPA_ASYNC_BIT as u32)
}

fn spa_result_async_seq(res: i32) -> i32 {
    ((res as u32) & (SPA_ASYNC_SEQ_MASK as u32)) as i32
}

fn format_spa_error(err: i32) -> String {
    if spa_result_is_async(err) {
        std::io::Error::from_raw_os_error(libc::EINPROGRESS).to_string()
    } else {
        std::io::Error::from_raw_os_error(-err).to_string()
    }
}

unsafe extern "C" fn registry_event_global(
    data: *mut c_void,
    id: u32,
    _permissions: u32,
    type_: *const c_char,
    version: u32,
    _props: *const spa_dict,
) {
    let d = &mut *(data as *mut PwData);
    if !type_.is_null()
        && CStr::from_ptr(type_) == PW_TYPE_INTERFACE_SECURITY_CONTEXT
        && d.sec.is_null()
    {
        d.sec = pw_registry_bind(d.registry, id, type_, version, 0) as *mut pw_security_context;
    }
}

unsafe extern "C" fn registry_event_global_remove(_data: *mut c_void, _id: u32) {}

const REGISTRY_EVENTS: pw_registry_events = pw_registry_events {
    version: PW_VERSION_REGISTRY_EVENTS,
    global: Some(registry_event_global),
    global_remove: Some(registry_event_global_remove),
};

unsafe extern "C" fn on_core_error(
    data: *mut c_void,
    id: u32,
    seq: c_int,
    res: c_int,
    message: *const c_char,
) {
    let d = &mut *(data as *mut PwData);
    let msg = if message.is_null() {
        ""
    } else {
        CStr::from_ptr(message).to_str().unwrap_or("")
    };
    eprintln!(
        "pipewire error id:{id} seq:{seq} res:{res} ({}): {msg}",
        format_spa_error(res)
    );

    if seq == spa_result_async_seq(d.pending_create) {
        d.create_result = res;
    }

    if id == PW_ID_CORE && res == -(libc::EPIPE) {
        d.done = true;
        pw_main_loop_quit(d.loop_);
    }
}

const CORE_EVENTS: pw_core_events = pw_core_events {
    version: PW_VERSION_CORE_EVENTS,
    info: None,
    done: None,
    ping: None,
    error: Some(on_core_error),
    remove_id: None,
    bound_id: None,
    add_mem: None,
    remove_mem: None,
    bound_props: None,
};

unsafe extern "C" fn core_event_done(data: *mut c_void, id: u32, seq: c_int) {
    let d = &mut *(data as *mut PwData);
    if id == PW_ID_CORE && seq == d.pending {
        d.done = true;
        pw_main_loop_quit(d.loop_);
    }
}

const SYNC_CORE_EVENTS: pw_core_events = pw_core_events {
    version: PW_VERSION_CORE_EVENTS,
    info: None,
    done: Some(core_event_done),
    ping: None,
    error: None,
    remove_id: None,
    bound_id: None,
    add_mem: None,
    remove_mem: None,
    bound_props: None,
};

unsafe extern "C" fn do_quit(data: *mut c_void, _signal_number: c_int) {
    let d = &mut *(data as *mut PwData);
    d.done = true;
    d.aborted = true;
    pw_main_loop_quit(d.loop_);
}

unsafe fn roundtrip(core: *mut pw_core, data: *mut PwData) {
    let mut core_listener: spa_hook = MaybeUninit::zeroed().assume_init();
    pw_core_add_listener(core, &mut core_listener, &SYNC_CORE_EVENTS, data as *mut c_void);

    (*data).done = false;
    (*data).pending = pw_core_sync(core, PW_ID_CORE, 0);

    while !(*data).done {
        pw_main_loop_run((*data).loop_);
    }

    spa_hook_remove(&mut core_listener);
}

pub unsafe fn run_security_context(
    listen_fd: RawFd,
    close_fd: RawFd,
    remote: Option<&CStr>,
    properties: Option<&CStr>,
    sandbox_engine: Option<&CStr>,
    app_id: Option<&CStr>,
    instance_id: Option<&CStr>,
) -> Result<(), String> {
    let mut state = PwState::new();

    libc::setlocale(libc::LC_ALL, c"".as_ptr());
    pw_init(std::ptr::null_mut(), std::ptr::null_mut());
    state.inited = true;

    state.props = pw_properties_new(std::ptr::null());
    if state.props.is_null() {
        return Err("can't allocate properties".into());
    }
    pw_properties_set(
        state.props,
        PW_KEY_SEC_ENGINE.as_ptr() as *const c_char,
        c"org.flatpak".as_ptr(),
    );
    pw_properties_set(
        state.props,
        PW_KEY_ACCESS.as_ptr() as *const c_char,
        c"restricted".as_ptr(),
    );

    if let Some(p) = properties {
        let mut loc: spa_error_location = MaybeUninit::zeroed().assume_init();
        if pw_properties_update_string_checked(state.props, p.as_ptr(), p.to_bytes().len(), &mut loc)
            < 0
        {
            let reason = if loc.reason.is_null() {
                "invalid syntax"
            } else {
                CStr::from_ptr(loc.reason).to_str().unwrap_or("invalid syntax")
            };
            return Err(format!(
                "syntax error in --properties at line {}, col {}: {reason}",
                loc.line, loc.col
            ));
        }
    }

    if let Some(e) = sandbox_engine {
        pw_properties_set(
            state.props,
            PW_KEY_SEC_ENGINE.as_ptr() as *const c_char,
            e.as_ptr(),
        );
    }
    if let Some(a) = app_id {
        pw_properties_set(
            state.props,
            PW_KEY_SEC_APP_ID.as_ptr() as *const c_char,
            a.as_ptr(),
        );
    }
    if let Some(i) = instance_id {
        pw_properties_set(
            state.props,
            PW_KEY_SEC_INSTANCE_ID.as_ptr() as *const c_char,
            i.as_ptr(),
        );
    }

    state.data.loop_ = pw_main_loop_new(std::ptr::null());
    if state.data.loop_.is_null() {
        return Err(format!(
            "can't create PipeWire main loop: {}",
            std::io::Error::last_os_error()
        ));
    }

    let data_ptr = &mut state.data as *mut PwData as *mut c_void;
    let l = pw_main_loop_get_loop(state.data.loop_);
    pw_loop_add_signal(l, libc::SIGINT, Some(do_quit), data_ptr);
    pw_loop_add_signal(l, libc::SIGTERM, Some(do_quit), data_ptr);

    state.context = pw_context_new(l, std::ptr::null_mut(), 0);
    if state.context.is_null() {
        return Err(format!(
            "can't create PipeWire context: {}",
            std::io::Error::last_os_error()
        ));
    }

    let connect_props = pw_properties_new(std::ptr::null());
    if connect_props.is_null() {
        return Err("can't allocate PipeWire connect properties".into());
    }
    pw_properties_set(
        connect_props,
        PW_KEY_REMOTE_INTENTION.as_ptr() as *const c_char,
        c"manager".as_ptr(),
    );
    if let Some(r) = remote {
        pw_properties_set(
            connect_props,
            PW_KEY_REMOTE_NAME.as_ptr() as *const c_char,
            r.as_ptr(),
        );
    }

    state.core = pw_context_connect(state.context, connect_props, 0);
    if state.core.is_null() {
        return Err(format!(
            "can't connect to PipeWire: {}",
            std::io::Error::last_os_error()
        ));
    }

    pw_core_add_listener(
        state.core,
        &mut state.core_listener,
        &CORE_EVENTS,
        data_ptr,
    );
    state.core_listening = true;

    state.data.registry = pw_core_get_registry(state.core, PW_VERSION_REGISTRY, 0);
    if state.data.registry.is_null() {
        return Err("can't get PipeWire registry".into());
    }
    pw_registry_add_listener(
        state.data.registry,
        &mut state.registry_listener,
        &REGISTRY_EVENTS,
        data_ptr,
    );
    state.registry_listening = true;

    roundtrip(state.core, &mut state.data);
    if state.data.aborted {
        return Ok(());
    }

    if state.data.sec.is_null() {
        return Err("no PipeWire security context object found".into());
    }

    state.data.create_result = 0;
    state.data.pending_create =
        pw_security_context_create(state.data.sec, listen_fd, close_fd, &(*state.props).dict);

    if spa_result_is_async(state.data.pending_create) {
        roundtrip(state.core, &mut state.data);
    } else if state.data.pending_create < 0 {
        state.data.create_result = state.data.pending_create;
    }

    if state.data.aborted {
        return Ok(());
    }

    if state.data.create_result < 0 {
        return Err(format!(
            "can't create security context: {}",
            format_spa_error(state.data.create_result)
        ));
    }

    pw_main_loop_run(state.data.loop_);
    Ok(())
}
