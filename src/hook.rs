use crate::{SocketHandle, SocketOptions, platform};
use frida_gum::{Gum, Process};
use frida_gum_sys as gum;
use std::{
    ffi::c_void,
    io, ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
    },
};

static INSTALLED: AtomicBool = AtomicBool::new(false);
// A detached listener's last native reference may be released after Drop returns.
static GUM: OnceLock<Gum> = OnceLock::new();

struct Observer {
    options: SocketOptions,
    events: Option<Sender<SocketHandle>>,
}

unsafe extern "C" fn release(data: *mut c_void) {
    // The native listener owns exactly one Box until its final reference is gone.
    drop(unsafe { Box::from_raw(data.cast::<Observer>()) });
}

unsafe fn invocation_flag(ctx: *mut gum::GumInvocationContext) -> *mut u8 {
    // Gum provides at least one byte private to this listener and invocation.
    unsafe { gum::gum_invocation_context_get_listener_invocation_data(ctx, 1).cast() }
}

unsafe extern "C" fn on_enter(ctx: *mut gum::GumInvocationContext, _: *mut c_void) {
    unsafe {
        let domain = gum::gum_invocation_context_get_nth_argument(ctx, 0) as usize;
        let kind = gum::gum_invocation_context_get_nth_argument(ctx, 1) as usize;
        invocation_flag(ctx).write(u8::from(platform::is_ipv4_socket(domain, kind)));
    }
}

unsafe extern "C" fn on_leave(ctx: *mut gum::GumInvocationContext, data: *mut c_void) {
    // The native listener keeps this immutable state alive across all callback threads.
    let observer = unsafe { &*data.cast::<Observer>() };
    if unsafe { invocation_flag(ctx).read() } != 1 {
        return;
    }
    let value = unsafe { gum::gum_invocation_context_get_return_value(ctx) } as usize;
    let Some(handle) = platform::returned_handle(value) else {
        return;
    };
    if let Err(error) = observer.options.apply(handle) {
        platform::discard(handle);
        unsafe {
            gum::gum_invocation_context_replace_return_value(ctx, usize::MAX as *mut c_void);
            (*ctx).system_error = error.raw_os_error().unwrap_or(platform::INVALID_ARGUMENT);
        }
    } else if let Some(events) = &observer.events {
        let _ = events.send(handle);
    }
}

/// A process-wide guard. Dropping it detaches the socket creation hook.
/// Keep it alive until all socket creations requiring these options have finished.
#[must_use = "dropping the guard detaches the socket hook"]
pub struct SocketHook {
    interceptor: *mut gum::GumInterceptor,
    listener: *mut gum::GumInvocationListener,
}

// Gum permits detachment on another thread. Only Drop accesses the native
// references after installation, and callbacks never borrow the Rust guard.
unsafe impl Send for SocketHook {}
unsafe impl Sync for SocketHook {}

impl SocketHook {
    /// Configure new IPv4 stream/datagram sockets created through the platform entry
    /// point on any thread. An option failure closes the new socket and returns the
    /// OS error to its creator. A second active installation returns AlreadyExists.
    pub fn install(options: SocketOptions) -> io::Result<Self> {
        Self::attach(Observer {
            options,
            events: None,
        })
    }

    /// Also report successfully configured raw handles. Drain the channel during long-lived
    /// installations. A disconnected receiver disables delivery. The receiver does not own
    /// the reported handles.
    pub fn install_observed(
        options: SocketOptions,
        events: Sender<SocketHandle>,
    ) -> io::Result<Self> {
        Self::attach(Observer {
            options,
            events: Some(events),
        })
    }

    fn attach(observer: Observer) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        observer.options.validate()?;
        let runtime = GUM.get_or_init(Gum::obtain);
        let target = Process::obtain(runtime)
            .find_module_by_name(platform::MODULE)
            .and_then(|module| module.find_export_by_name(platform::FUNCTION))
            .ok_or_else(|| {
                io::Error::other(format!(
                    "{}!{} export not found",
                    platform::MODULE,
                    platform::FUNCTION
                ))
            })?;
        if INSTALLED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket hook already installed",
            ));
        }
        // The listener owns the observer on both success and failure. Gum retains
        // the listener for outstanding callbacks when detaching.
        unsafe {
            let interceptor = gum::gum_interceptor_obtain();
            let listener = gum::gum_make_call_listener(
                Some(on_enter),
                Some(on_leave),
                Box::into_raw(Box::new(observer)).cast(),
                Some(release),
            );
            let result =
                gum::gum_interceptor_attach(interceptor, target.0, listener, ptr::null_mut(), 0);
            if result != gum::GumAttachReturn_GUM_ATTACH_OK {
                gum::g_object_unref(listener.cast());
                gum::g_object_unref(interceptor.cast());
                INSTALLED.store(false, Ordering::Release);
                return Err(io::Error::other(format!(
                    "could not attach to {}!{}: Gum status {result}",
                    platform::MODULE,
                    platform::FUNCTION
                )));
            }
            Ok(Self {
                interceptor,
                listener,
            })
        }
    }
}

impl Drop for SocketHook {
    fn drop(&mut self) {
        unsafe {
            gum::gum_interceptor_detach(self.interceptor, self.listener);
            gum::g_object_unref(self.listener.cast());
            gum::g_object_unref(self.interceptor.cast());
        }
        INSTALLED.store(false, Ordering::Release);
    }
}
