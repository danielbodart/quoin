//! The one file that reads C headers: sudo's plugin API, PAM's, the libc
//! id calls the drop for the agent's connect makes, and getpwnam, by which
//! quoin-presence refuses to check root's password; on macOS also the
//! PAM module API, sysctl's kinfo_proc, proc_pidpath and dlfcn, which the
//! darwin build uses in place of /proc and the gate.

const builtin = @import("builtin");

pub const c = @cImport({
    // glibc's fortified inlines, which Zig 0.16's translate-c turns into
    // Zig that does not compile: none of them is called from here.
    @cUndef("_FORTIFY_SOURCE");
    @cDefine("_GNU_SOURCE", {});
    @cInclude("unistd.h");
    @cInclude("grp.h");
    @cInclude("pwd.h");
    @cInclude("sudo_plugin.h");
    @cInclude("security/pam_appl.h");
    if (builtin.os.tag == .macos) {
        @cInclude("security/pam_modules.h");
        @cInclude("sys/sysctl.h");
        @cInclude("dlfcn.h");
    }
});

/// libproc.h's proc_pidpath, declared here: libproc.h brings in mach's
/// message.h, whose bitfield structs Zig 0.16's translate-c cannot size.
pub extern "c" fn proc_pidpath(pid: c_int, buffer: ?*anyopaque, buffersize: u32) c_int;

pub const api_version: c_uint = (c.SUDO_API_VERSION_MAJOR << 16) | c.SUDO_API_VERSION_MINOR;
