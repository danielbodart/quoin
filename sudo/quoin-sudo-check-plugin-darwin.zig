//! quoin-sudo-check-plugin for macOS: PLUGIN SYMBOL PAM_MODULE. Run as
//! root before any sudo.conf naming the plugin is installed, and nothing
//! may install one unless it exits 0: a Plugin line sudo cannot load makes
//! every sudo fatal, terminal or not, and darwin-rebuild needs sudo to undo
//! it. On Linux the check is a build step; here it needs the host's own
//! codesign and an arm64e process, so it runs at activation.
//!
//! What sudo checks: root-owned and not group- or world-writable, a code
//! signature that verifies, loading with every symbol bound into an arm64e
//! process as sudo is one, the symbol an audit plugin of sudo's API major.
//! What quoin promises: a sudo it does not arm for opens, is not armed and
//! is accepted, with no gate asked, so a gate that is off is stock sudo;
//! and the PAM module loads and ignores a call with no handle. Those loads
//! are quoin-sudo-load's, built arm64e for that. The remote keys are the
//! gate's, which `quoin-sudo check` reads when the system is built.

const std = @import("std");
const config = @import("config");

pub fn main(init: std.process.Init) u8 {
    const io = init.io;
    const argv = init.minimal.args.vector;
    if (argv.len != 4) return fail("usage: quoin-sudo-check-plugin PLUGIN SYMBOL PAM_MODULE", .{});
    const plugin, const symbol, const pam = .{ std.mem.span(argv[1]), std.mem.span(argv[2]), std.mem.span(argv[3]) };
    if (std.c.geteuid() != 0) return fail("run as root, as sudo loads the plugin", .{});
    for ([_][:0]const u8{ plugin, pam }) |path| {
        if (owned(path)) |why| return fail("{s}: {s}", .{ path, why });
        if (!run(io, &.{ "/usr/bin/codesign", "--verify", "--strict", path })) return fail("{s}: its code signature does not verify", .{path});
    }
    if (!run(io, &.{ config.loader, plugin, symbol, pam })) return fail("{s} or {s} does not load as sudo would load it", .{ plugin, pam });
    return 0;
}

/// Why sudo would refuse to load `path`, or null.
fn owned(path: [:0]const u8) ?[]const u8 {
    if (path.len == 0 or path[0] != '/') return "not an absolute path";
    var st: std.c.Stat = undefined;
    if (std.c.fstatat(std.c.AT.FDCWD, path, &st, 0) != 0) return "missing";
    if (st.mode & std.c.S.IFMT != std.c.S.IFREG) return "not a regular file";
    if (st.uid != 0) return "not owned by root";
    if (st.mode & 0o022 != 0) return "group- or world-writable";
    return null;
}

fn run(io: std.Io, cmd: []const []const u8) bool {
    var child = std.process.spawn(io, .{ .argv = cmd, .stdin = .ignore }) catch return false;
    const term = child.wait(io) catch return false;
    return term == .exited and term.exited == 0;
}

fn fail(comptime fmt: []const u8, args: anytype) u8 {
    std.debug.print("quoin-sudo-check-plugin: " ++ fmt ++ "\n", args);
    return 1;
}
