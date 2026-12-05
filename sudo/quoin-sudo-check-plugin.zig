//! quoin-sudo-check-plugin SO SYMBOL SUDO_VERSION: fails unless SYMBOL is
//! an audit plugin of this API major built for SUDO_VERSION.

const std = @import("std");
const abi = @import("abi");
const config = @import("config");

pub fn main(init: std.process.Init.Minimal) u8 {
    const args = init.args.vector;
    if (args.len != 4) return fail("usage: quoin-sudo-check-plugin SO SYMBOL SUDO_VERSION", .{});
    const so, const symbol, const version = .{ args[1], args[2], std.mem.span(args[3]) };
    const lib = std.c.dlopen(so, .{ .NOW = true }) orelse return fail("cannot load {s}: {s}", .{ so, std.c.dlerror() orelse "" });
    const sym = std.c.dlsym(lib, symbol) orelse return fail("{s}: no symbol {s}", .{ so, symbol });
    const plugin: *const abi.c.struct_audit_plugin = @ptrCast(@alignCast(sym));
    if (plugin.type != abi.c.SUDO_AUDIT_PLUGIN)
        return fail("{s}: {s} is plugin type {d}, not {d} (audit)", .{ so, symbol, plugin.type, abi.c.SUDO_AUDIT_PLUGIN });
    if (plugin.version >> 16 != abi.c.SUDO_API_VERSION_MAJOR)
        return fail("{s}: {s} has API major {d}, not {d}", .{ so, symbol, plugin.version >> 16, abi.c.SUDO_API_VERSION_MAJOR });
    if (!std.mem.eql(u8, version, config.sudo_version))
        return fail("{s} is built for sudo {s}, not {s}", .{ so, config.sudo_version, version });
    return 0;
}

fn fail(comptime fmt: []const u8, args: anytype) u8 {
    std.debug.print("quoin-sudo-check-plugin: " ++ fmt ++ "\n", args);
    return 1;
}
