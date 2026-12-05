//! quoin-sudo-pam USER: pam_exec's helper in sudo's auth stack,
//! `sufficient`, before pam_unix. Exits 0, so sudo skips the password, only
//! when the gate says its parent sudo checked in.

const std = @import("std");
const fd = @import("fd");
const wire = @import("wire");
const config = @import("config");

pub fn main(init: std.process.Init.Minimal) u8 {
    const argv = init.args.vector;
    const user = if (argv.len > 1) std.mem.span(argv[1]) else return 1;
    const env = init.environ;
    return if (skip(env.getPosix("PAM_TTY"), env.getPosix("PAM_SERVICE"), env.getPosix("PAM_USER"), user)) 0 else 1;
}

fn skip(tty: ?[]const u8, service: ?[]const u8, pam_user: ?[]const u8, user: []const u8) bool {
    if (tty != null) return false;
    if (!std.mem.eql(u8, service orelse return false, "sudo")) return false;
    if (!std.mem.eql(u8, pam_user orelse return false, user)) return false;
    return checkedIn() catch false;
}

fn checkedIn() !bool {
    const s = try fd.connectUnix(config.gate_path);
    defer s.close();
    if (try s.peerUid() != config.gate_uid) return false;
    var req: [10]u8 = undefined;
    try s.sendAll(wire.empty(&req, .did_check_in));
    var h: [3]u8 = undefined;
    if (try s.recvFull(&h) != h.len) return false;
    return wire.replyKind(h[0], .yes_no) == .yes and wire.lengthOk(.yes, std.mem.readInt(u16, h[1..3], .big));
}

test "a tty, another service or another user skips nothing and asks no gate" {
    try std.testing.expect(!skip("/dev/pts/0", "sudo", "dan", "dan"));
    try std.testing.expect(!skip(null, "su", "dan", "dan"));
    try std.testing.expect(!skip(null, null, "dan", "dan"));
    try std.testing.expect(!skip(null, "sudo", "bob", "dan"));
    try std.testing.expect(!skip(null, "sudo", null, "dan"));
}

test "a gate whose socket is closed, or no longer listened on, is no" {
    fd.testsock.unlink(config.gate_path) catch |err| std.debug.assert(err == error.FileNotFound);
    try std.testing.expect(!(checkedIn() catch false));
    const l = try fd.testsock.listen(config.gate_path, 1);
    defer fd.testsock.unlink(config.gate_path) catch |err| std.debug.panic("unlink: {}", .{err});
    fd.testsock.close(l);
    try std.testing.expect(!(checkedIn() catch false));
}
