//! fd.zig for macOS: the forwarded agent's connection, as the same
//! generation-checked handles, over libc. No gate: the darwin plugin
//! connects only to the agent, and reads files through std. The listener's
//! uid is LOCAL_PEERCRED's, its pid LOCAL_PEERPID's, as Linux's SO_PEERCRED.

const std = @import("std");
const c = std.c;

pub const Error = error{ TableFull, Closed, Sys };

const capacity = 4;
const free: i32 = -1;

const Slot = struct {
    raw: i32 = free,
    gen: u32 = 0,
};

var slots: [capacity]Slot = @splat(.{});

fn live(slot: u8, gen: u32) *Slot {
    const s = &slots[slot];
    if (s.raw < 0 or s.gen != gen) @panic("stale descriptor handle");
    return s;
}

fn adopt(raw: i32) Error!Sock {
    for (&slots, 0..) |*s, i| {
        if (s.raw == free) {
            s.raw = raw;
            return .{ .slot = @intCast(i), .gen = s.gen };
        }
    }
    _ = c.close(raw);
    return error.TableFull;
}

fn interrupted() bool {
    return c._errno().* == @intFromEnum(c.E.INTR);
}

/// A connected unix stream socket.
pub const Sock = struct {
    slot: u8,
    gen: u32,

    fn raw(self: Sock) i32 {
        return live(self.slot, self.gen).raw;
    }

    pub fn isLive(self: Sock) bool {
        const s = &slots[self.slot];
        return s.raw >= 0 and s.gen == self.gen;
    }

    pub fn close(self: Sock) void {
        const s = live(self.slot, self.gen);
        _ = c.close(s.raw);
        s.raw = free;
        s.gen +%= 1;
    }

    /// Sends all of `bytes`. The socket was made SO_NOSIGPIPE, macOS's
    /// MSG_NOSIGNAL: an agent that has gone is an error here, never a
    /// SIGPIPE.
    pub fn sendAll(self: Sock, bytes: []const u8) Error!void {
        var done: usize = 0;
        while (done < bytes.len) {
            const rc = c.send(self.raw(), bytes[done..].ptr, bytes.len - done, 0);
            if (rc >= 0) {
                done += @intCast(rc);
            } else if (!interrupted()) return error.Sys;
        }
    }

    /// Reads until `buf` is full or the peer closes; the count read.
    pub fn recvFull(self: Sock, buf: []u8) Error!usize {
        var done: usize = 0;
        while (done < buf.len) {
            const rc = c.read(self.raw(), buf[done..].ptr, buf.len - done);
            if (rc > 0) {
                done += @intCast(rc);
            } else if (rc == 0) {
                return done;
            } else if (!interrupted()) return error.Sys;
        }
        return done;
    }

    /// LOCAL_PEERCRED: the listener's effective uid, as the kernel
    /// recorded it at connect, as Linux's SO_PEERCRED uid.
    pub fn peerUid(self: Sock) Error!u32 {
        const sol_local = 0;
        const local_peercred = 1;
        var cred: Xucred = undefined;
        var len: c.socklen_t = @sizeOf(Xucred);
        if (c.getsockopt(self.raw(), sol_local, local_peercred, @ptrCast(&cred), &len) != 0) return error.Sys;
        if (len != @sizeOf(Xucred) or cred.version != xucred_version) return error.Sys;
        return cred.uid;
    }

    /// LOCAL_PEERPID: the process that listened on the socket, as the
    /// kernel recorded it at connect, as Linux's SO_PEERCRED pid.
    pub fn peerPid(self: Sock) Error!u32 {
        const sol_local = 0;
        const local_peerpid = 2;
        var pid: c.pid_t = 0;
        var len: c.socklen_t = @sizeOf(c.pid_t);
        if (c.getsockopt(self.raw(), sol_local, local_peerpid, @ptrCast(&pid), &len) != 0 or pid <= 0) return error.Sys;
        return @intCast(pid);
    }
};

/// <sys/ucred.h>'s struct xucred, XUCRED_VERSION 0.
const Xucred = extern struct {
    version: c_uint,
    uid: c.uid_t,
    ngroups: c_short,
    groups: [16]c.gid_t,
};
const xucred_version = 0;

/// Connects to the unix socket at `path`, close-on-exec and SO_NOSIGPIPE.
/// Nothing on it is bounded in time, and the connect never waits: an agent
/// that is not there refuses it, as does one whose backlog is full, so a
/// listener that never accepts cannot hold sudo at open. One that goes
/// ends a send or read with an error or EOF.
pub fn connectUnix(path: []const u8) Error!Sock {
    var addr: c.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.Sys;
    @memcpy(addr.path[0..path.len], path);
    const rc = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    if (rc < 0) return error.Sys;
    const sock = try adopt(rc);
    errdefer sock.close();
    const s = live(sock.slot, sock.gen);
    if (c.fcntl(s.raw, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) != 0) return error.Sys;
    const on: c_int = 1;
    if (c.setsockopt(s.raw, c.SOL.SOCKET, c.SO.NOSIGPIPE, std.mem.asBytes(&on), @sizeOf(c_int)) != 0) return error.Sys;
    const fl = c.fcntl(s.raw, c.F.GETFL);
    const nonblock: c_int = @bitCast(c.O{ .NONBLOCK = true });
    if (fl < 0 or c.fcntl(s.raw, c.F.SETFL, fl | nonblock) != 0) return error.Sys;
    if (c.connect(s.raw, @ptrCast(&addr), @sizeOf(c.sockaddr.un)) != 0) return error.Sys;
    if (c.fcntl(s.raw, c.F.SETFL, fl) != 0) return error.Sys;
    return sock;
}

/// Sleeps for `seconds`, as long as a signal does not end it first.
pub fn pause(seconds: u32) void {
    const t: c.timespec = .{ .sec = seconds, .nsec = 0 };
    _ = c.nanosleep(&t, null);
}

/// Raw unix sockets for the tests of this package, over libc, as fd.zig's
/// are over the syscalls: Zig 0.16's std.posix has no socket calls.
pub const testsock = struct {
    pub const Raw = c.fd_t;

    /// Removes the file at `path`: error.FileNotFound when there is none.
    pub fn unlink(path: []const u8) error{ FileNotFound, Sys }!void {
        var buf: [104:0]u8 = @splat(0);
        if (path.len >= buf.len) return error.Sys;
        @memcpy(buf[0..path.len], path);
        if (c.unlink(&buf) == 0) return;
        return if (c._errno().* == @intFromEnum(c.E.NOENT)) error.FileNotFound else error.Sys;
    }

    /// A socket listening at `path`, close-on-exec, after any stale one
    /// there is removed.
    pub fn listen(path: []const u8, backlog: u31) error{Sys}!Raw {
        unlink(path) catch |err| if (err != error.FileNotFound) return error.Sys;
        var addr: c.sockaddr.un = .{ .path = @splat(0) };
        if (path.len >= addr.path.len) return error.Sys;
        @memcpy(addr.path[0..path.len], path);
        const l = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
        if (l < 0) return error.Sys;
        errdefer close(l);
        if (c.fcntl(l, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) != 0) return error.Sys;
        if (c.bind(l, @ptrCast(&addr), @sizeOf(c.sockaddr.un)) != 0) return error.Sys;
        if (c.listen(l, backlog) != 0) return error.Sys;
        return l;
    }

    pub fn accept(l: Raw) error{Sys}!Raw {
        while (true) {
            const rc = c.accept(l, null, null);
            if (rc >= 0) return rc;
            if (!interrupted()) return error.Sys;
        }
    }

    pub fn close(f: Raw) void {
        _ = c.close(f);
    }

    pub fn read(f: Raw, buf: []u8) error{Sys}!usize {
        return recv(f, buf, 0);
    }

    pub fn recv(f: Raw, buf: []u8, flags: u32) error{Sys}!usize {
        while (true) {
            const rc = c.recv(f, buf.ptr, buf.len, @intCast(flags));
            if (rc >= 0) return @intCast(rc);
            if (!interrupted()) return error.Sys;
        }
    }

    pub fn write(f: Raw, bytes: []const u8) error{Sys}!usize {
        while (true) {
            const rc = c.write(f, bytes.ptr, bytes.len);
            if (rc >= 0) return @intCast(rc);
            if (!interrupted()) return error.Sys;
        }
    }

    /// A connection waits on listener `l`.
    pub fn readable(l: Raw) error{Sys}!bool {
        var p = [_]c.pollfd{.{ .fd = l, .events = c.POLL.IN, .revents = 0 }};
        const rc = c.poll(&p, 1, 0);
        if (rc < 0) return error.Sys;
        return rc > 0;
    }

    pub const SHUT = struct {
        pub const RD = 0;
        pub const WR = 1;
        pub const RDWR = 2;
    };
    pub const MSG = c.MSG;

    pub fn shutdown(f: Raw, how: i32) error{Sys}!void {
        if (c.shutdown(f, how) != 0) return error.Sys;
    }
};

test "a closed handle is no longer live, and its slot is reused under a new generation" {
    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    defer _ = c.close(fds[1]);
    const a = try adopt(fds[0]);
    a.close();
    try std.testing.expect(!a.isLive());
    var more: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &more));
    defer _ = c.close(more[1]);
    const b = try adopt(more[0]);
    defer b.close();
    try std.testing.expectEqual(a.slot, b.slot);
    try std.testing.expect(!a.isLive() and b.isLive());
}

test "a connect to a socket no one listens on is refused, and a send to one that went is an error, not SIGPIPE" {
    const l = try testsock.listen("fd-test.sock", 1);
    defer testsock.unlink("fd-test.sock") catch |err| std.debug.panic("unlink: {}", .{err});
    const s = try connectUnix("fd-test.sock");
    defer s.close();
    const conn = try testsock.accept(l);
    try std.testing.expectEqual(@as(u32, @intCast(c.getpid())), try s.peerPid());
    try std.testing.expectEqual(c.getuid(), try s.peerUid());
    testsock.close(conn);
    testsock.close(l);
    var b: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try s.recvFull(&b));
    var big: [65536]u8 = @splat(0);
    try std.testing.expectError(error.Sys, s.sendAll(&big));
    try std.testing.expectError(error.Sys, connectUnix("fd-test.sock"));
}

test "a connect to a listener whose backlog is full is refused, not waited on, and a connected socket blocks" {
    // A backlog of 1, not 0: macOS 15 takes 0 as no limit.
    const l = try testsock.listen("fd-full-test.sock", 1);
    defer testsock.unlink("fd-full-test.sock") catch |err| std.debug.panic("unlink: {}", .{err});
    defer testsock.close(l);
    var held: [capacity]?Sock = @splat(null);
    defer for (held) |h| if (h) |x| x.close();
    var refused = false;
    for (&held) |*h| {
        h.* = connectUnix("fd-full-test.sock") catch {
            refused = true;
            break;
        };
    }
    try std.testing.expect(refused and held[0] != null);
    const fl = c.fcntl(live(held[0].?.slot, held[0].?.gen).raw, c.F.GETFL);
    const nonblock: c_int = @bitCast(c.O{ .NONBLOCK = true });
    try std.testing.expect(fl >= 0 and fl & nonblock == 0);
}
