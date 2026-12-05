//! flong's src/fd.zig cut down to the gate connection, as generation-checked
//! handles; readFile's descriptor never leaves it.

const std = @import("std");
const linux = std.os.linux;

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
    _ = linux.close(raw);
    return error.TableFull;
}

fn failed(rc: usize) bool {
    return linux.errno(rc) != .SUCCESS;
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
        _ = linux.close(s.raw);
        s.raw = free;
        s.gen +%= 1;
    }

    /// Sends all of `bytes`, with MSG_NOSIGNAL: a gate that has gone is an
    /// error here, never a SIGPIPE.
    pub fn sendAll(self: Sock, bytes: []const u8) Error!void {
        var done: usize = 0;
        while (done < bytes.len) {
            const rc = linux.sendto(self.raw(), bytes[done..].ptr, bytes.len - done, linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(rc)) {
                .SUCCESS => done += rc,
                .INTR => {},
                else => return error.Sys,
            }
        }
    }

    /// Reads until `buf` is full or the peer closes; the count read.
    pub fn recvFull(self: Sock, buf: []u8) Error!usize {
        var done: usize = 0;
        while (done < buf.len) {
            const rc = linux.read(self.raw(), buf[done..].ptr, buf.len - done);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return done;
                    done += rc;
                },
                .INTR => {},
                else => return error.Sys,
            }
        }
        return done;
    }

    /// SO_PEERCRED's uid: the peer as the kernel recorded it at connect.
    pub fn peerUid(self: Sock) Error!u32 {
        return (try self.peerCred()).uid;
    }

    /// SO_PEERCRED's pid: the process that listened on the socket, as the
    /// kernel recorded it at connect.
    pub fn peerPid(self: Sock) Error!u32 {
        const pid = (try self.peerCred()).pid;
        if (pid <= 0) return error.Sys;
        return @intCast(pid);
    }

    const Cred = extern struct { pid: i32, uid: u32, gid: u32 };

    fn peerCred(self: Sock) Error!Cred {
        var cred: Cred = undefined;
        var len: linux.socklen_t = @sizeOf(@TypeOf(cred));
        if (failed(linux.getsockopt(self.raw(), linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &len))) return error.Sys;
        return cred;
    }
};

/// A listening unix stream socket: the one systemd passes quoin-presence.
pub const Listener = struct {
    slot: u8,
    gen: u32,

    /// The next connection, SOCK_CLOEXEC. Waits for one as long as it takes.
    pub fn accept(self: Listener) Error!Sock {
        while (true) {
            const rc = linux.accept4(live(self.slot, self.gen).raw, null, null, linux.SOCK.CLOEXEC);
            switch (linux.errno(rc)) {
                .SUCCESS => return adopt(@intCast(rc)),
                .INTR, .CONNABORTED => {},
                else => return error.Sys,
            }
        }
    }
};

/// SD_LISTEN_FDS_START: the first descriptor systemd passes.
const listen_fds_start = 3;

/// The one socket systemd passed this process, by LISTEN_PID and
/// LISTEN_FDS (Accept=no), made close-on-exec, so no program PAM runs
/// inherits it. error.Sys when it passed none, or more than one.
pub fn systemdListener(env: std.process.Environ) Error!Listener {
    const pid = std.fmt.parseInt(i32, env.getPosix("LISTEN_PID") orelse return error.Sys, 10) catch return error.Sys;
    if (pid != linux.getpid()) return error.Sys;
    if (!std.mem.eql(u8, env.getPosix("LISTEN_FDS") orelse return error.Sys, "1")) return error.Sys;
    if (failed(linux.fcntl(listen_fds_start, linux.F.SETFD, linux.FD_CLOEXEC))) return error.Sys;
    const s = try adopt(listen_fds_start);
    return .{ .slot = s.slot, .gen = s.gen };
}

/// A connected pair, for tests.
pub fn pair() Error![2]Sock {
    var fds: [2]i32 = undefined;
    if (failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds))) return error.Sys;
    const a = adopt(fds[0]) catch |e| {
        _ = linux.close(fds[1]);
        return e;
    };
    errdefer a.close();
    return .{ a, try adopt(fds[1]) };
}

/// Connects to the unix socket at `path`, SOCK_CLOEXEC. Nothing on it is
/// bounded in time, and the connect never waits: a gate or agent that is
/// not there refuses it, as does one whose backlog is full, so a listener
/// that never accepts cannot hold sudo at open. One that goes, or whose
/// socket systemd closes, ends a send or read with an error or EOF.
pub fn connectUnix(path: []const u8) Error!Sock {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.Sys;
    @memcpy(addr.path[0..path.len], path);
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (failed(rc)) return error.Sys;
    const sock = try adopt(@intCast(rc));
    errdefer sock.close();
    const s = live(sock.slot, sock.gen);
    if (failed(linux.connect(s.raw, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)))) return error.Sys;
    const fl = linux.fcntl(s.raw, linux.F.GETFL, 0);
    if (failed(fl)) return error.Sys;
    if (failed(linux.fcntl(s.raw, linux.F.SETFL, fl & ~@as(usize, 1 << @bitOffsetOf(linux.O, "NONBLOCK"))))) return error.Sys;
    return sock;
}

/// Sleeps for `seconds`, as long as a signal does not end it first.
pub fn pause(seconds: u32) void {
    const t: linux.timespec = .{ .sec = seconds, .nsec = 0 };
    _ = linux.nanosleep(&t, null);
}

/// The start of the file at `path`, up to `buf.len` bytes, or null when it
/// cannot be read.
pub fn readFile(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOCTTY = true }, 0);
    if (failed(rc)) return null;
    const raw: i32 = @intCast(rc);
    defer _ = linux.close(raw);
    var done: usize = 0;
    while (done < buf.len) {
        const n = linux.read(raw, buf[done..].ptr, buf.len - done);
        switch (linux.errno(n)) {
            .SUCCESS => {
                if (n == 0) break;
                done += n;
            },
            .INTR => {},
            else => return null,
        }
    }
    return buf[0..done];
}

/// Raw unix sockets for the tests of this package, over the syscalls, as
/// fd_darwin.zig's are over libc: Zig 0.16's std.posix has no socket calls.
pub const testsock = struct {
    pub const Raw = i32;

    fn zpath(path: []const u8, buf: *[108:0]u8) [*:0]const u8 {
        @memset(buf, 0);
        @memcpy(buf[0..path.len], path);
        return buf;
    }

    /// Removes the file at `path`: error.FileNotFound when there is none.
    pub fn unlink(path: []const u8) error{ FileNotFound, Sys }!void {
        var buf: [108:0]u8 = undefined;
        if (path.len >= buf.len) return error.Sys;
        return switch (linux.errno(linux.unlinkat(linux.AT.FDCWD, zpath(path, &buf), 0))) {
            .SUCCESS => {},
            .NOENT => error.FileNotFound,
            else => error.Sys,
        };
    }

    /// A socket listening at `path`, close-on-exec, after any stale one
    /// there is removed.
    pub fn listen(path: []const u8, backlog: u31) error{Sys}!Raw {
        unlink(path) catch |err| if (err != error.FileNotFound) return error.Sys;
        var addr: linux.sockaddr.un = .{ .path = @splat(0) };
        if (path.len >= addr.path.len) return error.Sys;
        @memcpy(addr.path[0..path.len], path);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (failed(rc)) return error.Sys;
        const l: Raw = @intCast(rc);
        errdefer close(l);
        if (failed(linux.bind(l, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)))) return error.Sys;
        if (failed(linux.listen(l, backlog))) return error.Sys;
        return l;
    }

    pub fn accept(l: Raw) error{Sys}!Raw {
        while (true) {
            const rc = linux.accept4(l, null, null, linux.SOCK.CLOEXEC);
            switch (linux.errno(rc)) {
                .SUCCESS => return @intCast(rc),
                .INTR => {},
                else => return error.Sys,
            }
        }
    }

    pub fn close(f: Raw) void {
        _ = linux.close(f);
    }

    pub fn read(f: Raw, buf: []u8) error{Sys}!usize {
        return recv(f, buf, 0);
    }

    pub fn recv(f: Raw, buf: []u8, flags: u32) error{Sys}!usize {
        while (true) {
            const rc = linux.recvfrom(f, buf.ptr, buf.len, flags, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc,
                .INTR => {},
                else => return error.Sys,
            }
        }
    }

    pub fn write(f: Raw, bytes: []const u8) error{Sys}!usize {
        while (true) {
            const rc = linux.sendto(f, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc,
                .INTR => {},
                else => return error.Sys,
            }
        }
    }

    /// A connection waits on listener `l`.
    pub fn readable(l: Raw) error{Sys}!bool {
        var p = [_]linux.pollfd{.{ .fd = l, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&p, 1, 0);
        if (failed(rc)) return error.Sys;
        return rc > 0;
    }

    pub const SHUT = linux.SHUT;
    pub const MSG = linux.MSG;

    pub fn shutdown(f: Raw, how: i32) error{Sys}!void {
        if (failed(linux.shutdown(f, how))) return error.Sys;
    }
};

test "a closed handle is no longer live, and its slot is reused under a new generation" {
    var fds: [2]i32 = undefined;
    try std.testing.expect(!failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer _ = linux.close(fds[1]);
    const a = try adopt(fds[0]);
    a.close();
    try std.testing.expect(!a.isLive());
    var more: [2]i32 = undefined;
    try std.testing.expect(!failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &more)));
    defer _ = linux.close(more[1]);
    const b = try adopt(more[0]);
    defer b.close();
    try std.testing.expectEqual(a.slot, b.slot);
    try std.testing.expect(!a.isLive() and b.isLive());
}

test "a connect to a socket no one listens on is refused, and one queued when the listener closes is reset" {
    const l = try testsock.listen("fd-test.sock", 1);
    defer testsock.unlink("fd-test.sock") catch |err| std.debug.panic("unlink: {}", .{err});
    const s = try connectUnix("fd-test.sock");
    defer s.close();
    try s.sendAll("x");
    testsock.close(l);
    var b: [1]u8 = undefined;
    try std.testing.expectError(error.Sys, s.recvFull(&b));
    try std.testing.expectError(error.Sys, connectUnix("fd-test.sock"));
}

test "peerPid and peerUid are the listener's, this process for a listener of its own" {
    const l = try testsock.listen("fd-peer-test.sock", 1);
    defer testsock.unlink("fd-peer-test.sock") catch |err| std.debug.panic("unlink: {}", .{err});
    defer testsock.close(l);
    const s = try connectUnix("fd-peer-test.sock");
    defer s.close();
    try std.testing.expectEqual(@as(u32, @intCast(linux.getpid())), try s.peerPid());
    try std.testing.expectEqual(linux.getuid(), try s.peerUid());
}

test "a connect to a listener whose backlog is full is refused, not waited on, and a connected socket blocks" {
    const l = try testsock.listen("fd-full-test.sock", 0);
    defer testsock.unlink("fd-full-test.sock") catch |err| std.debug.panic("unlink: {}", .{err});
    defer testsock.close(l);
    var held: [3]?Sock = @splat(null);
    defer for (held) |h| if (h) |x| x.close();
    var refused = false;
    for (&held) |*h| {
        h.* = connectUnix("fd-full-test.sock") catch {
            refused = true;
            break;
        };
    }
    try std.testing.expect(refused and held[0] != null);
    const fl = linux.fcntl(live(held[0].?.slot, held[0].?.gen).raw, linux.F.GETFL, 0);
    try std.testing.expect(!failed(fl) and fl & (1 << @bitOffsetOf(linux.O, "NONBLOCK")) == 0);
}

test "readFile reads a file and says null for one that cannot be read" {
    var buf: [64]u8 = undefined;
    try std.testing.expect(readFile("/proc/self/stat", &buf) != null);
    try std.testing.expect(readFile("/proc/self/no-such-file", &buf) == null);
}
