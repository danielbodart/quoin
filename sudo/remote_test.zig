//! Remote mode from outside, on a plugin built to take every chain for
//! remote: the check-in, the gate's 'M', a test agent on a socket that
//! answers identities and the quoin-sudo@quoin extension, and the 'S' the
//! gate gets.

const std = @import("std");
const minish = @import("minish");
const plugin = @import("plugin");
const c = @import("abi").c;
const agent = @import("agent");
const fd = @import("fd");
const id_calls = @import("ids").Libc;
const builtin = @import("builtin");
const testing = std.testing;

const gate_path = "quoin-sudo-test-remote-gate.sock";
const agent_name = "quoin-sudo-test-agent.sock";

// ---- sudo's side ----

var said: [8]struct { buf: [600]u8, len: usize } = undefined;
var said_n: usize = 0;

/// sudo_printf_t: its format is restrict in Linux's sudo_plugin.h and not
/// in 1.9.13p2's, which the darwin build has.
const printf = if (builtin.os.tag == .macos) printfPlain else printfRestrict;

fn printfRestrict(kind: c_int, noalias fmt: [*c]const u8, ...) callconv(.c) c_int {
    _ = .{ kind, fmt };
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    keep(std.mem.span(@cVaArg(&ap, [*:0]const u8)));
    return 0;
}

fn printfPlain(kind: c_int, fmt: [*c]const u8, ...) callconv(.c) c_int {
    _ = .{ kind, fmt };
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    keep(std.mem.span(@cVaArg(&ap, [*:0]const u8)));
    return 0;
}

fn keep(s: []const u8) void {
    if (said_n < said.len) {
        const n = @min(s.len, said[said_n].buf.len);
        @memcpy(said[said_n].buf[0..n], s[0..n]);
        said[said_n].len = n;
        said_n += 1;
    }
}

fn saidLine(i: usize) []const u8 {
    return said[i].buf[0..said[i].len];
}

fn arr(a: anytype) [*c]const [*c]u8 {
    return @ptrCast(a);
}

var strings: [8][256]u8 = undefined;

fn z(i: usize, comptime fmt: []const u8, args: anytype) [*:0]const u8 {
    return std.fmt.bufPrintZ(&strings[i], fmt, args) catch unreachable; // proven: each fits in 256
}

var group_buf: [64]u32 = undefined;
var groups_text: [1024]u8 = undefined;

/// user_info for this process as the invoking user, and its options.
const Me = struct {
    user: [*:0]const u8,
    uid: [*:0]const u8,
    gid: [*:0]const u8,
    groups: [*:0]const u8,
    option: [*:0]const u8,
};

fn me() !Me {
    const n = c.getgroups(group_buf.len, &group_buf);
    try testing.expect(n >= 0);
    var len: usize = 0;
    for (group_buf[0..@intCast(n)], 0..) |g, i| {
        len += (try std.fmt.bufPrint(groups_text[len..], "{s}{d}", .{ if (i > 0) "," else "", g })).len;
    }
    const uid = c.getuid();
    return .{
        .user = z(0, "user=tester{d}", .{uid}),
        .uid = z(1, "uid={d}", .{uid}),
        .gid = z(2, "gid={d}", .{c.getgid()}),
        .groups = z(3, "groups={s}", .{groups_text[0..len]}),
        .option = z(4, "user=tester{d}", .{uid}),
    };
}

var agent_path_buf: [std.fs.max_path_bytes]u8 = undefined;

fn agentPath() ![]const u8 {
    const dir = agent_path_buf[0..try std.process.currentPath(testing.io, &agent_path_buf)];
    const tail = "/" ++ agent_name;
    @memcpy(agent_path_buf[dir.len..][0..tail.len], tail);
    return agent_path_buf[0 .. dir.len + tail.len];
}

fn open(user_info: [*c]const [*c]u8, options: [*c]const [*c]u8, envp: [*c]const [*c]u8) c_int {
    var errstr: [*c]const u8 = null;
    const none = [_:null]?[*:0]const u8{};
    const argv = [_:null]?[*:0]const u8{ "sudo", "id" };
    return plugin.quoin_audit.open.?(c.SUDO_API_VERSION_MAJOR << 16, null, printf, arr(&none), user_info, 1, arr(&argv), envp, options, &errstr);
}

fn accept(errstr: *[*c]const u8) c_int {
    const info = [_:null]?[*:0]const u8{"command=/run/current-system/sw/bin/id"};
    const argv = [_:null]?[*:0]const u8{"id"};
    const envp = [_:null]?[*:0]const u8{"PATH=/run/current-system/sw/bin"};
    return plugin.quoin_audit.accept.?("sudoers", c.SUDO_POLICY_PLUGIN, arr(&info), arr(&argv), arr(&envp), errstr);
}

fn close() void {
    plugin.quoin_audit.close.?(0, 0);
}

// ---- the gate's and the agent's sides ----

fn listen(path: []const u8) !fd.testsock.Raw {
    return fd.testsock.listen(path, 1);
}

fn readFull(f: fd.testsock.Raw, buf: []u8) usize {
    var done: usize = 0;
    while (done < buf.len) {
        const n = fd.testsock.read(f, buf[done..]) catch return done;
        if (n == 0) return done;
        done += n;
    }
    return done;
}

fn pending(l: fd.testsock.Raw) !bool {
    return fd.testsock.readable(l);
}

/// Answers each request on one connection with the next reply, keeping the
/// kind and body of each.
const Peer = struct {
    listener: fd.testsock.Raw,
    path: []const u8,
    replies: []const []const u8,
    /// A gate's: the replies of a second connection, the next gate's after
    /// an 'R'. Its requests are kept after the first's, from again_from.
    again: []const []const u8 = &.{},
    again_from: usize = 0,
    /// stream: every reply at once, then EOF, whatever is asked.
    header: enum { gate, agent, stream },
    thread: std.Thread = undefined,
    kinds: [8]u8 = @splat(0),
    bodies: [8][8192]u8 = undefined,
    lens: [8]usize = @splat(0),
    n: usize = 0,

    fn start(p: *Peer) !void {
        p.thread = try std.Thread.spawn(.{}, serve, .{p});
    }

    fn serve(p: *Peer) void {
        p.serveOne();
        if (p.again.len > 0) {
            p.replies = p.again;
            p.again = &.{};
            p.again_from = p.n;
            p.serveOne();
        }
    }

    fn serveOne(p: *Peer) void {
        const conn = fd.testsock.accept(p.listener) catch return;
        // The agent's end stays open, only shut for sending, until stop,
        // so the gate's end can see whether the plugin has closed its own.
        if (p.header == .agent) agent_fd.store(conn, .release);
        defer if (p.header == .agent) fd.testsock.shutdown(conn, fd.testsock.SHUT.WR) catch {} else fd.testsock.close(conn);
        if (p.header == .stream) {
            for (p.replies) |r| _ = fd.testsock.write(conn, r) catch return;
            fd.testsock.shutdown(conn, fd.testsock.SHUT.WR) catch return;
            var b: [256]u8 = undefined;
            while ((fd.testsock.read(conn, &b) catch 0) > 0) {}
            return;
        }
        for (p.replies, p.n..) |r, i| {
            var h: [10]u8 = undefined;
            const hl: usize = if (p.header == .gate) 10 else 4;
            if (readFull(conn, h[0..hl]) != hl) return;
            const len = std.mem.readInt(u32, h[hl - 4 ..][0..4], .big);
            if (len > p.bodies[i].len or readFull(conn, p.bodies[i][0..len]) != len) return;
            p.kinds[i] = if (p.header == .gate) h[5] else p.bodies[i][0];
            if (p.header == .gate and p.kinds[i] == 'S') agent_closed_by_s = agentClosed();
            p.lens[i] = len;
            p.n = i + 1;
            _ = fd.testsock.write(conn, r) catch return;
        }
        if (p.header == .agent) return;
        var b: [1]u8 = undefined;
        while ((fd.testsock.read(conn, &b) catch 0) > 0) {}
    }

    fn body(p: *const Peer, i: usize) []const u8 {
        return p.bodies[i][0..p.lens[i]];
    }

    fn stop(p: *Peer) void {
        p.thread.join();
        if (p.header == .agent) {
            const conn = agent_fd.swap(-1, .acq_rel);
            if (conn >= 0) fd.testsock.close(conn);
        }
        fd.testsock.close(p.listener);
        fd.testsock.unlink(p.path) catch {};
    }
};

/// The agent's end of the plugin's connection, and whether the plugin had
/// closed its end by the time the gate read its 'S'.
var agent_fd = std.atomic.Value(i32).init(-1);
var agent_closed_by_s: ?bool = null;

/// Whether the plugin has closed its end of the agent connection: the
/// agent's end reads EOF at once. Nothing is left unread on it, so a
/// connection the plugin still holds would block.
fn agentClosed() bool {
    const conn = agent_fd.load(.acquire);
    if (conn < 0) return false;
    var b: [1]u8 = undefined;
    const n = fd.testsock.recv(conn, &b, fd.testsock.MSG.PEEK | fd.testsock.MSG.DONTWAIT) catch return false;
    return n == 0;
}

const Wire = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn bytes(w: *Wire, b: []const u8) void {
        @memcpy(w.buf[w.len..][0..b.len], b);
        w.len += b.len;
    }

    fn int(w: *Wire, v: u32) void {
        std.mem.writeInt(u32, w.buf[w.len..][0..4], v, .big);
        w.len += 4;
    }

    fn string(w: *Wire, b: []const u8) void {
        w.int(@intCast(b.len));
        w.bytes(b);
    }

    fn out(w: *const Wire) []const u8 {
        return w.buf[0..w.len];
    }
};

const message = "\x00\x00\x00\x0dquoin-sudo-v1 and the rest";

/// The gate's 'M' with `keys`.
fn mReply(w: *Wire, keys: []const []const u8) []const u8 {
    w.bytes("M");
    w.int(0);
    w.string(message);
    w.int(@intCast(keys.len));
    for (keys) |k| w.string(k);
    std.mem.writeInt(u32, w.buf[1..5], @intCast(w.len - 5), .big);
    return w.out();
}

/// An agent frame of `kind` and strings; an identities answer counts its
/// key and comment pairs first.
fn agentFrame(w: *Wire, kind: u8, parts: []const []const u8) []const u8 {
    w.int(0);
    w.bytes(&.{kind});
    if (kind == 12) w.int(@intCast(parts.len / 2));
    for (parts) |p| w.string(p);
    std.mem.writeInt(u32, w.buf[0..4], @intCast(w.len - 4), .big);
    return w.out();
}

const signature = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x03sig";

fn identities(w: *Wire) []const u8 {
    return agentFrame(w, 12, &.{ "key-a", "unlisted", "key-c", "listed second", "key-b", "listed first" });
}

const the_answer = "\x00\x00\x00\x14quoin-sudo-answer-v1 and the rest";

/// The extension's reply: success, the answer and its signature.
fn answerReply(w: *Wire) []const u8 {
    return agentFrame(w, 6, &.{ the_answer, signature });
}

const Ids = struct {
    uid: [3]u32 = undefined,
    gid: [3]u32 = undefined,
    groups: [64]c.gid_t = undefined,
    n: c_int = 0,

    /// ids.zig's reads, which macOS, with no getresuid, takes from
    /// getuid, geteuid and the saved id as ids.zig does.
    fn now() Ids {
        var i: Ids = .{};
        _ = id_calls.getresuid(&i.uid);
        _ = id_calls.getresgid(&i.gid);
        i.n = c.getgroups(i.groups.len, &i.groups);
        return i;
    }

    fn expectEqual(a: Ids, b: Ids) !void {
        try testing.expectEqual(a.uid, b.uid);
        try testing.expectEqual(a.gid, b.gid);
        try testing.expectEqualSlices(c.gid_t, a.groups[0..@intCast(a.n)], b.groups[0..@intCast(b.n)]);
    }
};

fn openFds(buf: *[64]i32) ![]i32 {
    const io = testing.io;
    const fds = if (builtin.os.tag == .macos) "/dev/fd" else "/proc/self/fd";
    var dir = try std.Io.Dir.openDirAbsolute(io, fds, .{ .iterate = true });
    defer dir.close(io);
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        const v = try std.fmt.parseInt(i32, e.name, 10);
        if (v == dir.handle) continue;
        buf[n] = v;
        n += 1;
    }
    std.mem.sort(i32, buf[0..n], {}, std.sort.asc(i32));
    return buf[0..n];
}

const Run = struct { rc: c_int, gate: *Peer, agent: ?*Peer, errstr: [*c]const u8 };

var gate_peer: Peer = undefined;
var agent_peer: Peer = undefined;

/// open(), accept() and close() of a remote sudo against a gate and, unless
/// `agent_replies` is null, an agent.
fn run(gate_replies: []const []const u8, agent_replies: ?[]const []const u8, groups: ?[*:0]const u8) !Run {
    return runAgain(gate_replies, &.{}, agent_replies, groups);
}

/// run, with a second gate connection that answers `again`.
fn runAgain(gate_replies: []const []const u8, again: []const []const u8, agent_replies: ?[]const []const u8, groups: ?[*:0]const u8) !Run {
    gate_peer = .{ .listener = try listen(gate_path), .path = gate_path, .replies = gate_replies, .again = again, .header = .gate };
    try gate_peer.start();
    const path = try agentPath();
    var with_agent: ?*Peer = null;
    if (agent_replies) |r| {
        agent_peer = .{ .listener = try listen(path), .path = path, .replies = r, .header = .agent };
        try agent_peer.start();
        with_agent = &agent_peer;
    }
    const m = try me();
    const ui = [_:null]?[*:0]const u8{ m.user, m.uid, m.gid, groups orelse m.groups };
    const opts = [_:null]?[*:0]const u8{ m.option, "remote" };
    const envp = [_:null]?[*:0]const u8{ "HOME=/", z(5, "SSH_AUTH_SOCK={s}", .{path}) };
    said_n = 0;
    agent_closed_by_s = null;
    try testing.expectEqual(@as(c_int, 1), open(arr(&ui), arr(&opts), arr(&envp)));
    var errstr: [*c]const u8 = null;
    const rc = accept(&errstr);
    close();
    gate_peer.stop();
    if (with_agent) |a| a.stop();
    return .{ .rc = rc, .gate = &gate_peer, .agent = with_agent, .errstr = errstr };
}

test "a remote sudo checks in with 'm', the first listed identity answers the gate's message in the extension on a connection closed before the 'S', and it is allowed with sudo's ids as they were" {
    var fds_buf: [64]i32 = undefined;
    const fds = try openFds(&fds_buf);
    const before = Ids.now();
    var mw: Wire = .{};
    var iw: Wire = .{};
    var sw: Wire = .{};
    const r = try run(&.{ "Y\x00\x00", mReply(&mw, &.{ "key-b", "key-c" }), "Y\x00\x00" }, &.{ identities(&iw), answerReply(&sw) }, null);
    try testing.expectEqual(@as(c_int, 1), r.rc);
    try testing.expectEqualSlices(u8, "CAS", r.gate.kinds[0..3]);
    try testing.expectEqualSlices(u8, "m\x00\x00\x00\x00", r.gate.body(0));
    try testing.expect(std.mem.endsWith(u8, r.gate.body(1), "m\x00\x00\x00\x00"));
    var s: Wire = .{};
    s.bytes("p");
    s.string("key-c");
    s.bytes("n");
    s.string(the_answer);
    s.bytes("g");
    s.string(signature);
    try testing.expectEqualSlices(u8, s.out(), r.gate.body(2));
    const a = r.agent.?;
    try testing.expectEqualSlices(u8, &.{11}, a.body(0));
    var want: Wire = .{};
    want.bytes(&.{27});
    want.string("quoin-sudo@quoin");
    want.string("key-c");
    want.string(message);
    try testing.expectEqualSlices(u8, want.out(), a.body(1));
    try testing.expectEqual(@as(?bool, true), agent_closed_by_s);
    try testing.expectEqual(@as(usize, 0), said_n);
    try Ids.now().expectEqual(before);
    var after_buf: [64]i32 = undefined;
    try testing.expectEqualSlices(i32, fds, try openFds(&after_buf));
}

test "an agent that refuses, fails, hangs up, has no listed key or only signs, or no agent at all, is an 'f' and the gate's no refuses" {
    var iw: Wire = .{};
    const ids = identities(&iw);
    var uw: Wire = .{};
    const unlisted = agentFrame(&uw, 12, &.{ "key-a", "" });
    var sw: Wire = .{};
    const sign_response = agentFrame(&sw, 14, &.{signature});
    const cases = [_]struct { agent: ?[]const []const u8, why: []const u8 }{
        .{ .agent = &.{ ids, "\x00\x00\x00\x01\x05" }, .why = "the forwarded agent refused" },
        .{ .agent = &.{ ids, "\x00\x00\x00\x01\x1c" }, .why = "the forwarded agent refused" },
        .{ .agent = &.{ ids, sign_response }, .why = "the forwarded agent sent garbage" },
        .{ .agent = &.{"\x00\x00\x00\x01\x05"}, .why = "the forwarded agent failed" },
        .{ .agent = &.{}, .why = "the forwarded agent hung up" },
        .{ .agent = &.{ids}, .why = "the forwarded agent hung up" },
        .{ .agent = &.{unlisted}, .why = "no listed key in the forwarded agent" },
        .{ .agent = null, .why = "cannot connect to the forwarded agent" },
    };
    for (cases) |cs| {
        var mw: Wire = .{};
        const r = try run(&.{ "Y\x00\x00", mReply(&mw, &.{ "key-b", "key-c" }), "N\x00\x0bquoin-sudo." }, cs.agent, null);
        try testing.expectEqual(@as(c_int, 0), r.rc);
        try testing.expectEqualSlices(u8, "CAS", r.gate.kinds[0..3]);
        var want: Wire = .{};
        want.bytes("f");
        want.string(cs.why);
        try testing.expectEqualSlices(u8, want.out(), r.gate.body(2));
        try testing.expectEqualStrings("quoin-sudo.", saidLine(0));
    }
}

test "a no or a yes to the remote 'A' is the gate's, with the agent asked nothing, and a password or a bad 'M' is no answer" {
    var mw: Wire = .{};
    const r = try run(&.{ "Y\x00\x00", "N\x00\x1fremote sudo is off on this host" }, &.{}, null);
    try testing.expectEqual(@as(c_int, 0), r.rc);
    try testing.expectEqualStrings("remote sudo is off on this host", saidLine(0));
    try testing.expectEqual(@as(usize, 0), r.agent.?.n);
    const y = try run(&.{ "Y\x00\x00", "Y\x00\x00" }, &.{}, null);
    try testing.expectEqual(@as(c_int, 1), y.rc);
    try testing.expectEqual(@as(usize, 2), y.gate.n);
    try testing.expectEqual(@as(usize, 0), y.agent.?.n);
    try testing.expectEqual(@as(usize, 0), said_n);
    for ([_][]const u8{ "W\x00\x02pw", mReply(&mw, &.{}), "M\x00\x00\x00\x02ab" }) |reply| {
        const x = try run(&.{ "Y\x00\x00", reply }, null, null);
        try testing.expectEqual(@as(c_int, 0), x.rc);
        try testing.expectEqualStrings("no answer from gate", std.mem.span(x.errstr));
        try testing.expectEqual(@as(usize, 2), x.gate.n);
    }
}

test "a yes or garbage after the 'S' is the gate's answer" {
    var mw: Wire = .{};
    var iw: Wire = .{};
    var sw: Wire = .{};
    const r = try run(&.{ "Y\x00\x00", mReply(&mw, &.{"key-b"}), "Y\x00\x03ok." }, &.{ identities(&iw), answerReply(&sw) }, null);
    try testing.expectEqual(@as(c_int, 1), r.rc);
    try testing.expectEqualStrings("ok.", saidLine(0));
    var mw2: Wire = .{};
    var iw2: Wire = .{};
    var sw2: Wire = .{};
    const g = try run(&.{ "Y\x00\x00", mReply(&mw2, &.{"key-b"}), "W\x00\x02pw" }, &.{ identities(&iw2), answerReply(&sw2) }, null);
    try testing.expectEqual(@as(c_int, 0), g.rc);
    try testing.expectEqualStrings("no answer from gate", std.mem.span(g.errstr));
}

test "an 'R' to the remote 'A' is followed: the next gate is asked again, and the agent answers it" {
    var mw: Wire = .{};
    var iw: Wire = .{};
    var sw: Wire = .{};
    const r = try runAgain(
        &.{ "Y\x00\x00", "R\x00\x2bquoin-sudo: the gate restarts; asking again" },
        &.{ "Y\x00\x00", mReply(&mw, &.{"key-b"}), "Y\x00\x00" },
        &.{ identities(&iw), answerReply(&sw) },
        null,
    );
    try testing.expectEqual(@as(c_int, 1), r.rc);
    try testing.expectEqual(@as(usize, 2), r.gate.again_from);
    try testing.expectEqualSlices(u8, "CACAS", r.gate.kinds[0..5]);
    try testing.expectEqualSlices(u8, "m\x00\x00\x00\x00", r.gate.body(2));
    try testing.expectEqualStrings("quoin-sudo: the gate restarted; asking the new gate", saidLine(0));
}

test "a drop that fails refuses before the agent is asked" {
    if (c.geteuid() == 0) return error.SkipZigTest;
    var mw: Wire = .{};
    const r = try run(&.{ "Y\x00\x00", mReply(&mw, &.{"key-b"}) }, null, z(6, "groups={d}", .{c.getgid() +% 12345}));
    try testing.expectEqual(@as(c_int, 0), r.rc);
    try testing.expectEqualStrings("cannot drop to the invoking user", std.mem.span(r.errstr));
    try testing.expectEqual(@as(usize, 2), r.gate.n);
}

test "no SSH_AUTH_SOCK, a relative, empty or over-long one, no remote option or a tty is stock: no check-in, accepted" {
    const m = try me();
    const path = try agentPath();
    const good = z(5, "SSH_AUTH_SOCK={s}", .{path});
    var long_buf: [140]u8 = undefined;
    @memset(&long_buf, 'x');
    @memcpy(long_buf[0.."SSH_AUTH_SOCK=/".len], "SSH_AUTH_SOCK=/");
    long_buf[long_buf.len - 1] = 0;
    const long: [*:0]const u8 = long_buf[0 .. long_buf.len - 1 :0];
    const plain = [_:null]?[*:0]const u8{ m.user, m.uid, m.gid, m.groups };
    const tty = [_:null]?[*:0]const u8{ m.user, m.uid, m.gid, m.groups, "tty=/dev/pts/0" };
    const remote = [_:null]?[*:0]const u8{ m.option, "remote" };
    const local = [_:null]?[*:0]const u8{m.option};
    const cases = [_]struct { ui: [*c]const [*c]u8, opts: [*c]const [*c]u8, env: ?[*:0]const u8 }{
        .{ .ui = arr(&plain), .opts = arr(&remote), .env = null },
        .{ .ui = arr(&plain), .opts = arr(&remote), .env = "SSH_AUTH_SOCK=agent.sock" },
        .{ .ui = arr(&plain), .opts = arr(&remote), .env = "SSH_AUTH_SOCK=" },
        .{ .ui = arr(&plain), .opts = arr(&remote), .env = long },
        .{ .ui = arr(&plain), .opts = arr(&local), .env = good },
        .{ .ui = arr(&tty), .opts = arr(&remote), .env = good },
    };
    const l = try listen(gate_path);
    defer {
        fd.testsock.close(l);
        fd.testsock.unlink(gate_path) catch {};
    }
    for (cases) |cs| {
        const envp = [_:null]?[*:0]const u8{ "HOME=/", cs.env };
        said_n = 0;
        try testing.expectEqual(@as(c_int, 1), open(cs.ui, cs.opts, arr(&envp)));
        var errstr: [*c]const u8 = null;
        try testing.expectEqual(@as(c_int, 1), accept(&errstr));
        close();
        try testing.expect(!try pending(l));
        try testing.expectEqual(@as(usize, 0), said_n);
    }
}

test "a remote sudo with the gate down is stock, printing nothing" {
    fd.testsock.unlink(gate_path) catch {};
    const m = try me();
    const ui = [_:null]?[*:0]const u8{ m.user, m.uid, m.gid, m.groups };
    const opts = [_:null]?[*:0]const u8{ m.option, "remote" };
    const envp = [_:null]?[*:0]const u8{z(5, "SSH_AUTH_SOCK={s}", .{try agentPath()})};
    said_n = 0;
    try testing.expectEqual(@as(c_int, 1), open(arr(&ui), arr(&opts), arr(&envp)));
    var errstr: [*c]const u8 = null;
    try testing.expectEqual(@as(c_int, 1), accept(&errstr));
    close();
    try testing.expectEqual(@as(usize, 0), said_n);
}

test "property: open() returns 1 and never panics on a remote chain, whatever it is given" {
    fd.testsock.unlink(gate_path) catch {};
    try minish.check(testing.allocator, minish.gen.list(u8, minish.gen.int(u8), 0, 24), openAnything, .{ .num_runs = 2_000, .seed = 0x5d1 });
}

var env_buf: [300]u8 = undefined;

fn openAnything(script: []const u8) !void {
    const m = try me();
    const at = struct {
        fn f(s: []const u8, i: usize) u8 {
            return if (s.len > i) s[i] else 0;
        }
    }.f;
    const users = [_]?[*:0]const u8{ m.user, "user=root", "user=", null };
    const options = [_]?[*:0]const u8{ m.option, "remote", "remote=1", "user", null };
    const a = at(script, 0);
    const b = at(script, 1);
    const tail = if (script.len > 2) script[2..] else "";
    const n = @min(tail.len, env_buf.len - "SSH_AUTH_SOCK=".len - 1);
    @memcpy(env_buf[0.."SSH_AUTH_SOCK=".len], "SSH_AUTH_SOCK=");
    for (tail[0..n], 0..) |ch, i| env_buf["SSH_AUTH_SOCK=".len + i] = if (ch == 0) '/' else ch;
    env_buf["SSH_AUTH_SOCK=".len + n] = 0;
    const env: [*:0]const u8 = env_buf[0 .. "SSH_AUTH_SOCK=".len + n :0];
    var ui = [_:null]?[*:0]const u8{ users[a % users.len], m.uid, if (a & 4 != 0) "tty=/dev/pts/0" else m.gid, if (a & 8 != 0) null else m.groups };
    if (ui[0] == null) ui[0] = m.uid;
    const opts = [_:null]?[*:0]const u8{ options[b % options.len], options[(b >> 3) % options.len] };
    const envp = [_:null]?[*:0]const u8{ if (b & 0x40 != 0) env else "HOME=/", null };
    try testing.expectEqual(@as(c_int, 1), open(arr(&ui), arr(&opts), arr(&envp)));
    close();
}

// ---- the agent client on any reply ----

var frame_buf: [agent.max_frame]u8 = undefined;
var replies_buf: [2]Wire = undefined;

/// Two agent replies from a script: raw bytes, or an identities answer and
/// an extension reply built from it, each maybe cut short or with a byte
/// changed.
fn agentReplies(script: []const u8) [2][]const u8 {
    const at = struct {
        fn f(s: []const u8, i: usize) u8 {
            return if (s.len > i) s[i] else 0;
        }
    }.f;
    const mode = at(script, 0);
    const rest = if (script.len > 1) script[1..] else "";
    var out: [2][]const u8 = undefined;
    for (&replies_buf, 0..) |*w, i| {
        w.* = .{};
        if (mode & 1 == 0) {
            const half = rest.len / 2;
            w.bytes(if (i == 0) rest[0..half] else rest[half..]);
        } else if (i == 0) {
            const pool = [_][]const u8{ "key-a", "key-b", "key-c", "" };
            var parts: [8][]const u8 = undefined;
            const n: usize = @min(rest.len, 4);
            for (rest[0..n], 0..) |ch, j| {
                parts[2 * j] = pool[ch % pool.len];
                parts[2 * j + 1] = "comment";
            }
            _ = agentFrame(w, if (mode & 2 == 0) 12 else at(script, 2), parts[0 .. 2 * n]);
        } else {
            _ = agentFrame(w, if (mode & 4 == 0) 6 else 5, if (mode & 8 == 0) &.{ the_answer, signature } else &.{rest});
        }
        if (mode & 0x30 == 0x10 and w.len > 0) w.len -= 1 + @as(usize, at(script, 3)) % w.len;
        if (mode & 0x30 == 0x20 and w.len > 0) w.buf[at(script, 4) % w.len] ^= at(script, 5) | 1;
        out[i] = w.out();
    }
    return out;
}

fn answersOrSaysWhy(script: []const u8) !void {
    const replies = agentReplies(script);
    const path = try agentPath();
    agent_peer = .{ .listener = try listen(path), .path = path, .replies = &replies, .header = .stream };
    try agent_peer.start();
    defer agent_peer.stop();
    const s = try fd.connectUnix(path);
    defer s.close();
    var kw: Wire = .{};
    kw.int(2);
    kw.string("key-b");
    kw.string("key-c");
    switch (agent.ask(s, kw.out(), message, &frame_buf)) {
        .answered => |x| {
            try testing.expect(std.mem.eql(u8, x.key, "key-b") or std.mem.eql(u8, x.key, "key-c"));
            try testing.expect(x.signature.len >= 8);
        },
        .failed => |why| {
            try testing.expect(why.len > 0 and why.len <= 512);
            for (why) |ch| try testing.expect(ch >= 0x20 and ch <= 0x7e);
        },
    }
}

test "property: any agent replies give an answer by a listed key or a reason, never a panic" {
    try minish.check(testing.allocator, minish.gen.list(u8, minish.gen.int(u8), 0, 40), answersOrSaysWhy, .{ .num_runs = 1_000, .seed = 0xa6e });
}
