//! The darwin plugin from outside, built to take every agent for a
//! forwarder's:
//! open, quoin_sudo_armed (the PAM module's question) and accept, against
//! a test agent on a socket that holds a real nistp256 key and answers the
//! quoin-sudo@quoin extension. An armed sudo is approved by an answer that
//! checks as the gate checks it, signed by a listed key over the message
//! then the answer, and by nothing else; a sudo it does not arm for is
//! stock.

const std = @import("std");
const plugin = @import("plugin");
const c = @import("abi").c;
const agent = @import("agent");
const fd = @import("fd");
const sudomsg = @import("sudomsg");
const config = @import("config");
const testing = std.testing;
const Ec = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const agent_name = "quoin-sudo-test-agent.sock";

// ---- sudo's side ----

var said: [600]u8 = undefined;
var said_len: usize = 0;

fn printf(kind: c_int, fmt: [*c]const u8, ...) callconv(.c) c_int {
    _ = .{ kind, fmt };
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    const s = std.mem.span(@cVaArg(&ap, [*:0]const u8));
    said_len = @min(s.len, said.len);
    @memcpy(said[0..said_len], s[0..said_len]);
    return 0;
}

fn arr(a: anytype) [*c]const [*c]u8 {
    return @ptrCast(a);
}

var strings: [10][1024]u8 = undefined;

fn z(i: usize, comptime fmt: []const u8, args: anytype) [*:0]const u8 {
    return std.fmt.bufPrintZ(&strings[i], fmt, args) catch unreachable; // proven: each fits in 1024
}

var group_buf: [64]u32 = undefined;
var groups_text: [512]u8 = undefined;

/// This process as the invoking user: no setgroups is needed to drop to it.
const Me = struct { user: [*:0]const u8, uid: [*:0]const u8, gid: [*:0]const u8, groups: [*:0]const u8, option: [*:0]const u8, keys: [*:0]const u8, sock: [*:0]const u8 };

fn me() !Me {
    const n = c.getgroups(group_buf.len, &group_buf);
    try testing.expect(n >= 0);
    var len: usize = 0;
    for (group_buf[0..@intCast(n)], 0..) |g, i| {
        len += (try std.fmt.bufPrint(groups_text[len..], "{s}{d}", .{ if (i > 0) "," else "", g })).len;
    }
    const uid = c.getuid();
    var cwd: [std.fs.max_path_bytes]u8 = undefined;
    const here = cwd[0..try std.process.currentPath(testing.io, &cwd)];
    return .{
        .user = z(0, "user=tester{d}", .{uid}),
        .uid = z(1, "uid={d}", .{uid}),
        .gid = z(2, "gid={d}", .{c.getegid()}),
        .groups = z(3, "groups={s}", .{groups_text[0..len]}),
        .option = z(4, "user=tester{d}", .{uid}),
        .keys = z(5, "keys={s}/quoin-sudo-test-keys", .{here}),
        .sock = z(6, "SSH_AUTH_SOCK={s}/" ++ agent_name, .{here}),
    };
}

const Case = struct {
    tty: bool = false,
    other_user: bool = false,
    remote: bool = true,
    sock: enum { ok, none, relative } = .ok,
    list: bool = false,
};

/// user_info outlives open, as sudo keeps it for the whole sudo: the plugin
/// reads it again in accept.
var info: [6:null]?[*:0]const u8 = undefined;

fn open(m: Me, cs: Case) c_int {
    var errstr: [*c]const u8 = null;
    const none = [_:null]?[*:0]const u8{};
    const sudo_l = [_:null]?[*:0]const u8{ "sudo", "-l" };
    const sudo_id = [_:null]?[*:0]const u8{ "sudo", "id", "-un" };
    const user: [*:0]const u8 = if (cs.other_user) "user=someone-else" else m.user;
    info = .{ user, m.uid, m.gid, m.groups, "cwd=/the/cwd", if (cs.tty) "tty=/dev/ttys000" else null };
    const on = [_:null]?[*:0]const u8{ m.option, "remote", m.keys };
    const off = [_:null]?[*:0]const u8{ m.option, m.keys };
    const env_ok = [_:null]?[*:0]const u8{ "PATH=/usr/bin", m.sock };
    const env_none = [_:null]?[*:0]const u8{"PATH=/usr/bin"};
    const env_rel = [_:null]?[*:0]const u8{ "PATH=/usr/bin", "SSH_AUTH_SOCK=agent.sock" };
    const envp = switch (cs.sock) {
        .ok => arr(&env_ok),
        .none => arr(&env_none),
        .relative => arr(&env_rel),
    };
    return plugin.quoin_audit.open.?(c.SUDO_API_VERSION_MAJOR << 16, null, printf, arr(&none), arr(&info), if (cs.list) 2 else 1, if (cs.list) arr(&sudo_l) else arr(&sudo_id), envp, if (cs.remote) arr(&on) else arr(&off), &errstr);
}

fn accept() c_int {
    var errstr: [*c]const u8 = null;
    const command = [_:null]?[*:0]const u8{ "command=/usr/bin/id", "runas_user=root" };
    const argv = [_:null]?[*:0]const u8{ "id", "-un" };
    const envp = [_:null]?[*:0]const u8{"PATH=/usr/bin"};
    return plugin.quoin_audit.accept.?("sudoers", c.SUDO_POLICY_PLUGIN, arr(&command), arr(&argv), arr(&envp), &errstr);
}

fn close() void {
    plugin.quoin_audit.close.?(0, 0);
}

// ---- the agent's side ----

const Answer = enum {
    allow,
    allow_here,
    refuse,
    hang_up,
    garbage,
    wrong_key,
    unlisted,
    plain_sign,
    over_message,
    refused,
    not_verified,
    window,
    elsewhere,
    malformed,
    critical,
    go_golden,
};

var listed_kp: Ec.KeyPair = undefined;
var other_kp: Ec.KeyPair = undefined;
/// The host's ecdsa host key's blob, a hop that names this host.
var host_blob_buf: [128]u8 = undefined;
var host_blob: []const u8 = "";

fn sshString(out: []u8, at: *usize, b: []const u8) void {
    std.mem.writeInt(u32, out[at.*..][0..4], @intCast(b.len), .big);
    @memcpy(out[at.* + 4 ..][0..b.len], b);
    at.* += 4 + b.len;
}

fn blob(out: []u8, kp: Ec.KeyPair) []u8 {
    var at: usize = 0;
    sshString(out, &at, "ecdsa-sha2-nistp256");
    sshString(out, &at, "nistp256");
    sshString(out, &at, &kp.public_key.toUncompressedSec1());
    return out[0..at];
}

fn mpint(out: []u8, at: *usize, half: []const u8) void {
    var v = half;
    while (v.len > 1 and v[0] == 0) v = v[1..];
    var m: [33]u8 = undefined;
    var n = v.len;
    if (v[0] & 0x80 != 0) {
        m[0] = 0;
        @memcpy(m[1 .. 1 + v.len], v);
        n += 1;
    } else @memcpy(m[0..v.len], v);
    sshString(out, at, m[0..n]);
}

/// An answer of `fields`, key then value, in order.
fn answerOf(out: []u8, fields: []const []const u8) []u8 {
    var at: usize = 0;
    sshString(out, &at, sudomsg.answer_magic);
    const start = at;
    at += 4;
    for (fields) |f| sshString(out, &at, f);
    std.mem.writeInt(u32, out[start..][0..4], @intCast(at - start - 4), .big);
    return out[0..at];
}

/// Hops of one hop, for `key`, forwarded.
fn oneHop(out: []u8, key: []const u8) []u8 {
    var entry: [160]u8 = undefined;
    var ea: usize = 0;
    sshString(&entry, &ea, key);
    entry[ea] = 1;
    ea += 1;
    std.mem.writeInt(u32, out[0..4], 1, .big);
    var at: usize = 4;
    sshString(out, &at, entry[0..ea]);
    return out[0..at];
}

const no_hops = "\x00\x00\x00\x00";
const no_window = "\x00\x00\x00\x00";

/// What the signer answers for `answer`.
fn answerFor(out: []u8, answer: Answer) []const u8 {
    var hb: [256]u8 = undefined;
    var kb: [128]u8 = undefined;
    return switch (answer) {
        .refused => answerOf(out, &.{ "!decision", "refuse", "!hops", no_hops, "!presence", "verified", "!window", no_window }),
        .not_verified => answerOf(out, &.{ "!decision", "allow", "!hops", no_hops, "!presence", "none", "!window", no_window }),
        .window => answerOf(out, &.{ "!decision", "allow", "!hops", no_hops, "!presence", "verified", "!window", "\x00\x00\x0e\x10" }),
        .elsewhere => answerOf(out, &.{ "!decision", "allow", "!hops", oneHop(&hb, blob(&kb, other_kp)), "!presence", "verified", "!window", no_window }),
        .allow_here => answerOf(out, &.{ "!decision", "allow", "!hops", oneHop(&hb, host_blob), "!presence", "verified", "!window", no_window }),
        .malformed => answerOf(out, &.{ "!decision", "allow", "!presence", "verified", "!window", no_window }),
        .critical => answerOf(out, &.{ "!decision", "allow", "!hops", no_hops, "!note", "", "!presence", "verified", "!window", no_window }),
        .go_golden => @embedFile("testdata/sudomsg/answer.bin"),
        else => answerOf(out, &.{ "!decision", "allow", "!hops", no_hops, "!presence", "verified", "!window", no_window }),
    };
}

/// SIGN_RESPONSE's signature string, by `kp`, over `data`.
fn signature(out: []u8, kp: Ec.KeyPair, data: []const u8) ?[]u8 {
    const sig = kp.sign(data, null) catch return null;
    var inner: [80]u8 = undefined;
    var ia: usize = 0;
    mpint(&inner, &ia, &sig.r);
    mpint(&inner, &ia, &sig.s);
    var at: usize = 0;
    sshString(out, &at, "ecdsa-sha2-nistp256");
    sshString(out, &at, inner[0..ia]);
    return out[0..at];
}

/// One agent connection: identities, then the extension request answered
/// as `answer` says; the message it was asked kept.
const Agent = struct {
    listener: fd.testsock.Raw,
    answer: Answer,
    thread: std.Thread = undefined,
    message: [8192]u8 = undefined,
    message_len: usize = 0,
    /// The agent's end, kept open and only shut for sending, so the test
    /// can see whether accept closed the plugin's end.
    conn: std.atomic.Value(i32) = .init(-1),

    fn start(a: *Agent) !void {
        a.thread = try std.Thread.spawn(.{}, serve, .{a});
    }

    fn frame(conn: fd.testsock.Raw, buf: []u8) ?[]u8 {
        var h: [4]u8 = undefined;
        if (readFull(conn, &h) != 4) return null;
        const len = std.mem.readInt(u32, &h, .big);
        if (len > buf.len or readFull(conn, buf[0..len]) != len) return null;
        return buf[0..len];
    }

    fn send(conn: fd.testsock.Raw, body: []const u8) void {
        var h: [4]u8 = undefined;
        std.mem.writeInt(u32, &h, @intCast(body.len), .big);
        _ = fd.testsock.write(conn, &h) catch return;
        _ = fd.testsock.write(conn, body) catch return;
    }

    fn serve(a: *Agent) void {
        const conn = fd.testsock.accept(a.listener) catch return;
        a.conn.store(conn, .release);
        defer fd.testsock.shutdown(conn, fd.testsock.SHUT.WR) catch {};
        var buf: [16384]u8 = undefined;
        _ = frame(conn, &buf) orelse return;
        var ids: [256]u8 = undefined;
        var at: usize = 0;
        ids[0] = 12;
        at = 1;
        std.mem.writeInt(u32, ids[at..][0..4], 1, .big);
        at += 4;
        var kb: [128]u8 = undefined;
        sshString(&ids, &at, blob(&kb, if (a.answer == .unlisted) other_kp else listed_kp));
        sshString(&ids, &at, "test key");
        send(conn, ids[0..at]);
        const req = frame(conn, &buf) orelse return;
        if (req[0] != 27) return;
        var r: agent.Reader = .{ .b = req[1..] };
        if (!std.mem.eql(u8, r.string() orelse return, sudomsg.extension)) return;
        _ = r.string();
        const msg = r.string() orelse return;
        if (!r.done()) return;
        @memcpy(a.message[0..msg.len], msg);
        a.message_len = msg.len;
        var ab: [512]u8 = undefined;
        const answer = answerFor(&ab, a.answer);
        var signed: [16384 + 1024]u8 = undefined;
        @memcpy(signed[0..msg.len], msg);
        @memcpy(signed[msg.len..][0..answer.len], answer);
        const over = if (a.answer == .over_message) msg else signed[0 .. msg.len + answer.len];
        var sb: [160]u8 = undefined;
        const sig = signature(&sb, if (a.answer == .wrong_key) other_kp else listed_kp, over) orelse return;
        var resp: [1024]u8 = undefined;
        var ra: usize = 1;
        switch (a.answer) {
            .hang_up, .unlisted => return,
            .refuse => return send(conn, &.{5}),
            .garbage => return send(conn, &.{ 6, 0, 0 }),
            .plain_sign => {
                resp[0] = 14;
                sshString(&resp, &ra, sig);
            },
            else => {
                resp[0] = 6;
                sshString(&resp, &ra, answer);
                sshString(&resp, &ra, sig);
            },
        }
        send(conn, resp[0..ra]);
    }
};

fn readFull(f: fd.testsock.Raw, buf: []u8) usize {
    var done: usize = 0;
    while (done < buf.len) {
        const n = fd.testsock.read(f, buf[done..]) catch return done;
        if (n == 0) return done;
        done += n;
    }
    return done;
}

fn listen() !fd.testsock.Raw {
    return fd.testsock.listen(agent_name, 1);
}

// ---- the fixture ----

fn writeFile(path: []const u8, body: []const u8) !void {
    try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = path, .data = body });
}

fn keyLine(out: []u8, kp: Ec.KeyPair) ![]u8 {
    var kb: [128]u8 = undefined;
    const b = blob(&kb, kp);
    var enc: [200]u8 = undefined;
    return std.fmt.bufPrint(out, "ecdsa-sha2-nistp256 {s} listed\n", .{std.base64.standard.Encoder.encode(&enc, b)});
}

/// The listed key, three host keys in quoin-sudo-test-host (ecdsa,
/// ed25519 and ssh-keygen's mldsa44-ed25519, in name order), beside a DSA
/// key and a file that is no key, which are skipped, and an empty log.
fn fixture() !void {
    listed_kp = Ec.KeyPair.generate(testing.io);
    other_kp = Ec.KeyPair.generate(testing.io);
    var lb: [300]u8 = undefined;
    try writeFile("quoin-sudo-test-keys", try keyLine(&lb, listed_kp));
    std.Io.Dir.cwd().deleteTree(testing.io, config.host_keys_dir) catch {};
    try std.Io.Dir.cwd().createDirPath(testing.io, config.host_keys_dir);
    var hb: [300]u8 = undefined;
    const host_kp = Ec.KeyPair.generate(testing.io);
    host_blob = blob(&host_blob_buf, host_kp);
    try writeFile(config.host_keys_dir ++ "/ssh_host_ecdsa_key.pub", try keyLine(&hb, host_kp));
    try writeFile(config.host_keys_dir ++ "/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR host\n");
    try writeFile(config.host_keys_dir ++ "/ssh_host_bad_key.pub", "not a key\n");
    try writeFile(config.host_keys_dir ++ "/ssh_host_dsa_key.pub", @embedFile("testdata/sudomsg/ssh_host_dsa_key.pub"));
    try writeFile(config.host_keys_dir ++ "/ssh_host_mldsa44_ed25519_key.pub", @embedFile("testdata/sudomsg/ssh_host_mldsa44_ed25519_key.pub"));
    try writeFile(config.host_keys_dir ++ "/other.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR other\n");
    try writeFile(config.log_path, "");
}

/// `SHA256:` and the unpadded base64 of the blob's SHA-256.
fn fingerprint(out: *[64]u8, b: []const u8) []const u8 {
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b, &sum, .{});
    @memcpy(out[0..7], "SHA256:");
    return out[0 .. 7 + std.base64.standard_no_pad.Encoder.encode(out[7..], &sum).len];
}

fn lastRecord(buf: []u8) ![]const u8 {
    const all = try std.Io.Dir.cwd().readFile(testing.io, config.log_path, buf);
    const trimmed = std.mem.trimEnd(u8, all, "\n");
    return trimmed[(if (std.mem.lastIndexOfScalar(u8, trimmed, '\n')) |i| i + 1 else 0)..];
}

/// One armed sudo against an agent answering `answer`: accept's result,
/// whether accept had closed the agent connection by the time it returned,
/// what sudo was told and the decision record.
fn armedSudo(answer: Answer) !struct { accepted: c_int, agent: *Agent, closed_by_accept: bool } {
    const m = try me();
    const l = try listen();
    const a = try testing.allocator.create(Agent);
    a.* = .{ .listener = l, .answer = answer };
    try a.start();
    said_len = 0;
    try testing.expectEqual(@as(c_int, 1), open(m, .{}));
    try testing.expectEqual(@as(c_int, 1), plugin.quoin_sudo_armed());
    const got = accept();
    a.thread.join();
    var closed_by_accept = false;
    const conn = a.conn.load(.acquire);
    if (conn >= 0) {
        var b: [1]u8 = undefined;
        closed_by_accept = (fd.testsock.recv(conn, &b, fd.testsock.MSG.PEEK | fd.testsock.MSG.DONTWAIT) catch 1) == 0;
        fd.testsock.close(conn);
    }
    close();
    fd.testsock.close(l);
    fd.testsock.unlink(agent_name) catch {};
    return .{ .accepted = got, .agent = a, .closed_by_accept = closed_by_accept };
}

test "an allow, presence verified, no window and no hops, signed by a listed key over the message then the answer, approves; the message is the one Go's gate would have built, the chain above sudo in it" {
    try fixture();
    const r = try armedSudo(.allow);
    defer testing.allocator.destroy(r.agent);
    try testing.expectEqual(@as(c_int, 1), r.accepted);
    try testing.expect(r.closed_by_accept);
    try testing.expectEqual(@as(c_int, 0), plugin.quoin_sudo_armed());
    const msg = r.agent.message[0..r.agent.message_len];
    var rd: agent.Reader = .{ .b = msg };
    try testing.expectEqualStrings(sudomsg.magic, rd.string().?);
    try testing.expectEqual(@as(usize, 32), rd.string().?.len);
    // In name order, the DSA key and the one that is no key skipped, as
    // the Go gate skips them (internal/sudogate's remote_test.go).
    try testing.expectEqual(@as(u32, 3), rd.int().?);
    var first: agent.Reader = .{ .b = rd.string().? };
    try testing.expectEqualStrings("ecdsa-sha2-nistp256", first.string().?);
    var second: agent.Reader = .{ .b = rd.string().? };
    try testing.expectEqualStrings("ssh-ed25519", second.string().?);
    var third: agent.Reader = .{ .b = rd.string().? };
    try testing.expectEqualStrings("ssh-mldsa44-ed25519", third.string().?);
    try testing.expectEqual(@as(usize, 1344), third.string().?.len);
    var f: agent.Reader = .{ .b = rd.string().? };
    try testing.expect(rd.done());
    // The fields in name order; the Mac has no danger catalogue, so no
    // danger or env, nothing left out, so no cut, and no rules or windows,
    // so a dialog with presence required, no window and no rule.
    try testing.expectEqualStrings("!argv", f.string().?);
    var argv: agent.Reader = .{ .b = f.string().? };
    try testing.expectEqual(@as(u32, 2), argv.int().?);
    try testing.expectEqualStrings("/usr/bin/id", argv.string().?);
    try testing.expectEqualStrings("-un", argv.string().?);
    try testing.expect(argv.done());
    try testing.expectEqualStrings("!chain", f.string().?);
    var ch: agent.Reader = .{ .b = f.string().? };
    const n = ch.int().?;
    try testing.expect(n >= 1 and n <= sudomsg.max_links);
    for (0..n) |i| {
        var link: agent.Reader = .{ .b = ch.string().? };
        const pid = std.mem.readInt(u32, link.b[0..4], .big);
        if (i == 0) try testing.expectEqual(@as(u32, @intCast(c.getppid())), pid);
        if (i == 0) try testing.expectEqual(@as(u32, @intCast(c.getuid())), std.mem.readInt(u32, link.b[16..20], .big));
        const comm_len = std.mem.readInt(u16, link.b[24..26], .big);
        try testing.expect(comm_len > 0);
        const cmdline_len = std.mem.readInt(u16, link.b[26 + comm_len ..][0..2], .big);
        try testing.expectEqual(link.b.len, 26 + comm_len + 2 + cmdline_len);
        if (i == 0) try testing.expect(cmdline_len > 0);
    }
    try testing.expect(ch.done());
    try testing.expectEqualStrings("!cwd", f.string().?);
    try testing.expectEqualStrings("/the/cwd", f.string().?);
    try testing.expectEqualStrings("!decision", f.string().?);
    try testing.expectEqualStrings("dialog", f.string().?);
    try testing.expectEqualStrings("!presence", f.string().?);
    try testing.expectEqualStrings("required", f.string().?);
    try testing.expectEqualStrings("!runas", f.string().?);
    try testing.expectEqualStrings("root", f.string().?);
    try testing.expectEqualStrings("!user", f.string().?);
    var u: [32]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&u, "tester{d}", .{c.getuid()}), f.string().?);
    try testing.expectEqualStrings("!window", f.string().?);
    try testing.expectEqualStrings("\x00\x00\x00\x00", f.string().?);
    try testing.expect(f.done());
    var lb: [8192]u8 = undefined;
    const rec = try lastRecord(&lb);
    try testing.expect(std.mem.indexOf(u8, rec, " chain=[\"") != null);
    try testing.expect(std.mem.indexOf(u8, rec, " outcome=allow source=\"signature\"") != null);
    try testing.expect(std.mem.indexOf(u8, rec, " key=SHA256:") != null);
    try testing.expect(std.mem.indexOf(u8, rec, " hops=[] ") != null);
}

test "an allow whose last hop is this host approves, its hops in the record" {
    try fixture();
    const r = try armedSudo(.allow_here);
    defer testing.allocator.destroy(r.agent);
    try testing.expectEqual(@as(c_int, 1), r.accepted);
    var fp: [64]u8 = undefined;
    var want: [80]u8 = undefined;
    const hops = try std.fmt.bufPrint(&want, " hops=[{s}] outcome=allow ", .{fingerprint(&fp, host_blob)});
    var lb: [8192]u8 = undefined;
    const rec = try lastRecord(&lb);
    if (std.mem.indexOf(u8, rec, hops) == null) {
        std.debug.print("record: {s}\nwant: {s}\n", .{ rec, hops });
        return error.TestUnexpectedResult;
    }
}

test "a refusal, and every failure once armed, refuses rather than falling back to the password" {
    try fixture();
    const cases = [_]struct { answer: Answer, source: []const u8, told: []const u8 }{
        .{ .answer = .refuse, .source = "source=\"agent\" reason=\"the forwarded agent refused\"", .told = "quoin-sudo: the forwarded agent refused" },
        .{ .answer = .hang_up, .source = "source=\"agent\" reason=\"the forwarded agent hung up\"", .told = "quoin-sudo: the forwarded agent hung up" },
        .{ .answer = .garbage, .source = "source=\"agent\" reason=\"the forwarded agent sent garbage\"", .told = "quoin-sudo: the forwarded agent sent garbage" },
        .{ .answer = .unlisted, .source = "source=\"agent\" reason=\"no listed key in the forwarded agent\"", .told = "quoin-sudo: no listed key in the forwarded agent" },
        .{ .answer = .wrong_key, .source = "source=\"signature did not verify\"", .told = "signature did not verify" },
        .{ .answer = .plain_sign, .source = "source=\"agent\" reason=\"the forwarded agent sent garbage\"", .told = "quoin-sudo: the forwarded agent sent garbage" },
        .{ .answer = .over_message, .source = "source=\"signature did not verify\"", .told = "signature did not verify" },
        .{ .answer = .malformed, .source = "source=\"answer\" reason=\"not a well-formed quoin-sudo answer\"", .told = "quoin-sudo: not a well-formed quoin-sudo answer" },
        .{ .answer = .critical, .source = "source=\"answer\" reason=\"a quoin-sudo answer with a critical field this reader does not know\"", .told = "quoin-sudo: a quoin-sudo answer with a critical field this reader does not know" },
        .{ .answer = .refused, .source = "source=\"signer\"", .told = "cancelled" },
        .{ .answer = .not_verified, .source = "source=\"answer\" reason=\"presence was required and not verified\"", .told = "quoin-sudo: presence was required and not verified" },
        .{ .answer = .window, .source = "source=\"answer\" reason=\"a window of 3600s, over the 0s offered\"", .told = "quoin-sudo: a window of 3600s, over the 0s offered" },
        .{ .answer = .elsewhere, .source = "source=\"answer\" reason=\"the last hop is not this host\"", .told = "quoin-sudo: the last hop is not this host" },
        // Go's golden allow, an hour's window through two hops: the Mac
        // offers no window.
        .{ .answer = .go_golden, .source = "source=\"answer\" reason=\"a window of 3600s, over the 0s offered\"", .told = "quoin-sudo: a window of 3600s, over the 0s offered" },
    };
    for (cases) |cs| {
        const r = try armedSudo(cs.answer);
        defer testing.allocator.destroy(r.agent);
        try testing.expectEqual(@as(c_int, 0), r.accepted);
        try testing.expectEqualStrings(cs.told, said[0..said_len]);
        var lb: [8192]u8 = undefined;
        const rec = try lastRecord(&lb);
        try testing.expect(std.mem.indexOf(u8, rec, " outcome=refuse ") != null);
        if (std.mem.indexOf(u8, rec, cs.source) == null) {
            std.debug.print("record: {s}\nwant: {s}\n", .{ rec, cs.source });
            return error.TestUnexpectedResult;
        }
    }
}

test "an armed sudo whose agent is not there refuses" {
    try fixture();
    const m = try me();
    fd.testsock.unlink(agent_name) catch {};
    try testing.expectEqual(@as(c_int, 1), open(m, .{}));
    try testing.expectEqual(@as(c_int, 1), plugin.quoin_sudo_armed());
    try testing.expectEqual(@as(c_int, 0), accept());
    close();
    try testing.expectEqualStrings("quoin-sudo: cannot connect to the forwarded agent", said[0..said_len]);
}

test "a sudo the plugin cannot arm for is stock: opened, not armed, accepted, no agent asked" {
    try fixture();
    const m = try me();
    const cases = [_]Case{
        .{ .tty = true },
        .{ .other_user = true },
        .{ .remote = false },
        .{ .sock = .none },
        .{ .sock = .relative },
        .{ .list = true },
    };
    for (cases) |cs| {
        try testing.expectEqual(@as(c_int, 1), open(m, cs));
        try testing.expectEqual(@as(c_int, 0), plugin.quoin_sudo_armed());
        try testing.expectEqual(@as(c_int, 1), accept());
        close();
    }
}

test "remote keys that do not parse leave the sudo stock" {
    try fixture();
    try writeFile("quoin-sudo-test-keys", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 not listable\n");
    const m = try me();
    try testing.expectEqual(@as(c_int, 1), open(m, .{}));
    try testing.expectEqual(@as(c_int, 0), plugin.quoin_sudo_armed());
    try testing.expectEqual(@as(c_int, 1), accept());
    close();
}
