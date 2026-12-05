//! quoin_audit, the audit plugin sudo loads with the option user=<forUser>,
//! and `remote` when the gate lists remote keys.
//!
//! A gated sudo is remote when the process serving its SSH_AUTH_SOCK is a
//! forwarder (chain.isForwarder): the plugin connects to the agent as the
//! invoking user at open, asks the kernel who listens, reads that
//! process's program as root, and keeps the connection for the answer.
//! So a sudo reparented away from its login, or under mosey, whose spawner
//! is no sshd-session, is remote all the same. One that is not remote but
//! is in an ssh login or a mosey session is stock: it never asks this
//! host's own galley for someone who is not at it.
//!
//! Linux and macOS build this one file. On macOS the gate takes remote
//! sudo alone (config.local is false): a sudo that does not check in
//! remote is stock, and the PAM module asks quoin_sudo_armed, in this same
//! sudo, whether it checked in, where Linux's helper asks the gate.

const std = @import("std");
const builtin = @import("builtin");
const abi = @import("abi");
const c = abi.c;
const fd = @import("fd");
const wire = @import("wire");
const chain = @import("chain");
const agent = @import("agent");
const ids = @import("ids");
const config = @import("config");
const args = @import("args");

const gate_not_running = "quoin-sudo: gate not running (systemctl status quoin-sudo.socket); sudo in a terminal is not gated";

var say_fn: c.sudo_printf_t = null;
var gated_user: ?[*:0]const u8 = null;
var user_info: wire.CArray = null;
var settings: wire.CArray = null;
var gate: ?fd.Sock = null;
var remote_check_in = false;
/// sun_path's size: 104 bytes on macOS, 108 on Linux.
var agent_path_buf: [if (builtin.os.tag == .macos) 104 else 108]u8 = undefined;
var agent_path: []const u8 = "";
/// The forwarded agent's connection, made at open and kept for the
/// answer, so no second connect opens a second forwarded channel.
var agent_conn: ?fd.Sock = null;
/// The drop to the invoking user, or the restore, failed at open.
var drop_failed = false;
/// open found a remote sudo, by its agent, but the gate did not take it.
var remote_stock = false;
var exe_buf: [chain.max_exe_path]u8 = undefined;

var links: [chain.max_links]chain.Link = undefined;
var request: [wire.max_request]u8 = undefined;
var reply_buf: [wire.max_password + 1]u8 = undefined;
var agent_buf: [agent.max_frame]u8 = undefined;
var signature_request: [wire.max_signature_request]u8 = undefined;
var user_groups: [ids.max_groups]u32 = undefined;

pub export var quoin_audit: c.struct_audit_plugin = .{
    .type = c.SUDO_AUDIT_PLUGIN,
    .version = abi.api_version,
    .open = open,
    .close = close,
    .accept = accept,
};

/// For the macOS PAM module, quoin_sudo_pam.so, in this same sudo: 1 when
/// the gate took this sudo's remote check-in. The module finds it with
/// dlopen(RTLD_NOLOAD), so a plugin that is not loaded is the password.
pub fn armed() callconv(.c) c_int {
    return @intFromBool(remote_check_in and gate != null);
}

comptime {
    if (builtin.os.tag == .macos) @export(&armed, .{ .name = "quoin_sudo_armed" });
}

fn say(kind: c_int, msg: [*:0]const u8) void {
    if (say_fn) |f| _ = f(kind, "%s\n", msg);
}

/// The value of `key=` in a sudo array.
fn lookup(a: wire.CArray, key: []const u8) ?[*:0]const u8 {
    if (a == null) return null;
    var i: usize = 0;
    while (a[i]) |entry| : (i += 1) {
        const e = std.mem.span(@as([*:0]const u8, entry));
        if (e.len > key.len and e[key.len] == '=' and std.mem.startsWith(u8, e, key)) return entry + key.len + 1;
    }
    return null;
}

/// Whether a sudo array has the bare entry `word`.
fn has(a: wire.CArray, word: []const u8) bool {
    if (a == null) return false;
    var i: usize = 0;
    while (a[i]) |entry| : (i += 1) {
        if (std.mem.eql(u8, std.mem.span(@as([*:0]const u8, entry)), word)) return true;
    }
    return false;
}

fn number(a: wire.CArray, key: []const u8) ?u32 {
    return std.fmt.parseInt(u32, std.mem.span(lookup(a, key) orelse return null), 10) catch null;
}

/// `login`: the chain is an ssh login's or a mosey session's, or the test
/// build takes every chain for remote.
const Gating = struct { links: usize, uid: u32, login: bool };

/// The gating test without the mode: the gated user with no tty. Fills
/// `links`.
fn gating(user: [*:0]const u8) ?Gating {
    const name = lookup(user_info, "user") orelse return null;
    if (!std.mem.eql(u8, std.mem.span(name), std.mem.span(user))) return null;
    if (lookup(user_info, "tty") != null) return null;
    const uid = number(user_info, "uid") orelse return null;
    const n = chain.walk(chain.parentPid(), &links);
    const l = links[0..n];
    return .{ .links = n, .uid = uid, .login = config.force_remote or chain.sshLogin(l, uid) or chain.moseySession(l, uid) };
}

/// Whether `conn`'s listener is a forwarder of the invoking user's: its
/// uid as the kernel recorded it, and its program read as root, since an
/// sshd-session is not dumpable.
fn forwarded(conn: ?fd.Sock, uid: u32) bool {
    const s = conn orelse return false;
    if ((s.peerUid() catch return false) != uid) return false;
    const exe = chain.exePath(s.peerPid() catch return false, &exe_buf) orelse return false;
    return chain.isForwarder(exe);
}

/// Keeps a non-empty, absolute SSH_AUTH_SOCK that fits sun_path.
fn keepAgentPath(user_env: wire.CArray) bool {
    const p = std.mem.span(lookup(user_env, "SSH_AUTH_SOCK") orelse return false);
    if (p.len == 0 or p[0] != '/' or p.len >= agent_path_buf.len) return false;
    @memcpy(agent_path_buf[0..p.len], p);
    agent_path = agent_path_buf[0..p.len];
    return true;
}

fn open(
    version: c_uint,
    conversation: c.sudo_conv_t,
    plugin_printf: c.sudo_printf_t,
    settings_in: [*c]const [*c]u8,
    user_info_in: [*c]const [*c]u8,
    submit_optind: c_int,
    submit_argv: [*c]const [*c]u8,
    submit_envp: [*c]const [*c]u8,
    plugin_options: [*c]const [*c]u8,
    errstr: [*c][*c]const u8,
) callconv(.c) c_int {
    _ = .{ version, conversation, errstr };
    say_fn = plugin_printf;
    settings = settings_in;
    user_info = user_info_in;
    remote_check_in = false;
    remote_stock = false;
    drop_failed = false;
    closeAgent();
    agent_path = "";
    gated_user = lookup(plugin_options, "user");
    const user = gated_user orelse return 1;
    if (config.misread_mode or listOrValidate(submit_argv, submit_optind)) return 1;
    const g = gating(user) orelse return 1;
    const wants = has(plugin_options, "remote") and keepAgentPath(submit_envp);
    const conn = if (wants) connectAgent() else null;
    if (wants and (config.force_remote or forwarded(conn, g.uid))) {
        remote_stock = true;
        gate = checkInOrNext(true) catch {
            if (conn) |s| s.close();
            return 1;
        };
        remote_check_in = true;
        agent_conn = conn;
        return 1;
    }
    if (conn) |s| s.close();
    if (drop_failed or g.login or !config.local) return 1;
    gate = checkInOrNext(false) catch {
        say(c.SUDO_CONV_ERROR_MSG, gate_not_running);
        return 1;
    };
    return 1;
}

/// How many times one sudo follows a gate's 'R' before it gives up.
const max_restarts = 3;
/// How many seconds a sudo told 'R' waits for the next gate to take its
/// check-in: 30, or 2 in a test build. A gate that systemd restarts takes
/// it at once: systemd holds the socket, and the connect waits there. A
/// Mac's gate makes its socket again when launchd starts it, so the
/// connect fails until then.
const next_gate_seconds = config.next_gate_seconds;

/// A check-in, and if the gate says 'R' to it, a check-in with the next.
fn checkInOrNext(remote: bool) !fd.Sock {
    return checkIn(remote) catch |e| {
        if (e != error.Restart) return e;
        return nextGate(remote) orelse error.NoCheckIn;
    };
}

/// The next gate, after an 'R': a check-in, tried each second for
/// next_gate_seconds, until a gate takes it. Null when none does. This
/// waits for a gate to come back, never for an answer.
fn nextGate(remote: bool) ?fd.Sock {
    var tries: u32 = 0;
    while (tries < next_gate_seconds) : (tries += 1) {
        if (checkIn(remote)) |s| return s else |_| {}
        fd.pause(1);
    }
    return null;
}

fn checkIn(remote: bool) !fd.Sock {
    const s = try fd.connectUnix(config.gate_path);
    errdefer s.close();
    if (try s.peerUid() != config.gate_uid) return error.NotTheGate;
    var req: [15]u8 = undefined;
    try s.sendAll(wire.checkIn(&req, remote));
    const r = try readReply(s, .yes_no);
    if (r.reply == .restart) return error.Restart;
    if (r.reply != .yes) return error.NoCheckIn;
    return s;
}

const Got = struct { reply: wire.Reply, body: []u8 };

/// A reply: 'M' into request, the others into reply_buf, NUL-terminated
/// after its body. An 'R' can come in place of any reply.
fn readReply(s: fd.Sock, expect: wire.Expect) !Got {
    errdefer std.crypto.secureZero(u8, &reply_buf);
    var k: [1]u8 = undefined;
    if (try s.recvFull(&k) != 1) return error.NoAnswer;
    const reply = wire.replyKind(k[0], expect) orelse return error.NoAnswer;
    var l: [4]u8 = @splat(0);
    const size = wire.lengthSize(reply);
    if (try s.recvFull(l[4 - size ..]) != size) return error.NoAnswer;
    const len = std.mem.readInt(u32, &l, .big);
    if (!wire.lengthOk(reply, len)) return error.NoAnswer;
    const body = if (reply == .message) request[0..len] else reply_buf[0..len];
    if (try s.recvFull(body) != body.len) return error.NoAnswer;
    if (reply == .message) return .{ .reply = reply, .body = body };
    if (reply != .password and !wire.printable(body)) return error.NoAnswer;
    reply_buf[len] = 0;
    return .{ .reply = reply, .body = body };
}

fn close(status_type: c_int, status: c_int) callconv(.c) void {
    _ = .{ status_type, status };
    if (gate) |s| s.close();
    gate = null;
    closeAgent();
    remote_check_in = false;
}

fn closeAgent() void {
    if (agent_conn) |s| s.close();
    agent_conn = null;
}

fn accept(
    plugin_name: [*c]const u8,
    plugin_type: c_uint,
    command_info: [*c]const [*c]u8,
    run_argv: [*c]const [*c]u8,
    run_envp: [*c]const [*c]u8,
    errstr: [*c][*c]const u8,
) callconv(.c) c_int {
    _ = plugin_name;
    if (plugin_type != c.SUDO_POLICY_PLUGIN) return 1;
    if (listOrValidateRun(command_info)) return 1;
    const user = gated_user orelse return 1;
    const g = gating(user) orelse return 1;
    const s = gate orelse {
        if (drop_failed) {
            errstr.* = "cannot drop to the invoking user";
            return 0;
        }
        if (remote_stock or g.login or !config.local) return 1;
        errstr.* = "gate not running";
        return 0;
    };
    var gs = s;
    var restarts: u32 = 0;
    while (true) {
        // request holds an 'M' after a remote round, so the 'A' is made
        // again for each gate.
        const req = wire.approval(&request, links[0..g.links], user_info, settings, command_info, run_argv, run_envp, remote_check_in) catch {
            errstr.* = "command too long for the gate";
            return 0;
        };
        const got: Outcome = if (gs.sendAll(req)) |_|
            (if (remote_check_in) remoteAnswer(gs, errstr) else if (config.local) localAnswer(gs, user, errstr) else .{ .done = noAnswer(errstr) })
        else |_|
            afterSendFailed(gs, errstr);
        switch (got) {
            .done => |v| return v,
            .restart => {},
        }
        // The gate stops, for a restart: ask the next one again.
        gs.close();
        gate = null;
        restarts += 1;
        if (restarts > max_restarts) {
            errstr.* = "the gate restarted too often while this sudo waited";
            return 0;
        }
        say(c.SUDO_CONV_ERROR_MSG, "quoin-sudo: the gate restarted; asking the new gate");
        gs = nextGate(remote_check_in) orelse {
            errstr.* = "the gate stopped while this sudo waited, and did not come back";
            return 0;
        };
        gate = gs;
        if (remote_check_in and agent_conn == null) agent_conn = forwardedAgent(g.uid);
    }
}

/// What a gate said to an 'A': sudo's answer, or 'R', to ask the next gate.
const Outcome = union(enum) { done: c_int, restart };

/// A send to the gate failed: it may have said 'R' and closed, which is
/// still there to read.
fn afterSendFailed(s: fd.Sock, errstr: [*c][*c]const u8) Outcome {
    const r = readReply(s, .yes_no) catch return .{ .done = noAnswer(errstr) };
    return if (r.reply == .restart) .restart else .{ .done = noAnswer(errstr) };
}

/// A new connection to the forwarded agent, as open made, for the next
/// gate's question: the first was closed once the agent answered. Null
/// when it cannot be made or is no forwarder's, and the next gate is then
/// told the agent cannot be reached.
fn forwardedAgent(uid: u32) ?fd.Sock {
    const conn = connectAgent() orelse return null;
    if (config.force_remote or forwarded(conn, uid)) return conn;
    conn.close();
    return null;
}

/// After a local 'A': the gate's answer, or a password to check and send
/// back in a 'V', until the gate answers.
fn localAnswer(s: fd.Sock, user: [*:0]const u8, errstr: [*c][*c]const u8) Outcome {
    while (true) {
        const r = readReply(s, .local) catch return .{ .done = noAnswer(errstr) };
        switch (r.reply) {
            .yes, .no, .message => return .{ .done = answer(r) },
            .restart => return .restart,
            .password => {
                const ok = verify(user, reply_buf[0..r.body.len :0]);
                std.crypto.secureZero(u8, &reply_buf);
                var v: [16]u8 = undefined;
                s.sendAll(wire.verify(&v, ok)) catch return afterSendFailed(s, errstr);
            },
        }
    }
}

/// 'Y' prints a message it has and allows; 'N' prints its message and
/// refuses.
fn answer(r: Got) c_int {
    if (r.reply == .yes) {
        if (r.body.len > 0) say(c.SUDO_CONV_ERROR_MSG, @ptrCast(r.body.ptr));
        return 1;
    }
    if (r.reply == .no) say(c.SUDO_CONV_ERROR_MSG, @ptrCast(r.body.ptr));
    return 0;
}

/// After a remote 'A': the gate's 'M', the forwarded agent's signed
/// answer in an 'S', and the gate's answer. A yes or a no to the 'A' is a
/// rule's, and the agent is let go unasked.
fn remoteAnswer(s: fd.Sock, errstr: [*c][*c]const u8) Outcome {
    const r = readReply(s, .remote) catch return .{ .done = noAnswer(errstr) };
    if (r.reply == .restart) return .restart;
    if (r.reply != .message) {
        closeAgent();
        return .{ .done = answer(r) };
    }
    const m = wire.signing(r.body) orelse return .{ .done = noAnswer(errstr) };
    const req = agentStep(m) catch {
        errstr.* = "cannot drop to the invoking user";
        return .{ .done = 0 };
    };
    s.sendAll(req) catch return afterSendFailed(s, errstr);
    const a = readReply(s, .yes_no) catch return .{ .done = noAnswer(errstr) };
    if (a.reply == .restart) return .restart;
    return .{ .done = answer(a) };
}

/// The 'S' for `m`, asked in the quoin-sudo@quoin extension on the
/// connection open made, which is closed as soon as the agent answers, so
/// a command sudo runs after does not hold a forwarded channel, or ssh,
/// open until it exits. There is no plain sign to fall back to. error.Drop
/// when open's drop or restore failed.
fn agentStep(m: wire.Signing) error{Drop}![]u8 {
    defer closeAgent();
    if (drop_failed) return error.Drop;
    const s = agent_conn orelse return wire.signFailed(&signature_request, "cannot connect to the forwarded agent");
    return switch (agent.ask(s, m.keys, m.message, &agent_buf)) {
        .answered => |x| wire.answered(&signature_request, x.key, x.answer, x.signature),
        .failed => |why| wire.signFailed(&signature_request, why),
    };
}

const Invoking = struct { uid: u32, gid: u32, groups: []const u32 };

/// The invoking user's ids, from user_info.
fn invokingIds() ?Invoking {
    return .{
        .uid = number(user_info, "uid") orelse return null,
        .gid = number(user_info, "gid") orelse return null,
        .groups = groupList(lookup(user_info, "groups") orelse return null) orelse return null,
    };
}

/// Connects to the agent at agent_path as the invoking user, never as
/// root: root's CAP_DAC_OVERRIDE passes the socket's modes. Null when it
/// cannot, with drop_failed set when the drop or the restore failed.
fn connectAgent() ?fd.Sock {
    const who = invokingIds() orelse {
        drop_failed = true;
        return null;
    };
    if (config.log_ids) logIds("before the drop");
    const s = ids.connectAs(ids.Libc, agent_path, who.uid, who.gid, who.groups) catch |e| {
        if (e != error.Connect) drop_failed = true;
        return null;
    };
    if (config.log_ids) logIds("after the restore");
    return s;
}

var log_groups: [ids.max_groups]u32 = undefined;
var log_line: [4096:0]u8 = undefined;

fn logIds(when: []const u8) void {
    var uid: [3]u32 = undefined;
    var gid: [3]u32 = undefined;
    if (!ids.Libc.getresuid(&uid) or !ids.Libc.getresgid(&gid)) return;
    const groups = ids.Libc.getgroups(&log_groups) orelse return;
    const line = std.fmt.bufPrintZ(&log_line, "quoin-sudo ids {s}: uid {any} gid {any} groups {any}", .{ when, uid, gid, groups }) catch return;
    say(c.SUDO_CONV_ERROR_MSG, line);
}

/// user_info's groups=, comma-separated gids.
fn groupList(list: [*:0]const u8) ?[]const u32 {
    const l = std.mem.span(list);
    if (l.len == 0) return user_groups[0..0];
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, l, ',');
    while (it.next()) |g| {
        if (n == user_groups.len) return null;
        user_groups[n] = std.fmt.parseInt(u32, g, 10) catch return null;
        n += 1;
    }
    return user_groups[0..n];
}

/// sudo's own command_info for a -l or -v that the policy allowed.
fn listOrValidateRun(command_info: wire.CArray) bool {
    const cmd = std.mem.span(lookup(command_info, "command") orelse return false);
    return std.mem.eql(u8, cmd, "list") or std.mem.eql(u8, cmd, "validate");
}

fn noAnswer(errstr: [*c][*c]const u8) c_int {
    errstr.* = "no answer from gate";
    return 0;
}

/// The dialog's password check, which quoin-presence shares.
const verify = @import("pam").verify;

/// The mode parse, shared with the darwin build.
pub const listOrValidate = args.listOrValidate;
