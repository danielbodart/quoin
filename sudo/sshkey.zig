//! OpenSSH public keys for the darwin plugin, which has no gate to do this
//! in Go: a key line's blob, a signature checked against a listed key, and
//! the SHA256 fingerprint the decision records name a key by. A listed key
//! is one of the four types the Go gate takes (internal/sudomsg's
//! RemoteKeyTypes): nistp256, nistp384, ed25519 and ssh-mldsa44-ed25519.

const std = @import("std");
const agent = @import("agent");

const p256 = "ecdsa-sha2-nistp256";
const p384 = "ecdsa-sha2-nistp384";
const ed25519 = "ssh-ed25519";
const mldsa44_ed25519 = "ssh-mldsa44-ed25519";

/// An ssh-mldsa44-ed25519 key (draft-ietf-sshm-composite-sigs-01): the
/// ML-DSA-44 public key, then the Ed25519 one; its signature, the ML-DSA-44
/// signature, then the Ed25519 one, both over M' (compositeMessage).
const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const Ed25519 = std.crypto.sign.Ed25519;
const composite_key_len = MLDSA44.PublicKey.encoded_length + Ed25519.PublicKey.encoded_length;
const composite_sig_len = MLDSA44.Signature.encoded_length + Ed25519.Signature.encoded_length;
/// The draft's prefix and this algorithm's label, which is also ML-DSA's
/// context string.
const composite_prefix = "CompositeAlgorithmSignatures2025";
const composite_label = "COMPSIG-MLDSA44-Ed25519-SHA512";
const CompositeMessage = [composite_prefix.len + composite_label.len + 1 + 64]u8;

/// M' of the draft's Section 4.2.2, with the empty context SSH signs
/// with: the prefix, the label, a zero context length and SHA-512 of
/// message.
fn compositeMessage(message: []const u8) CompositeMessage {
    var m: CompositeMessage = undefined;
    @memcpy(m[0..composite_prefix.len], composite_prefix);
    @memcpy(m[composite_prefix.len..][0..composite_label.len], composite_label);
    m[composite_prefix.len + composite_label.len] = 0;
    std.crypto.hash.sha2.Sha512.hash(message, m[m.len - 64 ..][0..64], .{});
    return m;
}

/// Whether blob is key's ssh-mldsa44-ed25519 signature over message: both
/// halves must verify, as x/crypto and OpenSSH require.
fn compositeVerify(key: []const u8, message: []const u8, blob: []const u8) bool {
    if (key.len != composite_key_len or blob.len != composite_sig_len) return false;
    const n = MLDSA44.PublicKey.encoded_length;
    const s = MLDSA44.Signature.encoded_length;
    const pk = MLDSA44.PublicKey.fromBytes(key[0..n].*) catch return false;
    const epk = Ed25519.PublicKey.fromBytes(key[n..][0..32].*) catch return false;
    const sig = MLDSA44.Signature.fromBytes(blob[0..s].*) catch return false;
    const m = compositeMessage(message);
    sig.verifyWithContext(&m, pk, composite_label) catch return false;
    Ed25519.Signature.fromBytes(blob[s..][0..64].*).verify(&m, epk) catch return false;
    return true;
}

/// An ECDSA key type std verifies: its ssh name, its curve name, and the
/// std scheme, whose hash is the one RFC 5656 gives the curve.
const Ecdsa = struct {
    kind: []const u8,
    curve: []const u8,
    Ec: type,
};

const ecdsas = [_]Ecdsa{
    .{ .kind = p256, .curve = "nistp256", .Ec = std.crypto.sign.ecdsa.EcdsaP256Sha256 },
    .{ .kind = p384, .curve = "nistp384", .Ec = std.crypto.sign.ecdsa.EcdsaP384Sha384 },
};

/// The key types golang.org/x/crypto/ssh parses (v0.60.0, Go 1.27), which
/// a host key must be for quoin-signer to read it; the gate's host keys
/// are the same set, read by x/crypto. Not ssh-dss: x/crypto no longer
/// parses it, and macOS leaves an unused DSA host key in /etc/ssh. A
/// signer skips a host key it cannot read, but one it never sees cannot
/// be the host a bind names. An ML-DSA type also has its key's exact
/// length, which x/crypto checks.
const parsed = [_]struct { kind: []const u8, key_len: ?usize = null }{
    .{ .kind = "ssh-rsa" },
    .{ .kind = "ecdsa-sha2-nistp256" },
    .{ .kind = "ecdsa-sha2-nistp384" },
    .{ .kind = "ecdsa-sha2-nistp521" },
    .{ .kind = "ssh-ed25519" },
    .{ .kind = "sk-ecdsa-sha2-nistp256@openssh.com" },
    .{ .kind = "sk-ssh-ed25519@openssh.com" },
    .{ .kind = mldsa44_ed25519, .key_len = composite_key_len },
    .{ .kind = "ssh-mldsa-44", .key_len = 1312 },
    .{ .kind = "ssh-mldsa-65", .key_len = 1952 },
    .{ .kind = "ssh-mldsa-87", .key_len = 2592 },
};

/// The longest key blob `line` returns: an ssh-mldsa-87 one.
pub const max_blob = 4 + "ssh-mldsa-87".len + 4 + 2592;

/// The blob of an authorized_keys line, `type base64 [comment]`, decoded
/// into `out`; null when the line is not one, its blob does not name the
/// line's type, or the type is not one x/crypto parses.
pub fn line(text: []const u8, out: []u8) ?[]u8 {
    var f = std.mem.tokenizeAny(u8, text, " \t\r\n");
    const kind = f.next() orelse return null;
    const b64 = f.next() orelse return null;
    const p = for (parsed) |p| {
        if (std.mem.eql(u8, p.kind, kind)) break p;
    } else return null;
    const d = std.base64.standard.Decoder;
    const n = d.calcSizeForSlice(b64) catch return null;
    if (n > out.len) return null;
    d.decode(out[0..n], b64) catch return null;
    var r: agent.Reader = .{ .b = out[0..n] };
    const named = r.string() orelse return null;
    if (!std.mem.eql(u8, named, kind)) return null;
    if (p.key_len) |want| {
        const k = r.string() orelse return null;
        if (k.len != want or !r.done()) return null;
    }
    return out[0..n];
}

/// Whether a remote key may be listed: nistp256 or nistp384, as the TPM
/// makes, ed25519, or ssh-mldsa44-ed25519, the four std verifies and the
/// Go gate takes.
pub fn listable(blob: []const u8) bool {
    var r: agent.Reader = .{ .b = blob };
    const kind = r.string() orelse return false;
    if (std.mem.eql(u8, kind, ed25519)) {
        const k = r.string() orelse return false;
        return k.len == 32 and r.done();
    }
    if (std.mem.eql(u8, kind, mldsa44_ed25519)) {
        const k = r.string() orelse return false;
        if (k.len != composite_key_len or !r.done()) return false;
        _ = MLDSA44.PublicKey.fromBytes(k[0..MLDSA44.PublicKey.encoded_length].*) catch return false;
        return true;
    }
    inline for (ecdsas) |e| {
        if (std.mem.eql(u8, kind, e.kind)) return ecdsaKey(e, &r) != null;
    }
    return false;
}

/// The rest of an ECDSA key blob after its type: the curve name, which
/// must be the type's, and an uncompressed point on the curve.
fn ecdsaKey(comptime e: Ecdsa, r: *agent.Reader) ?e.Ec.PublicKey {
    const curve = r.string() orelse return null;
    const q = r.string() orelse return null;
    if (!std.mem.eql(u8, curve, e.curve) or q.len != e.Ec.PublicKey.uncompressed_sec1_encoded_length or q[0] != 4 or !r.done()) return null;
    return e.Ec.PublicKey.fromSec1(q) catch null;
}

/// The listed keys in `text`, authorized_keys lines, in agent.validKeys'
/// form in `out`: at least one, each listable. A line that does not parse
/// fails the whole file, as a remote key that does not parse stops the
/// Linux gate starting.
pub fn listed(text: []const u8, out: []u8) ?[]u8 {
    if (out.len < 4) return null;
    var at: usize = 4;
    var n: u32 = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |l| {
        const t = std.mem.trim(u8, l, " \t\r");
        if (t.len == 0 or t[0] == '#') continue;
        var blob: [max_blob]u8 = undefined;
        const k = line(t, &blob) orelse return null;
        if (!listable(k) or out.len - at < 4 + k.len) return null;
        std.mem.writeInt(u32, out[at..][0..4], @intCast(k.len), .big);
        @memcpy(out[at + 4 ..][0..k.len], k);
        at += 4 + k.len;
        n += 1;
    }
    std.mem.writeInt(u32, out[0..4], n, .big);
    return if (agent.validKeys(out[0..at])) out[0..at] else null;
}

/// Whether `sig`, an agent's SIGN_RESPONSE string (format, blob), is
/// `key`'s signature over `message`, as ssh.PublicKey.Verify checks it.
pub fn verify(key: []const u8, message: []const u8, sig: []const u8) bool {
    var kr: agent.Reader = .{ .b = key };
    const kind = kr.string() orelse return false;
    var sr: agent.Reader = .{ .b = sig };
    const format = sr.string() orelse return false;
    const blob = sr.string() orelse return false;
    if (!sr.done() or !std.mem.eql(u8, format, kind)) return false;
    if (std.mem.eql(u8, kind, mldsa44_ed25519)) {
        const k = kr.string() orelse return false;
        return kr.done() and compositeVerify(k, message, blob);
    }
    if (std.mem.eql(u8, kind, ed25519)) {
        const Ed = std.crypto.sign.Ed25519;
        const k = kr.string() orelse return false;
        if (k.len != 32 or !kr.done() or blob.len != 64) return false;
        const pk = Ed.PublicKey.fromBytes(k[0..32].*) catch return false;
        Ed.Signature.fromBytes(blob[0..64].*).verify(message, pk) catch return false;
        return true;
    }
    inline for (ecdsas) |e| {
        if (std.mem.eql(u8, kind, e.kind)) return ecdsaVerify(e, &kr, message, blob);
    }
    return false;
}

fn ecdsaVerify(comptime e: Ecdsa, kr: *agent.Reader, message: []const u8, blob: []const u8) bool {
    const pk = ecdsaKey(e, kr) orelse return false;
    const n = e.Ec.SecretKey.encoded_length;
    var br: agent.Reader = .{ .b = blob };
    var rs: [2 * n]u8 = undefined;
    if (!mpint(n, br.string() orelse return false, rs[0..n]) or !mpint(n, br.string() orelse return false, rs[n .. 2 * n]) or !br.done()) return false;
    e.Ec.Signature.fromBytes(rs).verify(message, pk) catch return false;
    return true;
}

/// An SSH mpint, positive and at most n bytes once its sign byte is gone,
/// right-aligned into `out`.
fn mpint(comptime n: usize, b: []const u8, out: *[n]u8) bool {
    var v = b;
    if (v.len == 0 or v[0] & 0x80 != 0) return false;
    if (v[0] == 0) v = v[1..];
    if (v.len > n) return false;
    @memset(out, 0);
    @memcpy(out[n - v.len ..], v);
    return true;
}

/// `SHA256:` and the unpadded base64 of the blob's SHA-256, as
/// ssh.FingerprintSHA256 writes it.
pub fn fingerprint(blob: []const u8, out: *[50]u8) []const u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(blob, &h, .{});
    @memcpy(out[0..7], "SHA256:");
    return out[0 .. 7 + std.base64.standard_no_pad.Encoder.encode(out[7..], &h).len];
}

const testing = std.testing;

fn sshString(out: []u8, at: *usize, b: []const u8) void {
    std.mem.writeInt(u32, out[at.*..][0..4], @intCast(b.len), .big);
    @memcpy(out[at.* + 4 ..][0..b.len], b);
    at.* += 4 + b.len;
}

fn ecdsaBlob(comptime e: Ecdsa, out: []u8, kp: e.Ec.KeyPair) []u8 {
    var at: usize = 0;
    sshString(out, &at, e.kind);
    sshString(out, &at, e.curve);
    sshString(out, &at, &kp.public_key.toUncompressedSec1());
    return out[0..at];
}

fn ecdsaSig(comptime e: Ecdsa, out: []u8, sig: e.Ec.Signature) []u8 {
    var inner: [112]u8 = undefined;
    var ia: usize = 0;
    for ([_][]const u8{ &sig.r, &sig.s }) |half| {
        var v: []const u8 = half;
        while (v.len > 1 and v[0] == 0) v = v[1..];
        var m: [e.Ec.SecretKey.encoded_length + 1]u8 = undefined;
        const n = if (v[0] & 0x80 != 0) blk: {
            m[0] = 0;
            @memcpy(m[1 .. 1 + v.len], v);
            break :blk v.len + 1;
        } else blk: {
            @memcpy(m[0..v.len], v);
            break :blk v.len;
        };
        sshString(&inner, &ia, m[0..n]);
    }
    var at: usize = 0;
    sshString(out, &at, e.kind);
    sshString(out, &at, inner[0..ia]);
    return out[0..at];
}

test "an ecdsa signature over the message verifies, and over anything else, or from another key, does not" {
    inline for (ecdsas) |e| {
        const kp = e.Ec.KeyPair.generate(testing.io);
        const other = e.Ec.KeyPair.generate(testing.io);
        var kb: [160]u8 = undefined;
        const key = ecdsaBlob(e, &kb, kp);
        var ob: [160]u8 = undefined;
        const other_key = ecdsaBlob(e, &ob, other);
        var sb: [160]u8 = undefined;
        const sig = ecdsaSig(e, &sb, try kp.sign("the message", null));
        try testing.expect(listable(key));
        try testing.expect(verify(key, "the message", sig));
        try testing.expect(!verify(key, "another message", sig));
        try testing.expect(!verify(other_key, "the message", sig));
        try testing.expect(!verify(key, "the message", sig[0 .. sig.len - 1]));
    }
}

test "a nistp384 signature named nistp256, or a nistp256 point named nistp384, does not verify" {
    const e384 = ecdsas[1];
    const kp = e384.Ec.KeyPair.generate(testing.io);
    var kb: [160]u8 = undefined;
    const key = ecdsaBlob(e384, &kb, kp);
    var sb: [160]u8 = undefined;
    const sig = ecdsaSig(e384, &sb, try kp.sign("m", null));
    try testing.expect(verify(key, "m", sig));
    var wb: [160]u8 = undefined;
    var wa: usize = 0;
    sshString(&wb, &wa, p256);
    sshString(&wb, &wa, sig[4 + p384.len + 4 ..]);
    try testing.expect(!verify(key, "m", wb[0..wa]));
    const kp256 = ecdsas[0].Ec.KeyPair.generate(testing.io);
    var mb: [160]u8 = undefined;
    var ma: usize = 0;
    sshString(&mb, &ma, p384);
    sshString(&mb, &ma, "nistp384");
    sshString(&mb, &ma, &kp256.public_key.toUncompressedSec1());
    try testing.expect(!listable(mb[0..ma]));
}

test "a nistp384 key line from ssh-keygen is listed" {
    const text = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBOmfVrdWp0GGl8adKnecbxBmM+ssKdg5kpoT4BPYUOm8AsfwLhdhBiwTgbszN50gtnWFBWfQqiQusX0BnQZdHCh+BbagvAWjmS9OT/XhMYSKPY8c+rkvICnfXp0fk33iaA== x\n";
    var out: [256]u8 = undefined;
    const got = listed(text, &out).?;
    try testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, got[0..4], .big));
}

test "an ed25519 signature verifies against its key and its format must name the key's type" {
    const Ed = std.crypto.sign.Ed25519;
    const kp = Ed.KeyPair.generateDeterministic(@splat(7)) catch unreachable; // proven: a fixed seed is a valid one
    var kb: [64]u8 = undefined;
    var at: usize = 0;
    sshString(&kb, &at, ed25519);
    sshString(&kb, &at, &kp.public_key.toBytes());
    const key = kb[0..at];
    const s = try kp.sign("m", null);
    var sb: [96]u8 = undefined;
    var sa: usize = 0;
    sshString(&sb, &sa, ed25519);
    sshString(&sb, &sa, &s.toBytes());
    try testing.expect(listable(key));
    try testing.expect(verify(key, "m", sb[0..sa]));
    var wrong: [96]u8 = undefined;
    var wa: usize = 0;
    sshString(&wrong, &wa, p256);
    sshString(&wrong, &wa, &s.toBytes());
    try testing.expect(!verify(key, "m", wrong[0..wa]));
}

test "a key line decodes to its blob only when the blob names the line's type" {
    const text = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR a comment\n";
    var out: [128]u8 = undefined;
    const blob = line(text, &out).?;
    try testing.expectEqual(@as(usize, 51), blob.len);
    try testing.expect(listable(blob));
    try testing.expect(line("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR", &out) == null);
    try testing.expect(line("ssh-foo AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR", &out) == null);
    try testing.expect(line("ssh-ed25519 !!!", &out) == null);
    try testing.expect(line("", &out) == null);
}

test "a DSA host key, which macOS leaves in /etc/ssh and x/crypto no longer parses, is no key line" {
    var out: [1024]u8 = undefined;
    try testing.expect(line("ssh-dss AAAAB3NzaC1kc3MAAACBAKuXfIEdirc6SaTeRWT+cCvJxGi7JrI4V6rilht7KbW9jDzDba7ENfuIbHOcjd06ICKMkks7ypDc4tTGCjVAfrD7tEiXL07LY8KFqsspOahy07bkw7GtIU6XGoR2TdjZBuOP6WfwdAkLoND471m201pZsK1NvMkrBOhYUISMnDy/AAAAFQC6M1G8le5X0rttO75jwUjbpt22jQAAAIEAnY0t/8bjYSZGghdLSucrBvZSoaU3eOLO9k6W9iS8UN8WGhSriiymsesZLJXaJWRQP+nF9d10DnLCMZctsy1+X6KLGUly7galg2eKjd95voBThjs9EvtRXOnOvgTdj8+OYWoyxOD380xZGwv2Q+nAtuf6m4Em4pYPin2dajExwRYAAACAKO9n+fKstoDCoLcXSZ5JPKXzKIQUJ1CXUfUSSvgp94XBKVBmm01zbVY2nXbVYhf1e6OJuPkq1XKAY1GV/pFbax6MmZ6K27qwYlwnGu+KJIbpbe4CYPNYzpf6urAPhWf6gt8q+wR0JNEId7w7ILMxg9+VAvmRtPJu9dolQpJHY5E=", &out) == null);
}

test "an ssh-mldsa44-ed25519 host key line from ssh-keygen is a key line, and one cut short or of an unknown type is not" {
    const text = @embedFile("testdata/sudomsg/ssh_host_mldsa44_ed25519_key.pub");
    var out: [max_blob]u8 = undefined;
    const blob = line(text, &out).?;
    try testing.expectEqual(@as(usize, 4 + mldsa44_ed25519.len + 4 + composite_key_len), blob.len);
    var cut: [4096]u8 = undefined;
    var words = std.mem.tokenizeScalar(u8, text, ' ');
    _ = words.next();
    const b64 = words.next().?;
    var enc: [4096]u8 = undefined;
    var short: [4096]u8 = undefined;
    @memcpy(short[0 .. blob.len - 1], blob[0 .. blob.len - 1]);
    std.mem.writeInt(u32, short[4 + mldsa44_ed25519.len ..][0..4], composite_key_len - 1, .big);
    const short_line = try std.fmt.bufPrint(&cut, "{s} {s}", .{ mldsa44_ed25519, std.base64.standard.Encoder.encode(&enc, short[0 .. blob.len - 1]) });
    try testing.expect(line(short_line, &out) == null);
    try testing.expect(line(try std.fmt.bufPrint(&cut, "ssh-unknown@example.com {s}", .{b64}), &out) == null);
    try testing.expect(line(text, out[0 .. blob.len - 1]) == null);
}

/// The ssh-mldsa44-ed25519 key of seeds 5 and 6, Go's compositeSigner.
const Composite = struct {
    ml: @TypeOf(MLDSA44.newKeyFromSeed(&@as([32]u8, @splat(0)))),
    ed: Ed25519.KeyPair,

    fn init() Composite {
        return .{
            .ml = MLDSA44.newKeyFromSeed(&@as([32]u8, @splat(5))),
            .ed = Ed25519.KeyPair.generateDeterministic(@splat(6)) catch unreachable, // proven: a fixed seed is a valid one
        };
    }

    fn blob(c: Composite, out: []u8) []u8 {
        var key: [composite_key_len]u8 = undefined;
        @memcpy(key[0..MLDSA44.PublicKey.encoded_length], &c.ml.pk.toBytes());
        @memcpy(key[MLDSA44.PublicKey.encoded_length..], &c.ed.public_key.toBytes());
        var at: usize = 0;
        sshString(out, &at, mldsa44_ed25519);
        sshString(out, &at, &key);
        return out[0..at];
    }

    /// The agent's signature, format and blob, signed as the draft says,
    /// ML-DSA's deterministic variant.
    fn sign(c: Composite, message: []const u8, out: []u8) ![]u8 {
        const m = compositeMessage(message);
        var st = try c.ml.sk.signerWithContext(null, composite_label);
        st.update(&m);
        var sig: [composite_sig_len]u8 = undefined;
        @memcpy(sig[0..MLDSA44.Signature.encoded_length], &st.finalize().toBytes());
        @memcpy(sig[MLDSA44.Signature.encoded_length..], &(try c.ed.sign(&m, null)).toBytes());
        var at: usize = 0;
        sshString(out, &at, mldsa44_ed25519);
        sshString(out, &at, &sig);
        return out[0..at];
    }
};

/// What Go's TestAnMLDSASignatureIsGoldenAndVerifiesWithXCrypto signs:
/// the golden dialog message, then the golden answer.
const golden_signed = @embedFile("testdata/sudomsg/message-dialog.bin") ++ @embedFile("testdata/sudomsg/answer.bin");

test "an ssh-mldsa44-ed25519 signature Go made verifies here, and one made here is the same bytes, which x/crypto verifies" {
    const c = Composite.init();
    var kb: [max_blob]u8 = undefined;
    const key = c.blob(&kb);
    try testing.expect(listable(key));
    const golden = @embedFile("testdata/sudomsg/mldsa-signature.bin");
    try testing.expect(verify(key, golden_signed, golden));
    var sb: [4 + 19 + 4 + composite_sig_len]u8 = undefined;
    try testing.expectEqualSlices(u8, golden, try c.sign(golden_signed, &sb));
}

test "an ssh-mldsa44-ed25519 signature over anything else, with either half wrong, cut short, from another key or named another type does not verify" {
    const c = Composite.init();
    var kb: [max_blob]u8 = undefined;
    const key = c.blob(&kb);
    const golden = @embedFile("testdata/sudomsg/mldsa-signature.bin");
    try testing.expect(!verify(key, golden_signed[1..], golden));
    const blob_at = 4 + mldsa44_ed25519.len + 4;
    for ([_]usize{ 0, 2419, 2420, 2483 }) |at| {
        var bad = golden.*;
        bad[blob_at + at] ^= 1;
        try testing.expect(!verify(key, golden_signed, &bad));
    }
    try testing.expect(!verify(key, golden_signed, golden[0 .. golden.len - 1]));
    var other = Composite.init();
    other.ed = Ed25519.KeyPair.generateDeterministic(@splat(7)) catch unreachable; // proven: a fixed seed is a valid one
    var ob: [max_blob]u8 = undefined;
    try testing.expect(!verify(other.blob(&ob), golden_signed, golden));
    var renamed: [golden.len]u8 = golden.*;
    @memcpy(renamed[4..][0..mldsa44_ed25519.len], "ssh-mldsa44-ed25518");
    try testing.expect(!verify(key, golden_signed, &renamed));
    var short_key: [max_blob]u8 = undefined;
    @memcpy(short_key[0..key.len], key);
    std.mem.writeInt(u32, short_key[4 + mldsa44_ed25519.len ..][0..4], composite_key_len - 1, .big);
    try testing.expect(!listable(short_key[0 .. key.len - 1]));
    try testing.expect(!verify(short_key[0 .. key.len - 1], golden_signed, golden));
}

test "an ssh-keygen -Y sign signature by an mldsa44-ed25519 key from OpenSSH 10.6p2 verifies" {
    const armored = @embedFile("testdata/sudomsg/sshsig-mldsa44-ed25519.sig");
    var b64: [8192]u8 = undefined;
    var n: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, armored, '\n');
    while (lines.next()) |l| {
        if (std.mem.startsWith(u8, l, "-----")) continue;
        @memcpy(b64[n..][0..l.len], l);
        n += l.len;
    }
    var raw: [8192]u8 = undefined;
    const d = std.base64.standard.Decoder;
    const len = try d.calcSizeForSlice(b64[0..n]);
    try d.decode(raw[0..len], b64[0..n]);
    try testing.expectEqualStrings("SSHSIG", raw[0..6]);
    var r: agent.Reader = .{ .b = raw[6 + 4 .. len] };
    const key = r.string().?;
    const namespace = r.string().?;
    const reserved = r.string().?;
    const hash_alg = r.string().?;
    const sig = r.string().?;
    try testing.expect(r.done());
    try testing.expectEqualStrings("quoin", namespace);
    try testing.expectEqualStrings("sha512", hash_alg);
    try testing.expect(listable(key));
    var h: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("the message", &h, .{});
    var signed: [256]u8 = undefined;
    var at: usize = 6;
    @memcpy(signed[0..6], "SSHSIG");
    for ([_][]const u8{ namespace, reserved, hash_alg, &h }) |s| sshString(&signed, &at, s);
    try testing.expect(verify(key, signed[0..at], sig));
    signed[at - 1] ^= 1;
    try testing.expect(!verify(key, signed[0..at], sig));
}

test "an ssh-mldsa44-ed25519 key line of 1,854 bytes is listed, beside an ed25519 one" {
    const text = @embedFile("testdata/sudomsg/ssh_host_mldsa44_ed25519_key.pub");
    try testing.expect(text.len > 1024);
    var out: [2 * max_blob]u8 = undefined;
    const got = listed(text ++ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR a\n", &out).?;
    try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, got[0..4], .big));
}

test "listed keys are every line's blob, and one bad line, an rsa key or none at all is no list" {
    const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR a";
    var out: [512]u8 = undefined;
    const got = listed("# remote keys\n" ++ ed ++ "\n\n" ++ ed ++ "\n", &out).?;
    try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, got[0..4], .big));
    try testing.expect(listed(ed ++ "\nnot a key\n", &out) == null);
    try testing.expect(listed("# nothing\n", &out) == null);
    try testing.expect(listed("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 x\n", &out) == null);
}

test "the fingerprint is ssh-keygen's" {
    var out: [128]u8 = undefined;
    const blob = line("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7wrGycGisT+fHX2DD9ohFP+IzDJOQ4cqprClYHszBR", &out).?;
    var fp: [50]u8 = undefined;
    try testing.expectEqualStrings("SHA256:sBxDoRE64KdUJ0SWqq1153fwENGTlcvB1tjV1v+OyyI", fingerprint(blob, &fp));
}
