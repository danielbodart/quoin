# quoin-sudo

quoin-sudo controls each sudo that has no terminal. These terms have one
meaning in this document:

- **Gate**: the `quoin-sudo serve` daemon. It decides each sudo.
- **Plugin**: the sudo audit plugin `quoin_audit`. It sends each sudo to
  the gate.
- **Claude**: the process that ran the sudo. The gate keys a window on it.
- **Dialog**: a galley item that takes your password.
- **Question**: a galley item with Allow and Refuse, and no password.
- **Window**: a time in which the gate asks a claude's sudo as a question,
  not as a dialog.
- **Chain**: the processes from sudo up to pid 1, as the plugin reads
  them as root.

Each sudo is one galley item that shows the resolved command. Outside a
window, the item is the dialog. Your password opens a window for that
claude, for a time that you select. Inside the window, the gate still
shows and asks each command, but it asks for no password.

```
claude> sudo systemctl restart foo  # galley: "sudo systemctl restart foo"
                                    #   Password [••••]  Remember for [15] [minutes ▾]  [Cancel] [Allow]
quoin-sudo: password remembered for this claude until 16:40

claude> sudo journalctl -u foo      # galley: "sudo journalctl -u foo"   [Refuse] [Allow]

claude> sudo systemctl stop sshd    # galley, danger: "touches a unit that guards this machine"
                                    #   [Refuse] [Allow]   (never opens a window)

$ sudo id                           # in a terminal: stock sudo, the gate never sees it
```

## Setup

```nix
{
  imports = [ inputs.quoin.nixosModules.sudo ];

  services.quoin.sudo = {
    enable = true;
    forUser = "alice";
  };
}
```

Let galley take questions from the gate:

```nix
services.galley.services = { quoin-sudo = "sudo"; };   # home-manager
systemd.tmpfiles.rules = [ "d /run/galley-ask 0755 alice alice -" ];
```

The gate's user had the name `sudo-gate` before. Its uid, 952, did not
change. But galley's services must name `quoin-sudo`.

Unset `SUDO_ASKPASS` for all programs that run sudo with no terminal. If
the gate does not take a sudo (the gate is stopped, or `-v`), the askpass
program runs.

Keep a minimum of five generations in the boot menu before the first
switch (`configurationLimit` null or `>= 5`). You repair a broken sudo
from the previous generation.

## Options

| Option | Default | Meaning |
|---|---|---|
| `enable` | `false` | The plugin line in `/etc/sudo.conf`, the PAM rule, the `quoin-sudo` PAM service, the sudoers defaults and the gate. |
| `forUser` | `"dan"` | The gated user. The gate asks this user's galley. |
| `remoteKeys` | `[ ]` | The signer key of each of your machines, as SSH public key lines. A signed answer from one of these keys approves a remote sudo ([Remote mode](#remote-mode)). An empty list turns remote mode off. The key types are `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ssh-ed25519` and `ssh-mldsa44-ed25519`, as on a Mac. A line of a different type stops the gate. |
| `danger.<pattern>` | `{ }` | Danger rules in addition to the built-in catalogue (below). `reason` applies to all commands that the pattern matches. `args.<glob>` applies to a command with an argument that the glob matches. |
| `exec.<pattern>.answer` | | The host's exec rules ([Rules](#rules)): `allow`, `ask` or `refuse` for a resolved command that the pattern matches. |
| `exec.<pattern>.runAs` | `"root"` | The user that the rule's commands run as. A sudo as a different user is not the rule's. |

If `services.quoin.policy.courier.enable` is set, the file also gets
`policy`. It holds the courier's socket, `/etc/quoin/allowed_signers` and
the name of the policy file. The gate then reads the project in which a
sudo runs.

The module writes the options to `/etc/quoin/sudo.json`.
`quoin-sudo serve -config` reads this file. Its keys have the same names
as the options:

```json
{ "forUser": "alice", "remoteKeys": [ "ecdsa-sha2-nistp256 AAAA… alice@laptop" ],
  "danger": { "reboot **": { "reason": "reboots this machine" },
              "systemctl **": { "args": { "postgresql*": "touches the database" } } },
  "exec": { "/run/current-system/sw/bin/journalctl **": { "runAs": "root", "answer": "allow" } },
  "policy": { "courier": "/run/quoin-courier/sock",
              "allowedSigners": "/etc/quoin/allowed_signers", "fileName": "chase.json" } }
```

These faults stop the gate when it starts:

- an unknown key, which includes a rule key with a different letter case;
- no `forUser`;
- a remote key that does not parse;
- a danger rule or an exec rule that does not compile;
- a `policy` path that is not absolute and clean, or a `fileName` that is
  not a file name.

The build runs `quoin-sudo check` on the file first. A change to the
file restarts the gate. `quoin-sudo schema` prints the file's JSON Schema.

The module sets `Defaults noninteractive_auth` and `Defaults
timestamp_type=tty`. Evaluation fails in these conditions:

- sudo's auth stack is not exactly the helper, `pam_unix`, `pam_deny`.
- The auth stack of the `quoin-sudo` PAM service is not exactly
  `pam_unix`, `pam_deny`.
- sudoers sets a different `timestamp_type`, `!tty_tickets` included.
- sudoers sets `rootpw`, `targetpw`, `runaspw`, `intercept` or
  `log_subcmds`, as options or as `INTERCEPT:` and `LOG_SUBCMDS:` tags.
- `kernel.yama.ptrace_scope` is 0.
- The courier is on and its `forUser` is not the gate's `forUser`.

The build compiles the plugin against `security.sudo.package`. The build
makes `/etc/sudo.conf` only after `quoin-sudo-check-plugin` loads the
plugin as sudo does. The check must find an audit plugin for the version
of this sudo.

## What is gated

The gate takes a sudo when all these conditions are true:

- `forUser` runs it.
- It has no tty.
- It is not in an ssh login or a mosey session.
- It is not `-v` or `-l`.

All other sudos are stock sudo: a terminal, a different user, root, or
`ssh host 'sudo -S …'`. Remote mode is the exception: it can take some of
these. An ssh login is the user's `sshd-session` under a `sshd-session` of
root's in the chain. A mosey session is the user's `mosey
--serve=spawner` in the chain. The plugin finds it by its argv, because
its comm is `exe`.

A gated sudo skips `pam_unix` and asks the gate. With no tty, sudo
ignores `-S`, `-A`, a sudoers ticket and NOPASSWD. The gate checks only
the password from the dialog. `sudo -n` also gets the dialog.

- **A rule matches** (the host's rule or the project's rule, see
  [Rules](#rules)). The gate allows with no password, asks with no
  password, or refuses. A rule never decides a danger or a warning.
- **Outside a window**: the dialog. A wrong password shows the dialog
  again. A correct password runs the command. If the time is above 0, it
  also opens a window.
- **Inside a window**: a question, Allow or Refuse. The window is keyed on
  the claude. It is pinned to the galley process that took the password.
  The window ends at its time, or when the claude or that galley process
  exits. An Allow from a different galley process is a refusal. Only the
  opener of a window answers inside it. For a local sudo, the opener is
  that galley process. For a remote sudo, the opener is the key that
  signed the dialog's answer ([Remote mode](#remote-mode)). A window of
  one type never covers a sudo of the other type. That sudo gets the
  dialog. The question of an `ask` rule is not the window's question. Any
  galley process can answer it.
- **Danger**: one of these commands.
  - A `systemctl` on `quoin*`, `galley*`, `sshd*`, `nftables*` or
    `debug-shell*`.
  - A command that a `danger` rule matches.
  - A program outside `/run/current-system/sw/bin`, `/run/wrappers/bin`
    and `/etc/profiles/per-user/<user>/bin`.
  - A `<shell> -c STRING` (`sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`,
    `fish`, …), `sudo -s`, `sudo -i` or `env`, if its inner command is a
    danger or the gate cannot read it.

  The gate cannot read a shell that runs in a different way: `bash -lc`,
  `sh -c -- …`, `bash script.sh`, or a bare `sudo -s`. The gate also
  cannot read an `env` with an option or a variable before the command.
  galley shows a danger with its danger banner. The gate always asks a
  danger, and a danger never opens a window. Its dialog has no time field.
  The catalogue holds quoin's own units and the units that all hosts have.
  A host adds the units that guard it as `danger` rules, frisket's for
  example:
  `danger."systemctl **".args."frisket*" = "touches a unit that guards this machine";`
- **Warning**: one of these chains. A warning has no time field.
  - A chain that is cut short.
  - A chain whose first link that can key a window is pid 1,
    `systemd --user`, or the terminal server (`.kgx-wrapped`).
- **Variables outside the allowlist**: galley shows them in a block below
  the command. It cuts each one to 80 characters. Such a variable stops
  all exec rules for the request. The allowlist is `HOME`, `LOGNAME`,
  `USER`, `SHELL`, `MAIL`, `TERM`, `TERMINFO`, `TERMINFO_DIRS`, `LANG`,
  `LC_*`, `PATH`, `DISPLAY`, `XAUTHORITY`, `COLORTERM`, `SUDO_USER`,
  `SUDO_UID`, `SUDO_GID`, `SUDO_COMMAND`, `SUDO_HOME`, `LS_COLORS`,
  `COLORS` and `XDG_CURRENT_DESKTOP`.

A refusal is sudo's own line:

```
sudo: quoin_audit: unable to log accept event: cancelled
```

If you kill a sudo, its item goes away. Until sudo runs the command, it
holds SIGTERM, SIGINT, SIGHUP and SIGQUIT. Thus only SIGKILL stops it. No
wait for your answer has a timeout. A sudo waits until you answer it or
kill it. The check-in also waits. A gate that is down refuses the
check-in immediately. If a gate crashes again and again, systemd stops
it. systemd then closes the socket, and the sudos that wait on it fail.

## Rules

Exec rules answer a sudo before the gate shows a dialog. There are two
sources:

- The host's rules, from `services.quoin.sudo.exec`.
- The project's rules, from the `sudo` section of the signed `chase.json`
  of the project in which the sudo runs.

```nix
services.quoin.sudo.exec = {
  "/run/current-system/sw/bin/journalctl **".answer = "allow";
  "/run/current-system/sw/bin/journalctl ** [arg --vacuum*]".answer = "ask";
  "/run/current-system/sw/bin/reboot **".answer = "refuse";
};
```

```json
{ "version": 2,
  "sudo": { "exec": { "/run/current-system/sw/bin/systemctl restart foo.service": { "runAs": "root", "answer": "ask" },
                      "/run/current-system/sw/bin/reboot **": null } } }
```

```
claude> sudo journalctl -u foo      # runs: no dialog, no password
claude> sudo systemctl restart foo  # galley: "asked, with no password, by the project rule …"  [Refuse] [Allow]
claude> sudo shutdown now           # no rule: the password dialog, as ever
claude> sudo systemctl stop sshd    # danger: the dialog, whatever a rule says
```

- **Patterns** are execrule patterns. They match the resolved command:
  the absolute path of the program, as the dialog shows it, then its
  arguments.
  - `*` is one word. A last `**` is any number of words.
  - ` [arg GLOB]` after a pattern makes an arg rule. An arg rule only asks
    or refuses. It applies to a command with an argument that the glob
    matches. In the glob, `*` is any run of characters except `/`.
  - A literal pattern has priority over a pattern with wildcards. A
    narrower pattern has priority over a wider one. An arg rule can only
    make the answer stricter.
  - The first word must be an absolute, clean path. If not, the pattern
    can never match, and the gate refuses it.
- **Answers**:
  - `allow` runs the command with no question and no password.
  - `ask` is a plain Allow or Refuse question with no password. It is the
    same inside and outside a window, and it opens no window.
  - `refuse` is sudo's own refusal line, which names the rule
    (`unable to log accept event: refused by the host rule /run/current-system/sw/bin/reboot **`).

  If no rule matches, the sudo gets the dialog, or the window's question,
  as with no rules. An arg rule can ask about a command that no command
  rule matches. That command still gets the dialog, because the password
  is stricter.
- **runAs**: a rule applies to the user that it names, root by default.
  Only the rules of `lp` decide a `sudo -u lp`.
- **Never a rule's**: the gate fixes these cases, whatever a rule says.
  The gate asks each of them as it does with no rules:
  - a danger: the catalogue, a `danger` rule, a program outside the
    root-owned directories, or a shell command that the gate cannot read;
  - a warning: a chain that is cut short, or a chain launched from pid 1,
    `systemd --user` or the terminal server;
  - a command that the gate did not get whole;
  - a command with a variable outside the allowlist;
  - a shell, `sudo -s`, `sudo -i` or `env`, because its command is a
    different command.

  The same rules decide a remote sudo ([Remote mode](#remote-mode)).
- **The project** is the project that the courier finds above a working
  directory ([policy.md](policy.md)). The directory is that of the
  user's process nearest to sudo. Usually this is the process that ran
  sudo. If that process is root's (`runuser`), it is the nearest process
  of the user above it.
  - The gate merges the project's `sudo.exec` over the host's rules with
    the merge patch of RFC 7396. A project pattern replaces the same host
    pattern. `null` removes it. A new pattern is added.
  - A project can set only `exec`.
  - The file applies only when `chase.json.sig` verifies against
    `/etc/quoin/allowed_signers` in the project's namespace. The courier
    names the namespace. A worktree's namespace is that of its repository.
  - If the file is unsigned, does not verify, or has a `sudo` section that
    a project must not set, the gate ignores it. The gate writes one
    `project policy ignored` journal line, and the host's rules decide.
  - If there is no project, or the courier is down, the host's rules
    decide.
- **Journal**: the `decision` record has `source` set to `host rule` or
  `project rule`. It also has `rule` (the pattern), `answer`, and the
  project's `root`. An `ask` that you answer has `source` set to `galley`,
  and has `rule_source`.

There is no Always for sudo. You or an agent write a project's rule into
`chase.json` by hand. Then you sign it (`quoin policy sign`).

## Remote mode

Remote mode lets the machine at which you sit approve a sudo on a
different host.

```
claude@laptop> ssh -A desktop sudo systemctl restart foo
                                    # laptop's galley: "sudo systemctl restart foo on desktop"
                                    #   /run/current-system/sw/bin/systemctl restart foo
                                    #   dan as root in /home/dan
                                    #   from here: claude ← ssh -A desktop sudo systemctl restart foo
                                    #   key SHA256:… (laptop)
                                    #   [desktop's chain: PID / Process / Command]
                                    #   Password for dan [••••]  Remember for [15] [minutes ▾]  [Cancel] [Allow]
quoin-sudo: password remembered for this claude until 16:40
```

Remote mode applies on a host whose gate has `remoteKeys`. It applies to
a sudo of `forUser`'s with no tty whose `SSH_AUTH_SOCK` is a forwarded
agent. The gate asks this sudo through that agent. A signed answer from
one of the keys approves it:

```nix
services.quoin.sudo.remoteKeys = [ "ecdsa-sha2-nistp256 AAAA… alice@laptop" ];
```

The module writes the keys to `/etc/quoin/sudo.json`, and adds `remote`
to the plugin line. There are no new PAM lines. The client needs
`ForwardAgent` for the host. The client's agent must be quoin-signer
([signer.md](signer.md#remote-sudo)). In this section, "the signer" is
quoin-signer on the client.

**One path.** The gate decides a remote sudo as it decides a local sudo.
It uses the same host and project rules, danger lines, warnings and
windows. An `allow` or `refuse` rule answers immediately, as for a local
sudo, and the gate does not ask the agent. The gate asks all other sudos
through the agent, not through this host's galley. It asks the same
question:

- An `ask` rule's question is Allow or Refuse, with no password. Any
  listed key can answer it.
- Outside a window, the dialog. It takes your password on the client. As
  for a local sudo, it offers a window, but not for a danger or a warning.
- Inside a window, the window's question.

On the client, `quoin-presence` checks the password for the signer
([signer.md](signer.md#presence-check)). It uses the same PAM service as
the plugin uses on this host. Only "verified" goes across the connection,
never the password. It is the client's password, not this host's.

**Windows.** A remote dialog offers a maximum of 24 hours, galley's
longest time. The window is keyed on the sudo's claude on this host, as
for a local sudo. For an `ssh -A host 'sudo a && sudo b'`, the claude is
the login's `sshd-session`. Thus the window covers the sudos of that
login. Inside the window, only the key that opened it gets the question.
The gate refuses an answer signed by a different key. A local window
never covers a remote sudo. A remote window never covers a local sudo. A
remote window ends at its time, or when its claude exits.

The agent is forwarded when the process that serves `SSH_AUTH_SOCK` is a
forwarder. The plugin does these steps at open:

1. Make sure that `SSH_AUTH_SOCK` is not empty, is absolute, and fits a
   socket path.
2. Connect to the socket as the invoking user.
3. Get the pid and uid of the listener from `SO_PEERCRED`.
4. Read the listener's program from `/proc/<pid>/exe` as root.

The plugin reads the program as root because an `sshd-session` is not
dumpable, so the user cannot read it. The listener is a forwarder when
both conditions are true:

- It runs as the invoking user.
- Its program is `sshd-session` (`sshd` before OpenSSH 9.8), or mosey.
  Mosey is `mosey` or nixpkgs' `.mosey-wrapped`, in any directory,
  `~/.local/bin` included.

The plugin keeps the connection and asks the question on it. Thus the
sudo opens one forwarded channel, not two. The plugin closes the
connection when the agent answers. Thus the command that sudo runs after
(`sudo -b`, a long job) keeps no channel, and no `ssh`, open. A rule's
answer closes the connection unused.

This test looks at the process that serves the agent, not at the chain.
Thus these sudos are remote too:

- a sudo moved away from its login (`setsid`, tmux);
- a sudo under mosey, whose spawner is not an `sshd-session`.

The connect never waits. A listener with a full backlog is not an agent.
A Mac asks the same question with its own system calls ([macOS](#macos)).

**The message.** The gate classifies the command as for a local sudo.
Then it gives the plugin a message, `quoin-sudo-v1`. The message has a
nonce, the host's keys, and then named fields:

- the user, the runas user and the cwd;
- the resolved command;
- the danger lines;
- the variables outside the allowlist;
- the sudo's chain, as the plugin read it as root, up to 16 links;
- `!decision`: `dialog` or `question`;
- `!presence`: `required` or `none`;
- `!window`: the maximum seconds of a window, 0 for none;
- `!rule`: the pattern and its source, when a rule asked;
- `!window-key`: the key that opened the window, when a window made the
  sudo a question.

The host's keys are the files `/etc/ssh/ssh_host_*_key.pub`, in name
order. On Linux and on a Mac, the gate skips a file whose key type
golang.org/x/crypto cannot read. An example is the DSA key that macOS
keeps there. The gate reads `ssh-mldsa44-ed25519`. The signer also skips
a host key in the message that it cannot read. Such a key never makes
the message unreadable.

A message can be larger than the agent's limit. Then the gate removes the
command lines of the chain, from the top of the chain down, until the
message fits. The message then says so. The gate never cuts the command,
the danger lines or the variables. If the message still does not fit, the
gate refuses the sudo: "command too long for the gate".

The plugin connects to the forwarded agent as the invoking user. It puts
the message in the agent extension `quoin-sudo@quoin`, with a key. The
key is the agent's first identity that is also a listed key. quoin-signer
lists its keys strongest first, so an ML-DSA listed key wins. OpenSSH and
mosey send the extension on as opaque bytes. The signer asks each time,
as the host asks that sudo locally. It uses the same builder
(`internal/sudoq`):

- The host's chain is the table.
- The title ends with "on <host>", or with "on <host> via <hosts>"
  through other hosts. The names come from `/etc/ssh/ssh_known_hosts`.
- The chain of the ssh on the client is on separate lines, each one
  `from here: `. Warnings on these lines change a normal question to a
  warning.

The signer refuses a message, and does not ask, in these conditions:

- The message does not read strictly.
- The forwarded session is not bound to one of the message's host keys.
- The session has no bind, and the message is not this machine's own,
  relayed by mosey ([below](#a-local-mosey-session)).

No grant skips this check.

The signer replies with an answer record, `quoin-sudo-answer-v1`:

- `!decision`: `allow` or `refuse`;
- `!presence`: `verified` or `none`;
- `!window`: the seconds that you selected;
- `!hops`: the session-binds through which the request came, each host
  key and whether it forwarded.

The signer signs the message that the gate sent, then the answer. The
gate accepts the answer only when all these conditions are true:

- the key is a listed key, and is the window's key when `!window-key` is
  set;
- the signature verifies over the gate's own message bytes, then the
  answer;
- the answer parses strictly;
- the decision is allow;
- presence is verified when the message requires it;
- the window is not more than the message's window, and is above 0 only
  for a dialog with presence verified;
- the last hop is one of this host's keys, or there are no hops.

If a dialog's answer has a window, the gate opens the window for the
signing key. sudo shows the end time, as for a local sudo.

**No plain sign.** The signer refuses a plain sign of data that starts
with the `quoin-sudo-v1` magic, and does not ask. The plugin never falls
back to a plain sign. A stock agent does not know `quoin-sudo@quoin`. It
cannot show the question or take the password. Thus it cannot approve a
remote sudo, even if it holds a listed key: "the forwarded agent
refused". For a machine without quoin-signer, use `ssh -t` and the host's
password, or a `NOPASSWD` rule. This is the administrator's choice, and
quoin does not stop it.

**Trust.** `remoteKeys` holds the signer key (the TPM key) of each of
your machines. Thus your machines make a network. Each host trusts the
quoin-signer of each listed machine to say "approved, presence checked".
A host is only as strict as the weakest machine in its list. Root on one
of these machines can sign approvals for the others. With stock tools,
root on that machine can already use your ssh keys and capture your
password.

**Fields, not versions.** The message grows by new fields, never by a new
magic. The answer grows in the same way. A `!` marks a field's key as
critical. These rules apply:

- A signer that gets an unknown critical field refuses the sudo, does not
  ask, and names the field.
- A signer that gets an unknown unmarked field drops it. The journal
  names it in `fields_ignored`.
- All message fields and all answer fields are critical now, because each
  is part of what you approve.
- A field can be unmarked only if a reader can hide it without a change
  to what you approve. Examples are a hint, or data that only adds to the
  picture.
- A field must be critical if its presence causes a different field to be
  left out or a check to be relaxed.

An unmarked field is not a downgrade. Only the gate writes the message,
and it checks the signature over its own bytes. Thus nothing between can
remove a field. An older signer asks what it always asked.

**Upgrade to the signed answer.** An older gate asked for a plain
signature, which a new signer refuses for this magic. A new gate asks in
the extension, which an older signer does not know. In both cases, the
gate refuses the sudo, and never approves it, until you update both
sides, in either order. The plugin and the gate on one host change in
the same switch.

A sudo with a tty (`ssh -t`) asks for the host's own password, as stock
sudo does. These cases are also stock: "a terminal is required".

- There is no forwarded agent.
- There are no `remoteKeys`.
- The gate is down.
- The agent is not forwarded, and the sudo is in an ssh login or a mosey
  session. The gate never asks such a sudo locally. Examples of an agent
  that is not forwarded are an `ssh-agent` started in the login, a relay
  of a different program or user, and a socket with no listener.

A detached sudo with no forwarded agent is gated locally, as all other
sudos are. The plugin refuses the sudo when the agent refuses, fails,
does not know the extension, or holds no listed key:

```
quoin-sudo: the forwarded agent refused
sudo: quoin_audit: unable to log accept event
```

These also refuse the sudo:

- Your signed Cancel: `cancelled`, as for a local sudo. Refuse on a
  question is `refused`.
- An answer that the gate does not accept: `quoin-sudo: ` and the reason.

### A local mosey session

A sudo in a mosey session can have its attached client in a terminal on
this machine (`mosey`, started here or taken back here). This sudo is
remote too. Mosey serves its `SSH_AUTH_SOCK`. Its relay forwards the
client's own `SSH_AUTH_SOCK` with no bind, because there is no ssh
connection.

When that agent is this machine's quoin-signer, the signer accepts a
message on a connection with no bind if both conditions are true:

- Each host key in the message is one of this machine's keys
  (`/etc/ssh/ssh_host_*_key.pub`, read each time).
- The process that connected is a mosey client by its name: `mosey`,
  `.mosey-wrapped`, `moseygui`, or `.moseygui-wrapp`. The last name is
  nixpkgs' `.moseygui-wrapped` cut to the kernel's 15 bytes.

The gate decides it as all other sudos, with rules, dialog and windows.
This machine's galley asks it with the same builder that the gate uses
for a local sudo. There is no "on <host>" and there are no `from here: `
lines. The sudo's own chain is the table. The gate's `remoteKeys` must
list this machine's own signer key.

The signer refuses, and does not ask, all other messages with no bind:

- A message that also names a different host's key. That message can be
  from that host.
- A message relayed by a program that is not mosey. An `ssh -A` that
  sends no session-bind, or a different forwarder, can bring it from a
  machine that knows this machine's public host keys.

The client that is attached when the sudo runs decides where the sudo
is asked. The start point of the session does not. A session can be
attached from a different machine over ssh. A local `mosey` run in an
`ssh -A` login is such a session too. It relays that machine's agent,
bound, and the sudo is asked there, "on <host>". If that client forwards
no agent, the relay closes the connection, and the sudo is refused.

Only this host's gate makes the nonce, for a sudo that already runs here
as the user. The gate checks the answer over its own bytes. Thus a
message made on a different machine approves nothing. Each process of
the user can select remote mode. It sets `SSH_AUTH_SOCK` to a mosey
session's relay socket, or to its own relay with the name `mosey`. It
then gets the decision that a local sudo gets, with the rules and the
password. The signer asks it.

## macOS

A Mac takes only remote mode, from nix-darwin:

```nix
imports = [ quoin.darwinModules.sudo ];
services.quoin.sudo = {
  enable = true;
  remoteKeys = [ "ecdsa-sha2-nistp256 AAAA… alice@laptop" ];
};
```

The Mac runs the Linux plugin and the Linux gate:

- The plugin is `sudo/quoin_sudo.zig`, built for macOS.
- The gate is `quoin-sudo serve`, the release's `quoin-sudo` for darwin
  arm64. launchd runs it as root.
- They use the same wire protocol as on Linux.
- The gate makes the message and checks the signed answer with the same
  Go code.

A Mac has no galley of its own. Thus its gate takes only remote sudo:

- There is no local mode. A sudo that is not remote is stock sudo.
- There are no rules and no windows yet. Each remote sudo is the dialog:
  `!decision dialog`, `!presence required`, `!window 0`.
- There are no danger lines and no variable lines yet. The root-owned
  directories of the catalogue are NixOS directories.
- A Mac has no `systemd --user` and no terminal server. Thus a question
  is a warning only when its chain is cut short, or starts at pid 1.

The config can set only `forUser` and `remoteKeys`. On a Mac,
`quoin-sudo serve` refuses a config with `danger`, `exec` or `policy`.

The module sets `Defaults noninteractive_auth` and `Defaults
timestamp_type=tty`, as on Linux. Evaluation fails if sudoers sets a
different `timestamp_type`, `!tty_tickets` included.

**The gate.** launchd runs the gate with `KeepAlive`, and starts it again
when it stops. The gate gets the config from its store path. Thus a
change to the config loads the daemon again. The gate makes
`/var/run/quoin-sudo`, which only root can use (0700). It makes its
socket `gate.sock` in that directory (0600). Only root can connect. The
gate accepts a request only from a root peer, by `LOCAL_PEERCRED`. The
plugin accepts an answer only from a root peer. The module runs the gate
only when `remoteKeys` is not empty.

**open** checks in as on Linux. It needs these conditions:

- the gated user;
- not `-l` or `-v`;
- no tty;
- `remote` on the plugin line;
- an absolute `SSH_AUTH_SOCK` that a forwarder serves.

The plugin connects to the agent as the invoking user. It gets the
listener's uid from `LOCAL_PEERCRED` and its pid from `LOCAL_PEERPID`. It
reads the listener's program as root with `proc_pidpath`. A forwarder is
the user's own `sshd-session`, `sshd` or mosey, in any directory. Then
the plugin sends the gate a remote check-in ('C' with 'm'). If one of
these conditions is false, the sudo is stock sudo. If the change to the
user, or the change back, fails, the plugin refuses the sudo.

**PAM**: `quoin_sudo_pam.so`, `sufficient`, first in `sudo_local`. macOS
has no `pam_exec`. The module does the tests of the Linux helper. Then it
asks the plugin in the same sudo (`quoin_sudo_armed`) if the gate took
its remote check-in. The Linux helper asks the gate with a 'G'. If the
plugin is not loaded, or did not check in, sudo asks for the password.

**accept** sends the gate an 'A' with the chain, `command_info`, the argv
and the environment. The plugin reads the chain as root with `sysctl`.
Linux reads `/proc`. The plugin reads the `kinfo_proc` of each link two
times. The start time shows that the pid was not used again. Between the
two reads, the plugin reads the argv with `KERN_PROCARGS2`. The gate
trusts this chain as the Linux gate trusts the chain from the Linux
plugin: root read it, in sudo's own process. The gate replies with the
message and the listed keys ('M'). The plugin asks the forwarded agent's
`quoin-sudo@quoin` extension on the connection from open. It closes that
connection when the agent answers. It sends the answer to the gate ('S').
The gate checks it as on Linux.

**Failures.**

- A gate that is down when sudo opens gives stock sudo, because the sudo
  did not check in. With no tty, stock sudo asks for a password that it
  cannot read, and fails.
- A gate that stops after the check-in tells the sudo to ask the next
  gate. See [A gate restart](#a-gate-restart).
- A refusal and each agent failure refuse the sudo, as on Linux. None of
  them falls back to the password, or to a plain sign.
- No wait has a timer. A sudo waits until you answer it or kill it.

`sudo.conf` names the plugin from the store. A `Plugin` line that sudo
cannot load makes each sudo fail. Thus the activation first runs
`quoin-sudo-check-plugin PLUGIN SYMBOL PAM_MODULE`, before `/etc`
changes. A failure fails the switch. The check needs these conditions:

- The plugin and the module are owned by root and are not group- or
  world-writable. Their code signatures verify
  (`codesign --verify --strict`).
- `quoin-sudo-load` loads both with each symbol bound. It is arm64e, as
  Apple's sudo is, and loads Apple's libpam as sudo does.
- The symbol is an audit plugin of sudo's API major.
- A sudo that the plugin cannot arm for (a terminal's, a different
  user's, remote off) opens, does not check in, and is accepted. No gate
  is asked.
- The module ignores a call with no handle.

The build runs `quoin-sudo check` on the gate's config. Thus remote keys
that do not parse fail the build.

The gate writes its JSON records to `/var/log/quoin-sudo.log`, the
daemon's stderr. The records have the fields of the Linux journal
([Journal](#journal)). launchd runs the gate with umask 077. Thus only
root can read the log.

```
sudo jq -c 'select(.msg == "decision")' /var/log/quoin-sudo.log
```

**Rollback.** Set `services.quoin.sudo.enable = false` and switch. A
`Plugin` line that sudo cannot load makes each sudo fail, a terminal's
too. The pre-flight check prevents this. If a bad line gets past it, you
must recover at the console.

## A gate restart

A switch restarts the gate when its binary or its config changes. On
SIGTERM, the gate stops in this order:

1. It stops taking connections. On Linux, systemd keeps the socket open,
   so a new sudo waits there for the next gate.
2. It sends `R` to each sudo that it serves. This tells the sudo that
   the gate restarts.
3. It withdraws its galley questions, and exits.

A sudo that gets `R` prints `quoin-sudo: the gate restarted; asking the
new gate`. It checks in with the next gate and sends its request again.
The next gate asks you again: a new galley question, or for a remote
sudo a new question on your own machine. On a Mac, launchd starts the
gate again and the gate makes its socket again. The sudo tries to check
in each second, for up to 30 seconds. This wait is for the gate, not for
an answer. If no gate comes back, the sudo fails with `the gate stopped
while this sudo waited, and did not come back`. A sudo follows at most
three restarts.

A gate that crashes, or that is killed (`SIGKILL`), sends no `R`. Its
sudo fails with `no answer from gate`. Run the sudo again.

A restart loses the gate's windows and its check-ins. A sudo that is
in its PAM step during the restart asks for a password, and fails with
no tty.

## Journal

```
journalctl -u quoin-sudo -o cat | jq 'select(.msg == "decision")'
```

The gate writes one `decision` record for each answer. It contains the
chain, the anchor, the program and argv, the danger reasons, the
environment lines, the outcome, and the `source`. The `source` is one of
these values: `galley`, `window`, `verified`, `wrong password`,
`cancelled`, `nobody`, `not the pinned galley`, `hung up`, `host rule`,
`project rule`. A password shows only as its length.

The records of a remote sudo have these fields:

- `remote` set;
- the message's fields: `user`, `runas`, `cwd`, `argv`, `danger`, `env`;
- `level`, which the gate gave it;
- `cmdlines_left_out`, when the gate cut the chain's command lines to
  fit;
- `truncated`, when the plugin's request to the gate was cut;
- `host_keys`, the host key fingerprints;
- `nonce`;
- what was asked: `decision`, `requires`, `offered`, `window_key`, and
  `rule` with `rule_source` when a rule asked;
- `key`, the key that signed.

A rule's answer has the rule's `source`. A sudo that goes to the agent
has a `pending` record when the message goes. Then it has a record with
one of these `source` values:

- `signature`: allowed;
- `signer`: you refused;
- `agent`: the agent refused or failed, with `reason`;
- `not a listed key`;
- `signature did not verify`;
- `answer`, with `err`.

That record also has what came back: `answered`, `presence`, `window`,
`hops`, and `window_until` when it opened a window. A remote sudo that
the gate refuses before it asks has `source` set to `remote sudo is off`,
`no host keys`, `nonce` or `message`.

quoin-signer also writes a record of a remote sudo
(`journalctl -u quoin-signer`, [signer.md](signer.md)). It has these
fields:

- the message's `user`, `runas`, `cwd`, `argv`, `nonce`, `danger` and
  `env`;
- `level`, at which the signer asked;
- `remote_chain`, the host's chain with its command lines, next to
  `chain`, the chain on this machine;
- `remote_cut`, when the host's chain was cut short;
- `cmdlines_left_out`;
- `fields_ignored`, the unmarked fields that it did not know;
- `host_keys`, the message's host key fingerprints;
- what was asked and what it answered ([signer.md](signer.md#journal)).

Its `class` is `remote sudo`. The record of a local mosey session has
`destination` set to `this host` and `via` set to `unbound relay`. Its
`chain` is the mosey client's chain. When the signer refuses a request
with no bind, `reason` gives the cause:

- `remote sudo on an unbound connection`: the host keys are not only this machine's keys.
  This also occurs when the signer cannot read this machine's keys. Look
  for `host key unreadable`, `host key skipped` or
  `host keys unreadable`.
- `this host's sudo on an unbound connection, not from a mosey client`.

## Environment

With the sudoers of NixOS, `env_reset` gives the command and the gate
this environment. The caller had `TERM`, `DISPLAY`, `LANG`, `COLORTERM`,
`XAUTHORITY` and `FOO` set. The sudo VM test records this output:

```
COLORTERM=truecolor
XAUTHORITY=/home/dan/.Xauthority
LANG=C.UTF-8
TERM=dumb
DISPLAY=:0
PATH=/run/wrappers/bin:/run/current-system/sw/bin
MAIL=/var/mail/root
LOGNAME=root
USER=root
HOME=/root
SHELL=/run/current-system/sw/bin/bash
SUDO_COMMAND=/run/current-system/sw/bin/env
SUDO_USER=dan
SUDO_UID=1000
SUDO_GID=100
SUDO_HOME=/home/dan
```

All of these variables are on the allowlist. Thus a plain sudo shows no
variable lines. A sudo from a desktop session also has `LS_COLORS`,
`COLORS` and `XDG_CURRENT_DESKTOP`, from sudo's own `env_keep`. These are
on the allowlist too, because they only set colours and name the desktop.
`FOO` arrives only with `--preserve-env=FOO`, and galley shows it. Then
the PAM session adds root's NixOS environment (`GTK_PATH`, `INFOPATH`,
`LIBEXEC_PATH`, `LOCALE_ARCHIVE`, `NIX_PATH`, `TERMINFO_DIRS`, …). This
occurs after the gate answers, so the gate never sees it.

## Recovery

**No-tty sudo says `quoin-sudo: gate not running`.** The gate socket is
down, or systemd stopped a gate that crashed again and again. sudo in a
terminal works as before. A gate that is stuck does not show this
message. Its sudo waits.

```
systemctl status quoin-sudo.socket quoin-sudo.service
sudo systemctl restart quoin-sudo.socket
```

**No-tty sudo does not stop.** galley or the gate does not answer. Do
these steps:

1. Kill the sudo (`kill -KILL`).
2. Examine `journalctl -u quoin-sudo`.

**`no answer from gate`.** The gate stopped with no `R`: it crashed or
was killed. Examine `journalctl -u quoin-sudo`, and run the sudo again.

**`no one to ask; use a terminal`.** galley does not run, or the socket
at `/run/galley-ask/<user>.sock` is not galley's.

**Rollback.** `services.quoin.sudo.enable = false` removes the plugin
line, the PAM rule, the PAM service and the sudoers defaults. If you use
`SUDO_ASKPASS`, set it again.

**sudo is broken everywhere.** At the console, boot the previous
generation from the boot menu.
