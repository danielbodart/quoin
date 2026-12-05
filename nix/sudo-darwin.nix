# darwinModules.sudo: quoin-sudo's remote mode on a Mac, approved from the
# machine the person is at. A sudo of forUser's with no tty, whose
# SSH_AUTH_SOCK is a forwarded agent, is asked there, through that
# machine's quoin-signer and galley, and approved by its answer, signed by
# a listed key, or refused. Everything else is stock sudo.
#
# The plugin is Linux's own (sudo/quoin_sudo.zig), and the gate is Linux's
# own Go (quoin-sudo serve), run by launchd as root. The gate builds the
# message and checks the signed answer, as on Linux. A Mac has no galley
# of its own, so its gate takes remote sudo alone: no local mode, no rules
# and no windows yet.
self:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.quoin.sudo;
  inherit (lib) mkOption types;
  system = pkgs.stdenv.hostPlatform.system;
  plugin = self.packages.${system}.quoin-sudo-plugin;
  so = "${plugin}/lib/quoin_sudo.so";
  pam = "${plugin}/lib/quoin_sudo_pam.so";
  remote = cfg.remoteKeys != [ ];
  package = self.packages.${system}.quoin-sudo or (throw "quoin: the gate is a release binary, which only a release tag has (flake.nix): pin github:danielbodart/quoin/vX.Y.Z, not trunk");

  # Checked as serve will read it, when the system is built.
  configFile = pkgs.runCommand "quoin-sudo-config.json"
    {
      nativeBuildInputs = [ package ];
      config = builtins.toJSON { inherit (cfg) forUser remoteKeys; };
      passAsFile = [ "config" ];
    } ''
    cp "$configPath" "$out"
    quoin-sudo check "$out"
  '';

  sudoers = lib.filter (l: !lib.hasPrefix "#" (lib.trim l)) (lib.splitString "\n" (config.security.sudo.extraConfig or ""));
  matches = re: lib.concatMap (l: lib.filter lib.isList (builtins.split re l)) sudoers;
  timestampTypes = lib.unique (map lib.head (matches "timestamp_type[[:space:]]*=[[:space:]]*\"?([A-Za-z]*)")
    ++ map (_: "global") (matches "(^|[^!])![[:space:]]*(tty_tickets)([^A-Za-z_]|$)"));
in
{
  options.services.quoin.sudo = {
    enable = lib.mkEnableOption "quoin-sudo's remote mode: the plugin line in sudo.conf, the PAM rule in sudo_local, the sudoers defaults, the pre-flight and the gate";
    forUser = mkOption {
      type = types.str;
      default = "dan";
      description = "The gated user.";
    };
    remoteKeys = mkOption {
      type = types.listOf (types.strMatching "[^\n]+");
      default = [ ];
      description = "SSH public key lines, nistp256, nistp384, ed25519 or ssh-mldsa44-ed25519 (as on Linux), whose signed answer approves forUser's remote sudo with no tty (`ssh -A host sudo x`); empty is remote mode off, which on a Mac is every sudo stock and no gate.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = timestampTypes == [ "tty" ];
        message = "a no-tty sudo's ticket under another timestamp_type is good for the next terminal sudo: sudoers sets timestamp_type ${toString timestampTypes}";
      }
    ];

    # Before /etc changes, and failing the switch: a Plugin line sudo
    # cannot load makes every sudo fatal, darwin-rebuild's own included.
    system.activationScripts.preActivation.text = ''
      if ! ${plugin}/bin/quoin-sudo-check-plugin ${so} quoin_audit ${pam}; then
        echo "quoin-sudo: the pre-flight failed; sudo.conf is left as it was" >&2
        exit 1
      fi
    '';

    # sudoers is built into Apple's sudo, so sudoers.so names that copy.
    environment.etc."sudo.conf".text = ''
      Plugin sudoers_policy sudoers.so
      Plugin sudoers_io sudoers.so
      Plugin sudoers_audit sudoers.so
      Plugin quoin_audit ${so} user=${cfg.forUser}${lib.optionalString remote " remote"}
    '';

    # First in sudo_local, which /etc/pam.d/sudo includes before its own.
    security.pam.services.sudo_local.text = lib.mkBefore ''
      auth       sufficient     ${pam} user=${cfg.forUser} plugin=${so}
    '';

    # As on Linux: -n reaches the PAM module, and a no-tty sudo leaves no
    # ticket a later one could use.
    security.sudo.extraConfig = ''
      Defaults noninteractive_auth
      Defaults timestamp_type=tty
    '';

    # The gate, as root. It makes /var/run/quoin-sudo, root's alone, and
    # its socket in it, so only root can connect; the plugin takes an
    # answer only from a root peer. launchd starts the gate again when it
    # exits. While it is down, a no-tty sudo cannot check in and is stock,
    # and a sudo that checked in is refused. The config's store path is in
    # the arguments, so a change to it loads the daemon again. Umask 077:
    # the log holds commands and their arguments, for root alone.
    launchd.daemons.quoin-sudo = lib.mkIf remote {
      serviceConfig = {
        ProgramArguments = [ "${package}/bin/quoin-sudo" "serve" "-config" "${configFile}" ];
        RunAtLoad = true;
        KeepAlive = true;
        StandardErrorPath = "/var/log/quoin-sudo.log";
        Umask = 63;
      };
    };
  };
}
