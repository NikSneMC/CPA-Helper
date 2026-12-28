{ config, lib, pkgs, ... }:

let
  cfg = config.services.cpa-helper;
in
{
  options.services.cpa-helper = {
    enable = lib.mkEnableOption "CPA-Helper, the management dashboard for CLIProxyAPI";

    package = lib.mkPackageOption pkgs "cpa-helper" { };

    address = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "Address the HTTP server listens on.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 18317;
      description = "Port the HTTP server listens on.";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/cpa-helper";
      description = "Directory where CPA-Helper stores its SQLite database and state.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to open the configured port in the firewall.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "cpa-helper";
      description = "User account under which CPA-Helper runs.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "cpa-helper";
      description = "Group under which CPA-Helper runs.";
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        CPA_HELPER_CARD_SHOPS_URL = "https://example.com/card-shops.json";
      };
      description = ''
        Extra environment variables passed to the service.
        CLIProxyAPI connection settings (URL, management key, collector
        options) are configured through the web UI and stored in the
        database, not via environment.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = cfg.dataDir;
    };
    users.groups.${cfg.group} = { };

    systemd.services.cpa-helper = {
      description = "CPA-Helper — management dashboard for CLIProxyAPI";
      wantedBy = [ "multi-user.target" ];

      # The CLIProxyAPI this instance manages often runs on the same host.
      # `or false` keeps this working on nixpkgs revisions without the
      # services.cliproxyapi module.
      wants = lib.optional (config.services.cliproxyapi.enable or false) "cliproxyapi.service";
      after = [ "network.target" ]
        ++ lib.optional (config.services.cliproxyapi.enable or false) "cliproxyapi.service";

      environment = {
        CPA_HELPER_ADDR = "${cfg.address}:${toString cfg.port}";
        CPA_HELPER_DATA_DIR = cfg.dataDir;
        CPA_HELPER_FRONTEND_DIST = "${cfg.package}/frontend-dist";
      } // cfg.environment;

      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = cfg.group;
        ExecStart = lib.getExe cfg.package;
        Restart = "on-failure";
        RestartSec = 5;

        StateDirectory = lib.mkIf (cfg.dataDir == "/var/lib/cpa-helper") "cpa-helper";
        WorkingDirectory = cfg.dataDir;

        # Hardening
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        ReadWritePaths = [ cfg.dataDir ];
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
      };

      # Create the data directory when it is not the default (StateDirectory
      # already covers /var/lib/cpa-helper).
      preStart = lib.mkIf (cfg.dataDir != "/var/lib/cpa-helper") ''
        install -d -m 0750 -o ${cfg.user} -g ${cfg.group} ${cfg.dataDir}
      '';
    };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];
  };
}
