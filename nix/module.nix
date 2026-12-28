{ config, lib, pkgs, ... }:

let
  cfg = config.services.cpa-helper;
  oidc = cfg.auth.oidc;
  opt = type: default: description: lib.mkOption { inherit type default description; };
  strings = lib.types.listOf lib.types.str;
  csv = lib.concatStringsSep ",";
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

    auth = {
      mode = opt (lib.types.enum [ "local" "mixed" "oidc" ]) "local" "Enabled sign-in methods.";
      oidc = {
        issuer = opt lib.types.str "" "Exact OpenID Connect issuer URL.";
        clientId = opt lib.types.str "" "OIDC client ID.";
        clientIdFile = opt lib.types.str "" "Runtime path to the client ID. Takes precedence over clientId.";
        clientSecretFile = opt lib.types.str "" "Runtime path to the client secret, readable by the service.";
        redirectUrl = opt lib.types.str "" "Public URL ending in /api/auth/oidc/callback.";
        displayName = opt lib.types.str "SSO" "Sign-in button provider name.";
        scopes = opt strings [ "openid" "profile" "email" ] "Authorization scopes.";
        autoRedirect = opt lib.types.bool false "Automatically start OIDC at the login page.";
        allowSignup = opt lib.types.bool false "Provision users at first sign-in.";
        allowLocalAdminLogin = opt lib.types.bool false "Permit emergency administrator passwords in OIDC mode.";
        sessionMaxAge = opt lib.types.str "8h" "SSO session lifetime as a Go duration.";
        roleSource = opt (lib.types.enum [ "auto" "local" "oidc" ]) "auto" "Authority for linked account roles.";
        allowedGroups = opt strings [ ] "Require membership in any of these groups when nonempty.";
        adminGroups = opt strings [ ] "Groups eligible for administrator access.";
        adminSubjects = opt strings [ ] "Subjects eligible for administrator access.";
        claims = {
          username = opt lib.types.str "preferred_username" "Initial username claim.";
          nickname = opt lib.types.str "name" "Initial nickname claim.";
          groups = opt lib.types.str "groups" "ID token group array claim.";
        };
      };
    };

    cliProxy = {
      url = opt (lib.types.nullOr lib.types.str) null "CLIProxyAPI management base URL.";
      managementKeyFile = opt (lib.types.nullOr lib.types.str) null "Runtime path to the CLIProxyAPI management key. Requires cliProxy.url.";
      modelRequestUrl = opt (lib.types.nullOr lib.types.str) null "Public model request base URL.";
    };
    collector.enable = opt (lib.types.nullOr lib.types.bool) null "Enable local usage collection. Null keeps the database setting.";

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        CPA_HELPER_CARD_SHOPS_URL = "https://example.com/card-shops.json";
      };
      description = ''
        Extra environment variables passed to the service.
        Prefer cliProxy.managementKeyFile for the management key to keep
        its contents out of the Nix store.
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
        CPA_AUTH_MODE = cfg.auth.mode;
      } // lib.optionalAttrs (cfg.cliProxy.url != null) {
        CPA_HELPER_CLIPROXY_URL = cfg.cliProxy.url;
      } // lib.optionalAttrs (cfg.cliProxy.managementKeyFile != null) {
        CPA_HELPER_MANAGEMENT_KEY_FILE = cfg.cliProxy.managementKeyFile;
      } // lib.optionalAttrs (cfg.cliProxy.modelRequestUrl != null) {
        CPA_HELPER_MODEL_REQUEST_URL = cfg.cliProxy.modelRequestUrl;
      } // lib.optionalAttrs (cfg.collector.enable != null) {
        CPA_HELPER_COLLECTOR_ENABLED = lib.boolToString cfg.collector.enable;
      } // lib.optionalAttrs (cfg.auth.mode != "local") {
        CPA_OIDC_ISSUER = oidc.issuer;
        CPA_OIDC_CLIENT_ID = oidc.clientId;
        CPA_OIDC_CLIENT_ID_FILE = oidc.clientIdFile;
        CPA_OIDC_CLIENT_SECRET_FILE = oidc.clientSecretFile;
        CPA_OIDC_REDIRECT_URL = oidc.redirectUrl;
        CPA_OIDC_DISPLAY_NAME = oidc.displayName;
        CPA_OIDC_SCOPES = csv oidc.scopes;
        CPA_OIDC_AUTO_REDIRECT = lib.boolToString oidc.autoRedirect;
        CPA_OIDC_ALLOW_SIGNUP = lib.boolToString oidc.allowSignup;
        CPA_OIDC_ALLOW_LOCAL_ADMIN_LOGIN = lib.boolToString oidc.allowLocalAdminLogin;
        CPA_OIDC_SESSION_MAX_AGE = oidc.sessionMaxAge;
        CPA_OIDC_ROLE_SOURCE = oidc.roleSource;
        CPA_OIDC_ALLOWED_GROUPS = csv oidc.allowedGroups;
        CPA_OIDC_ADMIN_GROUPS = csv oidc.adminGroups;
        CPA_OIDC_ADMIN_SUBJECTS = csv oidc.adminSubjects;
        CPA_OIDC_USERNAME_CLAIM = oidc.claims.username;
        CPA_OIDC_NICKNAME_CLAIM = oidc.claims.nickname;
        CPA_OIDC_GROUPS_CLAIM = oidc.claims.groups;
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
