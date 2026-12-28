# OpenID Connect sign-in

Register CPA Helper as a confidential web client with authorization code flow, PKCE (S256), and the exact callback `https://cpa.example.org/api/auth/oidc/callback`. Use the same public origin for the frontend and API. Keep query strings out of proxy logs on the callback. HTTP is accepted only on loopback. Configure the provider to put groups or roles in the **ID token**. The claim may be an array of strings or an object whose keys are role names, e.g. ZITADEL's `urn:zitadel:iam:org:project:roles` (keys are treated as group names). On each successful authentication, CPA Helper requests UserInfo when advertised and prefers its username, display name and email over ID token values. A subject mismatch blocks login. If UserInfo is unavailable, ID token values are used and missing fields retain their last known values. The provider controls linked usernames and nicknames. On startup, previously stored profiles are applied for the configured issuer. Each successful login synchronizes the account and its usage history in one transaction. If a new username conflicts with another account or existing usage under that name, the rename is refused; resolve the conflict at the provider before retrying. In mixed mode, use the new username for password sign-in too. Legacy username-only sessions require a fresh sign-in.

## Existing installations

Back up the SQLite database. Normal `start` applies the new migration; for `serve`, run `cpa-helper migrate` first. Start with `CPA_AUTH_MODE=mixed`, `CPA_OIDC_ALLOW_SIGNUP=false`, and automatic redirects off. Sign in locally, open **Account Settings → Link SSO account**, and authenticate with the intended provider account. Verify a fresh SSO login before switching to `oidc`. Repeat for other existing accounts. If the database is empty in mixed mode, complete local administrator setup first.

Identity matching uses the exact issuer and subject, never email or username. A username collision requires linking, not a second account. Linked accounts keep their existing IDs, keys, usage, and balances. To unlink, sign in with a local password in mixed mode with locally managed roles. Unlinking invalidates that identity’s SSO sessions. Changing the issuer creates a different identity namespace.

## New installations

Example environment for an SSO-only instance. For Compose, put these settings in an `env_file` and mount the secret read-only at the specified container path. Use a build containing OIDC support.

```dotenv
CPA_AUTH_MODE=oidc
CPA_OIDC_ISSUER=https://id.example.org
CPA_OIDC_CLIENT_ID=cpa-helper
CPA_OIDC_CLIENT_SECRET_FILE=/run/secrets/cpa-oidc
CPA_OIDC_REDIRECT_URL=https://cpa.example.org/api/auth/oidc/callback
CPA_OIDC_SCOPES=openid,profile,email,groups
CPA_OIDC_ALLOWED_GROUPS=cpa-users,cpa-admins
CPA_OIDC_ADMIN_GROUPS=cpa-admins
CPA_OIDC_ALLOW_SIGNUP=true
CPA_OIDC_AUTO_REDIRECT=true
```

In `oidc` mode an empty database requires signup and either admin groups or admin subjects. The first successful login must satisfy both the access policy and administrator policy. Never enable unrestricted signup unless all provider users should get accounts: new users have unlimited balances by default. After bootstrap, disabling signup restricts sign-in to linked accounts.

### NixOS

```nix
services.cpa-helper = {
  enable = true;
  auth = {
    mode = "oidc";
    oidc = {
      issuer = "https://id.example.org";
      clientIdFile = "/run/secrets/cpa-oidc-id";
      clientSecretFile = "/run/secrets/cpa-oidc";
      redirectUrl = "https://cpa.example.org/api/auth/oidc/callback";
      scopes = [ "openid" "profile" "email" "groups" ];
      allowedGroups = [ "cpa-users" "cpa-admins" ];
      adminGroups = [ "cpa-admins" ];
      allowSignup = true;
      autoRedirect = true;
      sessionMaxAge = "8h";
    };
  };
};
```

Give the service user read access to both files. Use `clientId = "cpa-helper";` instead of `clientIdFile` for an inline ID. Use a runtime path string, not a Nix path literal. Restart after changing settings or rotating secrets.

## Policy and defaults

`CPA_AUTH_MODE` accepts `local` (default), `mixed`, or `oidc`. All other variables have the `CPA_OIDC_` prefix. Lists are comma-separated.

| Setting | Default / behavior |
| --- | --- |
| `CLIENT_ID_FILE` | Takes precedence over `CLIENT_ID`. Both credential files are trimmed at startup; missing or blank files prevent startup. |
| `CLIENT_SECRET_FILE` | Takes precedence over `CLIENT_SECRET`. |
| `DISPLAY_NAME` | `SSO` on the sign-in button. |
| `SCOPES` | `openid,profile,email`. Request the provider’s groups scope if needed. |
| `USERNAME_CLAIM`, `NICKNAME_CLAIM`, `GROUPS_CLAIM` | `preferred_username`, `name`, `groups`. Array or object-shaped claims are both accepted. Username and nickname follow nonempty profile claims on every login. |
| `ALLOWED_GROUPS` | Empty allows all. Otherwise at least one exact match is required, including for admins. |
| `ADMIN_GROUPS`, `ADMIN_SUBJECTS` | Either match grants administrator eligibility. |
| `ROLE_SOURCE` | `auto` manages linked roles from OIDC when an admin policy exists. `oidc` requires a policy. `local` leaves roles to the app after bootstrap. |
| `ALLOW_SIGNUP` | `false`. New SSO accounts have no password. |
| `AUTO_REDIRECT` | `false`. Visit `/login?manual=1` to skip automatic redirects. |
| `ALLOW_LOCAL_ADMIN_LOGIN` | `false`. In OIDC-only mode, explicitly allow existing admins with passwords to sign in locally for recovery. |
| `SESSION_MAX_AGE` | `8h` (Go duration). Local sessions remain seven days. |

Managed roles are updated in both directions on successful OIDC login, including linking. Verify the admin claim **before linking your only admin**. Local passwords in mixed mode bypass IdP access checks and MFA; switch to OIDC-only for enforcement. Disabling an account locally blocks its existing sessions. IdP removal alone does not immediately revoke application sessions. Sign-out clears the local cookie, not the IdP session. No refresh tokens are stored.

Pending logins expire after five minutes and live in the server process. Use a single instance or sticky routing; restart interrupted logins after a server restart. If locked out, restore mixed mode with a known local administrator or restore the IdP policy. Switching modes alone does not create passwords for SSO accounts.
