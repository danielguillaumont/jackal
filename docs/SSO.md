# Operator single sign-on (OpenID Connect)

The demo signs operators in with local accounts so it runs offline. A real red team signs in
through its own identity provider, with the IdP's MFA and its joiner/mover/leaver process, and
turns local passwords off. Jackal supports that with OpenID Connect: Entra ID and Okta as a
browser (public) client, and Google Workspace, or any IdP you'd rather give a client secret, as a
server-side (confidential) client.

## How it works

1. The sign-in page asks `GET /auth/config` which methods exist and shows the SSO button.
2. The browser runs the **authorization code flow with PKCE** against the IdP.
3. It finishes one of two ways:
   - **Browser exchange** (public client, no secret): the browser redeems the code for an ID token
     and posts it, with the nonce it generated, to `POST /auth/oidc`.
   - **Server exchange** (`JACKAL_OIDC_CLIENT_SECRET` set): the browser posts the code, PKCE
     verifier, redirect URI and nonce to `POST /auth/oidc/code`. Jackal checks the redirect URI
     against its allowlist, redeems the code with the client secret, keeps only the ID token and
     discards the IdP's access token. The secret never reaches the browser, and an IdP error is
     passed back as its OAuth code only (`idp_invalid_grant`), never its free-text description.
4. Jackal verifies the token and issues its own short-lived session (the same token every other
   route already checks, including revocation and step-up).

Jackal never receives an IdP password. What it checks on every ID token:

| Check | Refusal reason |
|---|---|
| Signature against the IdP's JWKS; asymmetric algorithms only (`none` and `HS*` are refused, which blocks signing with the public key as an HMAC secret) | `bad_signature`, `algorithm_not_allowed`, `unknown_signing_key` |
| `iss` and `aud` (and `azp` when there are several audiences) | `wrong_issuer`, `wrong_audience`, `wrong_authorized_party` |
| `exp`, `nbf`, 60 s clock skew | `token_expired`, `token_not_yet_valid` |
| `nonce` equals the one this browser generated | `nonce_mismatch` |
| Issued within `JACKAL_OIDC_MAX_AGE_SECONDS` (600) and used once | `token_too_old`, `token_replayed` |
| `amr` shows a second factor, when `JACKAL_OIDC_REQUIRE_MFA=on` | `mfa_required` |
| A username claim that is an address; `email_verified` is not false | `no_username`, `email_unverified` |
| Google: the `hd` claim equals `JACKAL_OIDC_HOSTED_DOMAIN` | `wrong_hosted_domain` |

Then it maps the person to an operator:

- **Matching** is by the username claim (`email`, or `preferred_username` for Entra ID),
  case-insensitively, against existing accounts.
- **Just-in-time accounts** (`JACKAL_OIDC_JIT=on`) are created on first sign-in. They have no
  local password, so `/auth/login` can never open them. Otherwise an unknown person gets
  `not_provisioned`.
- **Roles come from the IdP** when `JACKAL_OIDC_ROLE_MAP` is set: a sign-in that maps to no role
  is refused (`no_role_assigned`); a person in several mapped groups gets the **least** privileged
  role; and a role change is synced at the next sign-in. A downgrade also revokes every token
  minted under the old role.
- A disabled account stays disabled (`account_disabled`), whatever the IdP says.

Engagement access is unchanged: SSO says who you are and your role; a lead still adds you to each
engagement.

## Step-up for SSO operators

Revoking a commission or disabling an account needs a recent authentication (within
`JACKAL_STEP_UP_WINDOW_MINUTES`). For a password account that means re-entering the password. For
an SSO account, the sign-in page sends the operator back to the IdP with `prompt=login` and
`max_age=0`, which makes the IdP ask for credentials (and MFA) again.

Jackal does not take the IdP's word that this happened. Each Jackal session carries `auth_time`:
when the person last actually authenticated. For SSO it is the ID token's `auth_time` claim, so:

- a silent sign-in over an existing IdP session gets a fresh Jackal token but keeps the old
  `auth_time`, and step-up stays refused;
- an ID token without `auth_time`, or with one in the future, counts as "unknown" and can't step
  up. OIDC requires the IdP to send `auth_time` when `max_age` is requested, so a real re-login
  always carries it.

## Boot guard

`JACKAL_ENV=prod` refuses to start when SSO is half-configured (no client id, no JWKS, an `http://`
URL, an invalid role map, JIT without a role map) or when SSO is on but `JACKAL_LOCAL_LOGIN` is
still on. Turning local sign-in off without SSO is refused in every environment, since nobody could
sign in. A production deployment with no SSO boots, with an `sso_unset` advisory on the posture
endpoint.

## IdP setup

Register a **single-page application** with the redirect URI `https://<jackal-ui>/`, then set:

| Variable | Entra ID | Okta |
|---|---|---|
| `JACKAL_OIDC_ISSUER` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `https://<org>.okta.com/oauth2/default` |
| `JACKAL_OIDC_JWKS_URL` | `https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys` | `https://<org>.okta.com/oauth2/default/v1/keys` |
| `JACKAL_OIDC_AUTHORIZE_URL` | `.../<tenant-id>/oauth2/v2.0/authorize` | `.../oauth2/default/v1/authorize` |
| `JACKAL_OIDC_TOKEN_URL` | `.../<tenant-id>/oauth2/v2.0/token` | `.../oauth2/default/v1/token` |
| `JACKAL_OIDC_USERNAME_CLAIM` | `preferred_username` | `email` |
| `JACKAL_OIDC_ROLE_CLAIM` | `roles` (app roles) | `groups` (add a groups claim) |

Copy the exact URLs from the IdP's `/.well-known/openid-configuration`. Then set
`JACKAL_OIDC_CLIENT_ID` (and `JACKAL_OIDC_CLIENT_SECRET` if you register a confidential client),
`JACKAL_OIDC_ROLE_MAP` (for example
`JackalLead=lead,JackalOperator=operator,JackalObserver=client_observer`) and, once an SSO sign-in
works, `JACKAL_LOCAL_LOGIN=off`. Air-gapped deployments can point `JACKAL_OIDC_JWKS_FILE` at a
saved JWKS instead of a URL.

### Google Workspace

Google's token endpoint wants a client secret even with PKCE, so Google uses the server exchange.
Create an OAuth client of type **Web application** with the redirect URI above, then set:

```
JACKAL_OIDC_ISSUER=https://accounts.google.com
JACKAL_OIDC_CLIENT_ID=<client id>.apps.googleusercontent.com
JACKAL_OIDC_CLIENT_SECRET=<client secret>
JACKAL_OIDC_JWKS_URL=https://www.googleapis.com/oauth2/v3/certs
JACKAL_OIDC_AUTHORIZE_URL=https://accounts.google.com/o/oauth2/v2/auth
JACKAL_OIDC_TOKEN_URL=https://oauth2.googleapis.com/token
JACKAL_OIDC_HOSTED_DOMAIN=<your workspace domain>
```

`JACKAL_OIDC_HOSTED_DOMAIN` matters: without it any Google account, personal Gmail included,
passes the signature and audience checks, so production refuses to boot without it. Jackal also
accepts both spellings of Google's issuer (`https://accounts.google.com` and
`accounts.google.com`). Google ID tokens carry no role claim, so leave `JACKAL_OIDC_ROLE_MAP` and
JIT off and pre-provision operators with their roles in Jackal.

## Limits

- OpenID Connect only. A SAML-only IdP needs its OIDC bridge.
