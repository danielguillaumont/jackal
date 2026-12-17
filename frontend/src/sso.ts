// Operator SSO: OpenID Connect authorization code flow with PKCE.
//
// The browser never handles an IdP password; it redirects to the IdP and comes back with a
// one-time code. With a public client ("browser" exchange) it redeems the code for an ID token
// itself; with a confidential client ("server" exchange, e.g. Google Workspace) it hands the code
// to Jackal, which redeems it with the client secret. Either way Jackal verifies signature,
// issuer, audience, nonce and freshness before it issues its own session.

import { api, type AuthConfig, type User } from "./api/client";

type Sso = NonNullable<AuthConfig["sso"]>;

const PENDING_KEY = "jackal.sso.pending";

interface Pending {
  state: string;
  nonce: string;
  verifier: string;
  redirect: string;
}

function b64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function random(len = 32): string {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return b64url(bytes);
}

async function challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

/** Send the browser to the IdP. */
export async function startSso(sso: Sso): Promise<void> {
  const pending: Pending = {
    state: random(),
    nonce: random(),
    verifier: random(48),
    redirect: `${window.location.origin}/`,
  };
  sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending));
  const url = new URL(sso.authorize_url);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: sso.client_id,
    redirect_uri: pending.redirect,
    scope: sso.scopes,
    state: pending.state,
    nonce: pending.nonce,
    code_challenge: await challenge(pending.verifier),
    code_challenge_method: "S256",
    ...(sso.hosted_domain ? { hd: sso.hosted_domain } : {}),
  }).toString();
  window.location.assign(url.toString());
}

/** On return from the IdP: check state, redeem the code, and return Jackal's session.
 *  Returns null when this page load is not an SSO callback. */
export async function finishSso(sso: Sso): Promise<{ access_token: string; user: User } | null> {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const error = params.get("error");
  if (!code && !error) return null;
  const raw = sessionStorage.getItem(PENDING_KEY);
  sessionStorage.removeItem(PENDING_KEY);
  window.history.replaceState(null, "", window.location.pathname);
  if (error) throw new Error(`The identity provider refused the sign-in: ${error}`);
  if (!raw) throw new Error("No sign-in was started from this browser tab.");
  const pending = JSON.parse(raw) as Pending;
  if (params.get("state") !== pending.state)
    throw new Error("Sign-in state mismatch; start again.");
  if (sso.exchange === "server") {
    return api.ssoCodeSignIn(code ?? "", pending.verifier, pending.redirect, pending.nonce);
  }

  const res = await fetch(sso.token_url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code ?? "",
      redirect_uri: pending.redirect,
      client_id: sso.client_id,
      code_verifier: pending.verifier,
    }),
  });
  const body = (await res.json().catch(() => ({}))) as {
    id_token?: string;
    error?: string;
  };
  if (!res.ok || !body.id_token) {
    throw new Error(
      `The identity provider did not issue an ID token (${body.error ?? res.status}).`,
    );
  }
  return api.ssoSignIn(body.id_token, pending.nonce);
}
