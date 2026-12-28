# Single Sign-On (OIDC)

Sign in to LabWarden with your own identity provider: Authelia, Authentik, Keycloak, Pocket ID, Dex, Zitadel or any other that speaks OpenID Connect. It can work next to the admin password or replace it.

Everyone you let in is an admin. LabWarden has no roles, so let in only people who may change everything.

## Set it up

1. **Give the dashboard an address.** Serve it over HTTPS and set `LABWARDEN_PUBLIC_URL` to the address people open, without a path. The identity provider sends browsers back to it.

2. **Register a client** at your identity provider:

   | Setting | Value |
   |---|---|
   | Type | Web application, confidential (with a client secret) |
   | Flow | Authorization Code, with PKCE (`S256`) if it asks |
   | Redirect URL | `https://labwarden.example.lan/api/v1/auth/oidc/callback` |
   | ID token signing | `RS256` or another public-key algorithm the provider announces |

   Use your own address in the redirect URL. It must match `LABWARDEN_PUBLIC_URL` exactly.

3. **Add the settings to `.env`:**

   ```ini
   LABWARDEN_PUBLIC_URL=https://labwarden.example.lan
   LABWARDEN_OIDC_ISSUER=https://id.example.lan
   LABWARDEN_OIDC_CLIENT_ID=labwarden
   LABWARDEN_OIDC_CLIENT_SECRET=<client-secret>
   LABWARDEN_OIDC_ALLOWED_EMAILS=you@example.com
   ```

   The last line says who may sign in. You can also [let the provider decide](#let-the-provider-decide).

   The issuer must be written exactly as the provider names itself: open `<issuer>/.well-known/openid-configuration` and copy the `issuer` value, including a trailing slash if there is one.

4. **Apply** with `docker compose up -d`. The sign-in page now has a **Sign in with single sign-on** button.

## Who may sign in

Nobody, until you choose: let the provider decide, or keep a list in LabWarden.

### Let the provider decide

```ini
LABWARDEN_OIDC_ALLOW_ANY_USER=true
```

Everyone the provider signs in for LabWarden gets in. You manage access in one place, and need no groups, extra scopes or confirmed email addresses.

::: warning Limit the client at the provider first
Most providers let every account use a new client until you restrict it, and everyone who gets in is an admin. Never use this with a provider where strangers have or can create an account, such as Google or GitLab.com.
:::

| Provider | Where to limit who may use LabWarden |
|---|---|
| Authelia | The client's `authorization_policy`, with a policy that names the users or groups |
| Authentik | Bindings on the application |
| Keycloak | No simple switch: it takes a sign-in flow of its own for the client. A list in LabWarden is easier. |
| Pocket ID | Allowed user groups on the client |

This setting and the lists below exclude each other: with both set, the server does not start.

### Keep a list in LabWarden

Each list is comma-separated, and matching **one entry of any list** is enough.

| Variable | Matches |
|---|---|
| `LABWARDEN_OIDC_ALLOWED_EMAILS` | The email address, in upper or lower case. The provider must also send `email_verified: true`; an address it does not confirm is refused. |
| `LABWARDEN_OIDC_ALLOWED_GROUPS` | One of the user's groups (the `groups` claim), exactly as written. A name that contains a comma, such as an LDAP path, cannot be listed: have the provider send short names. |
| `LABWARDEN_OIDC_ALLOWED_SUBJECTS` | The provider's fixed ID for the user (the `sub` claim). It never changes, even if the email address does. |

LabWarden reads these from the ID token. If something it needs is not there, it asks the provider's UserInfo endpoint.

**Groups often need a scope.** The default scopes are `openid profile email`. If your provider sends groups only for a `groups` scope (Authelia, Pocket ID, Dex), set:

```ini
LABWARDEN_OIDC_SCOPES=openid profile email groups
```

A refused user appears under **Activity → Log** with their subject, which you can copy into `LABWARDEN_OIDC_ALLOWED_SUBJECTS`.

## Notes per provider

Tested with these versions, with a group list and with an email list.

| Provider | Issuer | What to know |
|---|---|---|
| Authelia 4.39 | `https://auth.example.lan` | Groups need the `groups` scope, in LabWarden and in the client's `scopes`. |
| Authentik 2026.11 | `https://auth.example.lan/application/o/<slug>/`, with the slash at the end | Choose a **Signing Key** in the provider; without one it signs with `HS256`, which LabWarden refuses. Groups need no extra scope. Email addresses count as unconfirmed by default: use a group list, or [set up the `email_verified` claim](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/verify-email-address/). |
| Keycloak 26 | `https://auth.example.lan/realms/<realm>` | Groups are not sent by default. Add a **Group Membership** mapper to the client with the claim name `groups` and **Full group path** off; with it on, the entry in the list is `/lab-admins`. For an email list, the user's **Email verified** switch must be on. |
| Pocket ID 3.5 | `https://auth.example.lan` | Groups need the `groups` scope. LabWarden matches the group's name, not its friendly name. For an email list, the user's address must be marked as verified. |

## Turn the password off

When single sign-on works, you can make it the only way in:

```ini
LABWARDEN_OIDC_DISABLE_PASSWORD=true
```

This signs out everyone who used the password. **If the identity provider breaks**, remove the line and run `docker compose up -d`: the password works again, either yours from `.env` or the generated one in `/data/admin-password`.

## Sessions

- A session lasts as long as one opened with the password: 24 hours without use, 7 days at most. LabWarden checks with the provider at sign-in only. Disabling a user there does not end their LabWarden session: take them off the list, or click **Sign out everywhere** under **Settings → Scanner and system**.
- Changing the issuer, the client ID, a list or `LABWARDEN_OIDC_ALLOW_ANY_USER` ends all single sign-on sessions. So does removing the settings.
- Changing the admin password ends only sessions opened with the password.
- **Sign out** ends the LabWarden session, not the one at the identity provider.

## A provider with a private certificate

If your provider uses a certificate from your own CA, mount the CA certificate and name its folder. The public CAs stay trusted.

```yaml
# docker-compose.override.yml
services:
  labwarden:
    environment:
      SSL_CERT_DIR: /certs
    volumes:
      - ./certs:/certs:ro
```

The file must be in PEM format and readable for everyone.

## If it does not work

| What you see | Why |
|---|---|
| The server does not start | A setting is missing or contradicts another. The log names it. |
| "The identity provider did not answer" | LabWarden could not read `<issuer>/.well-known/openid-configuration` or its `issuer` is another. The container itself must reach that address. |
| The provider complains about the redirect URL | It does not match `LABWARDEN_PUBLIC_URL` plus `/api/v1/auth/oidc/callback`. |
| "Your account may not open LabWarden" | No list matches. The entry in **Activity → Log** says who was refused, and whether the email address is unconfirmed. |
| "That sign-in took too long or was already used" | More than 10 minutes passed, or the browser came back without the cookie it started with. |
| "Too many sign-ins from your address" | More than 60 were started in a short time; it allows one more every 2 seconds. Behind a reverse proxy that is not in `LABWARDEN_TRUSTED_PROXIES`, all users share one address. |
| "The sign-in did not finish" | See `docker compose logs labwarden`: often a wrong client secret, or clocks that differ between the two servers. |
