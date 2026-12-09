# OpenID Connect login in OpenObserve OSS

Register a confidential web application in your identity provider. Enable Authorization Code with PKCE and an exact HTTPS redirect URI for the OpenObserve deployment. The provider must publish an HTTPS discovery document and return signed ID tokens with a stable subject. New accounts require an ID token with a verified email address.

Set these environment variables before starting OpenObserve:

| Variable | Example |
| --- | --- |
| `ZO_OIDC_ENABLED` | `true` |
| `ZO_OIDC_ISSUER` | `https://idp.example.com/realms/observability` |
| `ZO_OIDC_CLIENT_ID` | `openobserve` |
| `ZO_OIDC_CLIENT_SECRET` | Set through your secret manager |
| `ZO_OIDC_REDIRECT_URI` | `https://observe.example.com/auth/oidc/callback` |

Include `ZO_BASE_URI` in the callback path when OpenObserve runs under a prefix. For example, use `https://observe.example.com/o2/auth/oidc/callback` with `ZO_BASE_URI=/o2`. Configure the provider redirect URI to use the same value. Each deployment accepts one issuer. Authentik issuers typically use `/application/o/<application-slug>/`, and Keycloak issuers typically use `/realms/<realm>`. Configure the provider's verified email mapping from the actual validation status. Authentik's default email mapping may return `email_verified=false`.

For a private certificate authority, trust it in the process trust store and set `ZO_HTTP_TLS_ROOT_CERTIFICATES=native`. Ensure the certificate matches the issuer hostname.

Users sign in from the OpenObserve login page. First sign-in creates a passwordless account with no organization membership. An administrator adds the account by email under **IAM → Users** in the appropriate organization. The user retries sign-in to obtain a one-hour OpenObserve session. Organization memberships and roles come from OpenObserve.

If a verified email matches an existing ordinary password account, Root can list the pending identity using `GET /api/{org_id}/oidc/approvals?email=<encoded-email>`. The candidate lists the issuer and subject asserted by the provider. Confirm the subject in the provider's directory before sending `POST /api/{org_id}/oidc/approvals` with JSON `{"subject":"<verified-subject>"}`. The approval expires after 15 minutes, and the original password account keeps its memberships. Root uses `DELETE /api/{org_id}/oidc/identity` with the same JSON to disable the external login. Each operation applies to the configured issuer. Authenticate each request as Root with the existing OpenObserve API credentials.

Removing a membership revokes access to that organization. Removing the last membership returns the user to the waiting screen until another organization grants access. To revoke application-wide OIDC access, disable the identity, fully delete the local account, or turn off `ZO_OIDC_ENABLED`. Current sessions use the local expiry or local revocation. Disabling an identity only at the provider takes effect on the next OIDC sign-in.
