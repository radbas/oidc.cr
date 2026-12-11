# Conformance tests

[rp.cr](rp.cr) is a relying party for the [OpenID Foundation's conformance suite](https://www.certification.openid.net). The suite plays the provider. Each test module serves a token with one defect, and this relying party logs in through it with the library. The plans that fit the library are these two:

- **OpenID Connect Core: Basic Certification Profile Relying Party Tests** (`oidcc-client-basic-certification-test-plan`)
- **OpenID Connect Core: Config Certification Profile Relying Party Tests** (`oidcc-client-config-certification-test-plan`)

Running the suite is free. Certification itself is a separate, paid step that this project does not take.

## Running a plan

1. Log in at https://www.certification.openid.net and create a test plan:
   - Choose one of the plans above. Set the client registration to `static_client` and the request type to `plain_http_request` where the plan asks.
   - Configure the client with an alias, a client id, a client secret and the redirect URI `http://localhost:8080/callback`, e.g.:

     ```json
     {
       "alias": "radbas-oidc",
       "client": {
         "client_id": "radbas-oidc",
         "client_secret": "a-long-random-secret",
         "redirect_uri": "http://localhost:8080/callback"
       }
     }
     ```

2. Start the relying party, with the plan's issuer `https://www.certification.openid.net/test/a/<alias>/`:

   ```sh
   OIDC_ISSUER=https://www.certification.openid.net/test/a/radbas-oidc/ \
     OIDC_CLIENT_ID=radbas-oidc OIDC_CLIENT_SECRET=a-long-random-secret \
     crystal run conformance/rp.cr
   ```

   `PORT` (default 8080) and `OIDC_REDIRECT_URI` can be set too.

3. For each module in the plan, start it in the suite and wait until it waits for the client. Then open http://localhost:8080, enter the module's name (e.g. `oidcc-client-test-invalid-iss`) and log in.
   - The page says whether the library accepted the login and the UserInfo response.
   - `conformance/logs/<module>.log` records every step.
   - The suite shows the module's result.

Each module gets its own `Provider`, so discovery and keys are fetched fresh per module but cached within one, as in an application.

## What to expect

- **`oidcc-client-test`, `oidcc-client-test-client-secret-basic`, `oidcc-client-test-scope-userinfo-claims`, `oidcc-client-test-kid-absent-single-jwks`, `oidcc-client-test-idtoken-sig-rs256`**: the login and UserInfo are accepted.
- **`oidcc-client-test-invalid-iss`, `-missing-sub`, `-invalid-aud`, `-missing-iat`, `-nonce-invalid`, `-invalid-sig-rs256`, `-kid-absent-multiple-jwks`**: the login is refused.
- **`oidcc-client-test-userinfo-invalid-sub`**: the login is accepted and the UserInfo response refused.
- **`oidcc-client-test-idtoken-sig-none`**: the login is refused, because unsigned tokens are never accepted. The suite reports this as SKIPPED, which counts as a pass.
- **Key rotation:** the library fetches the key set again for an unknown key at most once a minute. If a module rotates its keys between two logins, wait a minute before the second.
- **Config plan discovery:** a discovery document naming another issuer makes the start page report a `DiscoveryError`.

A plan passes when no module ends FAILED or INTERRUPTED.

## A local suite

The suite also runs locally with Docker Compose, from https://gitlab.com/openid/conformance-suite. Its TLS certificate is self-signed, so point `SSL_CERT_FILE` at a bundle that includes it.
