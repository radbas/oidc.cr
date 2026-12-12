# Conformance tests

[rp.cr](rp.cr) is a relying party for the [OpenID Foundation's conformance suite](https://www.certification.openid.net). The suite plays the provider. Each test module serves a token with one defect, and this relying party logs in through it with the library. The plans that fit the library are these two:

- **OpenID Connect Core: Basic Certification Profile Relying Party Tests** (`oidcc-client-basic-certification-test-plan`)
- **OpenID Connect Core: Config Certification Profile Relying Party Tests** (`oidcc-client-config-certification-test-plan`)

Running the suite is free. Certification itself is a separate, paid step that this project does not take.

## Running a plan

1. Log in at https://www.certification.openid.net and create a test plan:
   - Choose one of the plans above. Set the client registration to `static_client` and the request type to `plain_http_request` where the plan asks.
   - Configure the client with an alias, a client id, a client secret and the redirect URI. An http redirect URI is fine for the code flow. Use a secret without special characters, to keep HTTP Basic simple. For example:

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

Checked against the suite's source (`net.openid.conformance.openid.client`). The suite only sees requests, not errors in the relying party, so it judges by which requests arrive:

- **A module that expects success** finishes when the UserInfo request arrives. That is why the relying party always calls `#userinfo`.
- **A module with a defective ID token** (`invalid-iss`, `missing-sub`, `invalid-aud`, `missing-iat`, `nonce-invalid`, `invalid-sig-rs256`) passes when no UserInfo request follows the token request within `waitTimeoutSeconds` (5 by default). Here the library refuses the login.
- **`oidcc-client-test-userinfo-invalid-sub`**: the login is accepted and the UserInfo response refused.
- **`oidcc-client-test-kid-absent-multiple-jwks`**: refusing is one of the two allowed outcomes. The library refuses because more than one key fits.
- **`oidcc-client-test-idtoken-sig-none`**: the library refuses unsigned tokens, so the module ends SKIPPED, which counts as a pass.
- **Unusable keys:** every module but the two `kid-absent` ones also publishes five keys the client must ignore, such as an unknown key type or an unknown `alg`. The library skips them.
- **The ID tokens** are signed with RS256 unless the client configuration sets `id_token_signed_response_alg`.
- **`oidcc-client-test-discovery-issuer-mismatch`** fails if an authorization request arrives. The start page reports a `DiscoveryError` instead.
- **`oidcc-client-test-signing-key-rotation`** needs two logins. Every authorization request after the first serves new keys, and the module finishes after a second key set request and a second UserInfo request. The library fetches the key set again for an unknown key at most once every 10 seconds. So wait 10 seconds after the first login: a second login sooner is refused with "no key". The module keeps waiting, though, so another login after that still finishes it.

A plan passes when no module ends FAILED or INTERRUPTED.

## A local suite

The suite also runs locally with Docker Compose, from https://gitlab.com/openid/conformance-suite. Its TLS certificate is self-signed, so point `SSL_CERT_FILE` at a bundle that includes it.
