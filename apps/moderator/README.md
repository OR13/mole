# MoLE Sandbox Moderator on Cloudflare Workers

This sandbox interoperability prototype serves a fixed test response, not a proxy, a production gate, or a second World ID service. It uses the wire codec from this checkout and is tested against the upstream client peer.

## Wire contract

- Wire: draft-jms-mole-protocols-01 and draft-jms-mole-http-transport-01. EC-IHAT endorsement type 0002, EC-ACT credential type 0001, P256-SHA256. Crypto matches the client pin at 95f64290b2a0dc77ba0e819740d0f2e38a2fcee3. The HTTP codec is the local `mole-exp` crate (baseline OR13/mole at `8fffda2`). No draft-00 compatibility.
- `GET /.well-known/mole-moderator` publishes the accepted public anchor, issuance epoch, moderator key and an absolute same-origin issuance URL.
- `GET /protected` challenges anonymous requests; a valid credential yields a fixed text fixture and an EC-ACT replacement. Unknown presentation types get a new challenge. No upstream fetches.
- `POST /mole/issue` carries redemption plus issuance, or an update recovery request, in the Authorization header. This is not an MCP endpoint. The MCP client runs on the user’s machine.
- The Moderator hashes the decoded 32-byte challenge, not an outer wrapper. Window selection tries the current and immediately preceding five-minute windows. The credential's policy scope is the one fixed protected path. A SQLite Durable Object stores redeemed and spent nullifiers and cached responses. Recovery records are unavailable after five minutes, and expired response bytes are cleared on the next request. Tombstones remain.
- With a singleton anchor set this is not a demonstration of hiding which anchor granted an endorsement. Use sandbox-only accounts, no private resources, and no production security claims.

## Verified locally

Published client revision 6abebe2b89e7a7811385bc30227b7e2004714ec2: 19 unit + 17 integration tests passed. Building the Moderator as WebAssembly, Wrangler 4.173.1 deploy dry run and SQLite-backed workerd all passed. The same checks passed again after moving to the MoLE workspace. The separate Workerd test used the same client library and the client's existing synthetic World IdP, not mocked Moderator responses. It checked the initial typed 401, signed endorsement grant, redemption and issuance against workerd, then two 200 fetches with credential replacement and balances 9, 8. Browser OAuth against real World ID, Cloudflare edge execution, and lost-response recovery against this Worker were not tested.

## Reproduce the fixture

Install the appropriate Rust WebAssembly target and worker-build 0.9.0. Use Wrangler 4.173.1 from a version-pinned installation. Clone the plugin to a scratch directory, detach at the commit above, and apply `client-workerd-test.patch` there. It adds two ignored tests only. From that scratch clone, run:

    cargo test --locked --test e2e cloudflare_print_fixture_anchor -- --ignored --nocapture

Copy the output's synthetic public key into a mode-0600 environment file outside the checkout. Set `PUBLIC_ORIGIN=http://127.0.0.1:18763`, `ANCHOR_EPOCH=MjAyNi0xMg`, `ANCHOR_KEY` to the printed key, and `MODERATOR_SEED` to 48 random bytes encoded as unpadded base64url. Do not use a demo secret or the synthetic public key for the hosted test. Do not commit or upload this file.

Run `wrangler dev --local --ip 127.0.0.1 --port 18763 --env-file /absolute/path/to/fixture.env` in this directory. Run the patched test from the client scratch checkout:

    TEST_MOLE_WORKER_ORIGIN=http://127.0.0.1:18763 cargo test --locked --test e2e cloudflare_worker_full_round_trip -- --ignored --nocapture

## Hosting pending Cloudflare sign-in

Authenticate Wrangler to the intended account and use a separate `mole-sandbox-interop.<account-subdomain>.workers.dev` Worker. No new custom domains, DNS changes, or existing Worker changes are needed. Use the public World ID sandbox anchor configuration at `https://sandbox.auth.world.org/api/v1/mole/anchor-configuration`; use only its `anchor-key` and `issuance-epoch` (type must be 2, suite P256-SHA256). Use a fresh private 48-byte Moderator seed through Cloudflare's Worker secret mechanism, not as a variable in source. Explicitly configure the new Worker’s HTTPS origin; the route defaults to 503 without these inputs. Scope the deployment to an existing Workers plan and do not upgrade or create private-access rules as part of this test. Confirm account quota and platform CPU behavior on the real deployment.

Point the unchanged MCP client to the hosted config with `MOLE_MODERATOR_CONFIGURATION_URL`, set `WORLD_IDP_ISSUER=https://sandbox.auth.world.org`, and use a separate `MOLE_STATE_FILE`. The real plugin uses HTTPS and does not follow redirects. A user with Sandbox access completes the browser sign-in, then runs `mole_get_endorsements(1)` followed by two `mole_fetch` calls to `/protected`. Check 200 and balance replacement on both, fail-closed challenges without a credential, and recovery if exercised. The deployed test must not protect real resources.
