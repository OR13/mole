# MoLE Sandbox Moderator on Cloudflare Workers

This sandbox interoperability prototype serves a protected kitten PDF and a legacy text fixture. It uses the wire codec from this checkout and is tested against the upstream client peer.

## Protocol explorer

Open `GET /v0/` for the draft-linked tour, Anchor fixture counts, and live
Moderator activity. The tour uses synthetic messages.
It bundles Geist and Geist Mono from or13.io under the
[SIL Open Font License](src/dashboard/fonts/OFL.txt).

Anchor Monitor shows counts from one reproducible local fixture run. The
fixture measures grant completions and issued endorsements at the final
grant response.

The protocol endpoints below run through the sandbox Durable Object.

`GET /v0/moderator/activity` returns aggregate counts only. Accepted redemptions
and spends come from the retained replay tables. Challenge, rejected issue,
repeat presentation, and recovery outcome counts start when instrumentation
is enabled. The public response contains only the fixed numeric fields and
never reads or exports individual record values.

## Wire contract

- Wire: draft-jms-mole-protocols-01 and draft-jms-mole-http-transport-01. EC-IHAT endorsement type 0002, EC-ACT credential type 0001, P256-SHA256. Crypto matches the client pin at 95f64290b2a0dc77ba0e819740d0f2e38a2fcee3. The HTTP codec is the local `mole-exp` crate (baseline OR13/mole at `8fffda2`). No draft-00 compatibility.
- `GET /v0/moderator/configuration` publishes the accepted public anchor, issuance epoch, moderator key and an absolute same-origin issuance URL.
- `GET /v0/protected/kitten.pdf` challenges anonymous requests. A fresh valid spend costs five demo credits and returns the PDF with an EC-ACT replacement. The legacy `GET /protected` still costs one credit and serves the text fixture.
- `POST /v0/moderator/issue` carries endorsement redemption plus credential issuance, or an update recovery request, in the Authorization header. Legacy discovery, issue, and activity URLs remain available.
- The Moderator hashes the decoded 32-byte challenge, not an outer wrapper. Window selection tries the current and immediately preceding five-minute windows. The two protected resources have distinct policy-scoped challenges by spend amount. A SQLite Durable Object stores redeemed and spent nullifiers and cached responses. Recovery records are unavailable after five minutes, and expired response bytes are cleared on the next request. Tombstones remain.
- With a singleton anchor set this is not a demonstration of hiding which anchor granted an endorsement. Use sandbox-only accounts, no private resources, and no production security claims.

## Verified locally

Published client revision 6abebe2b89e7a7811385bc30227b7e2004714ec2: 19 unit + 17 integration tests passed. Building the Moderator as WebAssembly, Wrangler 4.173.1 deploy dry run and SQLite-backed workerd all passed. The same checks passed again after moving to the MoLE workspace. The separate Workerd test used the same client library and the client's existing synthetic World IdP, not mocked Moderator responses. It checked the initial typed 401, signed endorsement grant, redemption and issuance against workerd, then two 200 fetches with credential replacement and balances 9, 8. Browser OAuth against real World ID, Cloudflare edge execution, and lost-response recovery against this Worker were not tested.

## Reproduce the fixture

The local Anchor fixture exposes `/v0/anchor/configuration` and
`/v0/anchor/grant`. Set `MOLE_ANCHOR_CONFIGURATION_URL` to select a same-origin
Anchor configuration. The client uses World ID discovery by default. The MCP
`mole_fetch` tool includes complete PDFs up to 1 MB as attachments.

Install the appropriate Rust WebAssembly target and worker-build 0.9.0. Use Wrangler 4.173.1 from a version-pinned installation. Clone the plugin to a scratch directory, detach at the commit above, and apply `client-workerd-test.patch` there. It adds two ignored tests only. From that scratch clone, run:

    cargo test --locked --test e2e cloudflare_print_fixture_anchor -- --ignored --nocapture

Copy the output's synthetic public key into a mode-0600 environment file outside the checkout. Set `PUBLIC_ORIGIN=http://127.0.0.1:18763`, `ANCHOR_EPOCH=MjAyNi0xMg`, `ANCHOR_KEY` to the printed key, and `MODERATOR_SEED` to 48 random bytes encoded as unpadded base64url. Do not use a demo secret or the synthetic public key for the hosted test. Do not commit or upload this file.

Run `wrangler dev --local --ip 127.0.0.1 --port 18763 --env-file /absolute/path/to/fixture.env` in this directory. Run the patched test from the client scratch checkout:

    TEST_MOLE_WORKER_ORIGIN=http://127.0.0.1:18763 cargo test --locked --test e2e cloudflare_worker_full_round_trip -- --ignored --nocapture

From the repository root, exercise the versioned local Anchor and protected PDF:

    TEST_MOLE_WORKER_ORIGIN=http://127.0.0.1:18763 cargo test --locked --manifest-path apps/Cargo.toml -p mole-plugin --test e2e versioned_anchor_and_protected_kitten -- --ignored

## Exercise the monitor and observer

Run a fresh local Worker with the synthetic Anchor settings above and a new
Wrangler persistence directory. From the repository root, run:

    python3 apps/moderator/tests/observe_fixture.py --worker-port 18763

The runner performs three complete grants and redemptions, six PDF spends,
and three exchanges for each error, repeat, and recovery outcome. It checks
that every counter is between 3 and 10 and prints the loopback preview URL.
Greased requests can contribute additional challenges. Each count can be
expanded into the latest three measured exchanges, with JSON for field names,
byte counts, and HTTP status.

## Hosted sandbox

The [dashboard](https://mole.ietf.or13.io/v0/) and
[Moderator configuration](https://mole.ietf.or13.io/v0/moderator/configuration)
are served by the Cloudflare Worker `molemod`. The Moderator accepts the World
ID Sandbox Anchor. The synthetic Anchor belongs to the local fixture.

For the hosted PDF, set `MOLE_MODERATOR_CONFIGURATION_URL` to the versioned
configuration URL, `WORLD_IDP_ISSUER=https://sandbox.auth.world.org`, and a
separate `MOLE_STATE_FILE`. A user with Sandbox access can grant an endorsement
and request [the protected PDF](https://mole.ietf.or13.io/v0/protected/kitten.pdf)
with the PDF-capable client. The public dashboard, configuration, and five-credit
challenge were checked over HTTPS. Authenticated PDF delivery was verified
against the local Worker with the synthetic Anchor.
