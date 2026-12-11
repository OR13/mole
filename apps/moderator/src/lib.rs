#![forbid(unsafe_code)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use mole::http_draft01::{Authorization, Challenge, CredentialField, TypeId, TypedPayload};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::*;

const CTX_RED: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";
const CREDENTIAL_CONTEXT: &[u8] = b"mole-sandbox-v1";
const SUITE: &str = "P256-SHA256";
const WIDTH: u8 = 8;
const INITIAL: u64 = 10;
const LEGACY_COST: u64 = 1;
const KITTEN_COST: u64 = 5;
const KITTEN_PDF: &[u8] = include_bytes!("../assets/kitten.pdf");
const RETAIN: u64 = 300;
const WINDOW: u64 = 300;
const CFG: &str = "/v0/moderator/configuration";
const ISSUE: &str = "/v0/moderator/issue";
const ACTIVITY: &str = "/v0/moderator/activity";
const KITTEN: &str = "/v0/protected/kitten.pdf";
const LEGACY_CFG: &str = "/.well-known/mole-moderator";
const LEGACY_ISSUE: &str = "/mole/issue";
const LEGACY_PROTECTED: &str = "/protected";
const LEGACY_ACTIVITY: &str = "/mole/activity";

#[derive(Clone, Copy)]
enum Resource {
    Kitten,
    LegacyFixture,
}

impl Resource {
    fn cost(self) -> u64 {
        match self {
            Self::Kitten => KITTEN_COST,
            Self::LegacyFixture => LEGACY_COST,
        }
    }

    fn response(self) -> Result<Response> {
        match self {
            Self::Kitten => {
                let mut response = Response::from_bytes(KITTEN_PDF.to_vec())?;
                let headers = response.headers_mut();
                headers.set("Content-Type", "application/pdf")?;
                headers.set("Content-Disposition", "inline; filename=kitten.pdf")?;
                headers.set("X-Content-Type-Options", "nosniff")?;
                Ok(response)
            }
            Self::LegacyFixture => Response::ok("MoLE protected sandbox fixture."),
        }
    }
}

#[event(fetch)]
pub async fn edge(req: Request, env: Env, _: Context) -> Result<Response> {
    if req.method() == Method::Get {
        match req.path().as_str() {
            "/" | "/v0" | "/v0/" => return dashboard(),
            "/v0/fonts/geist.woff2" | "/fonts/geist.woff2" => {
                return dashboard_font(include_bytes!("dashboard/fonts/geist.woff2"));
            }
            "/v0/fonts/geist-mono.woff2" | "/fonts/geist-mono.woff2" => {
                return dashboard_font(include_bytes!("dashboard/fonts/geist-mono.woff2"));
            }
            _ => {}
        }
    }
    if !matches!(
        (req.method(), req.path().as_str()),
        (
            Method::Get,
            CFG | LEGACY_CFG | KITTEN | LEGACY_PROTECTED | ACTIVITY | LEGACY_ACTIVITY
        ) | (Method::Post, ISSUE | LEGACY_ISSUE)
    ) {
        return respond(404, "Not found", None);
    }
    if req.url()?.query().is_some() {
        return respond(400, "Queries are not supported in this sandbox", None);
    }
    env.durable_object("MODERATOR")?
        .id_from_name("sandbox")?
        .get_stub()?
        .fetch_with_request(req)
        .await
}

fn dashboard() -> Result<Response> {
    let mut response = Response::from_html(include_str!("dashboard/index.html"))?;
    let headers = response.headers_mut();
    headers.set("X-Content-Type-Options", "nosniff")?;
    headers.set(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    )?;
    Ok(response)
}

fn dashboard_font(font: &[u8]) -> Result<Response> {
    let mut response = Response::from_bytes(font.to_vec())?;
    let headers = response.headers_mut();
    headers.set("Content-Type", "font/woff2")?;
    headers.set("Cache-Control", "public, max-age=86400")?;
    headers.set("X-Content-Type-Options", "nosniff")?;
    Ok(response)
}

#[durable_object]
pub struct Moderator {
    sql: SqlStorage,
    env: Env,
}

impl DurableObject for Moderator {
    fn new(state: State, env: Env) -> Self {
        Self {
            sql: state.storage().sql(),
            env,
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let Some(profile) = Profile::load(&self.env) else {
            return respond(503, "Sandbox moderator is not configured", None);
        };
        // There are no awaits after decoding the request. Each successful record
        // is a single SQLite insertion; the UNIQUE constraint arbitrates retries.
        self.sql.exec("CREATE TABLE IF NOT EXISTS redemptions (epoch TEXT, nf TEXT, PRIMARY KEY (epoch,nf));
                       CREATE TABLE IF NOT EXISTS spends (key_id TEXT, nf TEXT, digest TEXT NOT NULL, expires REAL NOT NULL, result TEXT, PRIMARY KEY (key_id,nf));
                       CREATE INDEX IF NOT EXISTS spend_expiry ON spends(expires) WHERE result IS NOT NULL;", None)?;
        if req.method() == Method::Get && matches!(req.path().as_str(), ACTIVITY | LEGACY_ACTIVITY)
        {
            return self.activity_summary();
        }
        let now = Date::now().as_millis() / 1000;
        self.sql.exec(
            "UPDATE spends SET result=NULL WHERE result IS NOT NULL AND expires<=?",
            vec![(now as f64).into()],
        )?;
        let auth = req.headers().get("Authorization")?.and_then(|x| {
            if x.len() <= 12_000 {
                Authorization::parse(&x).ok()
            } else {
                None
            }
        });
        match (req.method(), req.path().as_str()) {
            (Method::Get, path @ (CFG | LEGACY_CFG)) => {
                let issue_path = if path == CFG { ISSUE } else { LEGACY_ISSUE };
                let body = json!({
                    "issuance-uri": format!("{}{issue_path}",profile.origin),
                    "endorsements":[{"endorsement-type":2,"ciphersuite":SUITE,
                        "issuance-epoch":B64.encode(&profile.epoch),
                        "anchor-set":[B64.encode(profile.anchor.to_bytes())]}],
                    "credential-keys":[{"credential-type":1,"ciphersuite":SUITE,
                        "credential-key":B64.encode(profile.key.public_key().to_bytes()),
                        "balance-width":WIDTH,"credential-context":B64.encode(CREDENTIAL_CONTEXT),
                        "result-retention":RETAIN}]
                });
                let mut response = Response::from_json(&body)?;
                response.headers_mut().set("Cache-Control", "no-store")?;
                Ok(response)
            }
            (Method::Get, path @ (KITTEN | LEGACY_PROTECTED)) => {
                let resource = if path == KITTEN {
                    Resource::Kitten
                } else {
                    Resource::LegacyFixture
                };
                let response = self.present(&profile, auth, now, resource)?;
                Ok(self.observe(response, Exchange::Presentation))
            }
            (Method::Post, ISSUE | LEGACY_ISSUE) => match auth {
                Some(Authorization::RedeemIssue {
                    redemption,
                    credential_request,
                }) if redemption.type_id.get() == 2 && credential_request.type_id.get() == 1 => {
                    let response =
                        self.issue(&profile, &redemption.bytes, &credential_request.bytes, now)?;
                    Ok(self.observe(response, Exchange::Issue))
                }
                Some(Authorization::Recovery(recovery)) if recovery.type_id.get() == 1 => {
                    let response = self.recover(&profile, &recovery.bytes, now)?;
                    Ok(self.observe(response, Exchange::Recovery))
                }
                _ => Ok(self.observe(
                    respond(400, "Expected a draft-01 MoLE request", None)?,
                    Exchange::InvalidIssueEnvelope,
                )),
            },
            _ => respond(404, "Not found", None),
        }
    }
}

enum Exchange {
    Presentation,
    Issue,
    Recovery,
    InvalidIssueEnvelope,
}

#[derive(Deserialize, Serialize)]
struct ActivitySummary {
    redemptions: u64,
    spends: u64,
    challenges: u64,
    issue_rejections: u64,
    invalid_issue_envelopes: u64,
    repeated_presentations: u64,
    recovered_updates: u64,
    unavailable_updates: u64,
}

impl Moderator {
    fn create_activity_table(&self) -> Result<()> {
        self.sql.exec(
            "CREATE TABLE IF NOT EXISTS activity_counts (
                outcome TEXT PRIMARY KEY,
                count INTEGER NOT NULL
            )",
            None,
        )?;
        Ok(())
    }

    fn observe(&self, response: Response, exchange: Exchange) -> Response {
        let outcome = match (exchange, response.status_code()) {
            (Exchange::Presentation, 401) => "challenge",
            (Exchange::Presentation, 409) => "repeat",
            (Exchange::Issue, 400 | 401) => "issue_rejection",
            (Exchange::InvalidIssueEnvelope, 400) => "invalid_issue_envelope",
            (Exchange::Recovery, 200) => "recovered_update",
            (Exchange::Recovery, 404) => "unavailable_update",
            _ => return response,
        };
        let counted = self.create_activity_table().and_then(|()| {
            self.sql.exec(
                "INSERT INTO activity_counts(outcome, count) VALUES (?, 1)
                 ON CONFLICT(outcome) DO UPDATE SET count = count + 1",
                vec![outcome.into()],
            )
        });
        if counted.is_err() {
            console_error!("Could not record aggregate MoLE activity");
        }
        response
    }

    fn activity_summary(&self) -> Result<Response> {
        self.create_activity_table()?;
        let summary: ActivitySummary = self
            .sql
            .exec(
                "SELECT
                    (SELECT COUNT(*) FROM redemptions) AS redemptions,
                    (SELECT COUNT(*) FROM spends) AS spends,
                    COALESCE(MAX(CASE WHEN outcome = 'challenge' THEN count END), 0) AS challenges,
                    COALESCE(MAX(CASE WHEN outcome = 'issue_rejection' THEN count END), 0) AS issue_rejections,
                    COALESCE(MAX(CASE WHEN outcome = 'invalid_issue_envelope' THEN count END), 0) AS invalid_issue_envelopes,
                    COALESCE(MAX(CASE WHEN outcome = 'repeat' THEN count END), 0) AS repeated_presentations,
                    COALESCE(MAX(CASE WHEN outcome = 'recovered_update' THEN count END), 0) AS recovered_updates,
                    COALESCE(MAX(CASE WHEN outcome = 'unavailable_update' THEN count END), 0) AS unavailable_updates
                FROM activity_counts",
                None,
            )?
            .one()?;
        let mut response = Response::from_json(&summary)?;
        response.headers_mut().set("Cache-Control", "no-store")?;
        response
            .headers_mut()
            .set("X-Content-Type-Options", "nosniff")?;
        Ok(response)
    }
}

struct Profile {
    origin: String,
    anchor: ec_ihat::PublicKey,
    epoch: Vec<u8>,
    key: ec_act::SecretKey,
    params: ec_act::Params,
    key_id: [u8; 32],
}

impl Profile {
    fn load(env: &Env) -> Option<Self> {
        let origin = env.var("PUBLIC_ORIGIN").ok()?.to_string();
        let url = Url::parse(&origin).ok()?;
        if url.origin().ascii_serialization() != origin
            || !(url.scheme() == "https"
                || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
        {
            return None;
        }
        let epoch = B64.decode(env.var("ANCHOR_EPOCH").ok()?.to_string()).ok()?;
        if epoch.is_empty() || epoch.len() > 128 {
            return None;
        }
        let anchor_bytes = B64
            .decode(env.var("ANCHOR_KEY").ok()?.to_string())
            .ok()?
            .try_into()
            .ok()?;
        let anchor = ec_ihat::PublicKey::from_bytes(&anchor_bytes).ok()?;
        let seed = B64
            .decode(env.secret("MODERATOR_SEED").ok()?.to_string())
            .ok()?
            .try_into()
            .ok()?;
        let key = ec_act::SecretKey::from_seed(&seed).ok()?;
        let key_id = Sha256::digest(key.public_key().to_bytes()).into();
        Some(Self {
            origin,
            anchor,
            epoch,
            key,
            key_id,
            params: ec_act::Params::new(WIDTH).ok()?,
        })
    }

    fn red_challenge(&self, window: u64) -> [u8; 32] {
        // This public context names one origin and policy for a bounded window.
        let mut h = Sha256::new();
        h.update(b"MoLE interop redemption v1\0");
        h.update(self.key_id);
        h.update(&self.origin);
        h.update([0]);
        h.update(&self.epoch);
        h.update([0]);
        h.update(CREDENTIAL_CONTEXT);
        h.update(window.to_be_bytes());
        h.finalize().into()
    }
}

fn challenge_bytes(cost: u64) -> Vec<u8> {
    // Protocols draft-01 §5.2.3 policy scope includes the public spend amount.
    let mut bytes = cost.to_be_bytes().to_vec();
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.push(CREDENTIAL_CONTEXT.len() as u8);
    bytes.extend_from_slice(CREDENTIAL_CONTEXT);
    bytes.push(0);
    bytes
}

fn ctx() -> Vec<u8> {
    [CREDENTIAL_CONTEXT, &[WIDTH]].concat()
}
fn typ(x: u16) -> TypeId {
    TypeId::new(x).expect("known nonzero draft-01 type")
}

fn respond(status: u16, body: &str, field: Option<(&str, String)>) -> Result<Response> {
    let mut response = Response::ok(body)?.with_status(status);
    response.headers_mut().set("Cache-Control", "no-store")?;
    if let Some((header, value)) = field {
        response.headers_mut().set(header, &value)?;
    }
    Ok(response)
}

fn challenge(p: &Profile, now: u64, cost: u64) -> Result<Response> {
    let c = Challenge::Credential(TypedPayload {
        type_id: typ(1),
        bytes: challenge_bytes(cost),
    });
    let r = Challenge::Redeem(TypedPayload {
        type_id: typ(2),
        bytes: p.red_challenge(now / WINDOW).to_vec(),
    });
    respond(
        401,
        "MoLE credential required",
        Some((
            "WWW-Authenticate",
            format!("{}, {}", c.to_header_value(), r.to_header_value()),
        )),
    )
}

fn serde_header(field: CredentialField) -> Result<String> {
    field
        .to_header_value()
        .map_err(|_| Error::RustError("cannot serialize credential field".into()))
}

fn update(status: u16, body: &str, refund: Vec<u8>) -> Result<Response> {
    with_credential_update(Response::ok(body)?.with_status(status), refund)
}

fn with_credential_update(mut response: Response, refund: Vec<u8>) -> Result<Response> {
    let v = serde_header(CredentialField::Update {
        type_id: typ(1),
        replacement: Some(refund),
    })?;
    let headers = response.headers_mut();
    headers.set("Cache-Control", "no-store")?;
    headers.set("Mole-Credential", &v)?;
    Ok(response)
}

#[derive(Deserialize)]
struct Prior {
    digest: String,
    result: Option<String>,
}
#[derive(Deserialize)]
struct Inserted {
    nf: String,
}

impl Moderator {
    fn issue(&self, p: &Profile, red: &[u8], req: &[u8], now: u64) -> Result<Response> {
        let context_end = 2 + CREDENTIAL_CONTEXT.len();
        if req.len() <= context_end
            || req[0] != p.key_id[31]
            || req[1] != CREDENTIAL_CONTEXT.len() as u8
            || &req[2..context_end] != CREDENTIAL_CONTEXT
        {
            return respond(400, "Credential key or context does not match", None);
        }
        let Ok(issue_request) =
            ec_act::IssueRequestMessage::from_bytes(&p.params, &req[context_end..])
        else {
            return respond(400, "Malformed credential request", None);
        };
        let Ok(verified) = ec_act::verify_issue_request(&p.params, &issue_request) else {
            return respond(400, "Invalid credential request", None);
        };
        let anchors = std::slice::from_ref(&p.anchor);
        let Ok(redemption) = ec_ihat::Redemption::from_bytes(red, anchors.len()) else {
            return respond(400, "Malformed redemption", None);
        };
        let window = now / WINDOW;
        let found = [window, window.saturating_sub(1)]
            .into_iter()
            .find_map(|w| {
                ec_ihat::verify_redemption(
                    anchors,
                    &redemption,
                    &p.epoch,
                    CTX_RED,
                    &Sha256::digest(p.red_challenge(w)),
                )
                .ok()
            });
        let Some(nf) = found else {
            return respond(401, "Endorsement rejected", None);
        };
        let Ok(response) = ec_act::issue_response(&p.key, &ctx(), INITIAL, verified) else {
            return respond(500, "Credential could not be issued", None);
        };
        let rows: Vec<Inserted> = self.sql.exec(
            "INSERT INTO redemptions(epoch,nf) VALUES (?,?) ON CONFLICT DO NOTHING RETURNING nf",
            vec![B64.encode(&p.epoch).into(),B64.encode(nf).into()])?.to_array()?;
        if rows.first().is_none_or(|r| r.nf.is_empty()) {
            return respond(401, "Endorsement not accepted", None);
        }
        let field = serde_header(CredentialField::Issuance(TypedPayload {
            type_id: typ(1),
            bytes: response.to_bytes(),
        }))?;
        respond(200, "", Some(("Mole-Credential", field)))
    }

    fn prior(&self, k: &str, nf: &str, now: u64) -> Result<Option<Prior>> {
        let rows: Vec<Prior> = self.sql.exec(
            "SELECT digest, CASE WHEN expires > ? THEN result ELSE NULL END AS result FROM spends WHERE key_id=? AND nf=?",
            vec![(now as f64).into(),k.into(),nf.into()])?.to_array()?;
        Ok(rows.into_iter().next())
    }

    fn recover(&self, p: &Profile, handle: &[u8], now: u64) -> Result<Response> {
        if handle.len() != 96 || handle[..32] != p.key_id {
            return respond(404, "No retained result", None);
        }
        let digest = B64.encode(&handle[64..]);
        let matches = self
            .prior(&B64.encode(p.key_id), &B64.encode(&handle[32..64]), now)?
            .filter(|r| r.digest == digest)
            .and_then(|r| r.result)
            .and_then(|v| B64.decode(v).ok());
        match matches {
            Some(refund) => update(200, "", refund),
            None => respond(404, "No retained result", None),
        }
    }

    fn present(
        &self,
        p: &Profile,
        auth: Option<Authorization>,
        now: u64,
        resource: Resource,
    ) -> Result<Response> {
        let cost = resource.cost();
        let Some(Authorization::Presentation(payload)) = auth else {
            return challenge(p, now, cost);
        };
        if payload.type_id.get() != 1 || payload.bytes.len() < 32 || payload.bytes[..32] != p.key_id
        {
            return challenge(p, now, cost);
        }
        let Ok(spend) = ec_act::SpendMessage::from_bytes(&p.params, &payload.bytes[32..]) else {
            return challenge(p, now, cost);
        };
        let nf = B64.encode(spend.nullifier());
        let kid = B64.encode(p.key_id);
        let digest = B64.encode(Sha256::digest(&payload.bytes));
        if let Some(prior) = self.prior(&kid, &nf, now)? {
            return match prior
                .result
                .filter(|_| prior.digest == digest)
                .and_then(|r| B64.decode(r).ok())
            {
                Some(r) => update(409, "Presentation already accepted", r),
                None => challenge(p, now, cost),
            };
        }
        if spend.amount() != cost || spend.allowance() != 0 {
            return challenge(p, now, cost);
        }
        let Ok(verified) = ec_act::verify_spend(
            &p.params,
            &p.key,
            &ctx(),
            &Sha256::digest(challenge_bytes(cost)),
            &spend,
        ) else {
            return challenge(p, now, cost);
        };
        let Ok(refund) = ec_act::issue_refund(verified, 0) else {
            return respond(500, "Update could not be issued", None);
        };
        let bytes = refund.to_bytes();
        let rows: Vec<Inserted> = self.sql.exec(
            "INSERT INTO spends(key_id,nf,digest,expires,result) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING RETURNING nf",
            vec![kid.into(),nf.into(),digest.into(),((now+RETAIN) as f64).into(),B64.encode(&bytes).into()])?.to_array()?;
        if rows.first().is_none_or(|r| r.nf.is_empty()) {
            return challenge(p, now, cost);
        }
        with_credential_update(resource.response()?, bytes)
    }
}
