#![forbid(unsafe_code)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use mole::http_draft01::{Authorization, Challenge, CredentialField, TypeId, TypedPayload};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::*;

const CTX_RED: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";
const CREDENTIAL_CONTEXT: &[u8] = b"mole-sandbox-v1";
const SUITE: &str = "P256-SHA256";
const WIDTH: u8 = 8;
const INITIAL: u64 = 10;
const COST: u64 = 1;
const RETAIN: u64 = 300;
const WINDOW: u64 = 300;
const CFG: &str = "/.well-known/mole-moderator";
const ISSUE: &str = "/mole/issue";
const PROTECTED: &str = "/protected";

#[event(fetch)]
pub async fn edge(req: Request, env: Env, _: Context) -> Result<Response> {
    if !matches!(
        (req.method(), req.path().as_str()),
        (Method::Get, CFG) | (Method::Post, ISSUE) | (Method::Get, PROTECTED)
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
            (Method::Get, CFG) => {
                let body = json!({
                    "issuance-uri": format!("{}{ISSUE}",profile.origin),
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
            (Method::Get, PROTECTED) => self.present(&profile, auth, now),
            (Method::Post, ISSUE) => match auth {
                Some(Authorization::RedeemIssue {
                    redemption,
                    credential_request,
                }) if redemption.type_id.get() == 2 && credential_request.type_id.get() == 1 => {
                    self.issue(&profile, &redemption.bytes, &credential_request.bytes, now)
                }
                Some(Authorization::Recovery(recovery)) if recovery.type_id.get() == 1 => {
                    self.recover(&profile, &recovery.bytes, now)
                }
                _ => respond(400, "Expected a draft-01 MoLE request", None),
            },
            _ => respond(404, "Not found", None),
        }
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

fn challenge_bytes() -> Vec<u8> {
    // Draft-01 §5.2.3 policy scope for the one fixed GET route.
    let mut bytes = COST.to_be_bytes().to_vec();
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

fn challenge(p: &Profile, now: u64) -> Result<Response> {
    let c = Challenge::Credential(TypedPayload {
        type_id: typ(1),
        bytes: challenge_bytes(),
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
    let v = serde_header(CredentialField::Update {
        type_id: typ(1),
        replacement: Some(refund),
    })?;
    respond(status, body, Some(("Mole-Credential", v)))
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

    fn present(&self, p: &Profile, auth: Option<Authorization>, now: u64) -> Result<Response> {
        let Some(Authorization::Presentation(payload)) = auth else {
            return challenge(p, now);
        };
        if payload.type_id.get() != 1 || payload.bytes.len() < 32 || payload.bytes[..32] != p.key_id
        {
            return challenge(p, now);
        }
        let Ok(spend) = ec_act::SpendMessage::from_bytes(&p.params, &payload.bytes[32..]) else {
            return challenge(p, now);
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
                None => challenge(p, now),
            };
        }
        if spend.amount() != COST || spend.allowance() != 0 {
            return challenge(p, now);
        }
        let Ok(verified) = ec_act::verify_spend(
            &p.params,
            &p.key,
            &ctx(),
            &Sha256::digest(challenge_bytes()),
            &spend,
        ) else {
            return challenge(p, now);
        };
        let Ok(refund) = ec_act::issue_refund(verified, 0) else {
            return respond(500, "Update could not be issued", None);
        };
        let bytes = refund.to_bytes();
        let rows: Vec<Inserted> = self.sql.exec(
            "INSERT INTO spends(key_id,nf,digest,expires,result) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING RETURNING nf",
            vec![kid.into(),nf.into(),digest.into(),((now+RETAIN) as f64).into(),B64.encode(&bytes).into()])?.to_array()?;
        if rows.first().is_none_or(|r| r.nf.is_empty()) {
            return challenge(p, now);
        }
        update(200, "MoLE protected sandbox fixture.", bytes)
    }
}
