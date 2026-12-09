//! RFC 9578 P-384 interop between Rust Privacy Pass and a TypeScript
//! peer with draft-01 MoLE frame carriage. No service, production keys,
//! Endorsement policy, or draft-01 recovery state is exercised.
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mole::codec::Message;
use mole::credential::reverse_flow::{PresentationAndUpdate, Token};
use mole::http_draft01::{Authorization, CredentialField, TypeId, TypedPayload};
use p384::NistP384;
use privacypass::auth::authenticate::TokenChallenge;
use privacypass::common::private::{deserialize_public_key, serialize_public_key};
use privacypass::private_tokens::{server::Server, TokenRequest, TokenResponse};
use privacypass::test_utils::nonce_store::MemoryNonceStore;
use privacypass::test_utils::private_memory_store::MemoryKeyStoreVoprf;
use privacypass::{Deserialize, Serialize, TokenType};

fn peer() -> PathBuf {
    PathBuf::from(
        std::env::var_os("MOLE_PRIVACYPASS_PEER")
            .expect("set MOLE_PRIVACYPASS_PEER to the test helper"),
    )
}

fn one_shot(args: &[&str]) -> String {
    one_shot_at(&peer(), args)
}

fn one_shot_at(executable: &Path, args: &[&str]) -> String {
    let out = Command::new(executable).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn fixture_challenge() -> TokenChallenge {
    TokenChallenge::new(
        TokenType::PrivateP384,
        "issuer.example",
        None,
        &["moderator.example".to_owned()],
    )
}

fn wire<T: Serialize>(value: &T) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}

fn from_wire<T: Deserialize>(bytes: &[u8]) -> T {
    let mut src = bytes;
    let value = T::tls_deserialize(&mut src).unwrap();
    assert!(src.is_empty());
    value
}

fn framed_issuance_request(bytes: Vec<u8>) -> Vec<u8> {
    let auth = Authorization::RedeemIssue {
        // Test only: no-endorsement carriage, no claim of an access-policy check.
        redemption: TypedPayload {
            type_id: TypeId::new(1).unwrap(),
            bytes: Vec::new(),
        },
        credential_request: TypedPayload {
            type_id: TypeId::new(2).unwrap(),
            bytes,
        },
    };
    let Authorization::RedeemIssue {
        credential_request, ..
    } = Authorization::parse(&auth.to_header_value().unwrap()).unwrap()
    else {
        panic!("wrong operation")
    };
    assert_eq!(credential_request.type_id.get(), 2);
    credential_request.bytes
}

fn framed_issuance_response(bytes: Vec<u8>) -> Vec<u8> {
    let type_id = TypeId::new(2).unwrap();
    let value = CredentialField::Issuance(TypedPayload { type_id, bytes })
        .to_header_value()
        .unwrap();
    let Some(CredentialField::Issuance(payload)) =
        CredentialField::parse(&[&value], type_id).unwrap()
    else {
        panic!("wrong response operation")
    };
    payload.bytes
}

fn framed_presentation(bytes: Vec<u8>, replacement: Vec<u8>) -> PresentationAndUpdate {
    let presentation = PresentationAndUpdate {
        token: bytes,
        token_request: replacement,
    };
    let auth = Authorization::Presentation(TypedPayload {
        type_id: TypeId::new(2).unwrap(),
        bytes: presentation.to_wire().unwrap(),
    });
    let Authorization::Presentation(payload) =
        Authorization::parse(&auth.to_header_value().unwrap()).unwrap()
    else {
        panic!("wrong presentation operation")
    };
    assert_eq!(payload.type_id.get(), 2);
    PresentationAndUpdate::from_wire(&payload.bytes).unwrap()
}

fn assert_token(bytes: &[u8], challenge: &TokenChallenge) {
    assert_eq!(bytes.len(), 146);
    let token = Token::parse(bytes).unwrap();
    assert_eq!(token.token_type, TokenType::PrivateP384 as u16);
    assert_eq!(
        token.challenge_digest.as_bytes(),
        &challenge.digest().unwrap()
    );
    assert_eq!(token.authenticator.len(), 48);
}

#[test]
#[ignore = "requires MOLE_PRIVACYPASS_PEER; see interop/PRIVACY-PASS-PEERS.md"]
fn rust_client_issues_at_peer_and_verifies_after_framing() {
    let challenge = fixture_challenge();
    let pk =
        deserialize_public_key::<NistP384>(&hex::decode(one_shot(&["public"])).unwrap()).unwrap();
    let (request, state) = TokenRequest::<NistP384>::new(pk, &challenge).unwrap();
    let request = framed_issuance_request(wire(&request));
    assert_eq!(request.len(), 52);
    let response = hex::decode(one_shot(&["issue", &hex::encode(&request)])).unwrap();
    assert_eq!(response.len(), 145);
    let response: TokenResponse<NistP384> = from_wire(&framed_issuance_response(response));
    let token = response.issue_token(&state).unwrap();
    let bytes = wire(&token);

    let (next, _) = TokenRequest::<NistP384>::new(pk, &challenge).unwrap();
    let presentation = framed_presentation(bytes, wire(&next));
    assert_token(&presentation.token, &challenge);
    assert_eq!(
        one_shot(&["verify", &hex::encode(&presentation.token)]),
        "ok"
    );
    let mut modified = presentation.token;
    *modified.last_mut().unwrap() ^= 1;
    assert!(!Command::new(peer())
        .args(["verify", &hex::encode(modified)])
        .output()
        .unwrap()
        .status
        .success());
}

#[tokio::test]
#[ignore = "requires MOLE_PRIVACYPASS_PEER; see interop/PRIVACY-PASS-PEERS.md"]
async fn peer_client_issues_at_rust_and_redeems_after_framing() {
    let challenge = fixture_challenge();
    let issuer = Server::<NistP384>::new();
    let keys = MemoryKeyStoreVoprf::default();
    let nonces = MemoryNonceStore::default();
    let public = issuer.create_keypair(&keys).await.unwrap();
    let mut child = Command::new(peer())
        .args([
            "client",
            &hex::encode(serialize_public_key::<NistP384>(public)),
            &hex::encode(challenge.serialize().unwrap()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut from_peer = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    assert_ne!(from_peer.read_line(&mut line).unwrap(), 0);
    let request = framed_issuance_request(hex::decode(line.trim()).unwrap());
    let response = issuer
        .issue_token_response(&keys, from_wire(&request))
        .await
        .unwrap();
    let response = framed_issuance_response(wire(&response));
    writeln!(child.stdin.take().unwrap(), "{}", hex::encode(response)).unwrap();

    line.clear();
    assert_ne!(from_peer.read_line(&mut line).unwrap(), 0);
    assert!(child.wait().unwrap().success());
    let bytes = hex::decode(line.trim()).unwrap();
    let (next, _) = TokenRequest::<NistP384>::new(public, &challenge).unwrap();
    let presentation = framed_presentation(bytes, wire(&next));
    assert_token(&presentation.token, &challenge);
    issuer
        .redeem_token(
            &keys,
            &nonces,
            from_wire::<privacypass::auth::authorize::Token<typenum::U48>>(&presentation.token),
        )
        .await
        .unwrap();
    assert!(issuer
        .redeem_token(
            &keys,
            &nonces,
            from_wire::<privacypass::auth::authorize::Token<typenum::U48>>(&presentation.token),
        )
        .await
        .is_err());

    // A v01 update carries a nonempty type-specific Update when replacement
    // is granted. Verify that the token response survives that framing too.
    let updated = issuer
        .issue_token_response(&keys, from_wire(&presentation.token_request))
        .await
        .unwrap();
    let update = mole::credential::reverse_flow::Update {
        token_response: wire(&updated),
    };
    let type_id = TypeId::new(2).unwrap();
    let header = CredentialField::Update {
        type_id,
        replacement: Some(update.to_wire().unwrap()),
    }
    .to_header_value()
    .unwrap();
    let Some(CredentialField::Update {
        replacement: Some(payload),
        ..
    }) = CredentialField::parse(&[&header], type_id).unwrap()
    else {
        panic!("missing replacement")
    };
    assert_eq!(
        mole::credential::reverse_flow::Update::from_wire(&payload).unwrap(),
        update
    );
}

mod rsa {
    use super::*;
    use mole::credential::reverse_flow::Update;
    use privacypass::public_tokens::{
        public_key_to_truncated_token_key_id,
        server::{serialize_public_key, IssuerServer, OriginKeyStore, OriginServer},
        PublicKey, PublicToken, TokenRequest, TokenResponse,
    };
    use privacypass::test_utils::public_memory_store::{
        IssuerMemoryKeyStore, OriginMemoryKeyStore,
    };
    use std::process::{Child, ChildStdout};

    fn challenge() -> TokenChallenge {
        TokenChallenge::new(
            TokenType::Public,
            "issuer.example",
            None,
            &["moderator.example".to_owned()],
        )
    }

    fn path(var: &str) -> PathBuf {
        std::env::var_os(var).map(PathBuf::from).expect(var)
    }

    fn keys(peer: &Path) -> Vec<u8> {
        hex::decode(one_shot_at(peer, &["public"])).unwrap()
    }

    fn issued(peer: &Path, request: &[u8]) -> Vec<u8> {
        assert_eq!(request.len(), 259);
        let response = hex::decode(one_shot_at(peer, &["issue", &hex::encode(request)])).unwrap();
        assert_eq!(response.len(), 256);
        response
    }

    fn response_update(response: Vec<u8>) -> Vec<u8> {
        let type_id = TypeId::new(2).unwrap();
        let update = Update {
            token_response: response,
        };
        let header = CredentialField::Update {
            type_id,
            replacement: Some(update.to_wire().unwrap()),
        }
        .to_header_value()
        .unwrap();
        let Some(CredentialField::Update {
            replacement: Some(bytes),
            ..
        }) = CredentialField::parse(&[&header], type_id).unwrap()
        else {
            panic!("missing update response")
        };
        Update::from_wire(&bytes).unwrap().token_response
    }

    fn check_token(token: &[u8], context: &TokenChallenge) {
        assert_eq!(token.len(), 354);
        let token = Token::parse(token).unwrap();
        assert_eq!(token.token_type, 0x0002);
        assert_eq!(
            token.challenge_digest.as_bytes(),
            &context.digest().unwrap()
        );
        assert_eq!(token.authenticator.len(), 256);
    }

    fn verify(peer: &Path, token: &[u8], context: &TokenChallenge) {
        check_token(token, context);
        assert_eq!(
            one_shot_at(
                peer,
                &[
                    "verify",
                    &hex::encode(token),
                    &hex::encode(context.serialize().unwrap())
                ],
            ),
            "ok"
        );
    }

    struct Client {
        child: Child,
        stdout: BufReader<ChildStdout>,
    }

    impl Client {
        fn start(executable: &Path, key: &[u8], context: &TokenChallenge) -> (Self, Vec<u8>) {
            let mut child = Command::new(executable)
                .args([
                    "client",
                    &hex::encode(key),
                    &hex::encode(context.serialize().unwrap()),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            assert_ne!(stdout.read_line(&mut line).unwrap(), 0);
            let request = hex::decode(line.trim()).unwrap();
            assert_eq!(request.len(), 259);
            (Self { child, stdout }, request)
        }

        fn finish(mut self, response: Vec<u8>) -> Vec<u8> {
            assert_eq!(response.len(), 256);
            writeln!(
                self.child.stdin.take().unwrap(),
                "{}",
                hex::encode(response)
            )
            .unwrap();
            let mut line = String::new();
            assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0);
            assert!(self.child.wait().unwrap().success());
            hex::decode(line.trim()).unwrap()
        }
    }

    fn external_client_and_issuer(client: &Path, issuer: &Path) {
        let key = keys(issuer);
        let context = challenge();
        let (pending, request) = Client::start(client, &key, &context);
        let response = issued(issuer, &framed_issuance_request(request));
        let token = pending.finish(framed_issuance_response(response));
        let (pending, request) = Client::start(client, &key, &context);
        let presentation = framed_presentation(token, request);
        verify(issuer, &presentation.token, &context);
        let updated = pending.finish(response_update(issued(issuer, &presentation.token_request)));
        assert_ne!(presentation.token, updated);
        verify(issuer, &updated, &context);
    }

    #[test]
    #[ignore = "requires Go and TypeScript helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn go_client_typescript_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_GO"),
            &path("MOLE_PRIVACYPASS_RSA_TS"),
        );
    }

    #[test]
    #[ignore = "requires Go and TypeScript helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn typescript_client_go_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_TS"),
            &path("MOLE_PRIVACYPASS_RSA_GO"),
        );
    }

    #[test]
    #[ignore = "requires Swift and Go helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn apple_client_go_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_SWIFT"),
            &path("MOLE_PRIVACYPASS_RSA_GO"),
        );
    }

    #[test]
    #[ignore = "requires Go and Swift helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn go_client_apple_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_GO"),
            &path("MOLE_PRIVACYPASS_RSA_SWIFT"),
        );
    }

    #[test]
    #[ignore = "requires Swift and TypeScript helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn apple_client_typescript_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_SWIFT"),
            &path("MOLE_PRIVACYPASS_RSA_TS"),
        );
    }

    #[test]
    #[ignore = "requires TypeScript and Swift helpers; see interop/PRIVACY-PASS-PEERS.md"]
    fn typescript_client_apple_issuer() {
        external_client_and_issuer(
            &path("MOLE_PRIVACYPASS_RSA_TS"),
            &path("MOLE_PRIVACYPASS_RSA_SWIFT"),
        );
    }

    fn rust_client(executable: &Path) {
        let context = challenge();
        let pk = PublicKey::from_spki(&keys(executable)).unwrap();
        let (req, state) = TokenRequest::new(&mut rand::rng(), pk.clone(), &context).unwrap();
        let response = issued(executable, &framed_issuance_request(wire(&req)));
        let response: TokenResponse = from_wire(&framed_issuance_response(response));
        let token = response.issue_token(&state).unwrap();
        let (next, next_state) = TokenRequest::new(&mut rand::rng(), pk, &context).unwrap();
        let presentation = framed_presentation(wire(&token), wire(&next));
        verify(executable, &presentation.token, &context);
        let response: TokenResponse = from_wire(&response_update(issued(
            executable,
            &presentation.token_request,
        )));
        let next = response.issue_token(&next_state).unwrap();
        assert_ne!(presentation.token, wire(&next));
        verify(executable, &wire(&next), &context);
    }

    #[test]
    #[ignore = "requires Go helper; see interop/PRIVACY-PASS-PEERS.md"]
    fn rust_client_go_issuer() {
        rust_client(&path("MOLE_PRIVACYPASS_RSA_GO"));
    }

    #[test]
    #[ignore = "requires TypeScript helper; see interop/PRIVACY-PASS-PEERS.md"]
    fn rust_client_typescript_issuer() {
        rust_client(&path("MOLE_PRIVACYPASS_RSA_TS"));
    }

    #[test]
    #[ignore = "requires Swift helper; see interop/PRIVACY-PASS-PEERS.md"]
    fn rust_client_apple_issuer() {
        rust_client(&path("MOLE_PRIVACYPASS_RSA_SWIFT"));
    }

    async fn rust_issuer(executable: &Path) {
        let context = challenge();
        let issuer_keys = IssuerMemoryKeyStore::default();
        let origin_keys = OriginMemoryKeyStore::default();
        let nonces = MemoryNonceStore::default();
        let issuer = IssuerServer::new();
        let origin = OriginServer::new();
        let pk = issuer
            .create_keypair(&mut rand::rng(), &issuer_keys)
            .await
            .unwrap();
        let key = serialize_public_key(&pk).unwrap();
        origin_keys
            .insert(public_key_to_truncated_token_key_id(&pk).unwrap(), pk)
            .await;
        let (pending, request) = Client::start(executable, &key, &context);
        let issued = issuer
            .issue_token_response(&issuer_keys, from_wire(&framed_issuance_request(request)))
            .await
            .unwrap();
        let token = pending.finish(framed_issuance_response(wire(&issued)));
        let (pending, request) = Client::start(executable, &key, &context);
        let presentation = framed_presentation(token, request);
        check_token(&presentation.token, &context);
        let presented: PublicToken = from_wire(&presentation.token);
        origin
            .redeem_token(&origin_keys, &nonces, presented.clone())
            .await
            .unwrap();
        assert!(origin
            .redeem_token(&origin_keys, &nonces, presented)
            .await
            .is_err());
        let issued = issuer
            .issue_token_response(&issuer_keys, from_wire(&presentation.token_request))
            .await
            .unwrap();
        let next = pending.finish(response_update(wire(&issued)));
        assert_ne!(presentation.token, next);
        check_token(&next, &context);
        origin
            .redeem_token(&origin_keys, &nonces, from_wire::<PublicToken>(&next))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Go helper; see interop/PRIVACY-PASS-PEERS.md"]
    async fn go_client_rust_issuer() {
        rust_issuer(&path("MOLE_PRIVACYPASS_RSA_GO")).await;
    }

    #[tokio::test]
    #[ignore = "requires TypeScript helper; see interop/PRIVACY-PASS-PEERS.md"]
    async fn typescript_client_rust_issuer() {
        rust_issuer(&path("MOLE_PRIVACYPASS_RSA_TS")).await;
    }

    #[tokio::test]
    #[ignore = "requires Swift helper; see interop/PRIVACY-PASS-PEERS.md"]
    async fn apple_client_rust_issuer() {
        rust_issuer(&path("MOLE_PRIVACYPASS_RSA_SWIFT")).await;
    }
}
