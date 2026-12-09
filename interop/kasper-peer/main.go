// Local RFC 9578 test peer backed by kasper. Requires a disposable RSA fixture.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"

	"go.vitalvas.com/kasper/blindrsa"
	pp "go.vitalvas.com/kasper/privacypass"
)

const variant = blindrsa.VariantSHA384PSSDeterministic

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}

func printHex(data []byte) { fmt.Println(hex.EncodeToString(data)) }

func publicKey(data []byte) *rsa.PublicKey {
	// Go's standard parser does not import the RSA-PSS SPKI. Read the RSA
	// key, then require kasper's RFC 9578 encoder to reproduce the whole SPKI.
	var spki struct {
		Algorithm asn1.RawValue
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(data, &spki)
	require(err == nil && len(rest) == 0 && spki.Key.BitLength%8 == 0, "invalid SPKI")
	pk := must(x509.ParsePKCS1PublicKey(spki.Key.Bytes))
	require(bytes.Equal(data, must(pp.MarshalPublicKey(pk))), "unexpected RSA-PSS parameters")
	return pk
}

func main() {
	switch os.Args[1] {
	case "client":
		pk := publicKey(must(hex.DecodeString(os.Args[2])))
		challengeBytes := must(hex.DecodeString(os.Args[3]))
		challenge := must(pp.UnmarshalTokenChallenge(challengeBytes))
		require(challenge.TokenType == pp.TokenType && bytes.Equal(challengeBytes, must(challenge.Marshal())), "challenge type or encoded bytes do not match")
		keyID := must(pp.TokenKeyID(pk))
		nonce := make([]byte, 32)
		must(rand.Read(nonce))
		digest := sha256.Sum256(challengeBytes)
		token := &pp.Token{TokenType: pp.TokenType, Nonce: nonce, ChallengeDigest: digest[:], TokenKeyID: keyID, Authenticator: make([]byte, 256)}
		message := must(token.Marshal())[:98]
		blinded, state, err := blindrsa.Blind(variant, pk, rand.Reader, message)
		if err != nil {
			panic(err)
		}
		req := pp.TokenRequest{TokenType: pp.TokenType, TruncatedTokenKeyID: keyID[len(keyID)-1], BlindedMsg: blinded}
		printHex(must(req.Marshal()))
		scan := bufio.NewScanner(os.Stdin)
		require(scan.Scan(), "expected response")
		response := must(hex.DecodeString(scan.Text()))
		token.Authenticator = must(blindrsa.Finalize(variant, pk, response, state))
		printHex(must(token.Marshal()))
	case "public", "issue", "verify":
		key := must(x509.ParsePKCS8PrivateKey(must(os.ReadFile(os.Getenv("MOLE_RSA_GO_KEY"))))).(*rsa.PrivateKey)
		switch os.Args[1] {
		case "public":
			printHex(must(pp.MarshalPublicKey(&key.PublicKey)))
		case "issue":
			req := must(pp.UnmarshalTokenRequest(must(hex.DecodeString(os.Args[2]))))
			keyID := must(pp.TokenKeyID(&key.PublicKey))
			require(req.TruncatedTokenKeyID == keyID[len(keyID)-1], "unexpected issuing key ID")
			printHex(must(blindrsa.BlindSign(variant, key, req.BlindedMsg)))
		case "verify":
			token := must(pp.UnmarshalToken(must(hex.DecodeString(os.Args[2]))))
			challenge := must(pp.UnmarshalTokenChallenge(must(hex.DecodeString(os.Args[3]))))
			if err := pp.VerifyToken(context.Background(), &key.PublicKey, challenge, token, pp.NewMemoryNonceCache(), 0); err != nil {
				panic(err)
			}
			fmt.Println("ok")
		}
	default:
		panic("expected public, issue, verify, or client")
	}
}
