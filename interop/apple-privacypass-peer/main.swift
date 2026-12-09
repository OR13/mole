// Test-only CLI around Apple's PrivacyPass APIs. No network or service keys.
import Crypto
import Foundation
import PrivacyPass

enum FixtureError: Error { case usage, invalidHex, badChallenge, rejected }

func unhex(_ text: String) throws -> [UInt8] {
    let bytes = Array(text.utf8)
    guard !bytes.isEmpty, bytes.count.isMultiple(of: 2) else { throw FixtureError.invalidHex }
    return try stride(from: 0, to: bytes.count, by: 2).map { offset in
        guard let value = UInt8(String(decoding: bytes[offset..<offset + 2], as: UTF8.self), radix: 16)
        else { throw FixtureError.invalidHex }
        return value
    }
}

func hex(_ data: [UInt8]) {
    let line = data.map { String(format: "%02x", $0) }.joined() + "\n"
    FileHandle.standardOutput.write(Data(line.utf8))
}

let args = Array(CommandLine.arguments.dropFirst())
guard let action = args.first else { throw FixtureError.usage }
if action == "client" {
    guard args.count == 3 else { throw FixtureError.usage }
    let key = try PublicKey(fromSPKI: unhex(args[1]))
    let raw = try unhex(args[2])
    let challenge = try TokenChallenge(from: raw)
    guard challenge.tokenType == 2, try challenge.bytes() == raw else { throw FixtureError.badChallenge }
    let prepared = try key.request(challenge: challenge)
    hex(prepared.tokenRequest.bytes())
    guard let incoming = readLine() else { throw FixtureError.usage }
    let response = try TokenResponse(from: unhex(incoming))
    hex(try prepared.finalize(response: response).bytes())
} else {
    guard let fixture = ProcessInfo.processInfo.environment["MOLE_RSA_SWIFT_KEY"]
    else { throw FixtureError.usage }
    let data = try Data(contentsOf: URL(fileURLWithPath: fixture))
    let issuer = try Issuer(privateKey: PrivateKey(derRepresenation: data))
    switch (action, args.count) {
    case ("public", 1):
        hex(try issuer.publicKey.spki())
    case ("issue", 2):
        let request = try TokenRequest(from: unhex(args[1]))
        hex(try issuer.issue(request: request).bytes())
    case ("verify", 3):
        let token = try Token(from: unhex(args[1]))
        let raw = try unhex(args[2])
        let challenge = try TokenChallenge(from: raw)
        guard challenge.tokenType == 2 else { throw FixtureError.badChallenge }
        let verifier = Verifier(
            publicKey: issuer.publicKey, nonceStore: InMemoryNonceStore(),
            challengeDigest: Array(SHA256.hash(data: raw)))
        guard try await verifier.verify(token: token) else { throw FixtureError.rejected }
        print("ok")
    default: throw FixtureError.usage
    }
}
