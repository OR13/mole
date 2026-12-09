#!/usr/bin/env node
// Local test peer for Cloudflare privacypass-ts; no listener or real keys.
import { strict as assert } from 'node:assert';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const root = process.env.MOLE_PRIVACYPASS_TS_ROOT;
assert(root, 'set MOLE_PRIVACYPASS_TS_ROOT to the built pinned upstream checkout');
const { privateVerif, Token, TokenChallenge } = await import(pathToFileURL(join(root, 'lib/src/index.js')));
const { Client, Issuer, TokenRequest, TokenResponse, VOPRF } = privateVerif;
const require = createRequire(join(root, 'package.json'));
const { generatePublicKey } = require('@cloudflare/voprf-ts');

function decode(s, length) {
    assert(s && /^[0-9a-f]+$/i.test(s) && s.length % 2 === 0, 'invalid hex');
    const bytes = Uint8Array.from(Buffer.from(s, 'hex'));
    if (length !== undefined) assert.equal(bytes.length, length);
    return bytes;
}

function print(bytes) {
    console.log(Buffer.from(bytes).toString('hex'));
}

// A known public test scalar, never used outside this process.
function fixtureIssuer() {
    const secret = new Uint8Array(VOPRF.Ns);
    secret[secret.length - 1] = 7;
    return new Issuer('issuer.example', secret, generatePublicKey(VOPRF.suite, secret));
}

const [mode, arg, challengeBytes] = process.argv.slice(2);
switch (mode) {
    case 'public':
        print(fixtureIssuer().publicKey);
        break;
    case 'issue': {
        const issuer = fixtureIssuer();
        const raw = decode(arg, 3 + VOPRF.Ne);
        const request = TokenRequest.deserialize(raw);
        assert.deepEqual(request.serialize(), raw);
        const keyID = await issuer.tokenKeyID();
        assert.equal(request.truncatedTokenKeyId, keyID[keyID.length - 1]);
        print((await issuer.issue(request)).serialize());
        break;
    }
    case 'verify': {
        const token = Token.deserialize(VOPRF, decode(arg, 98 + VOPRF.Nk));
        assert(await fixtureIssuer().verify(token), 'token authentication mismatch');
        console.log('ok');
        break;
    }
    case 'client': {
        const client = new Client();
        const challenge = TokenChallenge.deserialize(decode(challengeBytes));
        const request = await client.createTokenRequest(challenge, decode(arg, VOPRF.Ne));
        print(request.serialize());
        const lines = createInterface({ input: process.stdin, terminal: false });
        const { value } = await lines[Symbol.asyncIterator]().next();
        lines.close();
        const response = TokenResponse.deserialize(decode(value, VOPRF.Ne + 2 * VOPRF.Ns));
        print((await client.finalize(response)).serialize());
        break;
    }
    default:
        throw new Error('expected public, issue, verify, or client');
}
