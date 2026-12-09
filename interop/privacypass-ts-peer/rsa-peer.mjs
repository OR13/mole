#!/usr/bin/env node
// Local RFC 9578 test peer. Requires a disposable RSA fixture.
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const root = process.env.MOLE_PRIVACYPASS_TS_ROOT;
assert(root, 'set MOLE_PRIVACYPASS_TS_ROOT to the pinned, built checkout');
const { publicVerif, Token, TokenChallenge } = await import(pathToFileURL(join(root, 'lib/src/index.js')));
const { BLIND_RSA, BlindRSAMode, Client, Issuer, TokenRequest, TokenResponse, getPublicKeyBytes } = publicVerif;
const mode = BlindRSAMode.PSS;
const algo = { name: 'RSA-PSS', hash: 'SHA-384' };

function decode(arg, size) {
    assert(arg && arg.length % 2 === 0 && /^[a-f0-9]+$/i.test(arg));
    const bytes = Uint8Array.from(Buffer.from(arg, 'hex'));
    if (size !== undefined) assert.equal(bytes.length, size);
    return bytes;
}
const print = (bytes) => console.log(Buffer.from(bytes).toString('hex'));
const [op, arg, context] = process.argv.slice(2);

if (op === 'client') {
    const challenge = TokenChallenge.deserialize(decode(context));
    assert.equal(challenge.tokenType, BLIND_RSA.value);
    const client = new Client(mode);
    print((await client.createTokenRequest(challenge, decode(arg))).serialize());
    const lines = createInterface({ input: process.stdin, terminal: false });
    const { value } = await lines[Symbol.asyncIterator]().next();
    lines.close();
    print((await client.finalize(TokenResponse.deserialize(decode(value, 256)))).serialize());
} else {
    const pub = await crypto.subtle.importKey('spki', await readFile(process.env.MOLE_RSA_TS_PUBLIC), algo, true, ['verify']);
    const pk = await crypto.subtle.importKey('pkcs8', await readFile(process.env.MOLE_RSA_TS_KEY), algo, true, ['sign']);
    const issuer = new Issuer(mode, 'issuer.example', pk, pub);
    switch (op) {
        case 'public':
            print(await getPublicKeyBytes(pub));
            break;
        case 'issue': {
            const raw = decode(arg, 259);
            const request = TokenRequest.deserialize(BLIND_RSA, raw);
            assert.deepEqual(request.serialize(), raw);
            const id = await issuer.tokenKeyID();
            assert.equal(request.truncatedTokenKeyId, id[id.length - 1]);
            print((await issuer.issue(request)).serialize());
            break;
        }
        case 'verify': {
            const raw = Buffer.from(decode(arg, 354));
            const challenge = decode(context);
            assert.equal(TokenChallenge.deserialize(challenge).tokenType, BLIND_RSA.value);
            assert.deepEqual(raw.subarray(34, 66), createHash('sha256').update(challenge).digest());
            assert.deepEqual(raw.subarray(66, 98), Buffer.from(await issuer.tokenKeyID()));
            const token = Token.deserialize(BLIND_RSA, raw);
            assert(await issuer.verify(token), 'invalid token signature');
            console.log('ok');
            break;
        }
        default:
            throw new Error('expected public, issue, verify, or client');
    }
}
