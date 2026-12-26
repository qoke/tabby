// The server's side of a signature by one of the keys under fixtures/securityKey/keys. It shares no code with
// the driver, the bridge or the stand-in helper, so a mistake in one of them does not cancel out here.
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'

const FIXTURES = new URL('../fixtures/securityKey/', import.meta.url)
const SK_ECDSA = 'sk-ecdsa-sha2-nistp256@openssh.com'
const facts = JSON.parse(readFileSync(new URL('key-bytes.json', FIXTURES), 'utf8'))

/** Reads the parts of an SSH message one after the other. */
export function reader (data: Buffer): any {
    let offset = 0
    const bytes = (n: number): Buffer => {
        assert.ok(n <= data.length - offset, 'short data')
        offset += n
        return data.subarray(offset - n, offset)
    }
    const string = (): Buffer => bytes(bytes(4).readUInt32BE())
    return { bytes, string, u8: () => bytes(1)[0], u32: () => bytes(4).readUInt32BE(), left: () => data.length - offset }
}

/** The public key of a fixture, as the server has it in its authorized_keys. */
export function publicBlob (keyName: string): Buffer {
    return Buffer.from(readFileSync(new URL(`keys/${facts[keyName].publicKeyFile}`, FIXTURES), 'utf8').split(' ')[1], 'base64')
}

/** Checks a signature the way a server does, against the key's .pub file. */
export function verifies (keyName: string, signature: Buffer, data: Buffer): boolean {
    const b64u = (b: Buffer): string => b.toString('base64url')
    const sha256 = (b: Buffer): Buffer => createHash('sha256').update(b).digest()
    const pub = reader(publicBlob(keyName))
    const type = pub.string().toString()
    let key: any = null
    if (type === SK_ECDSA) {
        pub.string()
        const point = pub.string()
        key = createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x: b64u(point.subarray(1, 33)), y: b64u(point.subarray(33, 65)) } })
    } else {
        key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: b64u(pub.string()) } })
    }
    const application = pub.string()
    const sig = reader(signature)
    assert.equal(sig.string().toString(), type)
    const inner = sig.string()
    const flagsAndCounter = sig.bytes(5)
    assert.equal(sig.left(), 0)
    const signed = Buffer.concat([sha256(application), flagsAndCounter, sha256(data)])
    if (type !== SK_ECDSA) {
        return verify(null, signed, key, inner)
    }
    const numbers = reader(inner)
    const fixed = (n: Buffer): Buffer => Buffer.concat([Buffer.alloc(32), n]).subarray(-32)
    return verify('sha256', signed, { key, dsaEncoding: 'ieee-p1363' }, Buffer.concat([fixed(numbers.string()), fixed(numbers.string())]))
}
