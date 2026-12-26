import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const loader = createLoader()
const {
    MAX_AGENT_FRAME, splitFrames, parseSignRequest, checkSignRequest, checkSecurityKeySignature, unverifiableSignature,
    declineReply,
} = loader.load('securityKey/agentProtocol')

// Messages recorded in the lab between the binding, OpenSSH's tools and a software agent
const frames = JSON.parse(readFileSync(new URL('./fixtures/securityKey/frames.json', import.meta.url), 'utf8'))
const KINDS = ['ecdsa', 'ed25519']
const other = (kind: string): string => kind === 'ecdsa' ? 'ed25519' : 'ecdsa'

const hex = (text: string): Buffer => Buffer.from(text.replace(/\s/g, ''), 'hex')

// The test has its own encoders and reader, so that a mistake in the source is not repeated here
const u8 = (value: number): Buffer => Buffer.from([value])
const u32 = (value: number): Buffer => {
    const b = Buffer.alloc(4)
    b.writeUInt32BE(value)
    return b
}
const str = (value: Buffer|string): Buffer => {
    const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value
    return Buffer.concat([u32(bytes.length), bytes])
}
const framed = (payload: Buffer): Buffer => Buffer.concat([u32(payload.length), payload])

class ShortRead extends Error { }

function reader (data: Buffer) {
    let offset = 0
    const take = (length: number): Buffer => {
        if (length > data.length - offset) {
            throw new ShortRead()
        }
        offset += length
        return data.subarray(offset - length, offset)
    }
    return {
        u8: (): number => take(1)[0],
        u32: (): number => take(4).readUInt32BE(0),
        str: (): Buffer => take(take(4).readUInt32BE(0)),
        left: (): number => data.length - offset,
    }
}

function flipBit (data: Buffer, bit: number): Buffer {
    const copy = Buffer.from(data)
    copy[bit >> 3] ^= 1 << (bit & 7)
    return copy
}

// ---- sign requests ----

interface RequestFields {
    keyBlob: Buffer
    sessionId: Buffer
    messageType: number
    user: Buffer|string
    service: string
    method: string
    hasSignature: number
    algorithm: string
    keyInData: Buffer
    rest: Buffer
    flags: number
}

/** The fields of the request the binding sent in the lab. */
function recorded (kind: string): RequestFields {
    const f = frames[kind]
    return {
        keyBlob: hex(f.publicBlob),
        sessionId: hex(f.sessionId),
        messageType: 50,
        user: frames.user,
        service: 'ssh-connection',
        method: 'publickey',
        hasSignature: 1,
        algorithm: f.keyType,
        keyInData: hex(f.publicBlob),
        rest: Buffer.alloc(0),
        flags: 0,
    }
}

function signData (f: RequestFields): Buffer {
    return Buffer.concat([
        str(f.sessionId), u8(f.messageType), str(f.user), str(f.service), str(f.method), u8(f.hasSignature), str(f.algorithm), str(f.keyInData), f.rest,
    ])
}

function signRequest (f: RequestFields): Buffer {
    return Buffer.concat([u8(13), str(f.keyBlob), str(signData(f)), u32(f.flags)])
}

function expected (kind: string): any {
    return { user: frames.user, keyType: frames[kind].keyType, publicBlob: hex(frames[kind].publicBlob) }
}

/** What the policy says about a request payload: null when it would be served. */
function verdict (payload: Buffer, expect: any): string|null {
    const request = parseSignRequest(payload)
    return request ? checkSignRequest(request, expect) : 'unreadable'
}

function changed (kind: string, change: (f: RequestFields) => void): Buffer {
    const f = recorded(kind)
    change(f)
    return signRequest(f)
}

for (const kind of KINDS) {
    test(`the sign request the binding sent for ${kind} parses and passes the policy`, () => {
        const f = frames[kind]
        const payload = hex(f.signRequest)
        // The layout this file builds requests with is the binding's
        assert.deepEqual(signRequest(recorded(kind)), payload)

        const request = parseSignRequest(payload)
        assert.deepEqual(request.keyBlob, hex(f.publicBlob))
        assert.deepEqual(request.data, signData(recorded(kind)))
        assert.equal(request.flags, 0)
        assert.equal(checkSignRequest(request, expected(kind)), null)
    })

    test(`${kind}: one declining case per policy row`, () => {
        const otherBlob = hex(frames[other(kind)].publicBlob)
        const rows: [string, string, (f: RequestFields) => void][] = [
            ['another key', 'wrong-key', f => { f.keyBlob = otherBlob }],
            ['the key with one bit changed', 'wrong-key', f => { f.keyBlob = flipBit(f.keyBlob, 8 * (f.keyBlob.length - 1)) }],
            ['the key with a byte added', 'wrong-key', f => { f.keyBlob = Buffer.concat([f.keyBlob, u8(0)]) }],
            ['the key without its last byte', 'wrong-key', f => { f.keyBlob = f.keyBlob.subarray(0, f.keyBlob.length - 1) }],
            ['flags 2', 'bad-flags', f => { f.flags = 2 }],
            ['flags 4', 'bad-flags', f => { f.flags = 4 }],
            ['every flag', 'bad-flags', f => { f.flags = 0xffffffff }],
            ['a session id of 19 bytes', 'bad-session-id', f => { f.sessionId = Buffer.alloc(19, 7) }],
            ['a session id of 65 bytes', 'bad-session-id', f => { f.sessionId = Buffer.alloc(65, 7) }],
            ['an empty session id', 'bad-session-id', f => { f.sessionId = Buffer.alloc(0) }],
            ['message type 51', 'not-userauth', f => { f.messageType = 51 }],
            ['message type 49', 'not-userauth', f => { f.messageType = 49 }],
            ['message type 0', 'not-userauth', f => { f.messageType = 0 }],
            ['another user', 'wrong-user', f => { f.user = 'bobby' }],
            ['a user that differs in one letter', 'wrong-user', f => { f.user = 'alicf' }],
            ['the user in capitals', 'wrong-user', f => { f.user = 'ALICE' }],
            ['the user and a zero byte', 'wrong-user', f => { f.user = 'alice\0' }],
            ['the start of the user', 'wrong-user', f => { f.user = 'alic' }],
            ['an empty user', 'wrong-user', f => { f.user = '' }],
            ['service ssh-userauth', 'wrong-service', f => { f.service = 'ssh-userauth' }],
            ['service ssh-connection with a space', 'wrong-service', f => { f.service = 'ssh-connection ' }],
            ['method password', 'wrong-method', f => { f.method = 'password' }],
            ['method none', 'wrong-method', f => { f.method = 'none' }],
            ['the hostbound method', 'wrong-method', f => { f.method = 'publickey-hostbound-v00@openssh.com' }],
            ['no signature to follow', 'no-signature-flag', f => { f.hasSignature = 0 }],
            ['signature flag 2', 'no-signature-flag', f => { f.hasSignature = 2 }],
            ['the other key type as algorithm', 'wrong-algorithm', f => { f.algorithm = frames[other(kind)].keyType }],
            ['algorithm ssh-ed25519', 'wrong-algorithm', f => { f.algorithm = 'ssh-ed25519' }],
            ['the webauthn algorithm', 'wrong-algorithm', f => { f.algorithm = 'webauthn-sk-ecdsa-sha2-nistp256@openssh.com' }],
            ['an empty algorithm', 'wrong-algorithm', f => { f.algorithm = '' }],
            ['another key in the data', 'wrong-key-in-data', f => { f.keyInData = otherBlob }],
            ['one bit of the key in the data changed', 'wrong-key-in-data', f => { f.keyInData = flipBit(f.keyInData, 3) }],
            ['one byte after the key', 'trailing-data', f => { f.rest = u8(0) }],
            ['a host key after the key', 'trailing-data', f => { f.rest = str(otherBlob) }],
        ]
        for (const [name, why, change] of rows) {
            assert.equal(verdict(changed(kind, change), expected(kind)), why, name)
        }
        // Every reason the policy has is in the table
        assert.deepEqual([...new Set(rows.map(row => row[1]))], [
            'wrong-key', 'bad-flags', 'bad-session-id', 'not-userauth', 'wrong-user', 'wrong-service', 'wrong-method',
            'no-signature-flag', 'wrong-algorithm', 'wrong-key-in-data', 'trailing-data',
        ])
    })

    test(`${kind}: SSHSIG data and the random data of ssh-add -T are declined`, () => {
        const sshsig = parseSignRequest(hex(frames[kind].sshsigSignRequest))
        assert.deepEqual(sshsig.keyBlob, hex(frames[kind].publicBlob))
        assert.equal(sshsig.data.subarray(0, 6).toString('latin1'), 'SSHSIG')
        assert.equal(checkSignRequest(sshsig, expected(kind)), 'not-userauth')

        const sshAdd = parseSignRequest(hex(frames[kind].sshAddTestSignRequest))
        assert.deepEqual(sshAdd.keyBlob, hex(frames[kind].publicBlob))
        assert.equal(sshAdd.data.length, 1024)
        assert.equal(checkSignRequest(sshAdd, expected(kind)), 'not-userauth')
    })
}

// ---- replies ----

/** Reads a framed SIGN_RESPONSE for a security key, and fails on anything missing or left over. */
function readSignResponse (reply: Buffer): { type: string, inner: Buffer, flags: number, counter: number } {
    const outer = reader(reply)
    const payload = reader(outer.str())
    assert.equal(outer.left(), 0)
    assert.equal(payload.u8(), 14)
    const blob = reader(payload.str())
    assert.equal(payload.left(), 0)
    const result = { type: blob.str().toString('latin1'), inner: blob.str(), flags: blob.u8(), counter: blob.u32() }
    assert.equal(blob.left(), 0)
    return result
}

/**
 * What the binding needs from the answer to a sign request (russh 0.63.3, keys/agent/client.rs). An answer
 * it cannot read leaves the SSH connection unusable.
 */
function bindingCanRead (payload: Buffer): boolean {
    try {
        if (payload.length > 262144 || payload[0] !== 14) {
            return false
        }
        const blob = reader(reader(payload.subarray(1)).str())
        const type = new TextDecoder('utf-8', { fatal: true }).decode(blob.str())
        blob.str()
        if (type.startsWith('sk-')) {
            blob.u8()
            blob.u32()
        }
        return true
    } catch {
        return false
    }
}
const recordedSignature = (kind: string): Buffer => reader(hex(frames[kind].signResponse).subarray(1)).str()

for (const kind of KINDS) {
    test(`the decline reply for ${kind} is a well-formed signature of a security key, and the lab's byte for byte`, () => {
        const type = frames[kind].keyType
        const reply = declineReply(type)
        assert.deepEqual(reply, framed(hex(frames[kind].unverifiableResponse)))

        const signature = readSignResponse(reply)
        assert.equal(signature.type, type)
        assert.equal(signature.flags, 0)
        assert.equal(signature.counter, 0)
        assert.deepEqual(signature.inner, kind === 'ecdsa' ? hex('00000001 01 00000001 01') : Buffer.alloc(64))
        assert.ok(checkSecurityKeySignature(unverifiableSignature(type), type))
        assert.ok(bindingCanRead(reply.subarray(4)))
    })
}

test('checkSecurityKeySignature takes the signatures recorded in the lab, for their own key type only', () => {
    for (const kind of KINDS) {
        const blob = recordedSignature(kind)
        assert.equal(checkSecurityKeySignature(blob, frames[kind].keyType), true)
        assert.equal(checkSecurityKeySignature(blob, frames[other(kind)].keyType), false)
        assert.equal(checkSecurityKeySignature(unverifiableSignature(frames[kind].keyType), frames[kind].keyType), true)
        assert.equal(checkSecurityKeySignature(unverifiableSignature(frames[kind].keyType), frames[other(kind)].keyType), false)
    }
})

test('checkSecurityKeySignature refuses a blob that is cut short or has bytes after it', () => {
    for (const kind of KINDS) {
        const type = frames[kind].keyType
        for (const blob of [recordedSignature(kind), unverifiableSignature(type)]) {
            for (let length = 0; length < blob.length; length++) {
                assert.equal(checkSecurityKeySignature(blob.subarray(0, length), type), false, `${kind}, ${length} bytes`)
            }
            for (const more of [u8(0), u32(0), blob]) {
                assert.equal(checkSecurityKeySignature(Buffer.concat([blob, more]), type), false)
            }
        }
    }
})

// ---- frames ----

test('splitFrames returns the complete frames and keeps the start of the next one', () => {
    const a = hex('0b')
    const b = hex('0d 01020304')
    const stream = Buffer.concat([framed(a), framed(b)])

    assert.deepEqual(splitFrames(Buffer.alloc(0), framed(a)), { frames: [a], rest: Buffer.alloc(0), oversize: false })
    assert.deepEqual(splitFrames(Buffer.alloc(0), stream), { frames: [a, b], rest: Buffer.alloc(0), oversize: false })
    assert.deepEqual(splitFrames(Buffer.alloc(0), Buffer.alloc(0)), { frames: [], rest: Buffer.alloc(0), oversize: false })

    // A cut at every place: the first call returns what is whole, the second the rest
    for (let cut = 0; cut <= stream.length; cut++) {
        const first = splitFrames(Buffer.alloc(0), stream.subarray(0, cut))
        const second = splitFrames(first.rest, stream.subarray(cut))
        assert.equal(first.oversize, false)
        assert.deepEqual([...first.frames, ...second.frames], [a, b], `cut at ${cut}`)
        assert.equal(second.rest.length, 0)
        assert.equal(first.frames.length, cut >= stream.length ? 2 : cut >= 5 ? 1 : 0)
        assert.deepEqual(first.rest, stream.subarray(cut >= stream.length ? stream.length : cut >= 5 ? 5 : 0, cut))
    }

    // Byte by byte
    let rest = Buffer.alloc(0)
    const seen: Buffer[] = []
    for (const byte of stream) {
        const split = splitFrames(rest, u8(byte))
        seen.push(...split.frames)
        rest = split.rest
    }
    assert.deepEqual(seen, [a, b])
    assert.equal(rest.length, 0)
})

test('splitFrames stops at a frame over the limit', () => {
    const body = Buffer.alloc(MAX_AGENT_FRAME, 0x2a)
    // 16 KiB is a frame
    assert.deepEqual(splitFrames(Buffer.alloc(0), framed(body)), { frames: [body], rest: Buffer.alloc(0), oversize: false })
    assert.deepEqual(splitFrames(Buffer.alloc(0), framed(body).subarray(0, 100)), { frames: [], rest: framed(body).subarray(0, 100), oversize: false })

    // One byte more is not, and its four length bytes are enough to tell
    const tooLong = u32(MAX_AGENT_FRAME + 1)
    assert.deepEqual(splitFrames(Buffer.alloc(0), tooLong), { frames: [], rest: Buffer.alloc(0), oversize: true })
    assert.deepEqual(splitFrames(tooLong.subarray(0, 3), tooLong.subarray(3)), { frames: [], rest: Buffer.alloc(0), oversize: true })
    assert.deepEqual(splitFrames(Buffer.alloc(0), Buffer.concat([tooLong, Buffer.alloc(MAX_AGENT_FRAME + 1)])), { frames: [], rest: Buffer.alloc(0), oversize: true })
    assert.deepEqual(splitFrames(Buffer.alloc(0), hex('ffffffff')), { frames: [], rest: Buffer.alloc(0), oversize: true })

    // The frames before it are returned, what follows it is not
    const before = hex('0b')
    const split = splitFrames(Buffer.alloc(0), Buffer.concat([framed(before), tooLong, framed(before)]))
    assert.deepEqual(split, { frames: [before], rest: Buffer.alloc(0), oversize: true })

    // Three length bytes do not tell yet
    assert.deepEqual(splitFrames(Buffer.alloc(0), hex('ffffff')), { frames: [], rest: hex('ffffff'), oversize: false })
})
