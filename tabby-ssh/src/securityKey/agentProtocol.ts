// The SSH agent protocol (draft-miller-ssh-agent), as far as one login with a security key needs it. Tabby
// plays the agent: the SSH library asks it for a signature, and Tabby gets that signature from the security key.

import { SK_ECDSA, SK_ED25519 } from './keyFile'
import { frame, str, u32, u8, wireReader } from './wire'

export const AGENT_FAILURE = 5
export const AGENT_REQUEST_IDENTITIES = 11
export const AGENT_IDENTITIES_ANSWER = 12
export const AGENT_SIGN_REQUEST = 13
export const AGENT_SIGN_RESPONSE = 14
export const MAX_AGENT_FRAME = 16384

const USERAUTH_REQUEST = 50
const SERVICE = Buffer.from('ssh-connection', 'latin1')
const METHOD = Buffer.from('publickey', 'latin1')
/** A session identifier is the hash of the first key exchange: SHA-1 gives 20 bytes, SHA-512 gives 64. */
const MIN_SESSION_ID_BYTES = 20
const MAX_SESSION_ID_BYTES = 64
/** The two numbers of a P-256 signature have 32 bytes, and one zero byte in front when the top bit is set. */
const MAX_ECDSA_NUMBER_BYTES = 33
const ED25519_SIGNATURE_BYTES = 64

/** The one sign request a login may make. */
export interface ExpectedSignRequest {
    user: string
    keyType: string
    publicBlob: Buffer
}

export interface AgentSignRequest {
    keyBlob: Buffer
    data: Buffer
    flags: number
}

export type SignRequestMismatch = 'wrong-key'|'bad-flags'|'bad-session-id'|'not-userauth'|'wrong-user'
|'wrong-service'|'wrong-method'|'no-signature-flag'|'wrong-algorithm'|'wrong-key-in-data'|'trailing-data'

export interface FrameSplit {
    /** The complete frames, each with its type byte and body and without its length. */
    frames: Buffer[]
    /** The start of a frame that is not complete yet. */
    rest: Buffer
    /** A frame announced more than the limit. Nothing after that point is a frame. */
    oversize: boolean
}

/** Cuts what a connection has sent so far into frames. `pending` is the `rest` of the call before. */
export function splitFrames (pending: Buffer, chunk: Buffer): FrameSplit {
    let rest = Buffer.concat([pending, chunk])
    const frames: Buffer[] = []
    while (rest.length >= 4) {
        const length = rest.readUInt32BE(0)
        if (length > MAX_AGENT_FRAME) {
            return { frames, rest: Buffer.alloc(0), oversize: true }
        }
        if (rest.length < 4 + length) {
            break
        }
        frames.push(rest.subarray(4, 4 + length))
        rest = rest.subarray(4 + length)
    }
    return { frames, rest, oversize: false }
}

/** null: not a well-formed sign request. */
export function parseSignRequest (payload: Buffer): AgentSignRequest|null {
    try {
        const r = wireReader(payload)
        if (r.u8() !== AGENT_SIGN_REQUEST) {
            return null
        }
        const keyBlob = r.string()
        const data = r.string()
        const flags = r.u32()
        r.end()
        return { keyBlob, data, flags }
    } catch {
        return null
    }
}

/**
 * null when the request is the one this login may make: the user authentication request of RFC 4252,
 * section 7, for this user and this key. Anything else Tabby could be asked to sign gets a reason. The
 * session identifier can only be checked for its length, because the SSH library does not show it.
 */
export function checkSignRequest (request: AgentSignRequest, expected: ExpectedSignRequest): SignRequestMismatch|null {
    try {
        if (!request.keyBlob.equals(expected.publicBlob)) {
            return 'wrong-key'
        }
        if (request.flags !== 0) {
            return 'bad-flags'
        }
        const r = wireReader(request.data)
        const sessionId = r.string()
        if (sessionId.length < MIN_SESSION_ID_BYTES || sessionId.length > MAX_SESSION_ID_BYTES) {
            return 'bad-session-id'
        }
        if (r.u8() !== USERAUTH_REQUEST) {
            return 'not-userauth'
        }
        if (!r.string().equals(Buffer.from(expected.user, 'utf8'))) {
            return 'wrong-user'
        }
        if (!r.string().equals(SERVICE)) {
            return 'wrong-service'
        }
        if (!r.string().equals(METHOD)) {
            return 'wrong-method'
        }
        if (r.u8() !== 1) {
            return 'no-signature-flag'
        }
        if (!r.string().equals(Buffer.from(expected.keyType, 'utf8'))) {
            return 'wrong-algorithm'
        }
        if (!r.string().equals(expected.publicBlob)) {
            return 'wrong-key-in-data'
        }
        return r.remaining > 0 ? 'trailing-data' : null
    } catch {
        // The data ends before the request does. Nothing is thrown from here: the caller owes its peer a reply
        return 'not-userauth'
    }
}

/**
 * Is `blob` shaped like a signature of a security key of this type, with nothing missing and nothing after
 * it? The SSH library cannot recover from an answer it cannot read, so nothing else is passed on to it.
 */
export function checkSecurityKeySignature (blob: Buffer, keyType: string): boolean {
    try {
        const r = wireReader(blob)
        if (!r.string().equals(Buffer.from(keyType, 'utf8'))) {
            return false
        }
        const signature = r.string()
        r.u8()
        r.u32()
        r.end()
        if (keyType === SK_ED25519) {
            return signature.length === ED25519_SIGNATURE_BYTES
        }
        if (keyType !== SK_ECDSA) {
            return false
        }
        const numbers = wireReader(signature)
        const first = numbers.string(MAX_ECDSA_NUMBER_BYTES)
        const second = numbers.string(MAX_ECDSA_NUMBER_BYTES)
        numbers.end()
        return first.length > 0 && second.length > 0
    } catch {
        return false
    }
}

/**
 * A signature blob that is well-formed and cannot verify, made without the security key: both numbers are 1
 * for ECDSA, and the signature is 64 zero bytes for Ed25519. The server answers it with a failed attempt.
 */
export function unverifiableSignature (keyType: string): Buffer {
    const one = str(Buffer.from([1]))
    const signature = keyType === SK_ECDSA ? Buffer.concat([one, one]) : Buffer.alloc(ED25519_SIGNATURE_BYTES)
    return Buffer.concat([str(keyType), str(signature), u8(0), u32(0)])
}

/** The framed SIGN_RESPONSE that carries `signature`. */
export function signResponse (signature: Buffer): Buffer {
    return frame(Buffer.concat([u8(AGENT_SIGN_RESPONSE), str(signature)]))
}

/** The framed "not supported", for frames that are not sign requests. */
export function agentFailure (): Buffer {
    return frame(u8(AGENT_FAILURE))
}

/** The only way to say no to a sign request. russh 0.65 or later survives agentFailure() as well. */
export function declineReply (keyType: string): Buffer {
    return signResponse(unverifiableSignature(keyType))
}

export function requestIdentities (): Buffer {
    return frame(u8(AGENT_REQUEST_IDENTITIES))
}

/** The key blobs of an IDENTITIES_ANSWER, as views of `payload`. null: not a well-formed answer. */
export function parseIdentitiesAnswer (payload: Buffer): Buffer[]|null {
    try {
        const r = wireReader(payload)
        if (r.u8() !== AGENT_IDENTITIES_ANSWER) {
            return null
        }
        const count = r.u32()
        const blobs: Buffer[] = []
        for (let i = 0; i < count; i++) {
            blobs.push(r.string())
            r.string()
        }
        r.end()
        return blobs
    } catch {
        return null
    }
}
