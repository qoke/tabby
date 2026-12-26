// Key files of OpenSSH FIDO ("sk") keys, such as ~/.ssh/id_ecdsa_sk. Such a file holds no private key,
// only a handle that the security key turns into signatures. The format is PROTOCOL.key in the OpenSSH sources.

import * as crypto from 'crypto'
import { bcryptPbkdf } from './bcryptPbkdf'
import { WireError, wireReader } from './wire'

export const SK_ECDSA = 'sk-ecdsa-sha2-nistp256@openssh.com'
export const SK_ED25519 = 'sk-ssh-ed25519@openssh.com'
export const SK_FLAG_TOUCH = 0x01
export const SK_FLAG_VERIFY = 0x04
export const MAX_KEY_FILE_BYTES = 65536
export const MAX_KDF_ROUNDS = 1024

const MAX_KEY_HANDLE_BYTES = 1024
const MAX_APPLICATION_BYTES = 255
const MAX_NAME_BYTES = 64
const MAX_DISPLAY_NAME_CHARACTERS = 64
const IV_BYTES = 16
const CIPHER_BLOCK_BYTES = 16
const PLAIN_BLOCK_BYTES = 8

const BEGIN = '-----BEGIN OPENSSH PRIVATE KEY-----'
const BASE64_LINE = /^[A-Za-z0-9+/=]*$/
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/
const PLAIN_NAME = /^[!-~]+$/
export const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/g
const MAGIC = Buffer.from('openssh-key-v1\0', 'latin1')
const APPLICATION_PREFIX = Buffer.from('ssh:', 'latin1')

/** The ciphers Tabby can decrypt. ssh-keygen writes aes256-ctr unless told otherwise. */
const CIPHER = /^aes(128|192|256)-(ctr|cbc)$/

interface KeyCipher { name: string, keyLength: number }

/** What a key file says without its passphrase. */
export interface SecurityKeyFile {
    /** Key type of the public part. Starts with 'sk-'. */
    type: string
    /** The type is SK_ECDSA or SK_ED25519. */
    supported: boolean
    publicBlob: Buffer
    /** '<type> <base64 of publicBlob>', for russh.parsePublicKey. */
    publicKeyLine: string
    /** 'SHA256:...' */
    fingerprint: string
    encrypted: boolean
    cipher: string
    kdf: string
    salt: Buffer
    rounds: number
    /** The private section, encrypted or not. */
    section: Buffer
}

export type KeyFileErrorCode = 'bad-key-file'|'unsupported-cipher'|'unsupported-kdf'|'too-many-rounds'
|'passphrase-required'|'wrong-passphrase'|'bad-application'|'aborted'

/** detail is a cipher name, the rounds, or what was wrong. Never key material. */
export class KeyFileError extends Error {
    constructor (public readonly code: KeyFileErrorCode, public readonly detail = '') {
        super(detail ? `${code}: ${detail}` : code)
    }
}

export interface UnlockedSecurityKey {
    type: string
    /** The key's own flag byte: SK_FLAG_TOUCH, SK_FLAG_VERIFY, 0x20 resident. */
    flags: number
    /** The key as ssh-sk-helper wants it. The flags byte comes right after the public part. */
    serialized: Buffer
    /** A copy of serialized with the flags byte set to 0. */
    presenceCheckCopy: () => Buffer
    /** Zero-fills serialized. */
    wipe: () => void
}

export function keyFingerprint (publicBlob: Buffer): string {
    return 'SHA256:' + crypto.createHash('sha256').update(publicBlob).digest('base64').replace(/=+$/, '')
}

/** The last path segment of a key's name, without control characters, 64 characters at most. */
export function keyDisplayName (name: string): string {
    const segments = name.replace(CONTROL_CHARACTERS, '').split(/[/\\]/).filter(x => x !== '')
    return Array.from(segments.pop() ?? '').slice(0, MAX_DISPLAY_NAME_CHARACTERS).join('')
}

export function isSecurityKeyAlgorithm (algorithm: string): boolean {
    return typeof algorithm === 'string' && algorithm.startsWith('sk-')
}

/** Cipher, KDF and key type names end up in messages, so only plain ones are taken. */
function plainName (bytes: Buffer): string|null {
    const name = bytes.toString('latin1')
    return PLAIN_NAME.test(name) ? name : null
}

/**
 * The base64 text of the file's key block, found the way the parser for ordinary keys finds it: lines around
 * the block and lines in it that are not base64 are passed over, and the block ends at the first END line or
 * with the file. Were the two to disagree about which key a file holds, an ordinary key could be taken for a
 * security key. So a file with a second block, or one that starts as a PuTTY key, gives null.
 */
function keyBlockText (text: string): string|null {
    const lines = text.split('\n').map(x => x.endsWith('\r') ? x.slice(0, -1) : x)
    const begin = lines.indexOf(BEGIN)
    if (begin < 0 || lines.some((x, i) => i !== begin && x.startsWith('-----BEGIN'))
        || lines.slice(0, begin).some(x => x.includes('PuTTY-User-Key-File-'))) {
        return null
    }
    let encoded = ''
    for (const line of lines.slice(begin + 1)) {
        if (line.startsWith('-----END ')) {
            break
        }
        if (BASE64_LINE.test(line)) {
            encoded += line
        } else if (line.startsWith('DEK-Info:')) {
            return null
        }
    }
    return encoded
}

/**
 * The only door into new behaviour. Total, synchronous, never throws. null unless the bytes are an
 * openssh-key-v1 file of at most MAX_KEY_FILE_BYTES with exactly one key whose public type starts with 'sk-'.
 */
export function parseSecurityKeyFile (contents: Buffer): SecurityKeyFile|null {
    try {
        if (!Buffer.isBuffer(contents) || contents.length > MAX_KEY_FILE_BYTES) {
            return null
        }
        const encoded = keyBlockText(contents.toString('latin1'))
        if (encoded === null || encoded.length % 4 !== 0 || !BASE64.test(encoded)) {
            return null
        }
        const container = Buffer.from(encoded, 'base64')
        if (!container.subarray(0, MAGIC.length).equals(MAGIC)) {
            return null
        }
        const r = wireReader(container.subarray(MAGIC.length))
        const cipher = plainName(r.string(MAX_NAME_BYTES))
        const kdf = plainName(r.string(MAX_NAME_BYTES))
        const kdfOptions = wireReader(r.string())
        if (r.u32() !== 1) {
            return null
        }
        const publicBlob = r.string()
        const section = r.string()
        const type = plainName(wireReader(publicBlob).string(MAX_NAME_BYTES))
        if (cipher === null || kdf === null || !type?.startsWith('sk-')) {
            return null
        }
        // Only a cipher with an authentication tag has anything after the section, and Tabby reads none of those
        if (r.remaining > 0 && (cipher === 'none' || CIPHER.test(cipher))) {
            return null
        }
        let salt = Buffer.alloc(0)
        let rounds = 0
        if (kdf === 'bcrypt') {
            // OpenSSH reads the salt and the rounds and looks no further
            salt = kdfOptions.string()
            rounds = kdfOptions.u32()
        }
        return {
            type,
            supported: type === SK_ECDSA || type === SK_ED25519,
            publicBlob,
            publicKeyLine: `${type} ${publicBlob.toString('base64')}`,
            fingerprint: keyFingerprint(publicBlob),
            encrypted: cipher !== 'none',
            cipher,
            kdf,
            salt,
            rounds,
            section,
        }
    } catch {
        return null
    }
}

/** The cipher to decrypt the file with, or null when it is not encrypted. Throws for a file Tabby cannot use. */
function cipherOf (file: SecurityKeyFile): KeyCipher|null {
    if (!file.supported) {
        throw new KeyFileError('bad-key-file', `key type ${file.type} is not supported`)
    }
    const [, bits, mode] = CIPHER.exec(file.cipher) ?? []
    const cipher = bits ? { name: `aes-${bits}-${mode}`, keyLength: Number(bits) / 8 } : null
    if (!cipher && file.cipher !== 'none') {
        throw new KeyFileError('unsupported-cipher', file.cipher)
    }
    // A cipher needs a key derivation, and a file without a cipher has none
    if ((cipher === null) !== (file.kdf === 'none')) {
        throw new KeyFileError('bad-key-file', 'its cipher and its key derivation do not go together')
    }
    if (cipher && file.kdf !== 'bcrypt') {
        throw new KeyFileError('unsupported-kdf', file.kdf)
    }
    if (cipher && file.rounds > MAX_KDF_ROUNDS) {
        throw new KeyFileError('too-many-rounds', String(file.rounds))
    }
    if (cipher && (file.rounds < 1 || file.salt.length === 0)) {
        throw new KeyFileError('bad-key-file', 'its passphrase protection has no salt or no rounds')
    }
    const blockBytes = cipher ? CIPHER_BLOCK_BYTES : PLAIN_BLOCK_BYTES
    if (file.section.length < blockBytes || file.section.length % blockBytes !== 0) {
        throw new KeyFileError('bad-key-file', 'the private part has the wrong length')
    }
    return cipher
}

/** Reads the decrypted private section. `plain` is not kept: the key gets its own copy of the bytes. */
function readPrivateSection (file: SecurityKeyFile, plain: Buffer): UnlockedSecurityKey {
    const r = wireReader(plain)
    // The section opens with the same random number twice. After a wrong passphrase the two differ.
    if (r.u32() !== r.u32()) {
        throw file.encrypted ? new KeyFileError('wrong-passphrase') : new KeyFileError('bad-key-file', 'the private part is damaged')
    }
    const start = r.offset
    r.string()
    if (file.type === SK_ECDSA) {
        const curve = r.string()
        const point = r.string()
        if (curve.toString('latin1') !== 'nistp256' || point.length !== 65 || point[0] !== 4) {
            throw new KeyFileError('bad-key-file', 'the public key is not a P-256 point')
        }
    } else if (r.string().length !== 32) {
        throw new KeyFileError('bad-key-file', 'the public key is not an Ed25519 key')
    }
    const application = r.string()
    if (!plain.subarray(start, r.offset).equals(file.publicBlob)) {
        throw new KeyFileError('bad-key-file', 'the private part does not match the public key')
    }
    if (application.length > MAX_APPLICATION_BYTES) {
        throw new KeyFileError('bad-key-file', `the application name is longer than ${MAX_APPLICATION_BYTES} bytes`)
    }
    if (!application.subarray(0, APPLICATION_PREFIX.length).equals(APPLICATION_PREFIX)) {
        throw new KeyFileError('bad-application', 'the application name does not start with "ssh:"')
    }
    const flags = r.u8()
    if (r.string().length > MAX_KEY_HANDLE_BYTES) {
        throw new KeyFileError('bad-key-file', `the key handle is longer than ${MAX_KEY_HANDLE_BYTES} bytes`)
    }
    r.string()
    const end = r.offset
    r.string()
    for (let i = 1; r.remaining > 0; i++) {
        if (r.u8() !== (i & 0xff)) {
            throw new KeyFileError('bad-key-file', 'the padding of the private part is wrong')
        }
    }
    const serialized = Buffer.from(plain.subarray(start, end))
    return {
        type: file.type,
        flags,
        serialized,
        presenceCheckCopy: () => {
            const copy = Buffer.from(serialized)
            copy[file.publicBlob.length] = 0
            return copy
        },
        wipe: () => {
            serialized.fill(0)
        },
    }
}

/** Decrypts the private section. Every buffer it makes is put in `secrets`, for the caller to zero-fill. */
async function decryptSection (file: SecurityKeyFile, cipher: KeyCipher, passphrase: string, secrets: Buffer[], signal?: AbortSignal): Promise<Buffer> {
    const secret = Buffer.from(passphrase, 'utf8')
    secrets.push(secret)
    const keyAndIv = await bcryptPbkdf(secret, file.salt, cipher.keyLength + IV_BYTES, file.rounds, signal)
    secrets.push(keyAndIv)
    const decipher = crypto.createDecipheriv(cipher.name, keyAndIv.subarray(0, cipher.keyLength), keyAndIv.subarray(cipher.keyLength))
    decipher.setAutoPadding(false)
    const first = decipher.update(file.section)
    secrets.push(first)
    const last = decipher.final()
    secrets.push(last)
    const plain = Buffer.concat([first, last])
    secrets.push(plain)
    return plain
}

/**
 * Rejects with a KeyFileError. passphrase null means none was given. Checks in this order: cipher, kdf and
 * rounds (so nobody is asked for a passphrase Tabby cannot use), then 'passphrase-required', then decryption,
 * the two check integers ('wrong-passphrase'), the public part against publicBlob, the application, the limits.
 */
export async function unlockSecurityKey (file: SecurityKeyFile, passphrase: string|null, signal?: AbortSignal): Promise<UnlockedSecurityKey> {
    if (signal?.aborted) {
        throw new KeyFileError('aborted')
    }
    const cipher = cipherOf(file)
    // OpenSSH takes an empty passphrase for none as well
    if (cipher && !passphrase) {
        throw new KeyFileError('passphrase-required')
    }
    const secrets: Buffer[] = []
    try {
        const plain = cipher && passphrase ? await decryptSection(file, cipher, passphrase, secrets, signal) : file.section
        return readPrivateSection(file, plain)
    } catch (e) {
        if (e instanceof KeyFileError) {
            throw e
        }
        if (signal?.aborted) {
            throw new KeyFileError('aborted')
        }
        if (e instanceof WireError) {
            throw new KeyFileError('bad-key-file', 'the private part is cut short')
        }
        throw new KeyFileError('bad-key-file', 'the private part could not be decrypted')
    } finally {
        for (const secret of secrets) {
            secret.fill(0)
        }
    }
}
