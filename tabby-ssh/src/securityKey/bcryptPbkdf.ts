// bcrypt_pbkdf, the key derivation of passphrase-protected OpenSSH key files. Written after
// bcrypt_pbkdf.c and blowfish.c in OpenSSH's openbsd-compat: Node has no Blowfish with bcrypt's key schedule.

import * as crypto from 'crypto'

const SUBKEYS = 18
const STATE_WORDS = SUBKEYS + 4 * 256
const HASH_BYTES = 32
const ROUNDS_PER_SLICE = 2
const CIPHERTEXT = Buffer.from('OxychromaticBlowfishSwatDynamite', 'latin1')

let initialState: Uint32Array|null = null

/**
 * Blowfish starts from the fraction of pi: 18 subkeys, then four S-boxes of 256 words each.
 * Computing the 1042 words (Machin's formula) is shorter and easier to check than pasting them.
 */
function blowfishInitialState (): Uint32Array {
    if (!initialState) {
        // BigInt is called because the app's language target has no BigInt literals
        const zero = BigInt(0)
        const bits = BigInt(STATE_WORDS * 32 + 96)
        const one = BigInt(1) << bits
        const arctanOfInverse = (x: number): bigint => {
            const square = BigInt(x * x)
            let term = one / BigInt(x)
            let sum = term
            let add = false
            for (let n = 3; term > zero; n += 2) {
                term /= square
                sum = add ? sum + term / BigInt(n) : sum - term / BigInt(n)
                add = !add
            }
            return sum
        }
        const fraction = BigInt(16) * arctanOfInverse(5) - BigInt(4) * arctanOfInverse(239) - BigInt(3) * one
        const mask = BigInt(0xffffffff)
        const words = new Uint32Array(STATE_WORDS)
        for (let i = 0; i < STATE_WORDS; i++) {
            words[i] = Number(fraction >> bits - BigInt(32 * (i + 1)) & mask)
        }
        initialState = words
    }
    return initialState
}

/** Encrypts the two words of `block` that start at `at`, in place. `s` is the subkeys followed by the S-boxes. */
function encipher (s: Uint32Array, block: Uint32Array, at: number): void {
    let l = block[at] ^ s[0]
    let r = block[at + 1]
    for (let i = 1; i <= 16; i += 2) {
        r ^= (s[18 + (l >>> 24)] + s[274 + (l >>> 16 & 0xff)] ^ s[530 + (l >>> 8 & 0xff)]) + s[786 + (l & 0xff)] ^ s[i]
        l ^= (s[18 + (r >>> 24)] + s[274 + (r >>> 16 & 0xff)] ^ s[530 + (r >>> 8 & 0xff)]) + s[786 + (r & 0xff)] ^ s[i + 1]
    }
    block[at] = r ^ s[17]
    block[at + 1] = l
}

/** Returns a function that gives the next big-endian word of `data`, which repeats without end. */
function wordsOf (data: Buffer): () => number {
    let position = 0
    return () => {
        let word = 0
        for (let i = 0; i < 4; i++) {
            word = (word << 8 | data[position]) >>> 0
            position = (position + 1) % data.length
        }
        return word
    }
}

/** Blowfish key schedule: mixes `key` into the state, and `salt` as well when there is one. */
function expandState (s: Uint32Array, key: Buffer, salt: Buffer|null): void {
    const keyWord = wordsOf(key)
    for (let i = 0; i < SUBKEYS; i++) {
        s[i] ^= keyWord()
    }
    const saltWord = salt ? wordsOf(salt) : null
    const block = new Uint32Array(2)
    for (let i = 0; i < STATE_WORDS; i += 2) {
        if (saltWord) {
            block[0] ^= saltWord()
            block[1] ^= saltWord()
        }
        encipher(s, block, 0)
        s[i] = block[0]
        s[i + 1] = block[1]
    }
}

/** Writes the 32 bytes of one bcrypt hash to `out`. */
function bcryptHash (passHash: Buffer, saltHash: Buffer, out: Buffer): void {
    const s = blowfishInitialState().slice()
    expandState(s, passHash, saltHash)
    for (let i = 0; i < 64; i++) {
        expandState(s, saltHash, null)
        expandState(s, passHash, null)
    }
    const block = Uint32Array.from({ length: 8 }, wordsOf(CIPHERTEXT))
    for (let i = 0; i < 64; i++) {
        for (let j = 0; j < 8; j += 2) {
            encipher(s, block, j)
        }
    }
    for (let i = 0; i < 8; i++) {
        out.writeUInt32LE(block[i], 4 * i)
    }
    s.fill(0)
    block.fill(0)
}

function sha512 (data: Buffer): Buffer {
    return crypto.createHash('sha512').update(data).digest()
}

/** Yields to the event loop every two rounds. Rejects with signal's reason when it aborts. keyFile.ts has checked the parameters. */
export async function bcryptPbkdf (passphrase: Buffer, salt: Buffer, keyLength: number, rounds: number, signal?: AbortSignal): Promise<Buffer> {
    signal?.throwIfAborted()
    const stride = Math.ceil(keyLength / HASH_BYTES)
    const amount = Math.ceil(keyLength / stride)
    const key = Buffer.alloc(keyLength)
    const passHash = sha512(passphrase)
    const countSalt = Buffer.concat([salt, Buffer.alloc(4)])
    const hash = Buffer.alloc(HASH_BYTES)
    const out = Buffer.alloc(HASH_BYTES)
    let saltHash = Buffer.alloc(0)
    let finished = false
    try {
        let hashes = 0
        let remaining = keyLength
        for (let count = 1; remaining > 0; count++) {
            for (let round = 0; round < rounds; round++) {
                if (hashes > 0 && hashes % ROUNDS_PER_SLICE === 0) {
                    await new Promise<void>(resolve => { setTimeout(resolve, 0) })
                    signal?.throwIfAborted()
                }
                if (round === 0) {
                    countSalt.writeUInt32BE(count, salt.length)
                    saltHash = sha512(countSalt)
                    out.fill(0)
                } else {
                    saltHash = sha512(hash)
                }
                bcryptHash(passHash, saltHash, hash)
                saltHash.fill(0)
                hashes++
                for (let i = 0; i < HASH_BYTES; i++) {
                    out[i] ^= hash[i]
                }
            }
            // Where PBKDF2 would put its output blocks one after the other, bcrypt_pbkdf interleaves them
            let written = 0
            for (; written < Math.min(amount, remaining); written++) {
                const destination = written * stride + (count - 1)
                if (destination >= keyLength) {
                    break
                }
                key[destination] = out[written]
            }
            remaining -= written
        }
        finished = true
        return key
    } finally {
        passHash.fill(0)
        countSalt.fill(0)
        saltHash.fill(0)
        hash.fill(0)
        out.fill(0)
        if (!finished) {
            key.fill(0)
        }
    }
}
