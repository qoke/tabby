import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const loader = createLoader()
const { bcryptPbkdf } = loader.load('securityKey/bcryptPbkdf')
const text = (value: string): Buffer => Buffer.from(value, 'latin1')
const hex = (value: string): Buffer => Buffer.from(value, 'hex')
const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex')

interface Vector {
    passphrase: Buffer
    salt: Buffer
    rounds: number
    keyLength: number
    /** The key in hex, or `sha256` of it when the key is long. */
    key?: string
    sha256?: string
}

// The test vectors of OpenBSD's bcrypt_pbkdf, as other implementations carry them
const OPENBSD_VECTORS: Vector[] = [
    { passphrase: text('password'), salt: text('salt'), rounds: 4, keyLength: 32, key: '5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9' },
    { passphrase: text('password'), salt: hex('00'), rounds: 4, keyLength: 16, key: 'c12b566235eee04c212598970a579a67' },
    { passphrase: hex('00'), salt: text('salt'), rounds: 4, keyLength: 16, key: '6051be18c2f4f82cbf0efee5471b4bb9' },
    { passphrase: text('password\0'), salt: text('salt\0'), rounds: 4, keyLength: 32, key: '7410e44cf4fa07bfaac8a928b1727fac001375e7bf7384370f48efd121743050' },
    { passphrase: text('pass\0wor'), salt: text('sa\0l'), rounds: 4, keyLength: 16, key: 'c2bffd9db38f6569efef4372f4de83c0' },
    { passphrase: text('pass\0word'), salt: text('sa\0lt'), rounds: 4, keyLength: 16, key: '4ba4ac3925c0e8d7f0cdb6bb1684a56f' },
    {
        passphrase: text('password'), salt: text('salt'), rounds: 8, keyLength: 64,
        key: 'e1367ec5151a33faac4cc1c144cd23fa15d5548493ecc99b9b5d9c0d3b27bec76227ea66088b849b20ab7aa478010246e74bba51723fefa9f9474d6508845e8d',
    },
    { passphrase: text('password'), salt: text('salt'), rounds: 42, keyLength: 16, key: '833cf0dcf56db65608e8f0dc0ce882bd' },
    {
        passphrase: text('Lorem ipsum dolor sit amet, consectetur adipisicing elit, '
            + 'sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. '
            + 'Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris '
            + 'nisi ut aliquip ex ea commodo consequat. '
            + 'Duis aute irure dolor in reprehenderit in voluptate velit esse cillum '
            + 'dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non '
            + 'proident, sunt in culpa qui officia deserunt mollit anim id est laborum.'),
        salt: text('salis\0'), rounds: 8, keyLength: 16, key: '10978b07253df57f71a162eb0e8ad30a',
    },
]

// Recorded from the lab's port (sk-helper/lib/bcrypt-pbkdf.js). OpenSSH's own bcrypt_pbkdf.c gives the same
// bytes for each. The lengths are the ones where the way the output is interleaved shows: one byte, either
// side of one block, what the key file ciphers ask for (32, 40, 44, 48 and 64), and the largest allowed.
const SALT = hex('000102030405060708090a0b0c0d0e0f')
const LAB_VECTORS: Vector[] = [
    { passphrase: text('lab-passphrase'), salt: SALT, rounds: 1, keyLength: 1, key: '94' },
    { passphrase: text('lab-passphrase'), salt: SALT, rounds: 2, keyLength: 31, key: '336487ef73cc29c3851c797d45701df4b8fafa21235869c44895401186477a' },
    { passphrase: text('lab-passphrase'), salt: SALT, rounds: 2, keyLength: 33, key: '331d645087ecef497327cc8f2933c3df85681c4d79cc7de4451270f91d58f4c8b8' },
    { passphrase: text('lab-passphrase'), salt: SALT, rounds: 3, keyLength: 40, key: '1d79ccf02525342c053875b50edbff610566717e110a3be57fab67298a055ab2dcedd35fab46a083' },
    { passphrase: text('lab-passphrase'), salt: SALT, rounds: 2, keyLength: 44, key: '331d645087ecef497327cc8f2933c3df85681c4d79cc7de4451270f91d58f4c8b8a6fa4cfa8c215423b45895' },
    {
        passphrase: text('lab-passphrase'), salt: SALT, rounds: 16, keyLength: 48,
        key: '732c60b8591574e755e387807b3b292d789792539291d8a968d3e457dd9dc20cbe4dba5414043d73ca736481a7228702',
    },
    {
        passphrase: text('lab-passphrase'), salt: SALT, rounds: 1, keyLength: 100,
        key: '94ec1a5c0b828559ec2b7f969e7b6aa4b17fd6ab5eb736cf041394c6208b5d3723a5d18f6055f259691901ff2cf91bde68cb20896e6b8e1f247ef59cb3a78bba'
            + 'e5453e63e4e4ad736268628482caa759e8b90f06b5edb24323f852e4c331abe5ef892b4c',
    },
    {
        // A passphrase that is not ASCII, as UTF-8
        passphrase: Buffer.from('pāss 鍵 🔑', 'utf8'), salt: hex('ff'.repeat(16)), rounds: 2, keyLength: 48,
        key: '852cbf9c93a73a55b8584aa05bcf688e398fb35dadd70b84831fe26e381d8b19e83f0ebbb5df4a46b87a49641998bfc9',
    },
    {
        passphrase: text('a'.repeat(200)), salt: Buffer.from(Array.from({ length: 512 }, (_, i) => i & 0xff)), rounds: 3, keyLength: 64,
        key: '68bb4445b4a76e09f491181433557b355d8506bcd671548f599ec78878bc72f38b8abd08b66a99c10f8779806ff4bd97d6cb8bc809b383251e7383e4c4c1404c',
    },
    { passphrase: text('x'), salt: text('y'), rounds: 1, keyLength: 512, sha256: '2dda17dbebac13937fb202c76b636c0a66476eab02787ddcbd08cb099d588c15' },
    { passphrase: text('x'), salt: text('y'), rounds: 1, keyLength: 1024, sha256: 'db897d3df4b65a739f5a432efb94a9fc633fd2938b9ec891cbe068153e2185b5' },
]

async function checkVector (vector: Vector): Promise<void> {
    const passphrase = Buffer.from(vector.passphrase)
    const salt = Buffer.from(vector.salt)
    const key: Buffer = await bcryptPbkdf(passphrase, salt, vector.keyLength, vector.rounds)
    const name = `${vector.rounds} rounds, ${vector.keyLength} bytes`
    assert.ok(Buffer.isBuffer(key), name)
    assert.equal(key.length, vector.keyLength, name)
    if (vector.key !== undefined) {
        assert.equal(key.toString('hex'), vector.key, name)
    } else {
        assert.equal(sha256(key), vector.sha256, name)
    }
    // The inputs are the caller's, and stay as they were
    assert.deepEqual(passphrase, vector.passphrase, name)
    assert.deepEqual(salt, vector.salt, name)
}

test('gives the answers of the OpenBSD test vectors', async () => {
    for (const vector of OPENBSD_VECTORS) {
        await checkVector(vector)
    }
})

test('gives the answers recorded from the lab port, at every kind of key length', async () => {
    for (const vector of LAB_VECTORS) {
        await checkVector(vector)
    }
})

test('rejects with an AbortError when the signal aborts during the run', { timeout: 120000 }, async () => {
    const controller = new AbortController()
    // 2,048 hashes take seconds. A run that is not stopped ends with a key, and the test fails on that.
    const run: Promise<Buffer> = bcryptPbkdf(text('passphrase'), SALT, 48, 1024, controller.signal)
    setTimeout(() => controller.abort(), 30)
    await assert.rejects(run, (error: any) => {
        assert.ok(error instanceof Error)
        assert.equal(error.name, 'AbortError')
        return true
    })
})
