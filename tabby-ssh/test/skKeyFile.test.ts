import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const loader = createLoader()
const {
    SK_ECDSA, SK_ED25519, MAX_KEY_FILE_BYTES, MAX_KDF_ROUNDS, parseSecurityKeyFile, unlockSecurityKey, keyFingerprint,
    keyDisplayName, isSecurityKeyAlgorithm, KeyFileError,
} = loader.load('securityKey/keyFile')
const { wireReader, u8, u32, str } = loader.load('securityKey/wire')
const { bcryptPbkdf } = loader.load('securityKey/bcryptPbkdf')

// --- Fixtures. Every key in them was made for these tests: see fixtures/securityKey/README.md ---

interface KeyInfo {
    type: string
    publicKeyFile: string
    fingerprint: string
    cipher: string
    kdf: string
    rounds: number
    passphrase: string|null
    refused: string|null
    flags: number
    serialized: string
}

const FIXTURES = new URL('./fixtures/securityKey/', import.meta.url)

/** A fixture as it was written. Git may have given the text files CRLF line ends in a checkout on Windows. */
function fixture (name: string): Buffer {
    const data = readFileSync(new URL(name, FIXTURES))
    return data.includes(0) ? data : Buffer.from(data.toString('latin1').replace(/\r\n/g, '\n'), 'latin1')
}

const fixtureNames = (directory: string): string[] => readdirSync(new URL(directory, FIXTURES)).sort()
const keyBytes: Record<string, KeyInfo> = JSON.parse(fixture('key-bytes.json').toString('utf8'))
const privateKeyNames = fixtureNames('keys/').filter(name => !name.endsWith('.pub'))
const publicKeyNames = fixtureNames('keys/').filter(name => name.endsWith('.pub'))
const notSkNames = fixtureNames('not-sk/')

const PASSPHRASE = 'lab-passphrase'
const WRONG_PASSPHRASE = 'not-the-passphrase'
const BEGIN = '-----BEGIN OPENSSH PRIVATE KEY-----'
const END = '-----END OPENSSH PRIVATE KEY-----'
const MAGIC = Buffer.from('openssh-key-v1\0', 'latin1')
const SUPPORTED_CIPHERS = ['aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc']

const latin1 = (text: string): Buffer => Buffer.from(text, 'latin1')
const parse = (contents: Buffer|string): any => parseSecurityKeyFile(typeof contents === 'string' ? latin1(contents) : contents)

/** A parsed fixture. */
function parsed (name: string): any {
    const file = parse(fixture(`keys/${name}`))
    assert.notEqual(file, null, name)
    return file
}

// --- Key files taken apart and put together again, to make the files ssh-keygen would never write ---

interface DraftKey {
    check: [number, number]
    type: string
    /** ECDSA has a curve name before the point. Ed25519 has the public key alone, kept in `point`. */
    curve: Buffer|null
    point: Buffer
    application: Buffer
    flags: number
    keyHandle: Buffer
    reserved: Buffer
    comment: Buffer
    /** null: 1, 2, 3 and so on, up to a multiple of `blockBytes` */
    padding: Buffer|null
    blockBytes: number
}

interface Draft {
    cipher: Buffer|string
    kdf: Buffer|string
    kdfOptions: Buffer
    keys: number
    /** null: made from `key` */
    publicBlob: Buffer|null
    /** null: made from `key`, not encrypted */
    section: Buffer|null
    /** What follows the private section. Only a cipher with an authentication tag has anything there. */
    rest: Buffer
    key: DraftKey|null
}

/** The bytes inside the armour of a file as ssh-keygen writes it. */
function containerOf (file: Buffer): Buffer {
    return Buffer.from(file.toString('latin1').split('\n').filter(line => line !== '' && !line.startsWith('-----')).join(''), 'base64')
}

function armour (container: Buffer, width = 70): Buffer {
    const lines = container.toString('base64').match(new RegExp(`.{1,${width}}`, 'g')) ?? []
    return latin1([BEGIN, ...lines, END, ''].join('\n'))
}

/** The parts of a fixture's container. The private section stays as it is, so this works for any fixture. */
function partsOf (name: string): Draft {
    const r = wireReader(containerOf(fixture(`keys/${name}`)).subarray(MAGIC.length))
    return {
        cipher: r.string().toString(),
        kdf: r.string().toString(),
        kdfOptions: Buffer.from(r.string()),
        keys: r.u32(),
        publicBlob: Buffer.from(r.string()),
        section: Buffer.from(r.string()),
        rest: Buffer.from(r.bytes(r.remaining)),
        key: null,
    }
}

/** A fixture without a passphrase with its private section taken apart as well. */
function draftOf (name: string): Draft {
    const draft = partsOf(name)
    assert.equal(draft.cipher, 'none', 'only a file without a passphrase can be taken apart')
    const r = wireReader(draft.section!)
    const check: [number, number] = [r.u32(), r.u32()]
    const type: string = r.string().toString()
    draft.key = {
        check,
        type,
        curve: type === SK_ECDSA ? Buffer.from(r.string()) : null,
        point: Buffer.from(r.string()),
        application: Buffer.from(r.string()),
        flags: r.u8(),
        keyHandle: Buffer.from(r.string()),
        reserved: Buffer.from(r.string()),
        comment: Buffer.from(r.string()),
        padding: null,
        blockBytes: 8,
    }
    draft.publicBlob = null
    draft.section = null
    return draft
}

function publicBlobOf (key: DraftKey): Buffer {
    return Buffer.concat([str(key.type), ...key.curve ? [str(key.curve)] : [], str(key.point), str(key.application)])
}

function sectionOf (key: DraftKey): Buffer {
    const body = Buffer.concat([
        u32(key.check[0]), u32(key.check[1]), publicBlobOf(key), u8(key.flags), str(key.keyHandle), str(key.reserved), str(key.comment),
    ])
    const padding = key.padding ?? Buffer.from(Array.from({ length: (key.blockBytes - body.length % key.blockBytes) % key.blockBytes }, (_, i) => i + 1))
    return Buffer.concat([body, padding])
}

function containerFrom (draft: Draft): Buffer {
    return Buffer.concat([
        MAGIC, str(draft.cipher), str(draft.kdf), str(draft.kdfOptions), u32(draft.keys),
        str(draft.publicBlob ?? publicBlobOf(draft.key!)), str(draft.section ?? sectionOf(draft.key!)), draft.rest,
    ])
}

const fileFrom = (draft: Draft): Buffer => armour(containerFrom(draft))

/** Encrypts the draft's private section the way ssh-keygen does. One round keeps it quick. */
async function encrypt (draft: Draft, passphrase: string, cipherName = 'aes256-ctr', rounds = 1): Promise<void> {
    const keyLength = Number(/\d+/.exec(cipherName)![0]) / 8
    const salt = Buffer.alloc(16, 0x5a)
    draft.key!.blockBytes = 16
    const derived: Buffer = await bcryptPbkdf(Buffer.from(passphrase, 'utf8'), salt, keyLength + 16, rounds)
    const cipher = createCipheriv(cipherName.replace(/^aes(\d+)-/, 'aes-$1-'), derived.subarray(0, keyLength), derived.subarray(keyLength))
    cipher.setAutoPadding(false)
    draft.publicBlob = publicBlobOf(draft.key!)
    draft.section = Buffer.concat([cipher.update(sectionOf(draft.key!)), cipher.final()])
    draft.cipher = cipherName
    draft.kdf = 'bcrypt'
    draft.kdfOptions = Buffer.concat([str(salt), u32(rounds)])
}

function bcryptOptions (draft: Draft, rounds: number): Buffer {
    return Buffer.concat([str(wireReader(draft.kdfOptions).string()), u32(rounds)])
}

// --- What every refusal has to look like ---

const SECRETS = [PASSPHRASE, WRONG_PASSPHRASE, 'pāss 鍵 🔑']

function checkError (error: any, type = KeyFileError): void {
    assert.ok(error instanceof type, `not a KeyFileError: ${error}`)
    assert.equal(error.message, error.detail === '' ? error.code : `${error.code}: ${error.detail}`)
    // The detail ends up in a line on the terminal
    assert.match(error.detail, /^[ -~]*$/)
    if (error.code === 'bad-key-file') {
        assert.notEqual(error.detail, '', 'a damaged file comes with what is wrong with it')
    }
    for (const secret of SECRETS) {
        assert.ok(!error.message.includes(secret), 'a passphrase in an error')
    }
}

/** The KeyFileError that unlockSecurityKey rejects with. Fails when it resolves or rejects with anything else. */
async function refusal (file: any, passphrase: string|null, signal?: AbortSignal): Promise<any> {
    let key: any = null
    try {
        key = await unlockSecurityKey(file, passphrase, signal)
    } catch (error) {
        checkError(error)
        return error
    }
    return assert.fail(`got a key of type ${key.type}`)
}

async function refusedAs (contents: Buffer, code: string, detail?: RegExp|string, passphrase: string|null = null): Promise<void> {
    const file = parse(contents)
    assert.notEqual(file, null, 'the recogniser has to take the file for this check to mean anything')
    const error = await refusal(file, passphrase)
    assert.equal(error.code, code, error.message)
    if (typeof detail === 'string') {
        assert.equal(error.detail, detail)
    } else if (detail) {
        assert.match(error.detail, detail)
    }
}

// A small seeded generator, so that a failing random case fails again on the next run
function prng (seed: number): () => number {
    let a = seed
    return () => {
        a = a + 0x6d2b79f5 | 0
        let t = Math.imul(a ^ a >>> 15, 1 | a)
        t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t
        return ((t ^ t >>> 14) >>> 0) / 4294967296
    }
}

// --- The recogniser ---

test('recogniser: a SecurityKeyFile for every keys/ fixture, equal to its .pub file', () => {
    for (const name of privateKeyNames) {
        const info = keyBytes[name]
        const file = parse(fixture(`keys/${name}`))
        assert.notEqual(file, null, name)
        assert.deepEqual(Object.keys(file).sort(), [
            'cipher', 'encrypted', 'fingerprint', 'kdf', 'publicBlob', 'publicKeyLine', 'rounds', 'salt', 'section', 'supported', 'type',
        ], name)
        const [type, blob, comment] = fixture(`keys/${info.publicKeyFile}`).toString('utf8').trim().split(' ')
        assert.equal(comment, 'tabby-test-fixture')
        assert.equal(file.type, type, name)
        assert.equal(file.type, info.type, name)
        assert.equal(file.supported, true, name)
        assert.ok(Buffer.isBuffer(file.publicBlob), name)
        assert.equal(file.publicBlob.toString('base64'), blob, name)
        assert.equal(file.publicKeyLine, `${type} ${blob}`, name)
        // key-bytes.json has the fingerprint as ssh-keygen -l prints it
        assert.equal(file.fingerprint, info.fingerprint, name)
        assert.equal(file.fingerprint, keyFingerprint(file.publicBlob), name)
        assert.equal(file.encrypted, info.passphrase !== null, name)
        assert.equal(file.cipher, info.cipher, name)
        assert.equal(file.kdf, info.kdf, name)
        assert.equal(file.rounds, info.rounds, name)
        assert.equal(file.salt.length, file.encrypted ? 16 : 0, name)
        assert.ok(file.section.length > 0 && file.section.length % 8 === 0, name)
    }
    assert.equal(parsed('id_ecdsa_sk').type, SK_ECDSA)
    assert.equal(parsed('id_ed25519_sk').type, SK_ED25519)
    assert.equal(SK_ECDSA, 'sk-ecdsa-sha2-nistp256@openssh.com')
    assert.equal(SK_ED25519, 'sk-ssh-ed25519@openssh.com')
})

test('recogniser: null for every not-sk/ fixture and for every public key file', () => {
    assert.ok(notSkNames.length >= 19)
    for (const name of notSkNames) {
        assert.equal(parse(fixture(`not-sk/${name}`)), null, name)
    }
    assert.ok(publicKeyNames.length >= 6)
    for (const name of publicKeyNames) {
        assert.equal(parse(fixture(`keys/${name}`)), null, name)
    }
})

test('recogniser: null when the first key in the file is not a security key, or when that is in doubt', () => {
    const plain = fixture('keys/id_ed25519_sk').toString('latin1')
    const lines = plain.split('\n')
    const container = containerOf(latin1(plain))
    const body = lines.filter(line => line !== '' && !line.startsWith('-----')).join('')
    const ordinary = fixture('not-sk/ed25519').toString('latin1')
    const variants: Record<string, string|Buffer> = {
        // Here the parser for ordinary keys reads the other key, so this one has to stay out of it
        'an ordinary key before the block': ordinary + plain,
        'an ordinary key with a passphrase before the block': fixture('not-sk/rsa_pw').toString('latin1') + plain,
        'a PEM key before the block': fixture('not-sk/rsa_pem').toString('latin1') + plain,
        'a PEM key for an elliptic curve before the block': fixture('not-sk/ecdsa_pem').toString('latin1') + plain,
        'a PKCS#8 key before the block': fixture('not-sk/rsa_pkcs8').toString('latin1') + plain,
        'a PuTTY key before the block': fixture('not-sk/ed25519.ppk').toString('latin1') + plain,
        'the first line of a PuTTY key before the block': 'PuTTY-User-Key-File-2: ssh-ed25519\n' + plain,
        'the first line of a PuTTY key after blank lines and a note': '\n\nnote\n  PuTTY-User-Key-File-3: ssh-ed25519\n' + plain,
        // A second block leaves room for doubt about which key the file holds, wherever it is
        'an ordinary key after the block': plain + ordinary,
        'a PEM key after the block': plain + fixture('not-sk/rsa_pem').toString('latin1'),
        'the same block twice': plain + plain,
        'a certificate block before the block': '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' + plain,
        'a BEGIN line of no known kind after the block': plain + '-----BEGIN\n',
        'a DEK-Info line in the block': plain.replace(BEGIN + '\n', BEGIN + '\nDEK-Info: AES-128-CBC,00112233445566778899aabbccddeeff\n'),
        'another BEGIN line in the block': plain.replace(BEGIN + '\n', BEGIN + '\n-----BEGIN RSA PRIVATE KEY-----\n'),
        'the BEGIN line twice': plain.replace(BEGIN + '\n', BEGIN + '\n' + BEGIN + '\n'),
        // These the parser for ordinary keys does not read at all
        'carriage returns alone as line ends': plain.replace(/\n/g, '\r'),
        'spaces before the BEGIN marker': '  ' + plain,
        'a byte order mark': Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), latin1(plain)]),
        'white space after the BEGIN marker': plain.replace(BEGIN, BEGIN + ' '),
        'white space at the end of every line': plain.replace(/\n/g, ' \n'),
        'a tab in the first base64 line': [lines[0], lines[1].slice(0, 10) + '\t' + lines[1].slice(10), ...lines.slice(2)].join('\n'),
        'a space at the end of one base64 line': [lines[0], lines[1], lines[2] + ' ', ...lines.slice(3)].join('\n'),
        'a character that is not base64': [lines[0], '*' + lines[1].slice(1), ...lines.slice(2)].join('\n'),
        'markers in lower case': plain.replace(BEGIN, BEGIN.toLowerCase()).replace(END, END.toLowerCase()),
        'markers of another kind': plain.replace(BEGIN, '-----BEGIN PRIVATE KEY-----').replace(END, '-----END PRIVATE KEY-----'),
        'base64 that stops early': [BEGIN, body.endsWith('=') ? body.replace(/=+$/, '') : body.slice(0, -1), END, ''].join('\n'),
        'an equals sign in the middle of the base64': [BEGIN, container.subarray(0, 100).toString('base64'), container.subarray(100).toString('base64'), END, ''].join('\n'),
        // A decoder that stops at the padding would find the whole key here
        'more base64 after the padding': [BEGIN, body, 'AAAA', END, ''].join('\n'),
        'the BEGIN line alone': BEGIN + '\n',
        'the two markers with nothing between': BEGIN + '\n' + END + '\n',
        'the block without its BEGIN line': lines.slice(1).join('\n'),
        'base64 of something else': armour(Buffer.from('not a key at all, but long enough to look like one')).toString('latin1'),
    }
    assert.ok(body.endsWith('='), 'the case with more base64 after the padding needs a fixture that ends in padding')
    for (const [name, text] of Object.entries(variants)) {
        assert.equal(parse(text), null, name)
    }
})

test('recogniser: looks at the container closely enough, and no further', () => {
    const plain = (): Draft => draftOf('id_ed25519_sk')
    const protectedKey = (): Draft => partsOf('id_ecdsa_sk_pw')
    const change = (draft: Draft, changes: Partial<Draft>): Buffer => fileFrom(Object.assign(draft, changes))
    assert.notEqual(parse(fileFrom(plain())), null)
    assert.notEqual(parse(fileFrom(protectedKey())), null)

    // One key, no more and no less
    for (const keys of [0, 2, 3, 0x01000000, 0xffffffff]) {
        assert.equal(parse(change(plain(), { keys })), null, `${keys} keys`)
    }

    // Cipher and key derivation names end up in messages, so only plain names of a sensible length are taken
    const oddNames: [string, Buffer][] = [
        ['empty', Buffer.alloc(0)],
        ['with a space', latin1('aes256 ctr')],
        ['with a newline', latin1('aes256-ctr\n')],
        ['with a NUL', latin1('aes256-ctr\0')],
        ['with an escape sequence', latin1('\x1b[31maes256-ctr')],
        ['not ASCII', Buffer.from('aes256-ctré', 'utf8')],
        ['65 bytes long', latin1('a'.repeat(65))],
    ]
    for (const [what, name] of oddNames) {
        assert.equal(parse(change(protectedKey(), { cipher: name })), null, `cipher name ${what}`)
        assert.equal(parse(change(protectedKey(), { kdf: name })), null, `key derivation name ${what}`)
    }
    assert.equal(parse(change(protectedKey(), { cipher: 'a'.repeat(64) })).cipher, 'a'.repeat(64))
    assert.equal(parse(change(protectedKey(), { kdf: 'k'.repeat(64) })).kdf, 'k'.repeat(64))

    // The public key type decides
    const withType = (type: Buffer|string): Buffer => {
        const draft = plain()
        return change(draft, { publicBlob: Buffer.concat([str(type), str(draft.key!.point), str(draft.key!.application)]) })
    }
    for (const type of ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'SK-ssh-ed25519@openssh.com', ' sk-ssh-ed25519@openssh.com', 'sk', '', 'sk-\x1b[2J', 'sk-' + 'a'.repeat(62)]) {
        assert.equal(parse(withType(type)), null, `type ${JSON.stringify(type)}`)
    }
    assert.equal(parse(withType(Buffer.from('sk-é', 'utf8'))), null)
    assert.equal(parse(change(plain(), { publicBlob: Buffer.alloc(0) })), null)
    assert.equal(parse(change(plain(), { publicBlob: Buffer.from([0, 0, 0, 200, 0x73, 0x6b, 0x2d]) })), null)
    for (const type of ['sk-', 'sk-future@openssh.com', 'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com', 'sk-' + 'a'.repeat(61)]) {
        const file = parse(withType(type))
        assert.equal(file.type, type)
        assert.equal(file.supported, false)
    }

    // The bcrypt options: OpenSSH reads a salt and a number of rounds and nothing after them
    const options = protectedKey().kdfOptions
    for (const kdfOptions of [Buffer.alloc(0), options.subarray(0, 10), options.subarray(0, options.length - 1), Buffer.from([0xff, 0xff, 0xff, 0xff])]) {
        assert.equal(parse(change(protectedKey(), { kdfOptions })), null, `bcrypt options of ${kdfOptions.length} bytes`)
    }
    const padded = parse(change(protectedKey(), { kdfOptions: Buffer.concat([options, Buffer.from('more')]) }))
    assert.deepEqual([padded.salt, padded.rounds], [parsed('id_ecdsa_sk_pw').salt, 24])
    // A key derivation Tabby does not know: its options are not read
    const unknown = parse(change(protectedKey(), { kdf: 'scrypt' }))
    assert.deepEqual([unknown.kdf, unknown.salt.length, unknown.rounds], ['scrypt', 0, 0])
    assert.deepEqual(parse(change(plain(), { kdfOptions: Buffer.from('ignored') })), parse(fileFrom(plain())))

    // Bytes after the private section belong to a cipher with an authentication tag, and to nothing else
    assert.equal(parse(change(plain(), { rest: Buffer.from('more') })), null)
    assert.equal(parse(change(plain(), { rest: Buffer.alloc(1) })), null)
    assert.equal(parse(change(protectedKey(), { rest: Buffer.alloc(16) })), null)
    for (const cipher of SUPPORTED_CIPHERS) {
        assert.notEqual(parse(change(protectedKey(), { cipher })), null, cipher)
        assert.equal(parse(change(protectedKey(), { cipher, rest: Buffer.alloc(16) })), null, cipher)
    }
    const withTag = partsOf('id_ecdsa_sk_pw_aes256-gcm')
    assert.equal(withTag.rest.length, 16)
    assert.notEqual(parse(change(partsOf('id_ecdsa_sk_pw_aes256-gcm'), { rest: Buffer.alloc(0) })), null)
    assert.notEqual(parse(change(partsOf('id_ecdsa_sk_pw_aes256-gcm'), { rest: Buffer.alloc(32) })), null)

    // The length of the private section is checked against what is there
    const whole = containerFrom(plain())
    const beforeSection = whole.subarray(0, whole.length - sectionOf(plain().key!).length - 4)
    for (const length of [1, 8, 0x7fffffff, 0xffffffff]) {
        assert.equal(parse(armour(Buffer.concat([beforeSection, u32(length)]))), null, `a private section said to be ${length} bytes long, with none there`)
    }
    // An empty private section is still the file of a security key, if a useless one: the parser says so
    assert.equal(parse(armour(Buffer.concat([beforeSection, u32(0)]))).section.length, 0)
    assert.equal(parse(armour(Buffer.concat([Buffer.from('openssh-key-v2\0', 'latin1'), whole.subarray(MAGIC.length)]))), null)
    assert.equal(parse(armour(whole.subarray(1))), null)
})

test('parser: a private section of any content is read or refused, and nothing else', async () => {
    const random = prng(0xfeed)
    const pick = (below: number): number => Math.floor(random() * below)
    for (const name of ['id_ecdsa_sk', 'id_ed25519_sk']) {
        const good = sectionOf(draftOf(name).key!)
        for (let i = 0; i < 300; i++) {
            const draft = draftOf(name)
            draft.publicBlob = publicBlobOf(draft.key!)
            const section = Buffer.from(good)
            if (i % 3 === 0) {
                section[pick(section.length)] ^= 1 << pick(8)
            } else if (i % 3 === 1) {
                Buffer.from([0xff, 0xff, 0xff, 0xff]).copy(section, pick(section.length - 3))
            } else {
                // Random bytes behind two check numbers that agree
                for (let at = 8; at < section.length; at++) {
                    section[at] = pick(256)
                }
            }
            draft.section = section
            const file = parse(fileFrom(draft))
            assert.notEqual(file, null)
            try {
                const key = await unlockSecurityKey(file, null)
                // A change in the comment, or one that turns the flags into other flags, leaves a key that reads
                assert.deepEqual(key.serialized.subarray(0, file.publicBlob.length), file.publicBlob)
            } catch (error: any) {
                checkError(error)
                assert.ok(['bad-key-file', 'bad-application'].includes(error.code), error.message)
            }
        }
    }
})

test('recogniser: reads files of up to 64 KiB', () => {
    const file = fixture('keys/id_ecdsa_sk')
    // A complete key file with white space around it: only its size is wrong
    const blank = (length: number): Buffer => Buffer.alloc(length, 0x0a)
    assert.equal(MAX_KEY_FILE_BYTES, 65536)
    assert.deepEqual(parse(Buffer.concat([file, blank(MAX_KEY_FILE_BYTES - file.length)])), parse(file))
    assert.deepEqual(parse(Buffer.concat([blank(MAX_KEY_FILE_BYTES - file.length), file])), parse(file))
    assert.equal(parse(Buffer.concat([file, blank(MAX_KEY_FILE_BYTES - file.length + 1)])), null)
    assert.equal(parse(Buffer.concat([file, blank(5 * 1024 * 1024)])), null)
})

// --- The parser: from a recognised file to the key as the helper takes it ---

test('parser: every fixture gives the bytes the lab recorded', async t => {
    for (const name of privateKeyNames) {
        const info = keyBytes[name]
        if (info.refused !== null) {
            continue
        }
        await t.test(name, async () => {
            const contents = fixture(`keys/${name}`)
            const file = parse(contents)
            const sectionBefore = Buffer.from(file.section)
            const key = await unlockSecurityKey(file, info.passphrase)
            assert.equal(key.serialized.toString('hex'), info.serialized)
            assert.equal(key.type, info.type)
            assert.equal(key.flags, info.flags)
            // The key as the helper wants it opens with the public key, and the flags byte comes right after
            assert.deepEqual(key.serialized.subarray(0, file.publicBlob.length), file.publicBlob)
            assert.equal(key.serialized[file.publicBlob.length], info.flags)
            // What went in is left as it was
            assert.deepEqual(contents, fixture(`keys/${name}`))
            assert.deepEqual(file.section, sectionBefore)
        })
    }
    const opened = privateKeyNames.filter(name => keyBytes[name].refused === null).map(name => keyBytes[name].cipher)
    for (const cipher of ['none', ...SUPPORTED_CIPHERS]) {
        assert.ok(opened.includes(cipher), `no fixture was opened with ${cipher}`)
    }
})

test('parser: a missing passphrase and a wrong one', async () => {
    for (const name of privateKeyNames) {
        const info = keyBytes[name]
        if (info.refused !== null || info.passphrase === null) {
            continue
        }
        const file = parsed(name)
        for (const none of [null, '', undefined]) {
            const error = await refusal(file, none as any)
            assert.deepEqual([error.code, error.detail], ['passphrase-required', ''], name)
        }
        const error = await refusal(file, WRONG_PASSPHRASE)
        assert.deepEqual([error.code, error.detail], ['wrong-passphrase', ''], name)
    }
    // One round, so near misses are cheap to try
    const quick = parsed('id_ecdsa_sk_pw_aes256-cbc')
    assert.equal(quick.rounds, 1)
    for (const passphrase of [PASSPHRASE + ' ', ' ' + PASSPHRASE, PASSPHRASE.toUpperCase(), PASSPHRASE.slice(0, -1), PASSPHRASE + '\n', PASSPHRASE + '\0', 'x']) {
        assert.equal((await refusal(quick, passphrase)).code, 'wrong-passphrase', JSON.stringify(passphrase))
    }

    // A file without a passphrase takes any, as ssh-keygen does
    for (const passphrase of [null, '', PASSPHRASE]) {
        const key = await unlockSecurityKey(parsed('id_ecdsa_sk'), passphrase)
        assert.equal(key.serialized.toString('hex'), keyBytes.id_ecdsa_sk.serialized)
    }
})

test('parser: every limit refuses what is over it', async () => {
    // Rounds. 1,024 pass the check, which shows in the next refusal being about the passphrase.
    assert.equal(MAX_KDF_ROUNDS, 1024)
    const rounds = (count: number): Buffer => {
        const parts = partsOf('id_ecdsa_sk_pw')
        parts.kdfOptions = bcryptOptions(parts, count)
        return fileFrom(parts)
    }
    assert.equal(parse(rounds(1024)).rounds, 1024)
    await refusedAs(rounds(1), 'passphrase-required', '')
    await refusedAs(rounds(1024), 'passphrase-required', '')
    for (const count of [1025, 2000, 65536, 2 ** 31, 2 ** 32 - 1]) {
        await refusedAs(rounds(count), 'too-many-rounds', String(count))
        // At once: with a passphrase this would run for hours if the rounds were not looked at first
        await refusedAs(rounds(count), 'too-many-rounds', String(count), PASSPHRASE)
    }
    await refusedAs(fixture('keys/id_ecdsa_sk_pw_rounds2000'), 'too-many-rounds', '2000', PASSPHRASE)

    // Key handle: 1,024 bytes
    for (const name of ['id_ecdsa_sk', 'id_ed25519_sk']) {
        const fits = draftOf(name)
        fits.key!.keyHandle = Buffer.alloc(1024, 0x6b)
        const key = await unlockSecurityKey(parse(fileFrom(fits)), null)
        assert.ok(key.serialized.includes(Buffer.alloc(1024, 0x6b)), name)
        const over = draftOf(name)
        over.key!.keyHandle = Buffer.alloc(1025, 0x6b)
        await refusedAs(fileFrom(over), 'bad-key-file', /key handle is longer than 1024 bytes/)
        const far = draftOf(name)
        far.key!.keyHandle = Buffer.alloc(40000, 0x6b)
        await refusedAs(fileFrom(far), 'bad-key-file', /key handle is longer than 1024 bytes/)
    }

    // Application: 255 bytes, and it starts with "ssh:"
    const application = (name: Buffer|string): Buffer => {
        const draft = draftOf('id_ed25519_sk')
        draft.key!.application = Buffer.from(name)
        return fileFrom(draft)
    }
    const longest = 'ssh:' + 'a'.repeat(251)
    for (const name of [longest, 'ssh:example.org']) {
        assert.ok((await unlockSecurityKey(parse(application(name)), null)).serialized.includes(str(name)))
    }
    await refusedAs(application(longest + 'a'), 'bad-key-file', /longer than 255 bytes/)
    await refusedAs(application('ssh:' + 'a'.repeat(5000)), 'bad-key-file', /longer than 255 bytes/)
    for (const name of ['', 'ssh', 'SSH:', 'Ssh:example', ' ssh:', 'xssh:', 'example.org', 'https://example.org', 'webauthn.io', 's\0sh:']) {
        await refusedAs(application(name), 'bad-application', /does not start with "ssh:"/)
    }
})

test('parser: what is decrypted on the way is zero-filled, whether it works out or not', { timeout: 60000 }, async () => {
    // The same module with its collaborators watched: every buffer that holds the passphrase, the derived
    // key and IV or the decrypted private section is noted when it is made
    const realWire = loader.load('securityKey/wire')
    let seen: { what: string, buffer: Buffer, hadContent: boolean }[] = []
    const note = (what: string, buffer: Buffer): Buffer => {
        seen.push({ what, buffer, hadContent: buffer.some(byte => byte !== 0) })
        return buffer
    }
    const watched = createLoader({
        crypto: {
            __esModule: true,
            createHash,
            createDecipheriv: (name: string, key: Buffer, iv: Buffer) => {
                note('cipher key', key)
                note('IV', iv)
                const decipher = createDecipheriv(name, key, iv)
                return {
                    setAutoPadding: (on: boolean) => decipher.setAutoPadding(on),
                    update: (data: Buffer) => note('decrypted', decipher.update(data)),
                    final: () => note('decrypted, last part', decipher.final()),
                }
            },
        },
        'securityKey/bcryptPbkdf': {
            bcryptPbkdf: async (passphrase: Buffer, salt: Buffer, keyLength: number, rounds: number, signal?: AbortSignal) => {
                note('passphrase', passphrase)
                return note('derived key and IV', await bcryptPbkdf(passphrase, salt, keyLength, rounds, signal))
            },
        },
        'securityKey/wire': { ...realWire, wireReader: (data: Buffer) => realWire.wireReader(note('private section', data)) },
    }).load('securityKey/keyFile')

    async function run (contents: Buffer, passphrase: string|null, signal?: AbortSignal): Promise<any> {
        const file = watched.parseSecurityKeyFile(contents)
        assert.notEqual(file, null)
        seen = []
        try {
            return await watched.unlockSecurityKey(file, passphrase, signal)
        } catch (error) {
            checkError(error, watched.KeyFileError)
            return error
        }
    }
    const allZero = (parts: string[]): void => {
        assert.deepEqual(seen.map(x => x.what), parts)
        for (const { what, buffer, hadContent } of seen) {
            assert.ok(buffer.every(byte => byte === 0), `${what} was left as it was`)
            assert.equal(hadContent, what !== 'decrypted, last part', what)
        }
    }
    const DECRYPTION = ['passphrase', 'derived key and IV', 'cipher key', 'IV', 'decrypted', 'decrypted, last part', 'private section']

    // It works out
    const key = await run(fixture('keys/id_ecdsa_sk_pw_aes256-cbc'), PASSPHRASE)
    assert.equal(key.serialized.toString('hex'), keyBytes['id_ecdsa_sk_pw_aes256-cbc'].serialized)
    allZero(DECRYPTION)

    // A wrong passphrase
    assert.equal((await run(fixture('keys/id_ecdsa_sk_pw_aes256-cbc'), WRONG_PASSPHRASE)).code, 'wrong-passphrase')
    allZero(DECRYPTION)

    // The right passphrase for a file with something wrong inside
    for (const damage of [
        (draft: Draft): void => { draft.key!.keyHandle = Buffer.alloc(1025, 0x6b) },
        (draft: Draft): void => { draft.key!.application = latin1('webauthn.io') },
        (draft: Draft): void => { draft.key!.padding = Buffer.alloc(15, 0x20) },
    ]) {
        const draft = draftOf('id_ed25519_sk')
        damage(draft)
        await encrypt(draft, PASSPHRASE)
        assert.ok(['bad-key-file', 'bad-application'].includes((await run(fileFrom(draft), PASSPHRASE)).code))
        allZero(DECRYPTION)
    }

    // Stopped during the key derivation
    const parts = partsOf('id_ecdsa_sk_pw')
    parts.kdfOptions = bcryptOptions(parts, 1024)
    const controller = new AbortController()
    setTimeout(() => controller.abort(), 30)
    assert.equal((await run(fileFrom(parts), PASSPHRASE, controller.signal)).code, 'aborted')
    allZero(['passphrase'])

    // A file without a passphrase is read where it is, and stays as it was
    const contents = fixture('keys/id_ecdsa_sk')
    const section = Buffer.from(watched.parseSecurityKeyFile(contents).section)
    const open = await run(contents, null)
    assert.equal(open.serialized.toString('hex'), keyBytes.id_ecdsa_sk.serialized)
    assert.deepEqual(seen.map(x => x.what), ['private section'])
    assert.deepEqual(seen[0].buffer, section)
})

test('keyDisplayName strips control characters and paths', () => {
    const cases: [string, string][] = [
        ['id_ecdsa_sk', 'id_ecdsa_sk'],
        ['/home/someone/.ssh/id_ecdsa_sk', 'id_ecdsa_sk'],
        ['file:///home/someone/.ssh/id_ecdsa_sk', 'id_ecdsa_sk'],
        ['C:\\Users\\someone\\.ssh\\id_ed25519_sk', 'id_ed25519_sk'],
        ['C:\\Users\\someone/.ssh\\id_ed25519_sk', 'id_ed25519_sk'],
        ['vault://0123abcd', '0123abcd'],
        ['/home/someone/keys/', 'keys'],
        ['relative/key', 'key'],
        ['', ''],
        ['/', ''],
        ['\\\\', ''],
        ['\x1b[2J\x1b[31mid_ecdsa_sk\x07', '[2J[31mid_ecdsa_sk'],
        ['id_\r\necdsa\t_sk\0', 'id_ecdsa_sk'],
        ['a\x7fb\x80c\x9bd\x9fe', 'abcde'],
        ['dir/\x1b/key', 'key'],
        ['key/\x00', 'key'],
        ['schlüssel 鍵 🔑', 'schlüssel 鍵 🔑'],
        ['with spaces and (brackets)', 'with spaces and (brackets)'],
        ['a'.repeat(64), 'a'.repeat(64)],
        ['a'.repeat(65), 'a'.repeat(64)],
        ['/dir/' + 'b'.repeat(500), 'b'.repeat(64)],
        // 64 characters, not 64 UTF-16 units: no character is cut in half
        ['🔑'.repeat(70), '🔑'.repeat(64)],
        ['a' + '🔑'.repeat(70), 'a' + '🔑'.repeat(63)],
    ]
    for (const [name, expected] of cases) {
        assert.equal(keyDisplayName(name), expected, JSON.stringify(name))
    }
})

test('isSecurityKeyAlgorithm is true for sk- types and for nothing else', () => {
    for (const algorithm of [
        SK_ECDSA, SK_ED25519, 'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com', 'sk-ssh-ed25519-cert-v01@openssh.com', 'sk-future@openssh.com', 'sk-',
    ]) {
        assert.equal(isSecurityKeyAlgorithm(algorithm), true, algorithm)
    }
    for (const algorithm of [
        'ssh-ed25519', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-dss',
        'ssh-ed25519-cert-v01@openssh.com', 'ssh-rsa-cert-v01@openssh.com', 'rsa-sha2-256-cert-v01@openssh.com', 'rsa-sha2-512-cert-v01@openssh.com',
        'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'webauthn-sk-ecdsa-sha2-nistp256@openssh.com',
        '', 'sk', 'SK-ssh-ed25519@openssh.com', ' sk-ssh-ed25519@openssh.com', 'ssh-sk-ed25519', 'x-sk-',
    ]) {
        assert.equal(isSecurityKeyAlgorithm(algorithm), false, algorithm)
    }
    // Total: it is asked about whatever the binding reports
    for (const value of [undefined, null, 0, 5, true, {}, [], ['sk-'], { startsWith: () => true }, Buffer.from('sk-')]) {
        assert.equal(isSecurityKeyAlgorithm(value), false)
    }
})
