// A stand-in for ssh-sk-helper, for tests that need a real child process and no security key.
//
// It takes one argument, the scenario file. helpers/skHelperProgram.ts makes a program without arguments of it.
//
// Like the real helper it reads one request from stdin, checks it (version 5, every field, nothing after)
// and answers on stdout, with its log on stderr. Before it answers it appends one line of JSON to
// `<scenarioFile>.log` with what it saw: pid, scenario, args (what followed the scenario file), cwd, env and
// the request (provider, key type, flags, application, data and the whole frame in hex, pinPresent,
// pinLength, valid, problem). A line with a `note` says what happened later: a SIGTERM that was ignored, or
// an output that somebody has read to its end.
//
// The scenario file holds one scenario per line. Request number n plays line n, and the last line goes on
// for every later request. A request that is not valid is refused the way the real helper refuses it (a line
// on stderr, exit status 255, no reply), whatever the scenario.
//
//     sign                          a signature
//     sign-after <ms>               the same, after a wait
//     error <code> [stderr text]    an error reply with this code, e.g. 43, 60, 59, 4
//     pin <value>                   error 43 without a PIN or with another PIN, a signature with this one
//     hang [stubborn]               no answer, ever. stubborn: SIGTERM is ignored as well, and noted
//     crash <signal> [stderr text]  dies of this signal, e.g. SIGSEGV
//     exit <status> [stderr text]   no reply, this exit status
//     garbage                       bytes that are no reply
//     big-stdout <bytes>            this many bytes on stdout, and a note when all of them are read
//     big-stderr <bytes>            this many bytes on stderr, then a signature
//     long-signature <bytes>        a signature reply of this many bytes in all, e.g. 4096
//     reply-then-exit-1             a signature, then exit status 1
//     trailing-bytes                a signature with bytes after it
//     wrong-version                 a signature in a frame of version 6
//     escape-sequences              terminal escape sequences on stderr, then error 4
//
// In a stderr text \n ends a line.
//
// A signature is a real one when the key was made with OpenSSH's sk-dummy provider, as the keys under
// keys/ were: such a key carries its private key as its handle. For any other key it has the right shape
// and bytes that verify nowhere. Its flags byte says "touched" (0x01) when the key asks for a touch and
// "verified" (0x04) only after a PIN that the `pin` scenario took. Its counter is 0x12345678.

import { createHash, createPrivateKey, sign } from 'node:crypto'
import { appendFileSync, readFileSync, readSync, writeSync } from 'node:fs'

const VERSION = 5
const SK_ECDSA = 'sk-ecdsa-sha2-nistp256@openssh.com'
const SK_ED25519 = 'sk-ssh-ed25519@openssh.com'
const FLAG_PRESENT = 1
const FLAG_VERIFIED = 4
const COUNTER = 0x12345678
const CHUNK = 65536

const scenarioFile = process.argv[2]
const logFile = `${scenarioFile}.log`
const args = process.argv.slice(3)

function record (entry) {
    appendFileSync(logFile, `${JSON.stringify(entry)}\n`)
}

function note (what) {
    record({ note: what })
}

function pause (ms) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

// process.stdin and its like are left alone: they would make the pipes non-blocking, and then a large
// output would no longer wait for its reader
function readAll () {
    const chunks = []
    const buffer = Buffer.alloc(CHUNK)
    for (;;) {
        let n = 0
        try {
            n = readSync(0, buffer, 0, buffer.length, null)
        } catch (e) {
            if (e.code === 'EAGAIN') {
                pause(5)
                continue
            }
            if (e.code === 'EOF') {
                break
            }
            throw e
        }
        if (n === 0) {
            break
        }
        chunks.push(Buffer.from(buffer.subarray(0, n)))
    }
    return Buffer.concat(chunks)
}

function write (fd, data) {
    const bytes = typeof data === 'string' ? Buffer.from(data, 'latin1') : data
    let offset = 0
    while (offset < bytes.length) {
        try {
            offset += writeSync(fd, bytes, offset, Math.min(CHUNK, bytes.length - offset))
        } catch (e) {
            if (e.code === 'EAGAIN') {
                pause(5)
                continue
            }
            // Nobody reads any more: the driver has seen enough
            process.exit(141)
        }
    }
}

// The real helper ends its lines with CR LF
function log (text) {
    write(2, text.split('\\n').map(line => `${line}\r\n`).join(''))
}

function u32 (value) {
    const out = Buffer.alloc(4)
    out.writeUInt32BE(value)
    return out
}

function str (value) {
    const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value
    return Buffer.concat([u32(bytes.length), bytes])
}

function mpint (value) {
    let start = 0
    while (start < value.length - 1 && value[start] === 0) {
        start++
    }
    const digits = value.subarray(start)
    return str(digits[0] & 0x80 ? Buffer.concat([Buffer.alloc(1), digits]) : digits)
}

function reader (data) {
    let offset = 0
    const take = n => {
        if (n > data.length - offset) {
            throw new Error('incomplete message')
        }
        offset += n
        return data.subarray(offset - n, offset)
    }
    const string = () => take(take(4).readUInt32BE())
    return {
        u8: () => take(1)[0],
        u32: () => take(4).readUInt32BE(),
        string,
        // The real helper reads these as C strings and refuses a zero byte inside one
        text: () => {
            const bytes = string()
            if (bytes.includes(0)) {
                throw new Error('string contains a zero byte')
            }
            return bytes.toString('utf8')
        },
        left: () => data.length - offset,
    }
}

function parseKey (blob) {
    const r = reader(blob)
    const key = { type: r.text() }
    if (key.type === SK_ECDSA) {
        key.curve = r.text()
        key.point = r.string()
    } else if (key.type === SK_ED25519) {
        key.publicKey = r.string()
    } else {
        throw new Error(`Unsupported key type ${key.type}`)
    }
    key.application = r.text()
    key.flags = r.u8()
    key.handle = r.string()
    r.string()
    if (r.left() > 0) {
        throw new Error('trailing data in private key')
    }
    return key
}

/** Reads the request as ssh-sk-helper.c does. What is wrong with it, if anything, goes into `problem`. */
function parseRequest (stdin) {
    const request = { valid: false, problem: null, frameHex: stdin.toString('hex') }
    try {
        const outer = reader(stdin)
        const body = reader(outer.string())
        if (outer.left() > 0) {
            throw new Error('bytes after the request')
        }
        request.version = body.u8()
        if (request.version !== VERSION) {
            throw new Error(`unsupported version: received ${request.version}, expected ${VERSION}`)
        }
        request.type = body.u32()
        request.logOnStderr = body.u8()
        request.logLevel = body.u32()
        if (request.type !== 1) {
            throw new Error(`unsupported request type ${request.type}`)
        }
        const keyBlob = body.string()
        request.keyHex = keyBlob.toString('hex')
        request.provider = body.text()
        const data = body.string()
        request.dataHex = data.toString('hex')
        request.algorithm = body.text()
        request.compat = body.u32()
        const pin = body.text()
        request.pinPresent = pin.length > 0
        request.pinLength = Buffer.byteLength(pin)
        if (body.left() > 0) {
            throw new Error('trailing data in request')
        }
        const key = parseKey(keyBlob)
        request.keyType = key.type
        request.keyFlags = key.flags
        request.application = key.application
        request.valid = true
        return { request, key, data, pin }
    } catch (e) {
        request.problem = e.message
        return { request, key: null, data: null, pin: '' }
    }
}

function signature (key, data, flags) {
    const sha256 = bytes => createHash('sha256').update(bytes).digest()
    // What a security key signs: SHA256(application) || flags || counter || SHA256(message)
    const signed = Buffer.concat([sha256(Buffer.from(key.application, 'utf8')), Buffer.from([flags]), u32(COUNTER), sha256(data)])
    const tail = Buffer.concat([Buffer.from([flags]), u32(COUNTER)])
    if (key.type === SK_ED25519) {
        let raw = Buffer.alloc(64, 0x5a)
        if (key.handle.length === 64) {
            const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), key.handle.subarray(0, 32)])
            raw = sign(null, signed, createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }))
        }
        return Buffer.concat([str(SK_ED25519), str(raw), tail])
    }
    let rs = Buffer.alloc(64, 0x5a)
    if (key.handle.subarray(0, 10).toString('latin1') === '-----BEGIN') {
        rs = sign('sha256', signed, { key: createPrivateKey(key.handle.toString('latin1')), dsaEncoding: 'ieee-p1363' })
    }
    return Buffer.concat([str(SK_ECDSA), str(Buffer.concat([mpint(rs.subarray(0, 32)), mpint(rs.subarray(32))])), tail])
}

function frame (version, payload) {
    return str(Buffer.concat([Buffer.from([version]), payload]))
}

function signatureReply (parsed, version = VERSION, verified = false) {
    const flags = (parsed.key.flags & FLAG_PRESENT) | (verified ? FLAG_VERIFIED : 0)
    return frame(version, Buffer.concat([u32(1), str(signature(parsed.key, parsed.data, flags))]))
}

function errorReply (code) {
    return frame(VERSION, Buffer.concat([u32(0), u32(code)]))
}

function reply (bytes, status = 0) {
    log(`debug1: main: reply len ${bytes.length - 4}`)
    write(1, bytes)
    process.exit(status)
}

function hang () {
    setInterval(() => undefined, 1 << 30)
}

// Piece by piece, so that a size no pipe and no memory would hold costs nothing
function flood (fd, bytes) {
    const piece = Buffer.alloc(CHUNK, 0x78)
    for (let left = bytes; left > 0; left -= CHUNK) {
        write(fd, left < CHUNK ? piece.subarray(0, left) : piece)
    }
}

function play (scenario, parsed) {
    const [name, ...words] = scenario.split(' ')
    const rest = words.join(' ')
    const number = Number(words[0])
    switch (name) {
        case 'sign':
            return reply(signatureReply(parsed))
        case 'sign-after':
            return void setTimeout(() => reply(signatureReply(parsed)), number)
        case 'error':
            if (words.length > 1) {
                log(words.slice(1).join(' '))
            }
            return reply(errorReply(number))
        case 'pin':
            if (parsed.pin !== rest) {
                log('debug1: sshsk_sign: sk_sign failed with code -3')
                return reply(errorReply(43))
            }
            return reply(signatureReply(parsed, VERSION, true))
        case 'hang':
            return hang()
        case 'crash':
            if (words.length > 1) {
                log(words.slice(1).join(' '))
            }
            process.kill(process.pid, words[0])
            return hang()
        case 'exit':
            if (words.length > 1) {
                log(words.slice(1).join(' '))
            }
            return process.exit(number)
        case 'garbage':
            write(1, 'this is no reply\n')
            return process.exit(0)
        case 'big-stdout':
            flood(1, number)
            note('all was read')
            return process.exit(0)
        case 'big-stderr':
            flood(2, number)
            write(2, '\r\n')
            return reply(signatureReply(parsed))
        case 'long-signature':
            // 13 bytes go before the signature: frame length, version, reply type, string length
            return reply(frame(VERSION, Buffer.concat([u32(1), str(Buffer.alloc(number - 13, 0x5a))])))
        case 'reply-then-exit-1':
            return reply(signatureReply(parsed), 1)
        case 'trailing-bytes':
            return reply(Buffer.concat([signatureReply(parsed), Buffer.from('more')]))
        case 'wrong-version':
            return reply(signatureReply(parsed, VERSION + 1))
        case 'escape-sequences':
            write(2, [
                '\x1b[2J\x1b[H\x1b[1;31mred alert\x1b[0m',
                '\x1b]0;a new window title\x07after the title',
                '\x1b]52;c;c2VjcmV0\x1b\\after the clipboard',
                '\x9b31mafter a one-byte CSI',
                'caf\xc3\xa9 \xe2\x80\xaeright to left',
                'bell\x07 backspace\x08 delete\x7f zero\x00 tab\tend',
                'debug1: \x1b[31ma debug line\x1b[0m',
                'cursor up\x1b[A\x1bM and an unfinished one \x1b[12;',
            ].map(line => `${line}\r\n`).join(''))
            return reply(errorReply(4))
        default:
            log(`fake-sk-helper: unknown scenario "${scenario}"`)
            return process.exit(2)
    }
}

function main () {
    if (!scenarioFile) {
        log('fake-sk-helper: the first argument is the scenario file')
        process.exit(2)
    }
    const lines = readFileSync(scenarioFile, 'utf8').trim().split('\n')
    let earlier = 0
    try {
        earlier = readFileSync(logFile, 'utf8').split('\n').filter(line => line.includes('"request":')).length
    } catch {
        // The first request
    }
    const parsed = parseRequest(readAll())
    const scenario = lines[Math.min(earlier, lines.length - 1)]
    if (scenario === 'hang stubborn') {
        // Before the record: a test that has seen it may send the signal at once
        process.on('SIGTERM', () => note('SIGTERM ignored'))
    }
    record({ pid: process.pid, scenario, args, cwd: process.cwd(), env: process.env, request: parsed.request })
    if (!parsed.request.valid) {
        // fatal() in the real helper: one line, no reply
        log(parsed.request.problem)
        return process.exit(255)
    }
    log(`debug1: process_sign: ready to sign with key ${parsed.key.type === SK_ED25519 ? 'ED25519-SK' : 'ECDSA-SK'}, provider ${parsed.request.provider}: msg len ${parsed.data.length}, compat 0x${parsed.request.compat.toString(16)}`)
    return play(scenario, parsed)
}

main()
