import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, afterEach, test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'
import { alive, createHelperProgram } from './helpers/skHelperProgram.ts'
import type { HelperProgram } from './helpers/skHelperProgram.ts'
import { verifies } from './helpers/skSignature.ts'

const loader = createLoader()
const sk = loader.load('securityKey/skHelper')

const FIXTURES = new URL('./fixtures/securityKey/', import.meta.url)
const LOAD_SOURCE = new URL('./helpers/loadSource.ts', import.meta.url).href
const keys = JSON.parse(readFileSync(new URL('key-bytes.json', FIXTURES), 'utf8'))
const frames = JSON.parse(readFileSync(new URL('helper-frames.json', FIXTURES), 'utf8'))
const DATA = Buffer.from('what the server wants signed')
// A helper is a Unix program, and the stand-in is run the same way
const noProcesses = process.platform === 'win32' ? 'needs a Unix child process' : false
/** What only a hang can reach. The machine may be busy. */
const PATIENCE_MS = 60000

const scratch = mkdtempSync(join(tmpdir(), 'tabby-sk-helper-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const serialized = (name: string): Buffer => Buffer.from(keys[name].serialized, 'hex')
const request = (name: string, pin: Buffer|null = null, data: Buffer = DATA): any => ({ key: serialized(name), keyType: keys[name].type, data, pin })
const never = (): AbortSignal => new AbortController().signal

/** The helper writes CR LF. The sample files have LF, so that Git leaves them alone. */
function stderrSample (name: string): string {
    return readFileSync(new URL(`stderr/${name}`, FIXTURES), 'latin1').replace(/\r?\n/g, '\r\n')
}

const programs: HelperProgram[] = []
function helper (...scenario: string[]): HelperProgram {
    const program = createHelperProgram(scratch, ...scenario)
    programs.push(program)
    return program
}
const backendFor = (program: HelperProgram): any => sk.createSkHelperBackend({ helperPath: program.path, provider: 'internal' })

/** One request to a stand-in that plays `line`. */
async function play (line: string, pin: Buffer|null = null, keyName = 'id_ed25519_sk'): Promise<any> {
    const program = helper(line)
    const result = await backendFor(program).sign(request(keyName, pin), never())
    return { result, records: program.records() }
}

async function waitFor (what: string, check: () => boolean): Promise<void> {
    const until = Date.now() + PATIENCE_MS
    while (!check()) {
        assert.ok(Date.now() < until, `timed out waiting for ${what}`)
        await new Promise(resolve => { setTimeout(resolve, 5) })
    }
}

// No test may leave a helper behind
afterEach(() => {
    assert.equal(sk.liveHelperCount(), 0, 'a helper is still tracked')
    for (const { pid } of programs.splice(0).flatMap(x => x.records())) {
        assert.equal(alive(pid), false, `helper process ${pid} is still running`)
    }
})

test('buildSignFrame gives the bytes that the real helper takes', () => {
    assert.ok(frames.requests.length >= 4)
    for (const r of frames.requests) {
        const pin = r.pin === null ? null : Buffer.from(r.pin, 'utf8')
        const frame = sk.buildSignFrame(serialized(r.key), r.provider, Buffer.from(r.data, 'hex'), pin)
        assert.equal(frame.toString('hex'), r.frame, r.name)
    }
})

// ---- the reply

test('parseHelperReply reads the recorded replies', () => {
    const seen = new Set<string>()
    for (const r of frames.replies) {
        const stdout = Buffer.from(r.stdout, 'hex')
        const reply = sk.parseHelperReply(stdout)
        seen.add(reply.type)
        assert.equal(reply.type, r.type, r.name)
        if (r.type === 'signature') {
            assert.equal(reply.signature.toString('hex'), r.signature, r.name)
        } else if (r.type === 'error') {
            assert.equal(reply.code, r.code, r.name)
        } else {
            assert.equal(typeof reply.why, 'string', r.name)
            assert.ok(reply.why.length > 0, r.name)
        }
    }
    assert.deepEqual([...seen].sort(), ['error', 'invalid', 'signature'])
})

// ---- what a run means

const exited = (code: number): any => ({ code, signal: null, spawnError: null })
const killed = (signal: string): any => ({ code: null, signal, spawnError: null })
const errorReply = (code: number): any => ({ type: 'error', code })
const SIGNATURE = { type: 'signature', signature: Buffer.from('00', 'hex') }
const INVALID = { type: 'invalid', why: 'for the test' }

// [what, reply, exit, stderr sample or text, PIN sent, the reason]
const CLASSIFIED: [string, any, any, string, boolean, string|null][] = [
    ['a signature', SIGNATURE, exited(0), 'signed.txt', false, null],
    ['a signature and a line from the provider', SIGNATURE, exited(0), 'signed-with-provider-noise.txt', true, null],
    ['43 and the token said no', errorReply(43), exited(0), 'operation-denied.txt', false, 'denied'],
    ['43 and the token said no, PIN sent', errorReply(43), exited(0), 'operation-denied-with-pin.txt', true, 'denied'],
    ['43, no PIN sent', errorReply(43), exited(0), 'pin-required.txt', false, 'pin-required'],
    ['43, no PIN sent, key made with verify-required', errorReply(43), exited(0), 'pin-required-verify-key.txt', false, 'pin-required'],
    ['43, PIN sent', errorReply(43), exited(0), 'pin-invalid.txt', true, 'pin-invalid'],
    ['43 with nothing on stderr, PIN sent', errorReply(43), exited(0), '', true, 'pin-invalid'],
    ['43 with nothing on stderr, no PIN sent', errorReply(43), exited(0), '', false, 'pin-required'],
    ['60', errorReply(60), exited(0), 'no-token.txt', false, 'no-token'],
    ['60, a token without the key', errorReply(60), exited(0), 'key-on-no-token.txt', false, 'no-token'],
    ['60, another program has the token', errorReply(60), exited(0), 'busy.txt', false, 'busy'],
    ['60, a token without the key and one that does not answer', errorReply(60), exited(0), 'debug1: sk_probe: 2 device(s) detected\r\ndebug1: sk_try: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS\r\ndebug1: sk_try: fido_dev_get_assert: FIDO_ERR_RX\r\n', false, 'busy'],
    ['60, two tokens without the key', errorReply(60), exited(0), 'debug1: sk_probe: 2 device(s) detected\r\ndebug1: sk_try: fido_dev_get_assert: FIDO_ERR_INVALID_CREDENTIAL\r\ndebug1: sk_try: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS\r\n', false, 'no-token'],
    ['60 with nothing on stderr', errorReply(60), exited(0), '', false, 'no-token'],
    ['59', errorReply(59), exited(0), 'unsupported-option.txt', false, 'unsupported'],
    ['4, helper without a built-in provider', errorReply(4), exited(0), 'no-internal-provider.txt', false, 'no-internal-provider'],
    ['4, provider file missing', errorReply(4), exited(0), 'provider-missing.txt', false, 'provider-not-loaded'],
    ['4, provider file is no provider', errorReply(4), exited(0), 'provider-not-a-provider.txt', false, 'provider-not-loaded'],
    ['4, only the first provider line', errorReply(4), exited(0), 'lib_contains_symbol: open /x: Permission denied\r\n', false, 'provider-not-loaded'],
    ['4, only the second provider line', errorReply(4), exited(0), 'provider /x is not an OpenSSH FIDO library\r\n', false, 'provider-not-loaded'],
    ['4, PIN attempts used up until the token is plugged in again', errorReply(4), exited(0), 'pin-auth-blocked.txt', true, 'pin-auth-blocked'],
    ['4, PIN blocked', errorReply(4), exited(0), 'pin-blocked.txt', true, 'pin-blocked'],
    ['4, no PIN set', errorReply(4), exited(0), 'pin-not-set.txt', false, 'pin-not-set'],
    ['4, nobody touched the token', errorReply(4), exited(0), 'user-action-timeout.txt', false, 'touch-timeout'],
    ['4, the token gave up waiting', errorReply(4), exited(0), 'action-timeout.txt', false, 'touch-timeout'],
    ['4, another libfido2 error', errorReply(4), exited(0), 'no-credentials.txt', false, 'failed'],
    ['4, a provider error', errorReply(4), exited(0), 'provider-error.txt', false, 'failed'],
    ['4 with nothing on stderr', errorReply(4), exited(0), '', false, 'failed'],
    ['44', errorReply(44), exited(0), 'provider-bad-permissions.txt', false, 'failed'],
    ['10', errorReply(10), exited(0), '', true, 'failed'],
    ['an error code nobody knows', errorReply(4000), exited(0), '', false, 'failed'],
    ['no reply, exit 255, the provider cannot be loaded', null, exited(255), 'provider-dlopen-failed.txt', false, 'provider-not-loaded'],
    ['no reply, exit 255, the provider is not found', null, exited(255), 'provider-dlopen-not-found.txt', false, 'provider-not-loaded'],
    ['no reply, exit 255, the provider is for another processor', null, exited(255), 'provider-wrong-architecture.txt', false, 'provider-not-loaded'],
    ['no reply, exit 255, the request was refused', null, exited(255), 'request-refused.txt', false, 'no-reply'],
    ['no reply, exit 255, nothing on stderr', null, exited(255), '', false, 'no-reply'],
    ['no reply, exit 3', null, exited(3), 'provider-exit3.txt', false, 'no-reply'],
    ['no reply, exit 0', null, exited(0), '', false, 'no-reply'],
    ['no reply, exit 127, a library of the helper is missing', null, exited(127), 'loader-missing-library.txt', false, 'no-reply'],
    ['no reply, the dlopen text and another exit status', null, exited(1), 'provider-dlopen-failed.txt', false, 'no-reply'],
    ['no reply, killed by a signal', null, killed('SIGSEGV'), 'provider-crashed.txt', false, 'crashed'],
    ['no reply, killed by dyld', null, killed('SIGABRT'), 'loader-dyld.txt', false, 'crashed'],
    ['the helper was not started', null, { code: null, signal: null, spawnError: 'ENOENT' }, '', false, 'not-started'],
    ['a reply nobody can read', INVALID, exited(0), '', false, 'garbage'],
    ['a reply nobody can read, exit 255', INVALID, exited(255), '', false, 'garbage'],
    ['a signature, then exit 1', SIGNATURE, exited(1), 'signed.txt', false, 'garbage'],
    ['a signature, then killed', SIGNATURE, killed('SIGKILL'), 'signed.txt', false, 'crashed'],
    ['a reply nobody can read, then killed', INVALID, killed('SIGBUS'), '', false, 'crashed'],
    // An error reply says what it says, whatever happens to the helper afterwards
    ['43, then exit 1', errorReply(43), exited(1), '', false, 'pin-required'],
    ['60, then killed', errorReply(60), killed('SIGPIPE'), '', false, 'no-token'],
    // The rows are tried from the top
    ['43 with the denied line wins over the PIN', errorReply(43), exited(0), 'debug1: x: FIDO_ERR_OPERATION_DENIED\r\ndebug1: y: FIDO_ERR_PIN_INVALID\r\n', true, 'denied'],
    ['4: no built-in provider wins over a token error', errorReply(4), exited(0), 'internal security key support not enabled\r\ndebug1: x: FIDO_ERR_PIN_BLOCKED\r\n', false, 'no-internal-provider'],
    ['4: the provider wins over a token error', errorReply(4), exited(0), 'provider /x is not an OpenSSH FIDO library\r\ndebug1: x: FIDO_ERR_PIN_BLOCKED\r\n', false, 'provider-not-loaded'],
    ['4: the two kinds of blocked PIN', errorReply(4), exited(0), 'debug1: x: FIDO_ERR_PIN_BLOCKED\r\ndebug1: y: FIDO_ERR_PIN_AUTH_BLOCKED\r\n', true, 'pin-auth-blocked'],
    ['4: a blocked PIN wins over a missing one', errorReply(4), exited(0), 'debug1: x: FIDO_ERR_PIN_NOT_SET\r\ndebug1: y: FIDO_ERR_PIN_BLOCKED\r\n', true, 'pin-blocked'],
    ['4: a missing PIN wins over a timeout', errorReply(4), exited(0), 'debug1: x: FIDO_ERR_ACTION_TIMEOUT\r\ndebug1: y: FIDO_ERR_PIN_NOT_SET\r\n', false, 'pin-not-set'],
    // A marker means something only beside its own code
    ['60 beside the line of a blocked PIN', errorReply(60), exited(0), 'debug1: x: FIDO_ERR_PIN_BLOCKED\r\n', false, 'no-token'],
    ['59 beside the denied line', errorReply(59), exited(0), 'operation-denied.txt', false, 'unsupported'],
    ['43 beside the line of a helper without a built-in provider', errorReply(43), exited(0), 'no-internal-provider.txt', false, 'pin-required'],
    ['44 beside the provider lines', errorReply(44), exited(0), 'provider-missing.txt', false, 'failed'],
    ['4 beside the denied line', errorReply(4), exited(0), 'operation-denied.txt', false, 'failed'],
    ['4 beside the dlopen line', errorReply(4), exited(0), 'provider-dlopen-failed.txt', false, 'failed'],
    ['a signature beside the lines of an error', SIGNATURE, exited(0), 'pin-blocked.txt', false, null],
]

test('classifyHelperResult follows the table', () => {
    const reasons = new Set<string|null>()
    for (const [what, reply, exit, stderr, pinSent, reason] of CLASSIFIED) {
        const text = stderr.endsWith('.txt') ? stderrSample(stderr) : stderr
        assert.equal(sk.classifyHelperResult(reply, exit, text, pinSent), reason, what)
        reasons.add(reason)
    }
    // Every reason that a reply or an exit can give. 'aborted' is the driver's own.
    assert.deepEqual([...reasons].map(String).sort(), [
        'busy', 'crashed', 'denied', 'failed', 'garbage', 'no-internal-provider', 'no-reply', 'no-token', 'not-started', 'null',
        'pin-auth-blocked', 'pin-blocked', 'pin-invalid', 'pin-not-set', 'pin-required', 'provider-not-loaded',
        'touch-timeout', 'unsupported',
    ])
})

test('cleanHelperLog lets no escape sequence and no control character through', () => {
    const nasty = [
        '\x1b[2J\x1b[H\x1b[1;31mred alert\x1b[0m',
        '\x1b]0;a new window title\x07after the title',
        '\x1b]52;c;c2VjcmV0\x1b\\after the clipboard',
        '\x9b31mafter a one-byte CSI',
        'caf\xc3\xa9 \xe2\x80\xaeright to left',
        'bell\x07 backspace\x08 delete\x7f zero\x00 tab\tend',
        'debug1: \x1b[31ma debug line\x1b[0m',
        '\x1b[31mdebug1: a debug line behind a colour\x1b[0m',
        'cursor up\x1b[A\x1bM and an unfinished one \x1b[12;',
    ].join('\r\n')
    assert.equal(sk.cleanHelperLog(nasty),
        'red alert; after the title; after the clipboard; after a one-byte CSI; caf right to left; bell backspace delete zero tabend; cursor up and an unfinished one 12;')
    const everyByte = Buffer.from(Array.from({ length: 256 }, (_, i) => i)).toString('latin1')
    for (const text of [nasty, everyByte, everyByte.repeat(3), `\x1b${everyByte}`, `\x1b]${everyByte}`, `\x1b[${everyByte}`]) {
        assert.match(sk.cleanHelperLog(text), /^[\x20-\x7e]*$/)
    }
    assert.equal(sk.cleanHelperLog('\u2028line\u2029separators \ud83d\ude00'), 'lineseparators')
})

// ---- the driver, against a spawn that the test controls

interface FakeSpawn { spawn: (command: string, args: string[], options: any) => any, spawned: any[] }

function fakeSpawn (pidOf: (n: number) => number|undefined = n => 4242 + n): FakeSpawn {
    const spawned: any[] = []
    const stream = (): any => Object.assign(new EventEmitter(), { destroyed: false, destroy () { this.destroyed = true } })
    const spawn = (command: string, args: string[], options: any): any => {
        const child: any = new EventEmitter()
        child.pid = pidOf(spawned.length)
        child.signals = []
        child.kill = (signal: string): boolean => {
            child.signals.push(signal)
            return true
        }
        child.stdin = Object.assign(stream(), {
            written: [],
            ended: false,
            write (data: Buffer, done: () => void) {
                this.written.push({ data, done })
                return true
            },
            end () { this.ended = true },
        })
        child.stdout = stream()
        child.stderr = stream()
        child.ends = (code: number|null, signal: string|null): void => {
            child.emit('exit', code, signal)
            child.emit('close', code, signal)
        }
        spawned.push({ command, args, options, child })
        return child
    }
    return { spawn, spawned }
}

/** The driver with child_process replaced. The process hook of this copy is taken off again at the end. */
function withFakeSpawn (t: any, pidOf?: (n: number) => number|undefined): { driver: any, cp: FakeSpawn } {
    const cp = fakeSpawn(pidOf)
    const driver = createLoader({ child_process: cp }).load('securityKey/skHelper')
    t.after(() => {
        assert.equal(driver.liveHelperCount(), 0)
        process.removeListener('exit', driver.killAllHelpers)
    })
    return { driver, cp }
}

const GOOD_REPLY = Buffer.from(frames.replies[0].stdout, 'hex')

test('the frame is zero-filled when it has been written', async t => {
    const { driver, cp } = withFakeSpawn(t)
    const pin = Buffer.from('271828-canary-pin')
    const answer = driver.createSkHelperBackend({ helperPath: '/helper', provider: 'internal' }).sign(request('id_ecdsa_sk_verify', pin), never())
    const { child } = cp.spawned[0]
    const { data: frame, done } = child.stdin.written[0]
    assert.ok(frame.includes(pin), 'the PIN travels in the frame')
    done()
    assert.ok(frame.every((byte: number) => byte === 0), 'the frame is cleared in the write callback')
    assert.equal(pin.toString(), '271828-canary-pin', 'the PIN buffer belongs to the caller')
    child.stdout.emit('data', GOOD_REPLY)
    child.ends(0, null)
    assert.equal((await answer).ok, true)
})

test('the helper runs in /, without arguments and without a shell, and gets no variable of Tabby\'s own', async t => {
    const { driver, cp } = withFakeSpawn(t)
    const answer = driver.createSkHelperBackend({ helperPath: '/helper', provider: 'internal' }).sign(request('id_ed25519_sk'), never())
    const [{ command, args, options, child }] = cp.spawned
    assert.deepEqual([command, args, options.cwd, options.shell], ['/helper', [], '/', false])
    assert.deepEqual(options.env, driver.helperEnvironment(process.env))
    child.stdout.emit('data', GOOD_REPLY)
    child.ends(0, null)
    assert.equal((await answer).ok, true)

    const own = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' }
    assert.deepEqual(driver.helperEnvironment({}), own)
    assert.deepEqual(driver.helperEnvironment({
        HOME: '/home/lab', TMPDIR: '/var/tmp/lab', PATH: '/evil', LANG: 'de_DE.UTF-8', LC_ALL: 'de_DE.UTF-8', LD_LIBRARY_PATH: '/evil', DYLD_LIBRARY_PATH: '/evil',
        FIDO_DEBUG: '1', SSH_ASKPASS: '/evil', SSH_AUTH_SOCK: '/evil', SSH_SK_PROVIDER: '/evil', ANYTHING_ELSE: 'x',
    }), { ...own, HOME: '/home/lab', TMPDIR: '/var/tmp/lab' })
})

test('a PIN is in the frame, and not in the arguments or the environment', { skip: noProcesses }, async () => {
    const pin = Buffer.from('8675309-canary-pin')
    const program = helper('pin 8675309-canary-pin')
    const backend = backendFor(program)
    const answer = backend.sign(request('id_ecdsa_sk_verify', pin), never())
    // The caller clears its PIN when it likes. The request was made when sign was called.
    pin.fill(0)
    const result = await answer
    assert.equal(result.ok, true)
    assert.equal(verifies('id_ecdsa_sk_verify', result.signature, DATA), true)
    assert.equal(result.signature.subarray(-5).toString('hex'), '0512345678', 'touched and verified')
    const [record, ...more] = program.records()
    assert.equal(more.length, 0)
    assert.deepEqual([record.request.pinPresent, record.request.pinLength], [true, 18])
    assert.ok(record.request.frameHex.includes(Buffer.from('8675309-canary-pin').toString('hex')), 'the PIN is in the frame')
    assert.equal(record.request.frameHex, sk.buildSignFrame(serialized('id_ecdsa_sk_verify'), 'internal', DATA, Buffer.from('8675309-canary-pin')).toString('hex'))
    const outside = JSON.stringify({ args: record.args, env: record.env, cwd: record.cwd })
    assert.ok(!outside.includes('8675309'), 'no PIN in the arguments or the environment')
    assert.ok(!JSON.stringify(result).includes('8675309'))
})

// [scenario, PIN sent, the reason, the detail]
const PLAYED: [string, boolean, string, string|RegExp][] = [
    ['error 43', false, 'pin-required', ''],
    ['error 43', true, 'pin-invalid', ''],
    ['error 43 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_OPERATION_DENIED', false, 'denied', ''],
    ['error 43 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_OPERATION_DENIED', true, 'denied', ''],
    ['error 60', false, 'no-token', ''],
    ['error 59', false, 'unsupported', ''],
    ['error 4', false, 'failed', ''],
    ['error 4 internal security key support not enabled', false, 'no-internal-provider', 'internal security key support not enabled'],
    ['error 4 lib_contains_symbol: open /x/y.so: No such file or directory\\nprovider /x/y.so is not an OpenSSH FIDO library', false, 'provider-not-loaded',
        'lib_contains_symbol: open /x/y.so: No such file or directory; provider /x/y.so is not an OpenSSH FIDO library'],
    ['error 4 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_PIN_AUTH_BLOCKED', true, 'pin-auth-blocked', ''],
    ['error 4 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_PIN_BLOCKED', true, 'pin-blocked', ''],
    ['error 4 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_PIN_NOT_SET', false, 'pin-not-set', ''],
    ['error 4 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_USER_ACTION_TIMEOUT', false, 'touch-timeout', ''],
    ['error 4 debug1: ssh_sk_sign: fido_dev_get_assert: FIDO_ERR_ACTION_TIMEOUT', false, 'touch-timeout', ''],
    ['error 4 sk-lab: a line from the provider', false, 'failed', 'sk-lab: a line from the provider'],
    ['error 44', false, 'failed', ''],
    ['crash SIGKILL', false, 'crashed', 'killed by SIGKILL'],
    ['crash SIGTERM', false, 'crashed', 'killed by SIGTERM'],
    ['crash SIGKILL dyld[4242]: Library not loaded: /opt/homebrew/opt/libfido2/lib/libfido2.1.dylib', false, 'crashed', 'dyld[4242]: Library not loaded: /opt/homebrew/opt/libfido2/lib/libfido2.1.dylib'],
    ['exit 3', false, 'no-reply', 'exit status 3'],
    ['exit 0', false, 'no-reply', 'exit status 0'],
    ['exit 255', false, 'no-reply', 'exit status 255'],
    ['exit 255 ssh-sk-helper: trailing data in request', false, 'no-reply', 'ssh-sk-helper: trailing data in request'],
    ['exit 255 Provider "/x/y.so" dlopen failed: /x/y.so: file too short', false, 'provider-not-loaded', 'Provider "/x/y.so" dlopen failed: /x/y.so: file too short'],
    ['exit 1 Provider "/x/y.so" dlopen failed: /x/y.so: file too short', false, 'no-reply', 'Provider "/x/y.so" dlopen failed: /x/y.so: file too short'],
    ['garbage', false, 'garbage', /^unreadable reply: a frame of \d+ bytes announced, 13 received$/],
    ['reply-then-exit-1', false, 'garbage', 'unreadable reply: exit status 1 after a signature'],
    ['trailing-bytes', false, 'garbage', /^unreadable reply: a frame of \d+ bytes announced, \d+ received$/],
    ['wrong-version', false, 'garbage', 'unreadable reply: protocol version 6'],
    ['big-stdout 4096', false, 'garbage', /^unreadable reply: a frame of \d+ bytes announced, 4092 received$/],
    ['big-stdout 4097', false, 'garbage', 'unreadable reply: more than 4096 bytes'],
    ['big-stdout 1048576', false, 'garbage', 'unreadable reply: more than 4096 bytes'],
    ['long-signature 4097', false, 'garbage', 'unreadable reply: more than 4096 bytes'],
    ['escape-sequences', false, 'failed',
        'red alert; after the title; after the clipboard; after a one-byte CSI; caf right to left; bell backspace delete zero tabend; cursor up and an unfinished one 12;'],
]

test('every scenario of the stand-in gives its reason', { skip: noProcesses }, async () => {
    for (const [line, withPin, reason, detail] of PLAYED) {
        const { result, records } = await play(line, withPin ? Buffer.from('123456') : null)
        const what = `${line}${withPin ? ' (PIN sent)' : ''}`
        assert.deepEqual([result.ok, result.reason], [false, reason], what)
        if (typeof detail === 'string') {
            assert.equal(result.detail, detail, what)
        } else {
            assert.match(result.detail, detail, what)
        }
        assert.match(result.detail, /^[\x20-\x7e]{0,300}$/, what)
        assert.equal(records.length, 1, `${what}: one process`)
        assert.equal(records[0].request.valid, true, what)
    }
    for (const line of ['sign', 'sign-after 150', 'big-stderr 10485760', 'long-signature 4096']) {
        const { result } = await play(line)
        assert.equal(result.ok, true, line)
    }
})

test('a flood on stdout stops the helper and is not kept', { skip: noProcesses }, async () => {
    const before = process.memoryUsage().rss
    const program = helper('big-stdout 68719476736')
    const result = await backendFor(program).sign(request('id_ed25519_sk'), never())
    assert.deepEqual([result.ok, result.reason], [false, 'garbage'])
    await waitFor('the helper to be gone', () => !alive(program.records()[0].pid))
    assert.deepEqual(program.notes(), [], 'the helper was stopped, not read to the end')
    assert.ok(process.memoryUsage().rss - before < 256 * 1024 * 1024, 'the output was not kept')
})

test('abort: a waiting helper is stopped, and killed if it does not listen', { skip: noProcesses }, async () => {
    for (const line of ['hang', 'hang stubborn']) {
        const program = helper(line)
        const backend = backendFor(program)
        const control = new AbortController()
        const answer = backend.sign(request('id_ed25519_sk'), control.signal)
        await waitFor('the helper to read its request', () => program.records().length === 1)
        const { pid } = program.records()[0]
        if (line === 'hang stubborn') {
            process.kill(pid, 'SIGTERM')
            await waitFor('the helper to ignore a SIGTERM', () => program.notes().length === 1)
        }
        assert.equal(alive(pid), true)
        control.abort()
        const result = await answer
        assert.deepEqual([result.ok, result.reason], [false, 'aborted'], line)
        assert.equal(sk.liveHelperCount(), 1, `${line}: the answer does not wait for the process`)
        await backend.idle()
        assert.equal(alive(pid), false)
        assert.equal(sk.liveHelperCount(), 0)
    }
})

test('a helper does not outlive the process that started it', { skip: noProcesses }, async () => {
    const program = helper('hang stubborn')
    const script = join(scratch, 'leaves-a-helper.mjs')
    writeFileSync(script, `
        import { existsSync } from 'node:fs'
        import { createLoader } from ${JSON.stringify(LOAD_SOURCE)}
        const sk = createLoader().load('securityKey/skHelper')
        const backend = sk.createSkHelperBackend({ helperPath: ${JSON.stringify(program.path)}, provider: 'internal' })
        void backend.sign({ key: Buffer.from(${JSON.stringify(keys.id_ed25519_sk.serialized)}, 'hex'), keyType: 'sk-ssh-ed25519@openssh.com', data: Buffer.from('x'), pin: null }, new AbortController().signal)
        // Leave as soon as the helper is up, without stopping it
        setInterval(() => {
            if (existsSync(${JSON.stringify(`${program.path}.scenario.log`)})) {
                process.exit(0)
            }
        }, 5)
    `)
    const parent = spawn(process.execPath, ['--experimental-strip-types', '--no-warnings', script], { stdio: ['ignore', 'ignore', 'pipe'] })
    const stderr: Buffer[] = []
    parent.stderr.on('data', chunk => stderr.push(chunk))
    const status = await new Promise(resolve => parent.on('close', resolve))
    assert.equal(status, 0, Buffer.concat(stderr).toString())
    const { pid } = program.records()[0]
    try {
        await waitFor('the helper to be gone', () => !alive(pid))
    } finally {
        if (alive(pid)) {
            process.kill(pid, 'SIGKILL')
        }
    }
})

test('a helper that cannot be started is told apart from one that failed', { skip: noProcesses }, async () => {
    const pin = Buffer.from('123456')
    const missing = sk.createSkHelperBackend({ helperPath: join(scratch, 'no-such-helper'), provider: 'internal' })
    const notStarted = await missing.sign(request('id_ecdsa_sk_verify', pin), never())
    assert.deepEqual([notStarted.ok, notStarted.reason, notStarted.detail], [false, 'not-started', 'ENOENT'])
    await missing.idle()
    const directory = await sk.createSkHelperBackend({ helperPath: scratch, provider: 'internal' }).sign(request('id_ed25519_sk'), never())
    assert.deepEqual([directory.ok, directory.reason, directory.detail], [false, 'not-started', 'EACCES'])
    const text = join(scratch, 'not-a-program')
    writeFileSync(text, 'no program\n', { mode: 0o644 })
    const notExecutable = await sk.createSkHelperBackend({ helperPath: text, provider: 'internal' }).sign(request('id_ed25519_sk'), never())
    assert.deepEqual([notExecutable.ok, notExecutable.reason, notExecutable.detail], [false, 'not-started', 'EACCES'])
    const empty = await sk.createSkHelperBackend({ helperPath: '', provider: 'internal' }).sign(request('id_ed25519_sk'), never())
    assert.deepEqual([empty.ok, empty.reason], [false, 'not-started'])
    assert.ok(empty.detail.length > 0)
})
