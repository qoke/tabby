// Runs ssh-sk-helper, the program OpenSSH itself uses to talk to a FIDO security key. One process per request:
// the request goes in on stdin, the reply comes back on stdout, the log on stderr. The protocol is the one of
// ssh-sk-client.c and ssh-sk-helper.c in the OpenSSH sources, at version 5 since OpenSSH 8.2.

import { ChildProcess, spawn } from 'child_process'
import type { SecurityKeyBackend, SecurityKeySignFailure, SecurityKeySignRequest, SecurityKeySignResult } from './backend'
import { wireReader } from './wire'

export const HELPER_PROTOCOL_VERSION = 5

const REQUEST_SIGN = 1
const REPLY_ERROR = 0
const REPLY_SIGN = 1
const LOG_DEBUG1 = 5
// What the helper puts in an error reply: OpenSSH's error number without its minus sign
const ERROR_INVALID_FORMAT = 4
const ERROR_PIN = 43
const ERROR_UNSUPPORTED = 59
const ERROR_NO_TOKEN = 60
const EXIT_FATAL = 255

const MAX_STDOUT_BYTES = 4096
const MAX_STDERR_BYTES = 65536
const MAX_LOG_CHARACTERS = 300
const KILL_AFTER_MS = 500
// A helper that left a process behind which holds its pipes would otherwise never be seen to end
const PIPE_DRAIN_MS = 1000

const DEBUG_LINE = /^debug\d: /
const TOKENS_FOUND = /sk_probe: (\d+) device/
const NOT_ITS_KEY = /fido_dev_get_assert: FIDO_ERR_(?:NO_CREDENTIALS|INVALID_CREDENTIAL)/g
const LINE_END = /\r\n|\r|\n/
// CSI and OSC sequences whole, then any other escape with its final byte
const ESCAPE_SEQUENCE = /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|\u001b[ -/]*[0-~]?/g
const NOT_PRINTABLE = /[^\u0020-\u007e]/g

export interface SkHelperOptions {
    helperPath: string
    /** 'internal' or an absolute path. */
    provider: string
}

export type HelperReply =
    | { type: 'signature', signature: Buffer }
    /** The positive number in the reply, e.g. 43. */
    | { type: 'error', code: number }
    | { type: 'invalid', why: string }

export interface HelperExit { code: number|null, signal: string|null, spawnError: string|null }

/** Every helper process that has not exited yet, of every backend. */
const liveHelpers = new Set<ChildProcess>()
/** The helpers Tabby itself told to end. Their death is not a crash. */
const stoppedHelpers = new WeakSet<ChildProcess>()
let exitHooksSet = false

export function liveHelperCount (): number {
    return liveHelpers.size
}

/** For the moment the window goes away: no helper may be left waiting for a touch. */
export function killAllHelpers (): void {
    for (const child of liveHelpers) {
        stoppedHelpers.add(child)
        child.kill('SIGKILL')
    }
}

/** The whole environment of a helper. Nothing of Tabby's own gets through: no library path, no debug switch, no agent socket. */
export function helperEnvironment (base: Record<string, string|undefined>): Record<string, string> {
    const env: Record<string, string> = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' }
    for (const name of ['HOME', 'TMPDIR']) {
        const value = base[name]
        if (value) {
            env[name] = value
        }
    }
    return env
}

/**
 * The sign request, as one frame. The PIN is copied into the frame and nowhere else, so that zero-filling
 * the frame and the caller's buffer leaves no copy behind.
 */
export function buildSignFrame (serializedKey: Buffer, provider: string, data: Buffer, pin: Buffer|null): Buffer {
    const providerBytes = Buffer.from(provider, 'utf8')
    const pinLength = pin ? pin.length : 0
    // version, type, log to stderr, log level, key, provider, message, algorithm, compatibility flags, PIN
    const length = 1 + 4 + 1 + 4 + 4 + serializedKey.length + 4 + providerBytes.length + 4 + data.length + 4 + 4 + 4 + pinLength
    const frame = Buffer.alloc(4 + length)
    let offset = 0
    const u32 = (value: number): void => {
        offset = frame.writeUInt32BE(value, offset)
    }
    const u8 = (value: number): void => {
        offset = frame.writeUInt8(value, offset)
    }
    const str = (value: Buffer|null): void => {
        u32(value ? value.length : 0)
        offset += value ? value.copy(frame, offset) : 0
    }
    u32(length)
    u8(HELPER_PROTOCOL_VERSION)
    u32(REQUEST_SIGN)
    // The helper's own lines are the only way to tell its failures apart, so it logs to stderr, at debug level
    u8(1)
    u32(LOG_DEBUG1)
    str(serializedKey)
    str(providerBytes)
    str(data)
    str(null)
    u32(0)
    str(pin)
    return frame
}

/** Reads what the helper wrote to stdout: exactly one frame, or it is invalid. Never throws. */
export function parseHelperReply (stdout: Buffer): HelperReply {
    const invalid = (why: string): HelperReply => ({ type: 'invalid', why })
    if (stdout.length < 4) {
        return invalid(`${stdout.length} bytes`)
    }
    const length = stdout.readUInt32BE(0)
    if (length !== stdout.length - 4) {
        return invalid(`a frame of ${length} bytes announced, ${stdout.length - 4} received`)
    }
    try {
        const body = wireReader(stdout.subarray(4))
        const version = body.u8()
        if (version !== HELPER_PROTOCOL_VERSION) {
            return invalid(`protocol version ${version}`)
        }
        const type = body.u32()
        if (type !== REPLY_SIGN && type !== REPLY_ERROR) {
            return invalid(`reply type ${type}`)
        }
        const reply: HelperReply = type === REPLY_SIGN
            ? { type: 'signature', signature: Buffer.from(body.string()) }
            : { type: 'error', code: body.u32() }
        return body.remaining > 0 ? invalid(`${body.remaining} bytes left over`) : reply
    } catch {
        return invalid('the frame ends too early')
    }
}

/**
 * What an error reply with code 60 means. A security key that was found and did not say no is in use by another
 * program, or still waits for an earlier touch. A provider library does not log what it found.
 */
function classifyNoToken (stderr: string): SecurityKeySignFailure {
    const found = Number(TOKENS_FOUND.exec(stderr)?.[1] ?? 0)
    return found > (stderr.match(NOT_ITS_KEY)?.length ?? 0) ? 'busy' : 'no-token'
}

/** What an error reply with code 4 means. Only the helper's log lines tell. */
function classifyInvalidFormat (stderr: string): SecurityKeySignFailure {
    if (stderr.includes('internal security key support not enabled')) {
        return 'no-internal-provider'
    }
    if (stderr.includes('lib_contains_symbol') || stderr.includes('is not an OpenSSH FIDO library')) {
        return 'provider-not-loaded'
    }
    if (stderr.includes('FIDO_ERR_PIN_AUTH_BLOCKED')) {
        return 'pin-auth-blocked'
    }
    if (stderr.includes('FIDO_ERR_PIN_BLOCKED')) {
        return 'pin-blocked'
    }
    if (stderr.includes('FIDO_ERR_PIN_NOT_SET')) {
        return 'pin-not-set'
    }
    if (stderr.includes('FIDO_ERR_USER_ACTION_TIMEOUT') || stderr.includes('FIDO_ERR_ACTION_TIMEOUT')) {
        return 'touch-timeout'
    }
    return 'failed'
}

/**
 * What one helper run means. null means success. `reply` is null when the helper wrote nothing to stdout.
 * An error reply counts whatever the exit status is, as it does for OpenSSH's own client.
 */
export function classifyHelperResult (reply: HelperReply|null, exit: HelperExit, stderr: string, pinSent: boolean): SecurityKeySignFailure|null {
    if (exit.spawnError !== null) {
        return 'not-started'
    }
    if (reply?.type === 'error') {
        if (reply.code === ERROR_PIN) {
            if (stderr.includes('FIDO_ERR_OPERATION_DENIED')) {
                return 'denied'
            }
            return pinSent ? 'pin-invalid' : 'pin-required'
        }
        if (reply.code === ERROR_NO_TOKEN) {
            return classifyNoToken(stderr)
        }
        if (reply.code === ERROR_UNSUPPORTED) {
            return 'unsupported'
        }
        return reply.code === ERROR_INVALID_FORMAT ? classifyInvalidFormat(stderr) : 'failed'
    }
    if (exit.signal !== null) {
        return 'crashed'
    }
    if (reply === null) {
        return exit.code === EXIT_FATAL && stderr.includes('dlopen failed') ? 'provider-not-loaded' : 'no-reply'
    }
    // A signature from a helper that then failed is no signature
    return reply.type === 'signature' && exit.code === 0 ? null : 'garbage'
}

/** The helper's non-debug stderr lines, joined with '; ', printable ASCII only, 300 characters at most. */
export function cleanHelperLog (stderr: string): string {
    return stderr.split(LINE_END)
        .map(line => line.replace(ESCAPE_SEQUENCE, '').replace(NOT_PRINTABLE, '').trim())
        .filter(line => line !== '' && !DEBUG_LINE.test(line))
        .join('; ')
        .slice(0, MAX_LOG_CHARACTERS)
}

interface HelperOutput {
    stdout: Buffer
    /** The helper wrote more than a reply can hold and was stopped for it. */
    overflow: boolean
    /** Tabby told the helper to end. */
    stopped: boolean
    stderr: string
    exit: HelperExit
}

interface HelperRun {
    /** Resolves when the helper has ended, by itself or because it was stopped. Never rejects. */
    output: Promise<HelperOutput>
    /** Resolves when the process is gone. */
    gone: Promise<void>
    /** SIGTERM now, SIGKILL if the process is still there after KILL_AFTER_MS. A helper has no other way to be told. */
    stop: () => void
}

function errorCode (e: unknown): string {
    const code: unknown = (e as { code?: unknown }|null)?.code
    return typeof code === 'string' && code !== '' ? code : 'spawn failed'
}

function setExitHooks (): void {
    if (exitHooksSet) {
        return
    }
    exitHooksSet = true
    process.on('exit', killAllHelpers)
    // A window that is reloaded or closed does not always end its process
    if (typeof window !== 'undefined') {
        window.addEventListener('beforeunload', killAllHelpers)
    }
}

function start (helperPath: string) {
    return spawn(helperPath, [], {
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
        cwd: '/',
        env: helperEnvironment(process.env),
    })
}

function notStarted (spawnError: string): HelperOutput {
    return { stdout: Buffer.alloc(0), overflow: false, stopped: false, stderr: '', exit: { code: null, signal: null, spawnError } }
}

/** Why a program could not be started. Node says it in an 'error' event, after spawn() has returned. */
async function startError (child: ChildProcess): Promise<HelperOutput> {
    return new Promise(resolve => {
        // The pipes may be missing: Node makes none when it has no file descriptor left for them
        child.stdin?.on('error', () => undefined)
        child.stdout?.on('error', () => undefined)
        child.stderr?.on('error', () => undefined)
        child.on('error', e => {
            child.stdin?.destroy()
            child.stdout?.destroy()
            child.stderr?.destroy()
            resolve(notStarted(errorCode(e)))
        })
    })
}

/** Starts one helper process and writes `input` to it. `input` is zero-filled once it is written. */
function runHelper (helperPath: string, input: Buffer): HelperRun {
    const noProcess = (output: Promise<HelperOutput>): HelperRun => {
        input.fill(0)
        return { output, gone: Promise.resolve(), stop: () => undefined }
    }
    let child: ReturnType<typeof start>|null = null
    try {
        child = start(helperPath)
    } catch (e) {
        return noProcess(Promise.resolve(notStarted(errorCode(e))))
    }
    if (child.pid === undefined) {
        return noProcess(startError(child))
    }
    const helper = child
    const stdout: Buffer[] = []
    const stderr: Buffer[] = []
    let stdoutBytes = 0
    let stderrBytes = 0
    let overflow = false
    let exit: HelperExit|null = null
    let killTimer: ReturnType<typeof setTimeout>|null = null
    let drainTimer: ReturnType<typeof setTimeout>|null = null
    let resolveOutput: (output: HelperOutput) => void = () => undefined
    let resolveGone: () => void = () => undefined
    const output = new Promise<HelperOutput>(resolve => {
        resolveOutput = resolve
    })
    const gone = new Promise<void>(resolve => {
        resolveGone = resolve
    })

    const finish = (result: HelperExit): void => {
        if (drainTimer !== null) {
            clearTimeout(drainTimer)
        }
        input.fill(0)
        helper.stdin.destroy()
        helper.stdout.destroy()
        helper.stderr.destroy()
        resolveOutput({
            stdout: Buffer.concat(stdout),
            overflow,
            stopped: stoppedHelpers.has(helper),
            stderr: Buffer.concat(stderr).toString('latin1'),
            exit: result,
        })
    }
    const ended = (code: number|null, signal: string|null): HelperExit => {
        const result = { code, signal, spawnError: null }
        exit = result
        liveHelpers.delete(helper)
        if (killTimer !== null) {
            clearTimeout(killTimer)
        }
        resolveGone()
        return result
    }
    const stop = (): void => {
        if (exit !== null || stoppedHelpers.has(helper)) {
            return
        }
        stoppedHelpers.add(helper)
        helper.kill('SIGTERM')
        killTimer = setTimeout(() => helper.kill('SIGKILL'), KILL_AFTER_MS)
    }

    helper.stdout.on('data', (chunk: Buffer) => {
        if (overflow) {
            return
        }
        if (stdoutBytes + chunk.length > MAX_STDOUT_BYTES) {
            // Nothing a helper has to say is this long
            overflow = true
            stop()
            return
        }
        stdoutBytes += chunk.length
        stdout.push(chunk)
    })
    helper.stderr.on('data', (chunk: Buffer) => {
        // The rest is read and dropped, so that a talkative helper does not block on a full pipe
        if (stderrBytes < MAX_STDERR_BYTES) {
            const kept = chunk.subarray(0, MAX_STDERR_BYTES - stderrBytes)
            stderrBytes += kept.length
            stderr.push(kept)
        }
    })
    // A helper that dies before it has read its request gives EPIPE on stdin
    helper.stdin.on('error', () => undefined)
    helper.stdout.on('error', () => undefined)
    helper.stderr.on('error', () => undefined)

    liveHelpers.add(helper)
    setExitHooks()
    // Errors from here on are about signals that could not be sent. The process is still followed to its end.
    helper.on('error', () => undefined)
    helper.on('exit', (code, signal) => {
        const result = ended(code, signal)
        if (stoppedHelpers.has(helper)) {
            finish(result)
        } else {
            // What the helper wrote last may still be in the pipes. 'close' says when it is all here.
            drainTimer = setTimeout(() => finish(result), PIPE_DRAIN_MS)
        }
    })
    helper.on('close', (code, signal) => finish(exit ?? ended(code, signal)))
    helper.stdin.write(input, () => {
        input.fill(0)
    })
    helper.stdin.end()
    return { output, gone, stop }
}

function exitWords (exit: HelperExit): string {
    if (exit.spawnError !== null) {
        return exit.spawnError
    }
    return exit.signal === null ? `exit status ${exit.code}` : `killed by ${exit.signal}`
}

/** The driver's own words for a failure the helper said nothing about. */
function ownWords (reason: SecurityKeySignFailure, reply: HelperReply|null, exit: HelperExit): string {
    if (reason === 'garbage' && exit.signal === null) {
        const why = reply?.type === 'invalid' ? reply.why : `${exitWords(exit)} after a signature`
        return `unreadable reply: ${why}`
    }
    return reply?.type === 'error' ? `error ${reply.code}` : exitWords(exit)
}

const HELPER_FAILURES: readonly SecurityKeySignFailure[] = [
    'no-internal-provider', 'provider-not-loaded', 'not-started', 'crashed', 'no-reply', 'garbage',
]

function resultOf (out: HelperOutput, pinSent: boolean, elapsedMs: number): SecurityKeySignResult {
    const log = cleanHelperLog(out.stderr)
    if (out.overflow) {
        return { ok: false, reason: 'garbage', elapsedMs, detail: log || `unreadable reply: more than ${MAX_STDOUT_BYTES} bytes` }
    }
    if (out.stopped) {
        return { ok: false, reason: 'aborted', elapsedMs, detail: 'stopped with all helpers' }
    }
    const reply = out.stdout.length > 0 ? parseHelperReply(out.stdout) : null
    const reason = classifyHelperResult(reply, out.exit, out.stderr, pinSent)
    if (reason === null && reply?.type === 'signature') {
        return { ok: true, signature: reply.signature, elapsedMs }
    }
    const failure = reason ?? 'garbage'
    // A helper failure always says something. A refusal by the security key carries what the helper said, or nothing.
    const detail = log || (HELPER_FAILURES.includes(failure) ? ownWords(failure, reply, out.exit) : '')
    return { ok: false, reason: failure, elapsedMs, detail }
}

export function createSkHelperBackend (options: SkHelperOptions): SecurityKeyBackend {
    let alive = 0
    let idleWaiters: (() => void)[] = []

    const follow = (run: HelperRun): void => {
        alive++
        void run.gone.then(() => {
            alive--
            if (alive === 0) {
                const waiters = idleWaiters
                idleWaiters = []
                waiters.forEach(resolve => resolve())
            }
        })
    }

    const sign = async (request: SecurityKeySignRequest, signal: AbortSignal): Promise<SecurityKeySignResult> => {
        const started = performance.now()
        const elapsed = (): number => Math.round(performance.now() - started)
        if (signal.aborted) {
            return { ok: false, reason: 'aborted', elapsedMs: 0, detail: 'stopped before the helper was started' }
        }
        let run: HelperRun|null = null
        try {
            // The frame holds the PIN from here on. The caller's buffer is not read again.
            run = runHelper(options.helperPath, buildSignFrame(request.key, options.provider, request.data, request.pin))
        } catch {
            return { ok: false, reason: 'not-started', elapsedMs: elapsed(), detail: 'the request could not be made' }
        }
        const helper = run
        const pinSent = request.pin !== null && request.pin.length > 0
        follow(helper)
        return new Promise<SecurityKeySignResult>(resolve => {
            const onAbort = (): void => {
                // The answer does not wait for the process. idle() does.
                helper.stop()
                resolve({ ok: false, reason: 'aborted', elapsedMs: elapsed(), detail: 'stopped' })
            }
            signal.addEventListener('abort', onAbort, { once: true })
            void helper.output.then(out => {
                signal.removeEventListener('abort', onAbort)
                resolve(resultOf(out, pinSent, elapsed()))
            })
        })
    }

    return {
        description: options.helperPath,
        sign,
        idle: async () => alive === 0 ? undefined : new Promise<void>(resolve => {
            idleWaiters.push(resolve)
        }),
    }
}
