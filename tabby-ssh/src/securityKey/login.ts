// The security key step of one login: the token turn, the choice of a backend, the offer to the server,
// the signature, and whatever ends the step early. It answers with codes; the session glue makes the text.
//
// With russh 0.63 a sign request that gets no signature leaves the connection unusable. So the agent bridge
// answers every request, and every wait in here ends when a stop cause is set, the deadline being one.

import type { AgentBridge, AgentBridgeEvent, AgentBridgeOptions } from './agentBridge'
import type { ExpectedSignRequest } from './agentProtocol'
import type { SecurityKeyBackend, SecurityKeySignFailure, SecurityKeySignRequest, SecurityKeySignResult } from './backend'
import type { DiscoveryProblem } from './discovery'
import { SK_FLAG_TOUCH, SK_FLAG_VERIFY, UnlockedSecurityKey } from './keyFile'
import type { SecurityKeyEndReason, SecurityKeyPromptControl, SecurityKeyPromptState } from './prompt'
import type { TokenTurn, TokenTurns } from './tokenTurn'

export const LOGIN_BUDGET_MS = 100000
export const MIN_START_MS = 15000
export const OFFER_TURN_TIMEOUT_MS = 10000
export const PREFLIGHT_TIMEOUT_MS = 2000
export const FAST_MISS_MS = 1000
export const TOUCH_STATE_DELAY_MS = 400
export const HELPER_GONE_WAIT_MS = 2000
export const LAST_ANSWER_WAIT_MS = 5000

const PRESENCE_CHECK_DATA_BYTES = 32

export type ChosenBackend =
    /** absent: the security key is not plugged in. */
    | { ok: true, backend: SecurityKeyBackend, absent: boolean }
    | { ok: false, problem: DiscoveryProblem }

export type SecurityKeyDeclineReason = 'pin-invalid'|'pin-blocked'|'pin-auth-blocked'|'pin-not-set'|'failed-after-pin'
|'denied'|'unsupported'|'failed'|'helper-failed'|'contended'|'request-mismatch'|'no-panel-pin'|'no-panel-token'

export type SecurityKeyLoginOutcome =
    /** result is what the binding returned. */
    | 'authenticated'
    /** The server did not accept the key; no sign request came. */
    | 'refused'
    /** A real signature was sent and the server said no. */
    | 'signature-refused'
    /** Skip this key. */
    | 'skipped'
    /** No usable backend: problem. */
    | 'unavailable'
    /** Presence check: the token is not plugged in. Not offered. */
    | 'absent'
    /** Not offered. */
    | 'no-time'
    /** The bridge could not start: error. */
    | 'no-socket'
    /** The key step failed after the server accepted the key: declineReason. */
    | 'declined'
    /** The login ends: endReason. */
    | 'ended'
    /** The connection closed during the step. */
    | 'connection-closed'
    /** The binding's call threw: error. */
    | 'connection-unusable'

export interface SecurityKeyLoginResult {
    outcome: SecurityKeyLoginOutcome
    result?: unknown
    error?: unknown
    /** The binding's call was made. */
    offered: boolean
    declineReason?: SecurityKeyDeclineReason
    endReason?: SecurityKeyEndReason|'session-closed'|'timeout'
    problem?: DiscoveryProblem
    /** Cleaned helper text. */
    detail?: string
    backendDescription?: string
}

export type SecurityKeyLoginEvent =
    | { type: 'waiting-for-turn' } | { type: 'offering' } | { type: 'touch', afterPin: boolean } | { type: 'pin' }
    | { type: 'helper-run', preflight: boolean, withPin: boolean } | { type: 'answered', real: boolean }

export interface SecurityKeyLoginOptions {
    key: UnlockedSecurityKey
    expected: ExpectedSignRequest
    prompt: SecurityKeyPromptControl
    /** Somebody shows the panel. */
    interactive: boolean
    turns: TokenTurns
    /** Picks the backend, inside the token turn. preflight runs the presence check on a backend. */
    chooseBackend: (preflight: (backend: SecurityKeyBackend) => Promise<SecurityKeySignResult>) => Promise<ChosenBackend>
    startBridge: (options: AgentBridgeOptions) => Promise<AgentBridge>
    baseDirs: string[]
    /** The binding's call. */
    authenticate: (socketPath: string) => Promise<unknown>
    isAuthenticated: (result: unknown) => boolean
    /** Whether the binding's refusal means that the connection had ended by then. */
    isConnectionLost: (result: unknown) => boolean
    /** Aborted when disconnect$ fires during the step. */
    connectionClosed: AbortSignal
    /** Aborted by the session's willDestroy$. */
    sessionClosed: AbortSignal
    /** Epoch ms. */
    deadline: number
    /** For service lines and the log. Carries no secret. */
    onEvent: (event: SecurityKeyLoginEvent) => void
}

type StopCause = 'ended'|'session-closed'|'timeout'|'connection-closed'|'skipped'

type NextStep = SecurityKeyDeclineReason|'ask-pin'|'absent'|'no-answer'

interface CallAnswer {
    threw: boolean
    value: unknown
}

interface LoginState {
    cause: StopCause|null
    /** The outcome is fixed: a cause that comes now changes nothing. */
    settled: boolean
    turn: TokenTurn|null
    backend: SecurityKeyBackend|null
    backendDescription: string|null
    bridge: AgentBridge|null
    offered: boolean
    /** The binding's call. Nothing can interrupt it. */
    call: Promise<CallAnswer>|null
    callSettled: boolean
    /** The same, given up when the login has ended and the server does not answer. */
    answer: Promise<CallAnswer>|null
    answerTimer: ReturnType<typeof setTimeout>|undefined
    offerTimer: ReturnType<typeof setTimeout>|undefined
    requestSeen: boolean
    signed: boolean
    declineReason: SecurityKeyDeclineReason|null
    detail: string
    flow: Promise<Buffer|null>|null
    flowHalt: AbortController|null
    flowError: unknown
    pinSent: boolean
}

/** Runs fn when signal aborts, at once if it has. Returns what takes the listener away again. */
function follow (signal: AbortSignal, fn: () => void): () => void {
    if (signal.aborted) {
        fn()
        return () => undefined
    }
    signal.addEventListener('abort', fn, { once: true })
    return () => signal.removeEventListener('abort', fn)
}

/** Asked anew after every wait. Read as a property, the compiler takes an earlier answer to hold for good. */
function aborted (signal: AbortSignal): boolean {
    return signal.aborted
}

function failure (reason: SecurityKeySignFailure, elapsedMs: number, detail: string): SecurityKeySignResult {
    return { ok: false, reason, elapsedMs, detail }
}

/** `secret` is zero-filled as soon as the backend has let go of the request. */
async function signOnce (backend: SecurityKeyBackend, request: SecurityKeySignRequest, signal: AbortSignal, secret: Buffer|null): Promise<SecurityKeySignResult> {
    try {
        return await backend.sign(request, signal)
    } finally {
        secret?.fill(0)
    }
}

/** libfido2 on macOS can miss a security key on the first look. It says so at once, and a second look finds the key. */
function mayBeMiss (answer: SecurityKeySignResult): boolean {
    return !answer.ok && (answer.reason === 'no-token' || answer.reason === 'busy') && answer.elapsedMs < FAST_MISS_MS
}

/** What follows a helper run that carried no PIN and made no signature. */
function afterRunWithoutPin (reason: SecurityKeySignFailure): NextStep {
    switch (reason) {
        case 'pin-required':
            return 'ask-pin'
        case 'no-token':
            return 'absent'
        case 'busy':
        case 'touch-timeout':
        case 'failed':
            return 'no-answer'
        case 'pin-blocked':
        case 'pin-auth-blocked':
        case 'pin-not-set':
        case 'denied':
        case 'unsupported':
            return reason
        case 'no-internal-provider':
        case 'provider-not-loaded':
        case 'not-started':
        case 'crashed':
        case 'no-reply':
        case 'garbage':
            return 'helper-failed'
        default:
            // 'pin-invalid' although no PIN was sent, or 'aborted' although nobody here stopped the run
            return 'failed'
    }
}

/** Why the step failed after the one helper run that carried the PIN. No answer leads to another run. */
function afterRunWithPin (reason: SecurityKeySignFailure): SecurityKeyDeclineReason {
    switch (reason) {
        case 'pin-invalid':
        case 'pin-blocked':
        case 'pin-auth-blocked':
        case 'pin-not-set':
        case 'denied':
            return reason
        default:
            return 'failed-after-pin'
    }
}

/** Never rejects. */
export async function runSecurityKeyLogin (options: SecurityKeyLoginOptions): Promise<SecurityKeyLoginResult> {
    const { key, prompt, deadline } = options
    const touchOnly = (key.flags & SK_FLAG_TOUCH) !== 0 && (key.flags & SK_FLAG_VERIFY) === 0
    const stop = new AbortController()
    const s: LoginState = {
        cause: null,
        settled: false,
        turn: null,
        backend: null,
        backendDescription: null,
        bridge: null,
        offered: false,
        call: null,
        callSettled: false,
        answer: null,
        answerTimer: undefined,
        offerTimer: undefined,
        requestSeen: false,
        signed: false,
        declineReason: null,
        detail: '',
        flow: null,
        flowHalt: null,
        flowError: undefined,
        pinSent: false,
    }

    const emit = options.onEvent
    const show = (state: SecurityKeyPromptState): void => prompt.setState(state)
    const tooLate = (): boolean => deadline - Date.now() < MIN_START_MS

    const releaseTurn = (): void => {
        s.turn?.release()
        s.turn = null
    }

    const requestRead = (): void => {
        // A request that comes when the call has ended is not the binding's, and says nothing about the server
        if (!s.callSettled) {
            s.requestSeen = true
        }
        clearTimeout(s.offerTimer)
    }

    /** The first reason stands. */
    const decline = (reason: SecurityKeyDeclineReason, detail = ''): void => {
        if (s.declineReason === null) {
            s.declineReason = reason
            s.detail = detail
        }
    }

    /** The first cause stands. It ends every wait, and from here on no signature of the token leaves Tabby. */
    const setCause = (cause: StopCause): void => {
        if (s.cause !== null || s.settled) {
            return
        }
        s.cause = cause
        s.bridge?.disarm()
        stop.abort()
        show({ kind: 'hidden' })
    }

    const watchForCauses = (): (() => void) => {
        const unfollow = [
            follow(prompt.ended, () => setCause('ended')),
            follow(options.sessionClosed, () => setCause('session-closed')),
            follow(options.connectionClosed, () => setCause('connection-closed')),
            follow(prompt.skipped, () => setCause('skipped')),
        ]
        const timer = setTimeout(() => setCause('timeout'), Math.max(0, deadline - Date.now()))
        return () => {
            unfollow.forEach(x => x())
            clearTimeout(timer)
        }
    }

    const result = (outcome: SecurityKeyLoginOutcome, extra: Partial<SecurityKeyLoginResult> = {}): SecurityKeyLoginResult => ({
        outcome,
        offered: s.offered,
        ...s.backendDescription === null ? {} : { backendDescription: s.backendDescription },
        ...extra,
    })

    /** How the step ends for the cause that is set, or null when none is. Read anew after every wait. */
    const stopped = (extra: Partial<SecurityKeyLoginResult> = {}): SecurityKeyLoginResult|null => {
        switch (s.cause) {
            case null:
                return null
            case 'ended':
                return result('ended', { ...extra, endReason: prompt.endReason ?? 'cancelled' })
            case 'session-closed':
            case 'timeout':
                return result('ended', { ...extra, endReason: s.cause })
            case 'connection-closed':
                return result('connection-closed', extra)
            default:
                // Skip this key lets the login go on, and a connection that has closed since has nothing to go on with
                return result(options.connectionClosed.aborted ? 'connection-closed' : 'skipped', extra)
        }
    }

    /** Waits until no process of the backend is left, but not for long: the turn must not hang on a helper that will not die. */
    const gone = (backend: SecurityKeyBackend): Promise<void> => new Promise(resolve => {
        const timer = setTimeout(resolve, HELPER_GONE_WAIT_MS)
        void backend.idle().then(() => {
            clearTimeout(timer)
            resolve()
        })
    })

    const takeTurn = async (signal: AbortSignal): Promise<void> => {
        s.turn = await options.turns.acquire(signal, () => {
            show({ kind: 'queued' })
            emit({ type: 'waiting-for-turn' })
        })
        if (s.turn !== null && !aborted(signal)) {
            // No longer waiting. What is shown next depends on what the helper says
            show({ kind: 'hidden' })
        }
    }

    /** At most one helper process per window: a run starts only when the one before it has ended. */
    const runHelper = async (data: Buffer, pin: Buffer|null, halt: AbortSignal): Promise<SecurityKeySignResult> => {
        if (s.pinSent || s.backend === null) {
            pin?.fill(0)
            throw new Error('no helper run may follow one that carried a PIN')
        }
        s.pinSent = pin !== null
        emit({ type: 'helper-run', preflight: false, withPin: pin !== null })
        let touchTimer: ReturnType<typeof setTimeout>|undefined = undefined
        if (pin !== null || touchOnly) {
            show({ kind: 'touch', afterPin: pin !== null })
        } else {
            // This key may ask for its PIN, and a helper says so at once. "Touch" is shown when it has not
            touchTimer = setTimeout(() => {
                if (!aborted(halt)) {
                    show({ kind: 'touch', afterPin: false })
                }
            }, TOUCH_STATE_DELAY_MS)
        }
        try {
            return await signOnce(s.backend, { key: key.serialized, keyType: key.type, data, pin }, halt, pin)
        } finally {
            clearTimeout(touchTimer)
        }
    }

    /** One entry, one helper run with it, and no run after that: a wrong PIN costs one of the key's few attempts. */
    const signWithPin = async (data: Buffer, halt: AbortSignal): Promise<Buffer|null> => {
        if (!options.interactive) {
            decline('no-panel-pin')
            return null
        }
        show({ kind: 'pin' })
        emit({ type: 'pin' })
        const pin = await prompt.waitForPin(halt)
        if (pin === null) {
            return null
        }
        if (aborted(halt)) {
            pin.fill(0)
            return null
        }
        emit({ type: 'touch', afterPin: true })
        const answer = await runHelper(data, pin, halt)
        if (answer.ok) {
            return answer.signature
        }
        if (!aborted(halt)) {
            decline(afterRunWithPin(answer.reason), answer.detail)
        }
        return null
    }

    const signWithToken = async (data: Buffer, halt: AbortSignal): Promise<Buffer|null> => {
        if (s.turn === null && !aborted(halt)) {
            // The turn went back while the server took its time over the offer
            await takeTurn(halt)
        }
        while (s.turn !== null && !aborted(halt)) {
            emit({ type: 'touch', afterPin: false })
            let answer = await runHelper(data, null, halt)
            if (mayBeMiss(answer) && !aborted(halt)) {
                answer = await runHelper(data, null, halt)
            }
            if (answer.ok) {
                return answer.signature
            }
            if (aborted(halt)) {
                return null
            }
            const next = afterRunWithoutPin(answer.reason)
            if (next === 'ask-pin') {
                return signWithPin(data, halt)
            }
            if (next !== 'absent' && next !== 'no-answer') {
                decline(next, answer.detail)
                return null
            }
            if (!options.interactive) {
                decline('no-panel-token', answer.detail)
                return null
            }
            show({ kind: next })
            if (!await prompt.waitForTryAgain(halt)) {
                return null
            }
        }
        return null
    }

    const flow = async (data: Buffer, bridgeSignal: AbortSignal, halt: AbortController): Promise<Buffer|null> => {
        requestRead()
        const unfollow = [
            follow(stop.signal, () => halt.abort()),
            // The bridge stops the signing when a second program has connected to the socket
            follow(bridgeSignal, () => {
                if (s.cause === null) {
                    decline('contended')
                }
                halt.abort()
            }),
        ]
        try {
            const signature = await signWithToken(data, halt.signal)
            // Made, and no longer wanted: it does not leave this function
            return aborted(halt.signal) ? null : signature
        } catch (e) {
            s.flowError = e
            decline('failed')
            return null
        } finally {
            unfollow.forEach(x => x())
            show({ kind: 'hidden' })
            if (s.backend !== null) {
                // This login runs no helper after this one, so the next need not wait for this server's answer
                void gone(s.backend).then(releaseTurn)
            }
        }
    }

    /** The bridge's sign callback. The bridge calls it once; whatever came after that would get no signature. */
    const signFlow = (data: Buffer, bridgeSignal: AbortSignal): Promise<Buffer|null> => {
        if (s.flow !== null || s.callSettled) {
            return Promise.resolve(null)
        }
        s.flowHalt = new AbortController()
        s.flow = flow(data, bridgeSignal, s.flowHalt)
        return s.flow
    }

    const onBridgeEvent = (event: AgentBridgeEvent): void => {
        if (event.type === 'sign-request') {
            requestRead()
        } else if (event.type === 'signed') {
            requestRead()
            s.signed = true
            emit({ type: 'answered', real: true })
        } else {
            requestRead()
            if (event.why === 'oversize' || event.why === 'contended') {
                decline('contended')
            } else if (event.why === 'handler-failed' || event.why === 'bad-signature') {
                decline('failed')
            } else if (event.why !== 'disarmed' && event.why !== 'handler-declined') {
                // A request that is not this login's, or a second one
                decline('request-mismatch')
            }
            emit({ type: 'answered', real: false })
        }
    }

    /** Waiting costs nothing on the server, but a turn that comes too late to use is not worth waiting for. */
    const takeFirstTurn = async (): Promise<void> => {
        const wait = new AbortController()
        const unfollow = follow(stop.signal, () => wait.abort())
        // Exactly MIN_START_MS left is still enough, as it is at the start
        const timer = setTimeout(() => wait.abort(), deadline - MIN_START_MS - Date.now() + 1)
        try {
            await takeTurn(wait.signal)
        } finally {
            unfollow()
            clearTimeout(timer)
        }
    }

    /**
     * Asks the helper for a signature that needs no touch and proves nothing: the key's flags byte set to 0,
     * over zero bytes and never over session data. A signature made that way over session data would log in
     * with a key that the server lists as no-touch-required.
     */
    const preflightRun = async (backend: SecurityKeyBackend): Promise<SecurityKeySignResult> => {
        const limit = new AbortController()
        const unfollow = follow(stop.signal, () => limit.abort())
        const timer = setTimeout(() => limit.abort(), PREFLIGHT_TIMEOUT_MS)
        const copy = key.presenceCheckCopy()
        emit({ type: 'helper-run', preflight: true, withPin: false })
        try {
            const answer = await signOnce(backend, { key: copy, keyType: key.type, data: Buffer.alloc(PRESENCE_CHECK_DATA_BYTES), pin: null }, limit.signal, copy)
            if (answer.ok || !aborted(limit.signal)) {
                return answer
            }
            await gone(backend)
            return aborted(stop.signal) ? answer : failure('failed', answer.elapsedMs, `no answer to the presence check in ${PREFLIGHT_TIMEOUT_MS} ms`)
        } finally {
            unfollow()
            clearTimeout(timer)
        }
    }

    const preflight = async (backend: SecurityKeyBackend): Promise<SecurityKeySignResult> => {
        const first = await preflightRun(backend)
        return mayBeMiss(first) && !aborted(stop.signal) ? preflightRun(backend) : first
    }

    /** Everything that can fail without the server fails here. null: go on to the offer. */
    const beforeOffer = async (): Promise<SecurityKeyLoginResult|null> => {
        if (s.cause !== null || tooLate()) {
            return stopped() ?? result('no-time')
        }
        await takeFirstTurn()
        if (stopped() !== null || s.turn === null || tooLate()) {
            return stopped() ?? result('no-time')
        }
        const chosen = await options.chooseBackend(preflight)
        if (stopped() !== null) {
            return stopped()
        }
        if (!chosen.ok) {
            return result('unavailable', { problem: chosen.problem })
        }
        s.backend = chosen.backend
        s.backendDescription = chosen.backend.description
        if (chosen.absent) {
            return result('absent')
        }
        if (tooLate()) {
            return result('no-time')
        }
        try {
            s.bridge = await options.startBridge({
                expected: options.expected,
                baseDirs: options.baseDirs,
                sign: signFlow,
                onEvent: onBridgeEvent,
            })
        } catch (e) {
            return stopped() ?? result('no-socket', { error: e })
        }
        return null
    }

    const settle = (answer: CallAnswer): SecurityKeyLoginResult => {
        s.settled = true
        const extra: Partial<SecurityKeyLoginResult> = answer.threw ? { error: answer.value } : { result: answer.value }
        // disconnect$ can come after this answer, and it does not come at all when a jump host's connection was lost
        const lost = options.connectionClosed.aborted || !answer.threw && s.requestSeen && options.isConnectionLost(answer.value)
        if (s.cause === 'timeout' && lost) {
            // The library does not notice a server that hangs up during the wait for the user
            return result('connection-closed', extra)
        }
        if (s.cause === 'ended' || s.cause === 'session-closed' || s.cause === 'timeout') {
            return stopped(extra) ?? result('ended', extra)
        }
        if (s.cause === 'connection-closed' || options.connectionClosed.aborted) {
            return result('connection-closed', extra)
        }
        if (answer.threw) {
            return result('connection-unusable', extra)
        }
        if (options.isAuthenticated(answer.value)) {
            return result('authenticated', extra)
        }
        if (!s.requestSeen) {
            return result('refused', extra)
        }
        if (lost) {
            return result('connection-closed', extra)
        }
        if (s.signed) {
            return result('signature-refused', extra)
        }
        if (s.cause === 'skipped') {
            return result('skipped', extra)
        }
        return result('declined', {
            ...extra,
            declineReason: s.declineReason ?? 'failed',
            ...s.detail ? { detail: s.detail } : {},
            ...s.flowError === undefined ? {} : { error: s.flowError },
        })
    }

    const offer = async (bridge: AgentBridge): Promise<SecurityKeyLoginResult> => {
        const early = stopped()
        if (early !== null) {
            return early
        }
        emit({ type: 'offering' })
        s.offered = true
        const call = new Promise<CallAnswer>(resolve => {
            const done = (threw: boolean) => (value: unknown): void => {
                // The call has ended, so nobody is left to sign for. A signature on its way to the socket stays here
                s.callSettled = true
                s.flowHalt?.abort()
                bridge.disarm()
                resolve({ threw, value })
            }
            options.authenticate(bridge.socketPath).then(done(false), done(true))
        })
        // A login that has ended waits a moment for the server's last word, and not for a server that is gone
        const givenUp = new Promise<CallAnswer>(resolve => {
            follow(stop.signal, () => {
                if (s.cause !== 'skipped') {
                    s.answerTimer = setTimeout(() => resolve({ threw: false, value: undefined }), LAST_ANSWER_WAIT_MS)
                }
            })
        })
        s.call = call
        s.answer = Promise.race([call, givenUp])
        show({ kind: 'hidden' })
        // A server that does not answer the offer must not keep the window's other logins from the token
        s.offerTimer = setTimeout(releaseTurn, OFFER_TURN_TIMEOUT_MS)
        const answer = await s.answer
        clearTimeout(s.offerTimer)
        await s.flow
        return settle(answer)
    }

    /** Runs on every path. Only here does the bridge go: closing a connection that the binding still needs breaks the session. */
    const cleanUp = async (unwatch: () => void): Promise<void> => {
        try {
            // The causes are still watched here: the deadline has to reach a request that is yet to come
            await s.answer
            const unanswered = s.callSettled ? null : s.call
            s.settled = true
            s.callSettled = true
            unwatch()
            clearTimeout(s.answerTimer)
            clearTimeout(s.offerTimer)
            s.flowHalt?.abort()
            await s.flow
            show({ kind: 'hidden' })
            if (unanswered) {
                // The server may still ask for the signature, and only the bridge can say no to that
                void unanswered.then(() => s.bridge?.dispose())
            } else {
                await s.bridge?.dispose()
            }
            if (s.backend !== null) {
                await gone(s.backend)
            }
        } finally {
            releaseTurn()
        }
    }

    const unwatch = watchForCauses()
    try {
        const early = await beforeOffer()
        if (early !== null || s.bridge === null) {
            return early ?? result('no-socket')
        }
        return await offer(s.bridge)
    } catch (e) {
        // Reached only when something outside this file breaks its contract
        return s.offered ? result('connection-unusable', { error: e }) : result('no-socket', { error: e })
    } finally {
        await cleanUp(unwatch).catch(() => undefined)
    }
}
