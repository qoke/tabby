// What one login asks of the user at its security key step. The tab and the panel see SecurityKeyPrompt;
// login.ts and session/securityKeyAuth.ts drive it through SecurityKeyPromptControl.

import { Observable, Subject, Subscription } from 'rxjs'

const PIN_MIN_CHARACTERS = 4
const PIN_MAX_BYTES = 63
// What a YubiKey types, with Enter at the end, when it is touched and nothing is waiting for the touch
const ONE_TIME_PASSWORD = /^[cbdefghijklnrtuv]{32,64}$/

export type SecurityKeyPromptState =
    /** Local checks, passphrase dialog, offer in flight. */
    | { kind: 'hidden' }
    | { kind: 'queued' }
    | { kind: 'touch', afterPin: boolean }
    | { kind: 'pin' }
    | { kind: 'absent' }
    | { kind: 'no-answer' }
    | { kind: 'closed' }

export type SecurityKeyEndReason = 'cancelled'|'tab-closed'|'superseded'

export type PinEntryResult = 'accepted'|'bad-length'|'one-time-password'|'not-asked'

export interface SecurityKeyPromptInfo {
    user: string
    host: string
    keyName: string
    fingerprint: string
    /** Epoch ms, for the countdown. */
    deadline: number
}

/** What the tab and the panel see. */
export interface SecurityKeyPrompt {
    readonly info: SecurityKeyPromptInfo
    readonly state: SecurityKeyPromptState
    /** The state is neither 'hidden' nor 'closed'. */
    readonly visible: boolean
    /** Emits on every change, completes at close. */
    readonly state$: Observable<SecurityKeyPromptState>
    /** The tab must not connect a second time by itself: the user was asked for something, or the login was ended. */
    readonly noRetry: boolean
    submitPin: (pin: string) => PinEntryResult
    tryAgain: () => void
    /** Skip this key. */
    skip: () => void
    /** Cancel login. */
    cancel: () => void
    /** For the tab that receives the prompt. tabGone$ emitting or completing ends the login. */
    attach: (tabGone$: Observable<unknown>) => void
    /** The tab has started a newer connection attempt. Ends the login if it is still running. */
    supersede: () => void
}

/** What the login sees. */
export interface SecurityKeyPromptControl extends SecurityKeyPrompt {
    /** Aborted by cancel(), tabGone$ and supersede(). */
    readonly ended: AbortSignal
    readonly endReason: SecurityKeyEndReason|null
    /** Aborted by skip(). */
    readonly skipped: AbortSignal
    setState: (state: SecurityKeyPromptState) => void
    /** false when signal aborts first. */
    waitForTryAgain: (signal: AbortSignal) => Promise<boolean>
    /** One accepted entry as UTF-8 bytes, for the caller to zero-fill. null when signal aborts first. No copy is kept. */
    waitForPin: (signal: AbortSignal) => Promise<Buffer|null>
    close: (noRetry: boolean) => void
}

interface Slot<T> {
    readonly waiting: boolean
    /** Waits for one value. A wait that is still pending ends without one. */
    wait: (signal: AbortSignal) => Promise<T>
    /** Hands the value to whoever waits. Nothing is kept when nobody does. */
    settle: (value: T) => void
}

function createSlot<T> (none: T): Slot<T> {
    let pending: ((value: T) => void)|null = null

    const settle = (value: T): void => {
        const resolve = pending
        pending = null
        resolve?.(value)
    }

    return {
        get waiting (): boolean { return pending !== null },
        settle,
        wait: signal => {
            settle(none)
            if (signal.aborted) {
                return Promise.resolve(none)
            }
            return new Promise(resolve => {
                const wait = {
                    end: (value: T): void => {
                        signal.removeEventListener('abort', wait.abort)
                        resolve(value)
                    },
                    abort: (): void => {
                        if (pending === wait.end) {
                            pending = null
                        }
                        resolve(none)
                    },
                }
                pending = wait.end
                signal.addEventListener('abort', wait.abort, { once: true })
            })
        },
    }
}

function sameState (a: SecurityKeyPromptState, b: SecurityKeyPromptState): boolean {
    return a.kind === b.kind && (a.kind !== 'touch' || b.kind !== 'touch' || a.afterPin === b.afterPin)
}

/** `run` is NgZone.run: changes come from sockets and child processes, and the panel has to follow them. */
export function createSecurityKeyPrompt (info: SecurityKeyPromptInfo, run: (fn: () => void) => void): SecurityKeyPromptControl {
    const changes = new Subject<SecurityKeyPromptState>()
    const ended = new AbortController()
    const skipped = new AbortController()
    const pinEntry = createSlot<Buffer|null>(null)
    const retry = createSlot<boolean>(false)
    let state: SecurityKeyPromptState = { kind: 'hidden' }
    let noRetry = false
    let endReason: SecurityKeyEndReason|null = null
    let tabGone: Subscription|null = null

    const closed = (): boolean => state.kind === 'closed'
    const visible = (): boolean => state.kind !== 'hidden' && state.kind !== 'closed'

    const end = (reason: SecurityKeyEndReason): void => {
        if (closed() || endReason !== null) {
            return
        }
        run(() => {
            endReason = reason
            noRetry = true
            ended.abort()
        })
    }

    return {
        info,
        get state (): SecurityKeyPromptState { return state },
        get visible (): boolean { return visible() },
        state$: changes.asObservable(),
        get noRetry (): boolean { return noRetry },
        ended: ended.signal,
        get endReason (): SecurityKeyEndReason|null { return endReason },
        skipped: skipped.signal,

        submitPin: pin => {
            if (state.kind !== 'pin' || !pinEntry.waiting) {
                return 'not-asked'
            }
            if (ONE_TIME_PASSWORD.test(pin)) {
                return 'one-time-password'
            }
            const length = Buffer.byteLength(pin, 'utf8')
            // A security key counts code points, as the spread does
            if ([...pin].length < PIN_MIN_CHARACTERS || length > PIN_MAX_BYTES) {
                return 'bad-length'
            }
            // Not Buffer.from(), which can put the PIN in memory that other buffers share
            const entry = Buffer.alloc(length)
            entry.write(pin, 'utf8')
            pinEntry.settle(entry)
            return 'accepted'
        },

        tryAgain: () => retry.settle(true),

        skip: () => {
            if (!closed()) {
                run(() => skipped.abort())
            }
        },

        cancel: () => end('cancelled'),

        attach: tabGone$ => {
            const gone = (): void => end('tab-closed')
            tabGone = tabGone$.subscribe({ next: gone, error: gone, complete: gone })
        },

        supersede: () => end('superseded'),

        setState: next => {
            if (closed() || sameState(state, next)) {
                return
            }
            run(() => {
                state = next
                noRetry ||= visible()
                changes.next(state)
            })
        },

        waitForTryAgain: signal => retry.wait(signal),

        waitForPin: signal => pinEntry.wait(signal),

        close: noRetryAtClose => {
            if (closed()) {
                return
            }
            run(() => {
                state = { kind: 'closed' }
                noRetry ||= noRetryAtClose
                tabGone?.unsubscribe()
                changes.next(state)
                changes.complete()
            })
        },
    }
}
