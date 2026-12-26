// A security key serves one request at a time. On Linux a second ssh-sk-helper waits unseen for the first,
// on macOS it fails at once. So the logins of a window take turns.

export interface TokenTurn {
    /** Hands the turn to the login that has waited longest. Calls after the first do nothing. */
    release: () => void
}

export interface TokenTurns {
    /** First come, first served. null when signal aborts first. onWait is called once if the caller has to wait. */
    acquire: (signal: AbortSignal, onWait?: () => void) => Promise<TokenTurn|null>
}

interface Waiter {
    take: () => void
    leave: () => void
}

export function createTokenTurns (): TokenTurns {
    const queue: Waiter[] = []
    let held = false

    const newTurn = (): TokenTurn => {
        let released = false
        return {
            release: () => {
                if (released) {
                    return
                }
                released = true
                const next = queue.shift()
                if (next) {
                    next.take()
                } else {
                    held = false
                }
            },
        }
    }

    return {
        acquire: (signal, onWait) => {
            if (signal.aborted) {
                return Promise.resolve(null)
            }
            if (!held) {
                held = true
                return Promise.resolve(newTurn())
            }
            return new Promise(resolve => {
                // Called before the caller joins the queue: if it throws, no turn goes to a caller that never got its promise
                onWait?.()
                if (signal.aborted) {
                    resolve(null)
                    return
                }
                const waiter: Waiter = {
                    take: () => {
                        signal.removeEventListener('abort', waiter.leave)
                        resolve(newTurn())
                    },
                    leave: () => {
                        queue.splice(queue.indexOf(waiter), 1)
                        resolve(null)
                    },
                }
                queue.push(waiter)
                signal.addEventListener('abort', waiter.leave, { once: true })
            })
        },
    }
}

/** One per renderer window: every login of the window goes through it. */
export const windowTokenTurns: TokenTurns = createTokenTurns()
