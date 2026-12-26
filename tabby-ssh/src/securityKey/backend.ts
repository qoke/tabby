// The one place where a login meets the thing that talks to a security key. The login controller knows this
// interface and nothing behind it. ssh-sk-helper (skHelper.ts) is the only backend today.

export type SecurityKeySignFailure =
    /** The backend answered "PIN needed or wrong" (ssh-sk-helper: 43) and no PIN was sent. */
    | 'pin-required'
    /** The same answer to a request that carried a PIN. */
    | 'pin-invalid'
    /** These six are known only from the debug lines of a helper with a built-in provider. */
    | 'pin-blocked'|'pin-auth-blocked'|'pin-not-set'|'denied'|'touch-timeout'|'busy'
    /** No plugged-in security key holds the key (60). 'busy' is a 60 while one is plugged in that did not say no. */
    | 'no-token'
    /** The security key cannot do what the key asks for (59). */
    | 'unsupported'
    /** Any other error answer. */
    | 'failed'
    | 'no-internal-provider'|'provider-not-loaded'
    | 'not-started'|'crashed'|'no-reply'|'garbage'
    | 'aborted'

export type SecurityKeySignResult =
    | { ok: true, signature: Buffer, elapsedMs: number }
    /** detail is what the backend said, cleaned for display, or the driver's own words. It can be empty for an error answer. */
    | { ok: false, reason: SecurityKeySignFailure, elapsedMs: number, detail: string }

export interface SecurityKeySignRequest {
    /** The key as ssh-sk-helper wants it: UnlockedSecurityKey.serialized or its presence-check copy. */
    key: Buffer
    keyType: string
    /** The bytes to sign, as they are. */
    data: Buffer
    /** The caller zero-fills it after the call. */
    pin: Buffer|null
}

/** The seam. Another backend (Windows webauthn, native CTAP) implements this and nothing else changes. */
export interface SecurityKeyBackend {
    /** For messages and the log, e.g. the helper path. */
    readonly description: string
    /** Never rejects. Aborting the signal ends the wait for a touch. */
    sign: (request: SecurityKeySignRequest, signal: AbortSignal) => Promise<SecurityKeySignResult>
    /** Resolves when no process of this backend is alive. */
    idle: () => Promise<void>
}
