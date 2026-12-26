// What a login asks of the user at its security key step: the states, the PIN entry, and what ends the login.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { createLoader, flush } from './helpers/loadSource.ts'

const { Subject } = createRequire(import.meta.url)('rxjs')
const { createSecurityKeyPrompt } = createLoader().load('securityKey/prompt')

const INFO = { user: 'lab', host: 'lab.test', keyName: 'id_ecdsa_sk', fingerprint: 'SHA256:lab', deadline: 123456 }
const TOUCH = { kind: 'touch', afterPin: false }
const VISIBLE = [{ kind: 'queued' }, TOUCH, { kind: 'touch', afterPin: true }, { kind: 'pin' }, { kind: 'absent' }, { kind: 'no-answer' }]

const make = (): any => createSecurityKeyPrompt(INFO, (fn: () => void) => fn())
const never = (): AbortSignal => new AbortController().signal

/** Follows a promise without waiting for it. */
function watch<T> (promise: Promise<T>): { value?: T, settled: boolean } {
    const seen: { value?: T, settled: boolean } = { settled: false }
    void promise.then(value => Object.assign(seen, { value, settled: true }))
    return seen
}

test('a PIN is handed over once, as bytes in memory of its own', async () => {
    const prompt = make()
    prompt.setState({ kind: 'pin' })
    const entry = prompt.waitForPin(never())
    assert.equal(prompt.submitPin('1234'), 'accepted')
    assert.equal(prompt.submitPin('5678'), 'not-asked')
    const pin = await entry
    assert.deepEqual(pin, Buffer.from('1234'))
    assert.equal(pin.buffer.byteLength, 4, 'zero-filling it leaves no copy in a shared pool')
})

test('a PIN nobody asks for goes nowhere, and is not kept for later', async () => {
    const prompt = make()
    for (const state of [{ kind: 'hidden' }, ...VISIBLE]) {
        prompt.setState(state)
        assert.equal(prompt.submitPin('123456'), 'not-asked', state.kind)
    }
    prompt.setState({ kind: 'pin' })
    const entry = watch(prompt.waitForPin(never()))
    prompt.setState(TOUCH)
    assert.equal(prompt.submitPin('123456'), 'not-asked', 'the field has gone')
    await flush()
    assert.equal(entry.settled, false)
})

test('an entry that cannot be a PIN is refused, and the wait goes on', async () => {
    const [euro, face] = ['\u20ac', '\u{1f600}']
    const cases: [string, string, string][] = [
        ['', 'bad-length', 'empty'],
        ['123', 'bad-length', 'three characters'],
        ['1234', 'accepted', 'four characters'],
        ['x'.repeat(63), 'accepted', '63 bytes'],
        ['x'.repeat(64), 'bad-length', '64 bytes'],
        [euro.repeat(3), 'bad-length', 'three characters of three bytes each'],
        [euro.repeat(21), 'accepted', '21 characters in 63 bytes'],
        [euro.repeat(22), 'bad-length', '22 characters in 66 bytes'],
        [face.repeat(3), 'bad-length', 'three characters that take six UTF-16 units'],
        [face.repeat(4), 'accepted', 'four characters outside the basic plane'],
        ['cccccckdvvulgjvtkjdhtlrbjjctggdihuevikehtlih', 'one-time-password', 'what a YubiKey types when it is touched'],
        ['cbdefghijklnrtuvcbdefghijklnrtuv', 'one-time-password', 'the shortest one-time password'],
        ['cbdefghijklnrtuvcbdefghijklnrtu', 'accepted', 'one letter less'],
        ['cbdefghijklnrtuvcbdefghijklnrtu1', 'accepted', 'a character no one-time password has'],
    ]
    for (const [text, expected, what] of cases) {
        const prompt = make()
        prompt.setState({ kind: 'pin' })
        const entry = watch<Buffer>(prompt.waitForPin(never()))
        assert.equal(prompt.submitPin(text), expected, what)
        await flush()
        assert.equal(entry.settled, expected === 'accepted', what)
        if (!entry.settled) {
            assert.equal(prompt.submitPin('123456'), 'accepted', what)
            await flush()
        }
        assert.deepEqual(entry.value, Buffer.from(expected === 'accepted' ? text : '123456'), what)
    }
})

test('Try again answers a wait once, and a click nobody waits for is not kept', async () => {
    const prompt = make()
    prompt.tryAgain()
    const first = watch(prompt.waitForTryAgain(never()))
    await flush()
    assert.equal(first.settled, false)
    prompt.tryAgain()
    await flush()
    assert.equal(first.value, true)
})

test('an aborted wait ends without an entry, before and during the wait', async () => {
    const prompt = make()
    prompt.setState({ kind: 'pin' })
    const halt = new AbortController()
    const waits = [prompt.waitForPin(halt.signal), prompt.waitForTryAgain(halt.signal)]
    halt.abort()
    assert.deepEqual(await Promise.all(waits), [null, false])
    assert.deepEqual(await Promise.all([prompt.waitForPin(halt.signal), prompt.waitForTryAgain(halt.signal)]), [null, false])
    assert.equal(prompt.submitPin('123456'), 'not-asked')
})

test('the first of cancel, a closed tab and a new attempt gives the reason', () => {
    const ways: [string, (prompt: any, tab: any) => void][] = [
        ['cancelled', prompt => prompt.cancel()],
        ['tab-closed', (_, tab) => tab.next()],
        ['superseded', prompt => prompt.supersede()],
    ]
    for (const [reason, first] of ways) {
        for (const [, second] of ways) {
            const prompt = make()
            const tab = new Subject()
            prompt.attach(tab)
            assert.deepEqual([prompt.ended.aborted, prompt.endReason], [false, null])
            first(prompt, tab)
            second(prompt, tab)
            assert.deepEqual([prompt.ended.aborted, prompt.endReason, prompt.skipped.aborted], [true, reason, false])
        }
    }
})

test('a tab that goes away ends the login, however it says so and also when it has gone already', () => {
    for (const leave of ['next', 'complete', 'error']) {
        const [open, gone] = [make(), make()]
        const tab = new Subject()
        open.attach(tab)
        tab[leave]()
        assert.equal(open.endReason, 'tab-closed', leave)
        if (leave !== 'next') {
            gone.attach(tab)
            assert.equal(gone.endReason, 'tab-closed', leave)
        }
    }
})

test('Skip this key does not end the login', () => {
    const prompt = make()
    prompt.skip()
    assert.deepEqual([prompt.skipped.aborted, prompt.ended.aborted, prompt.noRetry], [true, false, false])
})

test('noRetry: once the user was asked for something, or the login was ended', () => {
    const cases: [string, boolean, (prompt: any) => void][] = [
        ['nothing was shown', false, prompt => prompt.close(false)],
        ['nothing was shown here, but a passphrase was asked for', true, prompt => prompt.close(true)],
        ['cancelled', true, prompt => prompt.cancel()],
        ['superseded', true, prompt => prompt.supersede()],
        ...VISIBLE.map((state): [string, boolean, (prompt: any) => void] => [JSON.stringify(state), true, prompt => prompt.setState(state)]),
    ]
    for (const [what, expected, happens] of cases) {
        const prompt = make()
        assert.equal(prompt.noRetry, false)
        happens(prompt)
        assert.equal(prompt.noRetry, expected, what)
        prompt.setState({ kind: 'hidden' })
        prompt.close(false)
        assert.equal(prompt.noRetry, expected, `${what}, and it stays so`)
    }
})

test('every change is announced once, inside run(), and nothing comes after close', () => {
    let inside = 0
    const prompt = createSecurityKeyPrompt(INFO, (fn: () => void) => {
        inside++
        fn()
        inside--
    })
    const seen: unknown[] = []
    prompt.state$.subscribe({
        next: (state: any) => seen.push([state.kind, prompt.state === state, prompt.visible, inside]),
        complete: () => seen.push('complete'),
    })
    const tab = new Subject()
    prompt.attach(tab)
    prompt.setState({ kind: 'hidden' })
    prompt.setState(TOUCH)
    prompt.setState({ ...TOUCH })
    prompt.setState({ kind: 'touch', afterPin: true })
    prompt.setState({ kind: 'hidden' })
    prompt.close(false)
    prompt.close(true)
    prompt.setState(TOUCH)
    prompt.cancel()
    prompt.skip()
    assert.deepEqual(seen, [['touch', true, true, 1], ['touch', true, true, 1], ['hidden', true, false, 1], ['closed', true, false, 1], 'complete'])
    assert.deepEqual([prompt.ended.aborted, prompt.skipped.aborted, tab.observed], [false, false, false])
})
