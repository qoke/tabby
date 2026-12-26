// The security key step of a login, with the real socket, the real prompt and the real token turns. The security key is a
// list of answers, and the server talks to the socket the way the russh binding does.
import assert from 'node:assert/strict'
import { existsSync, linkSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname } from 'node:path'
import { afterEach, beforeEach, mock, test as nodeTest } from 'node:test'
import { createLoader, flush } from './helpers/loadSource.ts'

const { Subject } = createRequire(import.meta.url)('rxjs')
const loader = createLoader()
const { runSecurityKeyLogin } = loader.load('securityKey/login')
const { startAgentBridge } = loader.load('securityKey/agentBridge')
const { createSecurityKeyPrompt } = loader.load('securityKey/prompt')
const { createTokenTurns } = loader.load('securityKey/tokenTurn')
const { parseSecurityKeyFile, unlockSecurityKey } = loader.load('securityKey/keyFile')

const fixture = (name: string): Buffer => readFileSync(new URL(`fixtures/securityKey/${name}`, import.meta.url))
const REAL = Buffer.from(JSON.parse(fixture('frames.json').toString()).ecdsa.signResponse, 'hex')
const PIN = '271828'
const LOGGED_IN = 'logged in'
const REFUSED = 'refused'
/** What the binding gives for a request on a connection that has ended. */
const LOST = 'lost'

const test = (name: string, body: () => Promise<void>): unknown =>
    nodeTest(name, { skip: process.platform === 'win32' ? 'security key files are not used on Windows' : false, timeout: 20000 }, body)

const str = (value: Buffer|string): Buffer => {
    const data = Buffer.from(value as any)
    const length = Buffer.alloc(4)
    length.writeUInt32BE(data.length)
    return Buffer.concat([length, data])
}

/** Sockets are real, so what they bring is waited for in real time. The clock of the login stands still meanwhile. */
async function until (what: string, done: () => unknown): Promise<void> {
    const start = process.hrtime.bigint()
    while (!done()) {
        assert.ok(process.hrtime.bigint() - start < 5_000_000_000n, `waited in vain for ${what}`)
        await flush()
    }
}
async function pass (ms: number): Promise<void> {
    for (let i = 0; i < 20; i++) {
        await flush()
    }
    mock.timers.tick(ms)
    for (let i = 0; i < 20; i++) {
        await flush()
    }
}

beforeEach(() => mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_700_000_000_000 }))
afterEach(() => mock.timers.reset())

const unlocked = new Map<string, any>()
async function unlock (name: string): Promise<any> {
    const file = parseSecurityKeyFile(fixture(`keys/${name}`))
    unlocked.set(name, { file, key: await unlockSecurityKey(file, null) })
    return unlocked.get(name)
}

interface Setup {
    key?: 'id_ecdsa_sk'|'id_ecdsa_sk_verify'
    /** What the security key answers, run by run; the first run is the presence check. 'wait' waits for answer() or the abort. */
    says?: string[]
    /** 'accepts' the key and then any real signature, or 'refuses' the key. 'waits': its answer to the offer is given by hand. */
    server?: 'accepts'|'refuses'|'waits'
    interactive?: boolean
    budget?: number
    /** Shared by the logins of a window. */
    shared?: { turns: any, running: number, most: number }
}
const newWindow = (): any => ({ turns: createTokenTurns(), running: 0, most: 0 })

async function login ({ key: keyName = 'id_ecdsa_sk', says = ['signature', 'signature'], server = 'accepts', interactive = true, budget = 100000, shared = newWindow() }: Setup = {}): Promise<any> {
    const { file, key } = await unlock(keyName)
    const session = new AbortController(), connection = new AbortController(), tab = new Subject()
    const answers = [...says]
    const world: any = { shared, key, runs: [], events: [], shown: [], replies: [], sockets: [], offers: 0, socketPath: null, result: null, session, connection, tab, askedIdle: 0, gone: Promise.resolve() }
    const prompt = world.prompt = createSecurityKeyPrompt(
        { user: 'alice', host: 'lab.test', keyName, fingerprint: file.fingerprint, deadline: Date.now() + budget }, (fn: () => void) => fn())
    prompt.state$.subscribe((x: any) => world.shown.push(x.kind))
    prompt.attach(tab)

    const backend = {
        description: 'a scripted security key',
        sign: (request: any, signal: AbortSignal): Promise<any> => new Promise(resolve => {
            const run: any = { data: Buffer.from(request.data), key: Buffer.from(request.key), pin: request.pin, typed: request.pin?.toString() ?? null, stopped: false }
            world.runs.push(run)
            shared.most = Math.max(shared.most, ++shared.running)
            run.answer = (says: string) => {
                run.answer = () => undefined
                shared.running--
                resolve(says === 'signature' ? { ok: true, signature: Buffer.from(REAL.subarray(5)), elapsedMs: 1500 } : { ok: false, reason: says.replace('fast ', ''), elapsedMs: says.startsWith('fast ') ? 20 : 1500, detail: '' })
            }
            signal.addEventListener('abort', () => { run.stopped = true; run.answer('aborted') }, { once: true })
            const next = answers.shift() ?? 'wait'
            if (next !== 'wait') {
                queueMicrotask(() => run.answer(next))
            }
        }),
        idle: () => { world.askedIdle++; return world.gone },
    }

    /** One request on the socket, as the binding sends it. The connection stays open, and the bridge must not close it. */
    world.ask = async (user = 'alice'): Promise<Buffer> => {
        const socket = connect(world.socketPath)
        world.sockets.push(socket)
        const signed = Buffer.concat([str(Buffer.alloc(32, 9)), Buffer.from([50]), str(user), str('ssh-connection'), str('publickey'), Buffer.from([1]), str(file.type), str(file.publicBlob)])
        socket.write(str(Buffer.concat([Buffer.from([13]), str(file.publicBlob), str(signed), Buffer.alloc(4)])))
        const reply = await new Promise<Buffer>((resolve, reject) => {
            let data = Buffer.alloc(0)
            socket.on('data', part => {
                data = Buffer.concat([data, part])
                if (data.length >= 4 && data.length === 4 + data.readUInt32BE()) {
                    resolve(data.subarray(4))
                }
            })
            socket.once('close', () => reject(new Error('the connection was closed without a reply')))
            socket.once('error', reject)
        })
        world.replies.push(reply.equals(REAL) ? 'real' : reply[0] === 14 && reply.length > 40 ? 'made up' : `message ${reply[0]}`)
        return reply
    }
    world.accept = async (): Promise<unknown> => (await world.ask()).equals(REAL) ? LOGGED_IN : REFUSED

    world.finished = runSecurityKeyLogin({
        key, prompt, interactive,
        expected: { user: 'alice', keyType: file.type, publicBlob: file.publicBlob },
        turns: shared.turns,
        chooseBackend: async (check: any) => {
            const answer = await check(backend)
            return { ok: true, backend, absent: answer.reason === 'no-token' && keyName === 'id_ecdsa_sk' }
        },
        startBridge: startAgentBridge,
        baseDirs: [tmpdir()],
        authenticate: (path: string) => {
            world.offers++
            world.socketPath = path
            return server === 'waits' ? new Promise((resolve, reject) => { world.server = { answer: resolve, fail: reject } }) : server === 'refuses' ? Promise.resolve(REFUSED) : world.accept()
        },
        isAuthenticated: (x: unknown) => x === LOGGED_IN,
        isConnectionLost: (x: unknown) => x === LOST,
        connectionClosed: connection.signal, sessionClosed: session.signal,
        deadline: Date.now() + budget,
        onEvent: (x: any) => world.events.push(x),
    }).then((x: any) => { world.result = x; return x })
    return world
}

/** Waits for the end, and checks what holds for every login however it went. */
async function end (world: any): Promise<any> {
    await until('the end of the login', () => world.result)
    const { result, runs, replies, shared } = world
    assert.ok(replies.every((x: string) => x === 'real' || x === 'made up'), `every request gets one whole signature: ${replies}`)
    assert.ok(replies.filter((x: string) => x === 'real').length <= 1, 'one real signature at most')
    assert.ok(shared.most <= 1, 'one helper at a time in the window')
    const withPin = runs.findIndex((x: any) => x.typed !== null)
    assert.ok(withPin === -1 || withPin === runs.length - 1, 'no helper run follows the one that carried the PIN')
    assert.ok(runs.every((x: any) => x.pin === null || x.pin.every((byte: number) => byte === 0)), 'the PIN is zero-filled')
    assert.ok(world.socketPath === null || !existsSync(dirname(world.socketPath)), 'nothing is left of the socket')
    const said = JSON.stringify([result, world.events]) + String(result.error)
    assert.ok(!said.includes(PIN) && !said.includes(world.key.serialized.subarray(-60, -20).toString('hex')), 'no secret in what the login says')
    world.sockets.forEach((x: any) => x.destroy())
    return [result.outcome, result.declineReason ?? result.endReason].filter(Boolean).join(': ')
}
/** The turn is free: another login gets it without a wait. */
async function turnIsFree (world: any): Promise<boolean> {
    const stop = new AbortController()
    const taken = world.shared.turns.acquire(stop.signal)
    stop.abort()
    const turn = await taken
    turn?.release()
    return turn !== null
}
const typePin = async (world: any): Promise<void> => {
    await until('the PIN field', () => world.prompt.state.kind === 'pin')
    assert.equal(world.prompt.submitPin(PIN), 'accepted')
}

// ---- how a login goes ----

test('a touch logs in: a check that proves nothing, the offer, one run over the data of the login', async () => {
    const world = await login()
    assert.equal(await end(world), 'authenticated')
    const [check, run] = world.runs
    assert.equal(world.runs.length, 2)
    // Zero bytes and the flags byte 0: a signature over session data with that flag would log in to a no-touch-required key
    assert.ok(check.data.length === 32 && check.data.every((x: number) => x === 0))
    const differs = [...check.key.keys()].filter(i => check.key[i] !== run.key[i])
    assert.deepEqual(differs.map(i => [check.key[i], run.key[i]]), [[0, 1]])
    assert.ok(run.data.includes('ssh-connection'))
    assert.deepEqual(world.shown, ['touch', 'hidden'])
    assert.ok(await turnIsFree(world))
})

test('a server that does not know the key costs no touch and shows no panel', async () => {
    const world = await login({ server: 'refuses' })
    assert.equal(await end(world), 'refused')
    assert.deepEqual([world.runs.length, world.shown], [1, []])
})

test('the PIN is asked for when the security key says so, and goes to one helper run', async () => {
    const world = await login({ key: 'id_ecdsa_sk_verify', says: ['signature', 'pin-required', 'signature'] })
    await typePin(world)
    assert.equal(await end(world), 'authenticated')
    assert.deepEqual(world.runs.map((x: any) => x.typed), [null, null, PIN])
    assert.deepEqual(world.shown, ['pin', 'touch', 'hidden'])
})

for (const [answer, reason] of Object.entries({ 'pin-invalid': 'pin-invalid', 'pin-blocked': 'pin-blocked', 'pin-required': 'failed-after-pin', 'no-token': 'failed-after-pin', 'fast no-token': 'failed-after-pin', 'touch-timeout': 'failed-after-pin', failed: 'failed-after-pin', crashed: 'failed-after-pin' })) {
    test(`after the run with the PIN answered "${answer}" there is no other run`, async () => {
        const world = await login({ key: 'id_ecdsa_sk_verify', says: ['signature', 'pin-required', answer] })
        await typePin(world)
        assert.equal(await end(world), `declined: ${reason}`)
        assert.deepEqual([world.runs.length, world.replies], [3, ['made up']])
    })
}

for (const [answer, reason] of Object.entries({ 'pin-blocked': 'pin-blocked', 'pin-not-set': 'pin-not-set', denied: 'denied', unsupported: 'unsupported', crashed: 'helper-failed', garbage: 'helper-failed', 'not-started': 'helper-failed' })) {
    test(`the security key answers "${answer}" after the server took the key: the login goes on without it`, async () => {
        const world = await login({ says: ['signature', answer] })
        assert.equal(await end(world), `declined: ${reason}`)
        assert.deepEqual([world.runs.length, world.replies], [2, ['made up']])
    })
}

test('a key that is not plugged in is not offered, unless it needs a PIN: then the check cannot tell', async () => {
    const absent = await login({ says: ['fast no-token', 'no-token'] })
    assert.equal(await end(absent), 'absent')
    assert.deepEqual([absent.offers, absent.runs.length], [0, 2])
    const unsure = await login({ key: 'id_ecdsa_sk_verify', says: ['no-token', 'signature'] })
    assert.equal(await end(unsure), 'authenticated')
})

test('a security key that is busy is offered, and the panel asks to try again', async () => {
    const world = await login({ says: ['fast busy', 'fast busy', 'fast busy', 'fast busy', 'signature'] })
    await until('no-answer', () => world.prompt.state.kind === 'no-answer')
    assert.deepEqual([world.offers, world.runs.length], [1, 4], 'each look was repeated once')
    world.prompt.tryAgain()
    assert.equal(await end(world), 'authenticated')
})

test('Try again runs the helper again, without a PIN and as often as the user likes', async () => {
    const world = await login({ says: ['signature', 'no-token', 'touch-timeout', 'signature'] })
    for (const state of ['absent', 'no-answer']) {
        await until(state, () => world.prompt.state.kind === state)
        world.prompt.tryAgain()
    }
    assert.equal(await end(world), 'authenticated')
    assert.deepEqual(world.runs.map((x: any) => x.typed), [null, null, null, null])
})

test('a view without a panel: a touch still logs in, and nobody waits for a PIN or for Try again', async () => {
    assert.equal(await end(await login({ interactive: false })), 'authenticated')
    assert.equal(await end(await login({ interactive: false, key: 'id_ecdsa_sk_verify', says: ['signature', 'pin-required'] })), 'declined: no-panel-pin')
    assert.equal(await end(await login({ interactive: false, says: ['signature', 'no-token'] })), 'declined: no-panel-token')
})

// ---- time ----

test('with less than 15 s left nothing is started and nothing is sent', async () => {
    const world = await login({ budget: 14999 })
    assert.equal(await end(world), 'no-time')
    assert.deepEqual([world.runs.length, world.offers], [0, 0])
})

test('a turn that would come too late is not waited for', async () => {
    const shared = newWindow()
    const holder = await shared.turns.acquire(new AbortController().signal)
    const world = await login({ shared })
    await until('the wait for the turn', () => world.prompt.state.kind === 'queued')
    await pass(85000)
    assert.equal(world.result, null, '15 s are enough')
    await pass(1)
    assert.equal(await end(world), 'no-time')
    assert.deepEqual([world.runs.length, world.offers], [0, 0])
    holder.release()
    assert.equal(await turnIsFree(world), true)
})

test('a presence check that hangs is stopped after 2 s, and the key is offered', async () => {
    const world = await login({ says: ['wait', 'signature'] })
    await until('the check', () => world.runs.length === 1)
    await pass(2000)
    assert.equal(await end(world), 'authenticated')
    assert.equal(world.runs[0].stopped, true)
})

test('a server that says nothing for 10 s does not keep the other logins from the security key', async () => {
    const world = await login({ server: 'waits' })
    await until('the offer', () => world.server)
    assert.equal(await turnIsFree(world), false)
    await pass(10000)
    assert.equal(await turnIsFree(world), true)
    const other = await world.shared.turns.acquire(new AbortController().signal)
    world.server.answer(world.accept())
    await until('the wait for the turn', () => world.prompt.state.kind === 'queued')
    other.release()
    assert.equal(await end(world), 'authenticated')
    assert.equal(await turnIsFree(world), true)
})

test('the next login gets the security key once the signature is made, whatever the server does with it', async () => {
    const world = await login({ server: 'waits' })
    await until('the offer', () => world.server)
    await world.ask()
    assert.equal(await turnIsFree(world), true)
    assert.equal(world.result, null)
    world.server.answer(LOGGED_IN)
    assert.equal(await end(world), 'authenticated')
})

test('five logins at once use the security key one after the other', async () => {
    const shared = newWindow()
    const worlds = await Promise.all(Array.from({ length: 5 }, () => login({ shared })))
    assert.deepEqual(await Promise.all(worlds.map(end)), Array(5).fill('authenticated'))
    assert.equal(shared.most, 1)
})

test('the turn is kept until the helper is gone, but not for more than 2 s', async () => {
    const world = await login({ says: ['signature', 'wait'] })
    world.gone = new Promise(() => undefined)
    await until('the touch', () => world.prompt.state.kind === 'touch')
    world.prompt.cancel()
    // Once when the signing has ended, once when the server has its answer
    await until('the wait for the helper', () => world.askedIdle === 2)
    await pass(1999)
    assert.deepEqual([world.result, await turnIsFree(world)], [null, false])
    await pass(1)
    assert.equal(await end(world), 'ended: cancelled')
    assert.equal(await turnIsFree(world), true)
})

// ---- whatever ends a login, wherever it is ----

const CAUSES: [string, string, (world: any) => void][] = [
    ['Skip this key', 'skipped', x => x.prompt.skip()],
    ['Cancel login', 'ended: cancelled', x => x.prompt.cancel()],
    ['a closed tab', 'ended: tab-closed', x => x.tab.next()],
    ['a new attempt of the tab', 'ended: superseded', x => x.prompt.supersede()],
    ['a session that is destroyed', 'ended: session-closed', x => x.session.abort()],
    ['the deadline', 'ended: timeout', () => mock.timers.tick(100000)],
    ['a closed connection', 'connection-closed', x => x.connection.abort()],
]
const PLACES: [string, Setup, (world: any) => unknown][] = [
    ['the wait for the turn', {}, x => x.prompt.state.kind === 'queued'],
    ['the presence check', { says: ['wait'] }, x => x.runs.length === 1],
    ['the offer', { server: 'waits' }, x => x.server],
    ['the touch', { says: ['signature', 'wait'] }, x => x.prompt.state.kind === 'touch'],
    ['the PIN', { key: 'id_ecdsa_sk_verify', says: ['signature', 'pin-required'] }, x => x.prompt.state.kind === 'pin'],
    ['Try again', { says: ['signature', 'no-token'] }, x => x.prompt.state.kind === 'absent'],
]
for (const [cause, expected, fire] of CAUSES) {
    for (const [place, setup, reached] of PLACES) {
        test(`${cause} during ${place}: the helper is stopped, the server gets a signature that proves nothing`, async () => {
            const shared = newWindow()
            const holder = place === 'the wait for the turn' ? await shared.turns.acquire(new AbortController().signal) : null
            const world = await login({ ...setup, shared })
            await until(place, () => reached(world))
            const before = world.runs.length
            fire(world)
            // The server takes the key after that. The request has to be answered all the same, by nobody's touch
            world.server?.answer(world.accept())
            assert.equal(await end(world), expected)
            assert.equal(world.runs.length, before)
            assert.ok(world.runs.every((x: any) => x.stopped || x.answer.length === 0))
            assert.deepEqual(world.replies, world.offers ? ['made up'] : [])
            holder?.release()
            assert.equal(await turnIsFree(world), true)
        })
    }
}

test('a server that says nothing more holds up a login that has ended for 5 s. It still gets its signature, which proves nothing', async () => {
    for (const [cause, expected, fire] of CAUSES.slice(1)) {
        const world = await login({ server: 'waits' })
        await until('the offer', () => world.server)
        fire(world)
        await pass(4999)
        assert.equal(world.result, null)
        await pass(1)
        await until(`the end after ${cause}`, () => world.result)
        assert.equal(await turnIsFree(world), true)
        // The binding is still at its call, so the socket stays until that has ended
        await world.ask()
        assert.equal(world.runs.length, 1)
        world.server.answer(REFUSED)
        await until('the socket to go', () => !existsSync(dirname(world.socketPath)))
        assert.equal(await end(world), expected)
        assert.deepEqual(world.replies, ['made up'])
    }
})

test('a login that goes on without the key waits for the answer of the server', async () => {
    const world = await login({ server: 'waits' })
    await until('the offer', () => world.server)
    world.prompt.skip()
    await pass(60000)
    assert.equal(world.result, null)
    world.server.answer(REFUSED)
    assert.equal(await end(world), 'refused')
})

test('the first cause counts', async () => {
    const world = await login({ says: ['signature', 'wait'] })
    await until('the touch', () => world.prompt.state.kind === 'touch')
    world.prompt.cancel()
    world.connection.abort()
    assert.equal(await end(world), 'ended: cancelled')
})

test('Cancel login after the signature has left: the login ends, also when the server lets it in', async () => {
    const world = await login({ server: 'waits' })
    await until('the offer', () => world.server)
    await world.ask()
    assert.deepEqual(world.replies, ['real'])
    world.prompt.cancel()
    world.server.answer(LOGGED_IN)
    assert.equal(await end(world), 'ended: cancelled')
    assert.equal(world.result.result, LOGGED_IN)
})

test('Cancel login in the moment the signature arrives: no signature leaves after it', async () => {
    let before = 0
    for (let steps = 0; steps < 30; steps++) {
        const world = await login({ says: ['signature', 'wait'] })
        await until('the touch', () => world.prompt.state.kind === 'touch')
        world.runs[1].answer('signature')
        for (let i = 0; i < steps; i++) {
            await undefined
        }
        const left = world.events.filter((x: any) => x.type === 'answered' && x.real).length
        world.prompt.cancel()
        assert.equal(await end(world), 'ended: cancelled')
        assert.equal(world.replies.filter((x: string) => x === 'real').length, left, `${steps} steps after the signature`)
        before += left
    }
    assert.ok(before > 0 && before < 30, 'some logins were cancelled before the signature left, and some after')
})

test('a connection that was lost: a server that had not asked for a signature may have had enough of keys, any other has hung up', async () => {
    const early = await login({ server: 'waits' })
    await until('the offer', () => early.server)
    early.server.answer(LOST)
    assert.equal(await end(early), 'refused')

    // The library notices a lost connection only at its next request. It says so in the answer, before or without disconnect$
    for (const wait of [() => undefined, () => mock.timers.tick(100000)]) {
        const world = await login({ server: 'waits', says: ['signature', 'wait'] })
        await until('the offer', () => world.server)
        const asked = world.ask()
        await until('the touch', () => world.prompt.state.kind === 'touch')
        wait()
        world.runs[1].answer('signature')
        await asked
        world.server.answer(LOST)
        assert.equal(await end(world), 'connection-closed')
    }
})

test('a call that fails leaves a connection nobody can use', async () => {
    const world = await login({ server: 'waits', says: ['signature', 'wait'] })
    await until('the offer', () => world.server)
    const asked = world.ask()
    await until('the touch', () => world.prompt.state.kind === 'touch')
    world.server.fail(new Error('Disconnected'))
    await asked
    assert.equal(await end(world), 'connection-unusable')
    assert.deepEqual([world.runs[1].stopped, world.replies], [true, ['made up']])
})

// ---- another program on the socket ----

test('a second connection during the touch stops the helper, and nobody gets a real signature', async () => {
    const world = await login({ server: 'waits', says: ['signature', 'wait'] })
    await until('the offer', () => world.server)
    // The path goes with the first connection. A second name keeps the way in open
    const door = `${dirname(world.socketPath)}.door`
    linkSync(world.socketPath, door)
    const asked = world.ask()
    await until('the touch', () => world.prompt.state.kind === 'touch')
    const other = connect(door)
    await asked
    rmSync(door)
    other.destroy()
    assert.equal(world.runs[1].stopped, true)
    world.server.answer(REFUSED)
    assert.equal(await end(world), 'declined: contended')
    assert.deepEqual(world.replies, ['made up'])
})

test('a request for another user starts no helper', async () => {
    const world = await login({ server: 'waits' })
    await until('the offer', () => world.server)
    await world.ask('mallory')
    world.server.answer(REFUSED)
    assert.equal(await end(world), 'declined: request-mismatch')
    assert.deepEqual([world.runs.length, world.replies], [1, ['made up']])
})

// ---- any order ----

test('in 300 random orders of answers, user actions and time every login ends within its rules', async () => {
    let seed = 1
    const random = (n: number): number => { seed = seed * 48271 % 2147483647; return seed % n }
    const answers = ['signature', 'signature', 'pin-required', 'no-token', 'fast no-token', 'busy', 'fast busy', 'touch-timeout', 'pin-invalid', 'crashed', 'wait']
    for (let round = 0; round < 300; round++) {
        const world = await login({
            key: random(2) ? 'id_ecdsa_sk' : 'id_ecdsa_sk_verify',
            server: random(5) ? 'accepts' : 'refuses',
            says: ['signature', ...Array.from({ length: 4 }, () => answers[random(answers.length)])],
        })
        for (let step = 0; !world.result; step++) {
            const action = step > 40 ? 5 : random(6)
            await [() => world.prompt.submitPin(PIN), () => world.prompt.tryAgain(), () => pass(500), () => pass(2000), () => random(12) || CAUSES[random(CAUSES.length)][2](world), () => pass(5000)][action]()
            for (let i = 0; i < 5; i++) {
                await flush()
            }
        }
        await end(world)
    }
})
