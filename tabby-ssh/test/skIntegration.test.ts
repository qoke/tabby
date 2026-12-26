// Whole logins with a security key, through a real socket and real processes. Stand-ins are left at the two ends only:
// fake-sk-helper.mjs in the place of ssh-sk-helper and its security key, and the SSH library of helpers/skSession.ts,
// which asks the socket for its signature here and checks it as a server does.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { flush } from './helpers/loadSource.ts'
import { alive, createHelperProgram } from './helpers/skHelperProgram.ts'
import type { HelperProgram } from './helpers/skHelperProgram.ts'
import { createSessions, fixture, REFUSED } from './helpers/skSession.ts'
import { reader, verifies } from './helpers/skSignature.ts'

const { NEVER } = createRequire(import.meta.url)('rxjs')
const FACTS = JSON.parse(fixture('key-bytes.json').toString())
const KEY = 'id_ecdsa_sk'
const VERIFY_KEY = 'id_ecdsa_sk_verify'
const PIN = '8675309-canary-pin'
/** What only a hang can reach. The machine may be busy. */
const PATIENCE_MS = 60000
const options = { skip: process.platform === 'win32' ? 'security key files are not used on Windows' : false }

// A short name: the path of a Unix socket has 100 bytes at most
const scratch = mkdtempSync(join(tmpdir(), 'sk-int-'))
const sockets = join(scratch, 'run')
mkdirSync(sockets, { mode: 0o700 })
const outside = { XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR, TMPDIR: process.env.TMPDIR }
// The private socket goes below the first on Linux and below the second on macOS
Object.assign(process.env, { XDG_RUNTIME_DIR: sockets, TMPDIR: sockets })
after(() => {
    for (const [name, value] of Object.entries(outside)) {
        if (value === undefined) {
            delete process.env[name]
        } else {
            process.env[name] = value
        }
    }
    rmSync(scratch, { recursive: true, force: true })
})

const sessions = createSessions()
const { liveHelperCount } = sessions.load('securityKey/skHelper')

const u32 = (value: number): Buffer => {
    const out = Buffer.alloc(4)
    out.writeUInt32BE(value)
    return out
}
const str = (value: string|Buffer): Buffer => Buffer.concat([u32(Buffer.byteLength(value)), Buffer.from(value)])

/** One request to an SSH agent, and its answer without the length in front. */
function askAgent (path: string, request: Buffer): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        let received = Buffer.alloc(0)
        const socket = connect({ path }, () => socket.write(str(request)))
        socket.on('data', data => {
            received = Buffer.concat([received, data])
            if (received.length >= 4 && received.length >= 4 + received.readUInt32BE()) {
                resolve(received.subarray(4))
                socket.destroy()
            }
        })
        socket.on('error', reject)
        socket.on('close', () => reject(new Error('the agent closed the connection without an answer')))
    })
}

// Taken here, so that a test that holds Tabby's clocks can still wait itself
const realTimeout = setTimeout
const realNow = performance.now.bind(performance)
async function until (what: string, check: () => boolean): Promise<void> {
    for (const limit = realNow() + PATIENCE_MS; !check();) {
        assert.ok(realNow() < limit, `timed out waiting for ${what}`)
        await new Promise(resolve => { realTimeout(resolve, 5) })
    }
}

/** Tabby's clocks stand still until a test moves them: on a busy machine the stand-in is neither late nor slow. */
function holdClocks (t: any): void {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() })
    // How long a helper ran. A "no security key" that came fast is asked for again
    t.mock.method(performance, 'now', () => 0)
}

/** One login. `user` acts whenever the state of the prompt changes. */
async function login (helper: HelperProgram, key: string, user: (state: string, prompt: any, session: any) => Promise<void> = async () => undefined): Promise<any> {
    /** What the socket gave, and whether the server takes it. */
    const answers: { real: boolean, flags: number }[] = []
    const states: string[] = []
    const acts: Promise<void>[] = []
    const { error, lines, log } = await sessions.login({
        keys: [key],
        config: { securityKeyHelper: helper.path },
        server: async (_: string, name: string, agent: any, publicKey: any) => {
            const [type, blob] = [publicKey.algorithm(), Buffer.from(publicKey.bytes())]
            const signed = Buffer.concat([str(Buffer.alloc(32, 9)), Buffer.from([50]), str(name), str('ssh-connection'), str('publickey'), Buffer.from([1]), str(type), str(blob)])
            const answer = reader(await askAgent(agent.path, Buffer.concat([Buffer.from([13]), str(blob), str(signed), u32(0)])))
            assert.equal(answer.u8(), 14, 'anything but a signature would leave the connection unusable')
            const signature = answer.string()
            const real = verifies(key, signature, signed)
            answers.push({ real, flags: signature.at(-5) })
            return real ? new sessions.AuthenticatedSSHClient() : REFUSED
        },
        before: (session: any) => session.securityKeyPrompt$.subscribe((prompt: any) => {
            prompt.attach(NEVER)
            prompt.state$.subscribe(({ kind }: any) => {
                states.push(kind)
                // In a turn of its own, as a user acts
                acts.push(flush().then(() => user(kind, prompt, session)))
            })
        }),
    })
    await Promise.all(acts)
    // Whatever happened, nothing of the login is left
    assert.deepEqual(readdirSync(sockets), [])
    assert.equal(liveHelperCount(), 0)
    assert.deepEqual(helper.records().filter(x => alive(x.pid)), [])
    return { answers, error, lines, log, states: states.filter(x => x !== 'hidden') }
}

const touchLine = (key: string): string => `Touch your security key to log in to alice@lab.test with ${key} (${FACTS[key].fingerprint})`

test('a touch logs in with the signature of the security key', options, async t => {
    holdClocks(t)
    const helper = createHelperProgram(scratch, 'sign')
    const { answers, error, lines, states } = await login(helper, KEY)
    assert.deepEqual([error, lines], [null, [`Trying security key: ${KEY}`, touchLine(KEY)]])
    assert.deepEqual(states, ['touch', 'closed'])
    assert.deepEqual(answers, [{ real: true, flags: 1 }])
    // Is the security key there, and then the signature. The first is made without a touch and says so
    assert.deepEqual(helper.records().map(x => [x.request.keyFlags, x.request.provider, x.args]), [[0, 'internal', []], [1, 'internal', []]])
})

test('a PIN is asked for, goes to the helper once and to no other place, and logs in', options, async t => {
    holdClocks(t)
    // The check finds no security key, twice. With a key that needs a PIN that says nothing, so it is offered
    const helper = createHelperProgram(scratch, 'error 60', 'error 60', `pin ${PIN}`)
    const { answers, error, lines, log, states } = await login(helper, VERIFY_KEY, async (state, prompt) => {
        if (state === 'pin') {
            assert.equal(prompt.submitPin(PIN), 'accepted')
        }
    })
    assert.deepEqual([error, answers], [null, [{ real: true, flags: 5 }]])
    // The line about the touch goes with the first helper run. The panel waits for what that helper says
    assert.deepEqual(lines, [`Trying security key: ${VERIFY_KEY}`, touchLine(VERIFY_KEY), 'The security key asks for its PIN'])
    assert.deepEqual(states, ['pin', 'touch', 'closed'])
    assert.deepEqual(helper.records().map(x => x.request.pinPresent), [false, false, false, true])
    const elsewhere = JSON.stringify([lines, log, helper.records().map(({ args, env, cwd }) => [args, env, cwd])])
    for (const form of ['utf8', 'hex', 'base64'] as const) {
        assert.ok(!elsewhere.includes(Buffer.from(PIN).toString(form)))
    }
})

const CANCELLED = 'Login cancelled at the security key prompt'
const STOPS: [string, (prompt: any, session: any) => void, string][] = [
    ['Cancel login', prompt => prompt.cancel(), CANCELLED],
    ['the session is destroyed', (_, session) => session.destroy(), CANCELLED],
    ['the connection closes', (_, session) => session.ssh.disconnect$.next(), 'The connection was closed during the security key login. The server may allow less time for a login than usual. Reconnect to try again.'],
]
for (const [name, stop, message] of STOPS) {
    test(`${name} during the touch: a made-up signature for the server, no helper left, and the login ends`, options, async t => {
        holdClocks(t)
        const helper = createHelperProgram(scratch, 'sign', 'hang')
        const { answers, error, states } = await login(helper, KEY, async (state, prompt, session) => {
            if (state === 'touch') {
                await until('the helper to wait for the touch', () => helper.records().some(x => x.scenario === 'hang'))
                assert.deepEqual(readdirSync(sockets), [], 'the socket went out of sight with its first connection')
                stop(prompt, session)
            }
        })
        assert.deepEqual([error, states, answers], [message, ['touch', 'closed'], [{ real: false, flags: 0 }]])
    })
}

test('a helper without FIDO support, or one that does not run, is found out before the key is offered', options, async t => {
    holdClocks(t)
    const skipped = `[bgYellow.yellow.black: ! ] Security key ${KEY} skipped:`
    const cases: [string, (path: string) => string][] = [
        ['error 4 internal security key support not enabled', path => `${path} has no FIDO support built in. Install an OpenSSH build that has it, or set ssh.securityKeyProvider in Tabby's config file to a provider library.`],
        ['exit 127 error while loading shared libraries: libfido2.so.1', path => `${path} does not work (error while loading shared libraries: libfido2.so.1).`],
    ]
    for (const [scenario, text] of cases) {
        const helper = createHelperProgram(scratch, scenario)
        const { answers, error, lines, states } = await login(helper, KEY)
        assert.deepEqual(lines, [`${skipped} ${text(helper.path)}`])
        assert.deepEqual([error, states, answers], ['Authentication rejected', ['closed'], []])
    }
})
