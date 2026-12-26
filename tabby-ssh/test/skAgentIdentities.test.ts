import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { after, afterEach, beforeEach, test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const loader = createLoader()
const { listAgentIdentities } = loader.load('securityKey/agentIdentities')

// Messages recorded in the lab between the binding, OpenSSH's tools and a software agent
const frames = JSON.parse(fs.readFileSync(new URL('./fixtures/securityKey/frames.json', import.meta.url), 'utf8'))

const unix = { skip: process.platform === 'win32' ? 'needs a Unix socket' : false, timeout: 60000 }

const hex = (text: string): Buffer => Buffer.from(text.replace(/\s/g, ''), 'hex')
const u8 = (value: number): Buffer => Buffer.from([value])
const u32 = (value: number): Buffer => {
    const b = Buffer.alloc(4)
    b.writeUInt32BE(value)
    return b
}
const framed = (payload: Buffer): Buffer => Buffer.concat([u32(payload.length), payload])
/** What only a hang can reach. The machine may be busy. */
const PATIENCE_MS = 60000
// Taken here, so that the tests that move the clock of the call can still wait themselves
const realTimeout = setTimeout
const sleep = (ms: number): Promise<void> => new Promise(resolve => realTimeout(resolve, ms))

async function until (condition: () => boolean, what: string): Promise<void> {
    const deadline = Date.now() + PATIENCE_MS
    while (!condition()) {
        if (Date.now() > deadline) {
            assert.fail(`timed out waiting for ${what}`)
        }
        await sleep(1)
    }
}

const REQUEST_IDENTITIES = hex('00000001 0b')
const one = frames.identitiesAnswers.one
const four = frames.identitiesAnswers.four
const keysOf = (answer: any): Buffer[] => answer.keys.map(hex)

// A socket path has to be short, so the test directory sits as near to the root as it can
const tmp = Buffer.byteLength(os.tmpdir()) <= 40 ? os.tmpdir() : '/tmp'
const root = fs.mkdtempSync(path.join(tmp, 'ski-'))
const servers: net.Server[] = []
const sockets: net.Socket[] = []

// The output streams are made on first use. Made here, they are not taken for something a test left behind
void [process.stdout, process.stderr]
const openHandles = (): number => process.getActiveResourcesInfo().filter(name => /^(Pipe|TCP)/.test(name)).length
const timers = (): number => process.getActiveResourcesInfo().filter(name => name === 'Timeout').length
let handlesBefore = 0

/**
 * A test agent on a socket of its own. `behave` is called with a connection and all it has sent, each time
 * more has come.
 */
async function agent (behave: (socket: net.Socket, received: Buffer) => void): Promise<any> {
    const state: any = { socketPath: path.join(fs.mkdtempSync(path.join(root, 'a-')), 'agent'), connections: 0, closed: 0, received: [] }
    const server = net.createServer(socket => {
        const index = state.connections++
        state.received[index] = Buffer.alloc(0)
        sockets.push(socket)
        socket.on('error', () => null)
        socket.on('close', () => {
            state.closed++
        })
        socket.on('data', (chunk: Buffer) => {
            state.received[index] = Buffer.concat([state.received[index], chunk])
            behave(socket, state.received[index])
        })
    })
    servers.push(server)
    await new Promise<void>(resolve => server.listen({ path: state.socketPath }, resolve))
    return state
}

/** An agent that writes `bytes` when it has the whole question. */
const agentThatSends = (bytes: Buffer): Promise<any> => agent((socket, received) => {
    if (received.equals(REQUEST_IDENTITIES)) {
        socket.write(bytes)
    }
})

/** For a call that is over before its limit. The limit is so far away that a busy machine is not taken for a wait. */
async function atOnce (socketPath: any, what: string): Promise<any> {
    const startedAt = Date.now()
    const result = await listAgentIdentities(socketPath, PATIENCE_MS)
    assert.ok(Date.now() - startedAt < PATIENCE_MS / 2, `${what}: waited for the limit`)
    return result
}

/** A call to an agent that has had the question and gives no whole answer: null at the limit and not before. */
async function nullAtTheLimit (t: any, state: any, what: string): Promise<void> {
    let settled = false
    const pending = listAgentIdentities(state.socketPath, 150).finally(() => {
        settled = true
    })
    await until(() => state.received[0]?.equals(REQUEST_IDENTITIES), 'the question')
    t.mock.timers.tick(149)
    await sleep(20)
    assert.equal(settled, false, what)
    t.mock.timers.tick(1)
    assert.equal(await pending, null, what)
}

beforeEach(() => {
    handlesBefore = openHandles()
})

// No socket, directory or handle is left after any test
afterEach(async () => {
    for (const socket of sockets.splice(0)) {
        socket.destroy()
    }
    await Promise.all(servers.splice(0).map(server => new Promise(resolve => server.close(resolve))))
    // What a test left behind is reported for that test, and removed so that the next one starts clean
    const left: string[] = []
    for (const name of fs.readdirSync(root)) {
        const entry = path.join(root, name)
        left.push(...fs.lstatSync(entry).isDirectory() ? fs.readdirSync(entry).map(file => `${name}/${file}`) : [name])
        fs.rmSync(entry, { recursive: true, force: true })
    }
    assert.deepEqual(left, [])
    await until(() => openHandles() <= handlesBefore, 'every socket to close')
})

after(() => {
    fs.rmSync(root, { recursive: true, force: true })
})

test('lists the keys the agent holds, with one question on one connection', unix, async () => {
    for (const answer of [one, four]) {
        const state = await agentThatSends(framed(hex(answer.message)))
        const timersBefore = timers()
        const blobs = await listAgentIdentities(state.socketPath, PATIENCE_MS)
        // Its time limit does not outlive the call
        assert.ok(timers() <= timersBefore)
        assert.deepEqual(blobs, keysOf(answer))
        for (const blob of blobs) {
            assert.ok(Buffer.isBuffer(blob))
        }
        // It asked once and has hung up
        await until(() => state.closed === 1, 'the connection to close')
        assert.equal(state.connections, 1)
        assert.deepEqual(state.received[0], REQUEST_IDENTITIES)
    }
    assert.equal(keysOf(one).length, 1)
    assert.equal(keysOf(four).length, 4)
})

test('an agent that never answers gives null at the limit', unix, async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const state = await agent(() => null)
    await nullAtTheLimit(t, state, 'no answer')
    await until(() => state.closed === 1, 'the connection to close')
    assert.deepEqual(state.received[0], REQUEST_IDENTITIES)
})

test('garbage and answers of a wrong type give null, without waiting for the limit', unix, async () => {
    const answers: [string, Buffer][] = [
        ['SSH_AGENT_FAILURE', framed(u8(5))],
        ['SSH_AGENT_SUCCESS', framed(u8(6))],
        ['a sign response', framed(hex(frames.ecdsa.signResponse))],
        ['the question itself', REQUEST_IDENTITIES],
        ['an empty frame', u32(0)],
        ['random bytes in a frame', framed(Buffer.from('f3a1c09e77d2b4', 'hex'))],
        ['an answer with a byte after the last key', framed(Buffer.concat([hex(one.message), u8(0)]))],
        ['an answer that announces more keys than it holds', framed(Buffer.concat([u8(12), u32(2), hex(one.message).subarray(5)]))],
        ['an answer that announces fewer keys than it holds', framed(Buffer.concat([u8(12), u32(3), hex(four.message).subarray(5)]))],
        ['an answer cut inside a key', framed(hex(one.message).subarray(0, 40))],
        ['the greeting of an SSH server', Buffer.from('SSH-2.0-OpenSSH_10.2\r\n')],
        ['text', Buffer.from('no agent here\n')],
    ]
    for (const [name, bytes] of answers) {
        const state = await agentThatSends(bytes)
        assert.equal(await atOnce(state.socketPath, name), null, name)
    }
})
