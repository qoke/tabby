// The private agent of one login: where its socket goes, who gets a signature from it, and that no sign request goes without one.
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { after, afterEach, beforeEach, test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const { AgentBridgeError, socketBaseDirs, startAgentBridge } = createLoader().load('securityKey/agentBridge')

// Messages recorded in the lab between the SSH library, OpenSSH's tools and a software agent
const frames = JSON.parse(fs.readFileSync(new URL('./fixtures/securityKey/frames.json', import.meta.url), 'utf8'))
const KINDS = ['ecdsa', 'ed25519']
const other = (kind: string): string => kind === 'ecdsa' ? 'ed25519' : 'ecdsa'
/** What only a hang can reach. The machine may be busy. */
const PATIENCE_MS = 60000
const unix = { skip: process.platform === 'win32' ? 'needs a Unix socket' : false, timeout: PATIENCE_MS }

const hex = (text: string): Buffer => Buffer.from(text.replace(/\s/g, ''), 'hex')
const u8 = (value: number): Buffer => Buffer.from([value])
const u32 = (value: number): Buffer => {
    const b = Buffer.alloc(4)
    b.writeUInt32BE(value)
    return b
}
const str = (value: Buffer|string): Buffer => Buffer.concat([u32(Buffer.byteLength(value)), Buffer.from(value as any)])
const framed = (payload: Buffer): Buffer => Buffer.concat([u32(payload.length), payload])
const sleep = (ms: number): Promise<void> => new Promise(resolve => { setTimeout(resolve, ms) })

async function until (what: string, condition: () => boolean): Promise<void> {
    for (const deadline = Date.now() + PATIENCE_MS; !condition();) {
        assert.ok(Date.now() < deadline, `timed out waiting for ${what}`)
        await sleep(1)
    }
}

// ---- what goes over the socket ----

/** A framed sign request: the one the library sent in the lab, or that with something changed. */
function request (kind: string, changes: Record<string, any> = {}): Buffer {
    const { keyType, publicBlob, sessionId } = frames[kind]
    const f: Record<string, any> = {
        keyBlob: hex(publicBlob), sessionId: hex(sessionId), messageType: 50, user: frames.user, service: 'ssh-connection', method: 'publickey',
        hasSignature: 1, algorithm: keyType, keyInData: hex(publicBlob), rest: Buffer.alloc(0), flags: 0, ...changes,
    }
    const data = Buffer.concat([str(f.sessionId), u8(f.messageType), str(f.user), str(f.service), str(f.method), u8(f.hasSignature), str(f.algorithm), str(f.keyInData), f.rest])
    return framed(Buffer.concat([u8(13), str(f.keyBlob), str(data), u32(f.flags)]))
}
/** The signature that cannot verify, as the lab's agent sent it. */
const madeUp = (kind: string): Buffer => hex(frames[kind].unverifiableResponse)
/** A signature of the lab's software key, in the reply that carries it and by itself. */
const realReply = (kind: string): Buffer => hex(frames[kind].signResponse)
const realSignature = (kind: string): Buffer => realReply(kind).subarray(5)
const FAILURE = u8(5)

// ---- bridges and clients ----

// A socket path has to be short, so the test directory sits as near to the root as it can
const tmp = Buffer.byteLength(os.tmpdir()) <= 40 ? os.tmpdir() : '/tmp'
const root = fs.mkdtempSync(path.join(tmp, 'skb-'))
const started: any[] = []
const opened: net.Socket[] = []
let names = 0

function newBase (name = String(++names)): string {
    const base = path.join(root, name)
    fs.mkdirSync(base)
    return base
}

/** A bridge for a login with the lab's key. Each call of its sign callback waits in `calls` for the test to end it. */
async function start (kind = 'ecdsa', options: any = {}, startBridge: any = startAgentBridge): Promise<any> {
    const rig: any = { kind, events: [], calls: [] }
    rig.bridge = await startBridge({
        expected: { user: frames.user, keyType: frames[kind].keyType, publicBlob: hex(frames[kind].publicBlob) },
        baseDirs: [newBase()],
        sign: (data: Buffer, signal: AbortSignal) => new Promise((resolve, reject) => { rig.calls.push({ data, signal, resolve, reject }) }),
        onEvent: (event: any) => { rig.events.push(event.why ?? event.type) },
        ...options,
    })
    started.push(rig.bridge)
    rig.directory = path.dirname(rig.bridge.socketPath)
    return rig
}

/** A second name for the socket. The bridge takes the first one away on the first connection, and only who had a reference before gets in. */
function openDoor (rig: any): string {
    const door = path.join(path.dirname(rig.directory), 'door')
    fs.linkSync(rig.bridge.socketPath, door)
    return door
}

function connect (socketPath: string): Promise<any> {
    return new Promise((resolve, reject) => {
        // Half-open, so that an end from the bridge is seen and not answered
        const socket = net.createConnection({ path: socketPath, allowHalfOpen: true })
        opened.push(socket)
        const client: any = { socket, frames: [], taken: 0, open: true }
        let pending = Buffer.alloc(0)
        socket.on('data', (chunk: Buffer) => {
            pending = Buffer.concat([pending, chunk])
            while (pending.length >= 4 && pending.length >= 4 + pending.readUInt32BE(0)) {
                const length = 4 + pending.readUInt32BE(0)
                client.frames.push(pending.subarray(4, length))
                pending = pending.subarray(length)
            }
        })
        for (const event of ['end', 'close', 'error']) {
            socket.on(event, () => { client.open = false })
        }
        socket.once('error', reject)
        socket.once('connect', () => resolve(client))
        client.send = (bytes: Buffer): boolean => socket.write(bytes)
        /** The next reply, in the order the bridge wrote them. */
        client.next = async (): Promise<Buffer> => {
            await until('a reply', () => client.frames.length > client.taken)
            return client.frames[client.taken++]
        }
        client.ask = (bytes: Buffer): Promise<Buffer> => {
            client.send(bytes)
            return client.next()
        }
    })
}
const connectError = (socketPath: string): Promise<any> => connect(socketPath).then(() => null, e => e.code)

/** The bridge has closed no connection and written nothing that the test has not taken. All of it goes with dispose(). */
async function finish (rig: any, ...clients: any[]): Promise<void> {
    for (const client of clients) {
        assert.deepEqual(await client.ask(framed(u8(11))), FAILURE)
        assert.deepEqual([client.frames.length, client.open], [client.taken, true])
    }
    await rig.bridge.dispose()
    await until('the connections to close', () => clients.every(x => !x.open))
    assert.equal(fs.existsSync(rig.directory), false)
}

// The output streams are made on first use. Made here, they are not taken for something a test left behind
void [process.stdout, process.stderr]
const openHandles = (): number => process.getActiveResourcesInfo().filter(name => /^(Pipe|TCP)/.test(name)).length
let handlesBefore = 0
beforeEach(() => { handlesBefore = openHandles() })
afterEach(async () => {
    opened.splice(0).forEach(x => x.destroy())
    await Promise.all(started.splice(0).map(x => x.dispose()))
    const left = fs.readdirSync(root).flatMap(base => fs.readdirSync(path.join(root, base))).filter(x => x !== 'door')
    fs.readdirSync(root).forEach(base => fs.rmSync(path.join(root, base), { recursive: true }))
    assert.deepEqual(left, [], 'something is left on the disk')
    await until('every socket and listener to close', () => openHandles() <= handlesBefore)
})
after(() => fs.rmSync(root, { recursive: true, force: true }))

// ---- where the socket goes ----

test('the socket is private to this user, in a new directory that is too', unix, async () => {
    // Whatever the mask of the process allows
    const mask = process.umask(0)
    const rig = await start().finally(() => process.umask(mask))
    assert.match(rig.bridge.socketPath, /\/tabby-sk-.{6}\/s$/)
    const [directory, socket] = [rig.directory, rig.bridge.socketPath].map(x => fs.lstatSync(x))
    assert.deepEqual([directory.isDirectory(), directory.mode & 0o7777, directory.uid], [true, 0o700, process.getuid!()])
    assert.deepEqual([socket.isSocket(), socket.mode & 0o7777, socket.uid], [true, 0o600, process.getuid!()])
    await finish(rig)
})

test('the first connection takes the socket and its directory off the disk, and is served', unix, async () => {
    const rig = await start()
    const client = await connect(rig.bridge.socketPath)
    await until('the directory to go', () => !fs.existsSync(rig.directory))
    assert.equal(await connectError(rig.bridge.socketPath), 'ENOENT')
    client.send(request('ecdsa'))
    await until('the sign callback', () => rig.calls.length === 1)
    rig.calls[0].resolve(realSignature('ecdsa'))
    assert.deepEqual(await client.next(), realReply('ecdsa'))
    await finish(rig, client)
})

test('a new directory that is not private is not used', unix, async () => {
    const spoils: ((directory: string, stat: fs.Stats) => any)[] = [
        directory => fs.chmodSync(directory, 0o750),
        directory => fs.chmodSync(directory, 0o701),
        (_, stat) => Object.assign(Object.create(stat), { uid: stat.uid + 1 }),
        (_, stat) => Object.assign(Object.create(stat), { isDirectory: () => false }),
    ]
    for (const spoil of spoils) {
        const lstat = async (file: string): Promise<any> => spoil(file, await fs.promises.lstat(file)) ?? fs.promises.lstat(file)
        const module = createLoader({
            fs: { ...fs, promises: { ...fs.promises, lstat } },
            net: { ...net, createServer: () => assert.fail('it listened') },
        }).load('securityKey/agentBridge')
        const base = newBase()
        await assert.rejects(start('ecdsa', { baseDirs: [base] }, module.startAgentBridge), { message: `${base}: the new directory is not private` })
        assert.deepEqual(fs.readdirSync(base), [])
    }
})

test('a base that cannot be used is passed over, and when none is left the error says why for each', unix, async () => {
    // <base>/tabby-sk-XXXXXX/s is 18 bytes longer than the base, and 100 bytes are allowed
    const baseOf = (bytes: number, fill = 'p'): string => {
        const room = bytes - Buffer.byteLength(root) - 1
        const count = Math.floor(room / Buffer.byteLength(fill))
        return newBase(fill.repeat(count) + 'p'.repeat(room - count * Buffer.byteLength(fill)))
    }
    const [tooLong, wide, fits] = [baseOf(83), baseOf(83, '\u00e9'), baseOf(82)]
    const missing = path.join(root, 'missing')
    const rig = await start('ecdsa', { baseDirs: ['relative', missing, tooLong, fits] })
    assert.equal(path.dirname(rig.directory), fits)
    assert.equal(Buffer.byteLength(rig.bridge.socketPath), 100)
    assert.equal(await connectError(rig.bridge.socketPath), null)

    const longer = 'the socket path would be longer than 100 bytes'
    await assert.rejects(start('ecdsa', { baseDirs: ['relative', missing, tooLong, wide] }), (e: any) => {
        assert.ok(e instanceof AgentBridgeError)
        assert.equal(e.message, `relative: not an absolute path; ${missing}: ENOENT; ${tooLong}: ${longer}; ${wide}: ${longer}`)
        return true
    })
    assert.deepEqual([...fs.readdirSync(tooLong), ...fs.readdirSync(wide)], [])
    await assert.rejects(start('ecdsa', { baseDirs: [] }), AgentBridgeError)
})

test('the bases to try, by system', () => {
    const env = { XDG_RUNTIME_DIR: '/run/user/1000' }
    assert.deepEqual(socketBaseDirs('linux', env, '/var/tmp'), ['/run/user/1000', '/var/tmp', '/tmp'])
    assert.deepEqual(socketBaseDirs('linux', { XDG_RUNTIME_DIR: 'relative' }, '/tmp'), ['/tmp'])
    assert.deepEqual(socketBaseDirs('darwin', env, '/var/folders/x/T'), ['/var/folders/x/T', '/tmp'])
    assert.deepEqual(socketBaseDirs('win32', env, 'C:\\Temp'), [])
})

// ---- one login ----

test('the request of the library is given to the sign callback, and its signature is written as it is', unix, async () => {
    for (const kind of KINDS) {
        const rig = await start(kind)
        const client = await connect(rig.bridge.socketPath)
        const recorded = framed(hex(frames[kind].signRequest))
        assert.deepEqual(request(kind), recorded)
        // In pieces, as a socket may bring it
        client.send(recorded.subarray(0, 3))
        await sleep(5)
        client.send(recorded.subarray(3, 50))
        await sleep(5)
        client.send(recorded.subarray(50))
        await until('the sign callback', () => rig.calls.length === 1)
        const { data, resolve, signal } = rig.calls[0]
        assert.ok(recorded.includes(Buffer.concat([str(data), u32(0)])), 'the data as the library sent it')
        await sleep(20)
        assert.deepEqual([client.frames, rig.events], [[], ['sign-request']], 'nothing is written during the wait for the key')
        resolve(realSignature(kind))
        assert.deepEqual(await client.next(), realReply(kind))
        assert.deepEqual([rig.events, signal.aborted], [['sign-request', 'signed'], false])

        // One signature of the token in a login
        assert.deepEqual(await client.ask(recorded), madeUp(kind))
        assert.deepEqual(rig.events.slice(2), ['sign-request', 'second-request'])
        await finish(rig, client)
        assert.equal(rig.calls.length, 1)
    }
})

test('a request that is not this login\'s gets the made-up signature and never reaches the sign callback', unix, async () => {
    for (const kind of KINDS) {
        const otherBlob = hex(frames[other(kind)].publicBlob)
        const misses: [string, Buffer][] = [
            ['wrong-key', request(kind, { keyBlob: otherBlob })],
            ['bad-flags', request(kind, { flags: 2 })],
            ['bad-session-id', request(kind, { sessionId: Buffer.alloc(16, 1) })],
            ['not-userauth', request(kind, { messageType: 51 })],
            ['wrong-user', request(kind, { user: 'bobby' })],
            ['wrong-service', request(kind, { service: 'ssh-userauth' })],
            ['wrong-method', request(kind, { method: 'password' })],
            ['no-signature-flag', request(kind, { hasSignature: 0 })],
            ['wrong-algorithm', request(kind, { algorithm: frames[other(kind)].keyType })],
            ['wrong-key-in-data', request(kind, { keyInData: otherBlob })],
            ['trailing-data', request(kind, { rest: u8(0) })],
            // What other programs asked the lab's agent to sign with this key
            ['wrong-method', framed(hex(frames[kind].hostboundSignRequest))],
            ['not-userauth', framed(hex(frames[kind].sshsigSignRequest))],
            ['not-userauth', framed(hex(frames[kind].sshAddTestSignRequest))],
            // Not whole, or more than whole
            ['not-userauth', framed(u8(13))],
            ['not-userauth', framed(Buffer.concat([request(kind).subarray(4), u8(0)]))],
        ]
        for (const [why, bytes] of misses) {
            const rig = await start(kind)
            const client = await connect(rig.bridge.socketPath)
            assert.deepEqual(await client.ask(bytes), madeUp(kind), why)
            assert.deepEqual([rig.events, rig.calls], [['sign-request', why], []])
            await finish(rig, client)
        }
    }
})

test('a sign callback that fails, declines or gives something else than a signature: the made-up one goes out', unix, async () => {
    for (const kind of KINDS) {
        const good = realSignature(kind)
        const cases: [string, () => any][] = [
            ['handler-failed', () => { throw new Error('boom') }],
            ['handler-failed', () => Promise.reject(new Error('boom'))],
            ['handler-declined', () => null],
            ['bad-signature', () => good.subarray(0, good.length - 1)],
            ['bad-signature', () => Buffer.concat([good, u8(0)])],
            ['bad-signature', () => realSignature(other(kind))],
            ['bad-signature', () => realReply(kind)],
            ['bad-signature', () => Buffer.alloc(0)],
            ['bad-signature', () => undefined],
        ]
        for (const [why, sign] of cases) {
            const rig = await start(kind, { sign })
            const client = await connect(rig.bridge.socketPath)
            assert.deepEqual(await client.ask(request(kind)), madeUp(kind), why)
            assert.deepEqual(rig.events, ['sign-request', why])
            await finish(rig, client)
        }
    }
})

test('requests are answered one at a time and in order, and any other message with a failure', unix, async () => {
    const rig = await start()
    const client = await connect(rig.bridge.socketPath)
    client.send(Buffer.concat([framed(u8(11)), request('ecdsa'), framed(u8(200)), request('ecdsa'), framed(Buffer.alloc(0))]))
    assert.deepEqual(await client.next(), FAILURE)
    await until('the sign callback', () => rig.calls.length === 1)
    await sleep(20)
    assert.equal(client.frames.length, 1)
    rig.calls[0].resolve(realSignature('ecdsa'))
    assert.deepEqual([await client.next(), await client.next(), await client.next(), await client.next()], [realReply('ecdsa'), FAILURE, madeUp('ecdsa'), FAILURE])
    await finish(rig, client)
})

test('a client that does not read its replies is not read from either, and loses none', unix, async () => {
    const rig = await start()
    const client = await connect(rig.bridge.socketPath)
    client.socket.pause()
    const count = 200000
    client.send(Buffer.alloc(5 * count, framed(u8(11))))
    await sleep(100)
    assert.ok(client.socket.writableLength > 0, 'the bridge read on')
    client.socket.resume()
    await until('every reply', () => client.frames.length === count)
    client.taken = count
    await finish(rig, client)
})

test('a client that ends its side after the request still gets its reply, and is not closed', unix, async () => {
    const rig = await start()
    const client = await connect(rig.bridge.socketPath)
    client.socket.end(request('ecdsa'))
    await until('the sign callback', () => rig.calls.length === 1)
    await sleep(20)
    rig.calls[0].resolve(realSignature('ecdsa'))
    assert.deepEqual(await client.next(), realReply('ecdsa'))
    await sleep(20)
    assert.equal(client.open, true)
    await rig.bridge.dispose()
})

// ---- another program on the socket ----

test('a second connection: the signing is stopped, and no signature of the token goes to anybody', unix, async () => {
    for (const kind of KINDS) {
        const rig = await start(kind)
        const door = openDoor(rig)
        const a = await connect(rig.bridge.socketPath)
        a.send(request(kind))
        await until('the sign callback', () => rig.calls.length === 1)
        const b = await connect(door)
        assert.deepEqual(await a.next(), madeUp(kind), 'at once, without the sign callback')
        assert.equal(rig.calls[0].signal.aborted, true)
        // The token answers after all
        rig.calls[0].resolve(realSignature(kind))
        await sleep(20)
        assert.deepEqual([await b.ask(request(kind)), await a.ask(request(kind))], [madeUp(kind), madeUp(kind)])
        await finish(rig, a, b)
        assert.deepEqual([rig.calls.length, rig.events], [1, ['sign-request', 'contended', 'sign-request', 'contended', 'sign-request', 'contended']])
    }
})

test('a second connection before the request: nobody is asked for a touch', unix, async () => {
    const rig = await start()
    const door = openDoor(rig)
    const a = await connect(rig.bridge.socketPath)
    const b = await connect(door)
    // Its answer shows that the bridge has seen the connection
    assert.deepEqual(await b.ask(framed(u8(11))), FAILURE)
    assert.deepEqual([await a.ask(request('ecdsa')), await b.ask(request('ecdsa'))], [madeUp('ecdsa'), madeUp('ecdsa')])
    assert.deepEqual([rig.calls, rig.events], [[], ['sign-request', 'contended', 'sign-request', 'contended']])
    await finish(rig, a, b)
})

test('a frame over 16 KiB gets one made-up signature, and nothing after it is read as a frame', unix, async () => {
    const rig = await start()
    const client = await connect(rig.bridge.socketPath)
    // 16 KiB is a frame, and what came before a longer one is answered first
    client.send(Buffer.concat([framed(Buffer.alloc(16384, 200)), framed(u8(11)), u32(16385)]))
    assert.deepEqual([await client.next(), await client.next(), await client.next()], [FAILURE, FAILURE, madeUp('ecdsa')])
    await new Promise(resolve => client.socket.write(Buffer.concat([Buffer.alloc(16385, 13), request('ecdsa'), Buffer.alloc(1 << 21, 0xff)]), resolve))
    await sleep(20)
    assert.deepEqual([client.frames.length, client.open, rig.calls, rig.events], [3, true, [], ['oversize']])
    await rig.bridge.dispose()
})

// ---- the end ----

test('disarm() declines the request that waits, at once, and every one after it', unix, async () => {
    for (const kind of KINDS) {
        const rig = await start(kind)
        const client = await connect(rig.bridge.socketPath)
        client.send(request(kind))
        await until('the sign callback', () => rig.calls.length === 1)
        rig.bridge.disarm()
        assert.deepEqual(rig.events, ['sign-request', 'disarmed'], 'written before disarm() returns')
        assert.deepEqual(await client.next(), madeUp(kind))
        rig.calls[0].resolve(realSignature(kind))
        rig.bridge.disarm()
        assert.deepEqual(await client.ask(request(kind)), madeUp(kind))
        assert.deepEqual(rig.events.slice(2), ['sign-request', 'disarmed'])
        await finish(rig, client)
    }
})

test('dispose() during the signing answers the request first, and drops what the sign callback returns later', unix, async () => {
    for (const kind of KINDS) {
        const rig = await start(kind)
        const client = await connect(rig.bridge.socketPath)
        client.send(request(kind))
        await until('the sign callback', () => rig.calls.length === 1)
        await Promise.all([rig.bridge.dispose(), rig.bridge.dispose()])
        await until('the connection to close', () => !client.open)
        rig.calls[0].resolve(realSignature(kind))
        await sleep(20)
        assert.deepEqual([client.frames, rig.events], [[madeUp(kind)], ['sign-request', 'disarmed']])
    }
})
