// The agent Tabby runs for one login with a security key. The SSH library cannot be handed a signer, only the
// socket of an SSH agent, so each such login gets a private socket of its own and this file answers on it.
//
// The rules here come from what the SSH library (russh 0.63) cannot survive. Once the server has accepted the
// key, the library waits for a signature. If it gets anything else, or the connection to the agent ends, the
// SSH connection can be neither used nor closed afterwards. So every sign request gets exactly one reply, a
// "no" is a signature that cannot verify (see declineReply), and no connection is closed before dispose().

import * as fs from 'fs'
import * as net from 'net'
import * as path from 'path'
import {
    AGENT_SIGN_REQUEST, agentFailure, AgentSignRequest, checkSecurityKeySignature, checkSignRequest, declineReply, ExpectedSignRequest,
    parseSignRequest, signResponse, SignRequestMismatch, splitFrames,
} from './agentProtocol'

const MAX_PATH_BYTES = 100
const DIRECTORY_PREFIX = 'tabby-sk-'
/** fs.mkdtemp adds six characters to the prefix. */
const DIRECTORY_SUFFIX = 'XXXXXX'
const SOCKET_NAME = 's'

type DeclineCause = SignRequestMismatch|'second-request'|'oversize'|'contended'|'disarmed'|'handler-declined'|'handler-failed'|'bad-signature'

/**
 * What happened on the socket. Every 'sign-request' is followed by one 'signed' or one 'declined', when the
 * reply has been written, or dropped because the peer has gone. A 'declined' with 'oversize' answers a frame
 * that was too long to read, and has no 'sign-request' before it.
 */
export type AgentBridgeEvent =
    | { type: 'sign-request' }
    | { type: 'declined', why: DeclineCause }
    | { type: 'signed' }

export interface AgentBridgeOptions {
    expected: ExpectedSignRequest
    /** Candidates for the private directory, in order. */
    baseDirs: string[]
    /**
     * Called at most once, for a request that passed the policy on the first connection. Resolves with a
     * signature blob, or null to decline. signal aborts when the login becomes contended: a second connection
     * arrives, or a frame is too long.
     */
    sign: (data: Buffer, signal: AbortSignal) => Promise<Buffer|null>
    onEvent?: (event: AgentBridgeEvent) => void
}

export interface AgentBridge {
    readonly socketPath: string
    /** From now on every sign request is declined. One that is waiting for its signature is declined at once. */
    disarm: () => void
    /** Call only after the binding's call has settled. Never rejects. */
    dispose: () => Promise<void>
}

/** No usable directory, path too long, listen failed. */
export class AgentBridgeError extends Error { }

interface Connection {
    socket: net.Socket
    /** The start of a frame that is not complete yet. */
    unread: Buffer
    /** Read and not answered yet, in order. 'oversize' stands for a frame that was too long to read. */
    frames: (Buffer|'oversize')[]
    /** Nothing that follows a frame that was too long can be told apart as frames. */
    deaf: boolean
    /** The peer does not read its replies. */
    full: boolean
}

interface Replies {
    decline: Buffer
    failure: Buffer
}

interface Listener extends AgentBridge {
    listen: () => Promise<void>
}

/** One login's listener and every connection it accepts. */
function createListener (options: AgentBridgeOptions, replies: Replies, directory: string, socketPath: string): Listener {
    const server = net.createServer({ allowHalfOpen: true })
    const connections: Connection[] = []
    const abort = new AbortController()
    /** The connection whose request is with the sign callback. */
    let waiting: Connection|null = null
    let requestSeen = false
    let contended = false
    let disarmed = false
    let disposed = false
    let disposal: Promise<void>|null = null
    // Answering a request lets the next frame of its connection in, and that frame can be a request again.
    // The loop that does this is the last step, so the steps before it reach it through this variable.
    let advance: (connection: Connection) => void = () => undefined

    const emit = (event: AgentBridgeEvent): void => {
        try {
            options.onEvent?.(event)
        } catch {
            // What is written to the socket must not depend on who listens
        }
    }

    /** Takes the socket and its directory off the disk. What is connected stays connected. */
    const removePath = (): void => {
        try {
            fs.unlinkSync(socketPath)
            fs.rmdirSync(directory)
        } catch {
            // Gone already
        }
    }

    const write = (connection: Connection, bytes: Buffer): void => {
        if (!connection.socket.destroyed && !connection.socket.write(bytes)) {
            connection.full = true
        }
    }

    /**
     * Answers the request that is with the sign callback. The first answer stands: after a second connection,
     * disarm() or dispose(), what the callback returns is dropped.
     */
    const settle = (bytes: Buffer, event: AgentBridgeEvent): void => {
        const connection = waiting
        if (connection === null) {
            return
        }
        waiting = null
        write(connection, bytes)
        emit(event)
        advance(connection)
    }

    /** Why a sign request gets no signature of the token. null: it is the one request this login may make. */
    const refusal = (first: boolean, request: AgentSignRequest|null): DeclineCause|null => {
        if (disarmed) {
            return 'disarmed'
        }
        if (contended) {
            return 'contended'
        }
        if (!first) {
            return 'second-request'
        }
        return request ? checkSignRequest(request, options.expected) : 'not-userauth'
    }

    const onSignRequest = (connection: Connection, payload: Buffer): void => {
        const first = !requestSeen
        requestSeen = true
        emit({ type: 'sign-request' })
        const request = parseSignRequest(payload)
        const why = refusal(first, request)
        if (why !== null || request === null) {
            write(connection, replies.decline)
            emit({ type: 'declined', why: why ?? 'not-userauth' })
            return
        }
        waiting = connection
        new Promise<Buffer|null>(resolve => {
            resolve(options.sign(request.data, abort.signal))
        }).then(blob => {
            if (blob === null) {
                settle(replies.decline, { type: 'declined', why: 'handler-declined' })
            } else if (checkSecurityKeySignature(blob, options.expected.keyType)) {
                settle(signResponse(blob), { type: 'signed' })
            } else {
                settle(replies.decline, { type: 'declined', why: 'bad-signature' })
            }
        }).catch(() => {
            settle(replies.decline, { type: 'declined', why: 'handler-failed' })
        })
    }

    const answer = (connection: Connection, frame: Buffer|'oversize'): void => {
        if (frame === 'oversize') {
            write(connection, replies.decline)
            emit({ type: 'declined', why: 'oversize' })
        } else if (frame[0] === AGENT_SIGN_REQUEST) {
            onSignRequest(connection, frame)
        } else {
            write(connection, replies.failure)
        }
    }

    advance = (connection: Connection): void => {
        while (!disposed && connection.frames.length > 0 && waiting !== connection && !connection.full) {
            answer(connection, connection.frames.shift()!)
        }
        if (disposed) {
            return
        }
        // One request at a time, and none from a peer that does not read its replies: what is kept stays small
        if (waiting === connection || connection.full) {
            connection.socket.pause()
        } else {
            connection.socket.resume()
        }
    }

    /** Which connection is the SSH library's cannot be told any more, so none of them gets a signature of the token. */
    const contend = (): void => {
        contended = true
        abort.abort()
        settle(replies.decline, { type: 'declined', why: 'contended' })
    }

    const read = (connection: Connection, chunk: Buffer): void => {
        if (connection.deaf || disposed) {
            // Read and dropped, so that a peer in the middle of a write is not left blocked
            return
        }
        const split = splitFrames(connection.unread, chunk)
        connection.unread = split.rest
        for (const frame of split.frames) {
            connection.frames.push(frame)
        }
        if (split.oversize) {
            connection.deaf = true
            connection.frames.push('oversize')
            contend()
        }
        advance(connection)
    }

    const close = async (): Promise<void> => {
        disposed = true
        disarmed = true
        settle(replies.decline, { type: 'declined', why: 'disarmed' })
        // Node removes the path when the listener closes, if the first connection has not
        const closed = new Promise<void>(resolve => {
            server.close(() => resolve())
        })
        for (const { socket } of connections) {
            socket.destroy()
        }
        await closed
        await fs.promises.rmdir(directory).catch(() => null)
    }

    server.on('error', () => null)
    server.on('connection', socket => {
        const connection: Connection = { socket, unread: Buffer.alloc(0), frames: [], deaf: false, full: false }
        const count = connections.push(connection)
        socket.on('error', () => null)
        socket.on('data', (chunk: Buffer) => read(connection, chunk))
        socket.on('drain', () => {
            connection.full = false
            advance(connection)
        })
        if (count === 1) {
            // Nobody finds the socket after the first connection, and a window that closes during the wait for a
            // touch leaves nothing on the disk. The listener stays: closing it would reset a connection that is
            // still waiting to be accepted.
            removePath()
        } else {
            contend()
        }
    })

    return {
        socketPath,
        listen: () => new Promise((resolve, reject) => {
            server.once('error', reject)
            // The object form: a string could be taken for a port number
            server.listen({ path: socketPath }, () => {
                server.off('error', reject)
                resolve()
            })
        }),
        disarm: () => {
            disarmed = true
            settle(replies.decline, { type: 'declined', why: 'disarmed' })
        },
        dispose: () => {
            disposal ??= close()
            return disposal
        },
    }
}

async function listenIn (base: string, options: AgentBridgeOptions, replies: Replies): Promise<AgentBridge> {
    if (!path.isAbsolute(base)) {
        throw new AgentBridgeError('not an absolute path')
    }
    // Checked before anything is created: the SSH library refuses a path that does not fit a socket address
    if (Buffer.byteLength(path.join(base, DIRECTORY_PREFIX + DIRECTORY_SUFFIX, SOCKET_NAME)) > MAX_PATH_BYTES) {
        throw new AgentBridgeError(`the socket path would be longer than ${MAX_PATH_BYTES} bytes`)
    }
    const directory = await fs.promises.mkdtemp(path.join(base, DIRECTORY_PREFIX))
    const socketPath = path.join(directory, SOCKET_NAME)
    try {
        const stat = await fs.promises.lstat(directory)
        if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0) {
            throw new AgentBridgeError('the new directory is not private')
        }
    } catch (e) {
        // Nothing is touched below a directory that did not pass the check
        await fs.promises.rmdir(directory).catch(() => null)
        throw e
    }
    const listener = createListener(options, replies, directory, socketPath)
    try {
        await listener.listen()
        await fs.promises.chmod(socketPath, 0o600)
    } catch (e) {
        await listener.dispose()
        throw e
    }
    return listener
}

function problemOf (e: unknown): string {
    if (e instanceof AgentBridgeError) {
        return e.message
    }
    const code = (e as { code?: unknown }|null)?.code
    return typeof code === 'string' ? code : String(e)
}

/** Rejects with an AgentBridgeError when no base directory gives a private socket with a short enough path. */
export async function startAgentBridge (options: AgentBridgeOptions): Promise<AgentBridge> {
    // Built first: options that cannot be used fail here, where nobody waits for a reply yet
    const replies: Replies = {
        decline: declineReply(options.expected.keyType),
        failure: agentFailure(),
    }
    const problems: string[] = []
    for (const base of options.baseDirs) {
        try {
            return await listenIn(base, options, replies)
        } catch (e) {
            problems.push(`${base}: ${problemOf(e)}`)
        }
    }
    throw new AgentBridgeError(problems.join('; ') || 'no directory to try')
}

/** Where the private directory may go, in order. Linux and macOS only. */
export function socketBaseDirs (platform: string, env: Record<string, string|undefined>, tmpdir: string): string[] {
    const candidates: (string|undefined)[] = []
    if (platform === 'linux') {
        candidates.push(env.XDG_RUNTIME_DIR, tmpdir, '/tmp')
    } else if (platform === 'darwin') {
        candidates.push(tmpdir, '/tmp')
    }
    const dirs: string[] = []
    for (const candidate of candidates) {
        if (candidate && path.isAbsolute(candidate) && !dirs.includes(candidate)) {
            dirs.push(candidate)
        }
    }
    return dirs
}
