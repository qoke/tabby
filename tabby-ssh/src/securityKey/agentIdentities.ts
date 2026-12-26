// Asks an SSH agent which keys it holds, so that Tabby can tell when the agent lacks a security key before
// the server is asked about it.

import * as net from 'net'
import { parseIdentitiesAnswer, requestIdentities } from './agentProtocol'

const MAX_ANSWER_BYTES = 1048576

/**
 * One REQUEST_IDENTITIES round trip on a Unix socket. null when there was no complete, well-formed
 * answer within timeoutMs (cannot connect, slow, garbage, more than 1 MiB).
 */
export function listAgentIdentities (socketPath: string, timeoutMs: number): Promise<Buffer[]|null> {
    return new Promise(resolve => {
        // The object form: a string could be taken for a port number
        const socket = net.createConnection({ path: socketPath })
        const timer = setTimeout(() => socket.destroy(), timeoutMs)
        const finish = (blobs: Buffer[]|null): void => {
            clearTimeout(timer)
            socket.destroy()
            resolve(blobs)
        }
        let received = Buffer.alloc(0)
        socket.on('data', (chunk: Buffer) => {
            received = Buffer.concat([received, chunk])
            const length = received.length < 4 ? 0 : received.readUInt32BE(0)
            if (length > MAX_ANSWER_BYTES) {
                finish(null)
            } else if (received.length >= 4 + length) {
                finish(parseIdentitiesAnswer(received.subarray(4, 4 + length)))
            }
        })
        socket.on('error', () => finish(null))
        socket.on('close', () => finish(null))
        socket.write(requestIdentities())
    })
}
