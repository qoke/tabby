// A whole SSHSession with stand-ins around it: the SSH library with the server behind it, the dialogs and the stores.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { createLoader, flush } from './loadSource.ts'

const { Subject } = createRequire(import.meta.url)('rxjs')
// Taken here: a test may hold the clock
const realTimeout = setTimeout

/** Where the key files are that a profile lists. */
export const KEYS = '/lab/keys/'
export const REFUSED = { success: false, partialSuccess: false, remainingMethods: ['publickey'] }

export const fixture = (name: string): Buffer => readFileSync(new URL(`../fixtures/securityKey/${name}`, import.meta.url))
/** The id under which the passphrase of a key file is stored. */
export const passphraseId = (contents: Buffer): string => createHash('sha512').update(contents.toString()).digest('hex')

export interface Login {
    /** Key files of the profile, by name: from fixtures/securityKey/keys, or with their contents. */
    keys: string[]|Record<string, Buffer>
    /** Files that the profile does not list, by name. */
    beside?: Record<string, Buffer>
    /** Laid over the options of the profile. */
    profile?: Record<string, unknown>
    platform?: string
    /** Laid over the ssh section of the config file. */
    config?: Record<string, unknown>
    /** Stored passphrases, by id. */
    stored?: Record<string, string>
    /** What the user does with each dialog. An object is OK, after typing `value`. */
    dialogs?: ('cancel'|'dismiss'|'leave'|{ value?: string, remember?: boolean })[]
    /** What the server and the library make of a request: by the name of the call, with its arguments. Default: refused. */
    server?: (call: string, ...args: any[]) => unknown
    /** Gets the session before it starts. */
    before?: (session: any) => void
}

/** Any member can be read, and it is its own name. That is all it takes for tokens and types. */
const names = (members: Record<string, unknown> = {}): any => new Proxy(members, {
    get: (_, name) => typeof name === 'symbol' ? undefined : name === '__esModule' ? true : members[name] ?? name,
})

/** ansi-colors with the styles written out: a warning starts with [bgYellow.yellow.black: ! ]. */
const colours = (styles: string[] = []): any => new Proxy((text: string) => `[${styles.join('.')}:${text}]`, {
    get: (_, style) => typeof style === 'symbol' || style === '__esModule' ? undefined : colours([...styles, style]),
})

function publicKey (text: string): any {
    const [type, encoded] = text.split(' ')
    if (!/^(sk-)?(ssh|ecdsa)-/.test(type)) {
        throw new Error('not a public key')
    }
    const blob = Buffer.from(encoded, 'base64')
    return {
        algorithm: () => type,
        bytes: () => new Uint8Array(blob),
        fingerprint: () => `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`,
    }
}

/** `stubs` replace more modules, as in createLoader(). One login at a time. */
export function createSessions (stubs: Record<string, unknown> = {}): any {
    let does: Login = { keys: [] }
    /** What was asked of the library, the dialogs and the stores, in order. */
    let calls: any[][] = []
    const call = (name: string, ...args: any[]): void => { calls.push([name, ...args]) }

    class AuthenticatedSSHClient {
        tcpChannelOpen$ = new Subject()
        x11ChannelOpen$ = new Subject()
        agentChannelOpen$ = new Subject()
        disconnect = async (): Promise<void> => call('disconnect')
    }
    const request = (name: string) => async (...args: any[]): Promise<unknown> => {
        call(name, ...args)
        return await does.server?.(name, ...args) ?? REFUSED
    }
    class SSHClient {
        banner$ = new Subject()
        disconnect$ = new Subject()
        authenticateNone = async (): Promise<unknown> => REFUSED
        authenticateWithAgent = request('authenticateWithAgent')
        authenticateWithAgentIdentity = request('authenticateWithAgentIdentity')
        authenticateWithKeyPair = request('authenticateWithKeyPair')
        startKeyboardInteractiveAuthentication = request('startKeyboardInteractiveAuthentication')
        disconnect = async (): Promise<void> => {
            call('disconnect')
            await undefined
            this.disconnect$.next()
        }

        static async connect (_: unknown, verifyHostKey: (key: unknown) => Promise<boolean>): Promise<SSHClient> {
            await verifyHostKey({ algorithm: () => 'ssh-ed25519', fingerprint: () => 'SHA256:lab' })
            return new SSHClient()
        }
    }

    const loader = createLoader({
        russh: {
            AuthenticatedSSHClient,
            SSHClient,
            SshTransport: { newSocket: async () => null },
            KeyPair: { parse: async (contents: string) => call('parse', contents) },
            parsePublicKey: publicKey,
        },
        '@angular/core': names(),
        '@biesbjerg/ngx-translate-extract-marker': { marker: (text: string) => text },
        '@ng-bootstrap/ng-bootstrap': names(),
        algorithms: { supportedAlgorithms: {} },
        'ansi-colors': colours(),
        'components/hostKeyPromptModal.component': names(),
        'mz/fs': {},
        'services/passwordStorage.service': names(),
        'services/sshKnownHosts.service': names(),
        'services/sshMultiplexer.service': names(),
        'session/forwards': names(),
        'session/sftp': names(),
        'strip-ansi': (text: string) => text,
        'tabby-core': names({ Platform: { Linux: 'Linux', macOS: 'macOS', Web: 'Web', Windows: 'Windows' } }),
        ...stubs,
    })

    /** One start(). */
    async function login (options: Login): Promise<any> {
        does = options
        calls = []
        const log: string[] = []
        const lines: string[] = []
        const prompts: any[] = []
        const stored = new Map(Object.entries(options.stored ?? {}))
        const dialogs = [...options.dialogs ?? []]
        const keys = Array.isArray(options.keys) ? Object.fromEntries(options.keys.map(x => [x, fixture(`keys/${x}`)])) : options.keys
        const files: Record<string, Buffer> = { ...keys, ...options.beside }

        const services: Record<string, any> = {
            AutoPrivateKeyLocator: [],
            ConfigService: { store: { ssh: { agentPath: '@lab', verifyHostKeys: false, ...options.config } } },
            FileProvidersService: { retrieveFile: async (path: string) => files[path.slice(KEYS.length)] ?? Promise.reject(new Error('Not found')) },
            HostAppService: { platform: options.platform ?? 'Linux' },
            LogService: { create: () => new Proxy({}, { get: (_, level) => (...args: unknown[]) => log.push(`${String(level)}: ${args.join(' ')}`) }) },
            NgZone: { run: (fn: () => unknown) => fn() },
            PasswordStorageService: {
                loadPassword: async () => null,
                deletePassword: async () => call('deletePassword'),
                loadPrivateKeyPassword: async (id: string) => stored.get(id) ?? null,
                savePrivateKeyPassword: async (id: string, passphrase: string) => call('save', id, passphrase),
                deletePrivateKeyPassword: async (id: string) => call('delete', id),
            },
            TranslateService: { instant: (text: string, values: Record<string, string> = {}) => text.replace(/\{(\w+)\}/g, (_, name) => values[name]) },
            NgbModal: { open: () => {
                const componentInstance: any = {}
                let dismiss = (): void => undefined
                const result = new Promise((resolve, reject) => {
                    dismiss = () => {
                        call('dismiss')
                        reject(new Error('dismissed'))
                    }
                    // The user answers what they can see
                    setImmediate(() => {
                        call('dialog', { ...componentInstance })
                        const answer = dialogs.shift() ?? 'dismiss'
                        if (answer === 'dismiss') {
                            reject(new Error('Esc'))
                        } else if (answer !== 'leave') {
                            resolve(answer === 'cancel' ? null : answer)
                        }
                    })
                })
                result.catch(() => null)
                return { componentInstance, result, dismiss }
            } },
        }
        const { SSHSession } = loader.load('session/ssh')
        const session = new SSHSession({ get: (token: string, otherwise?: unknown) => services[token] ?? otherwise }, { options: {
            host: 'lab.test',
            port: 22,
            user: 'alice',
            auth: 'publicKey',
            privateKeys: Object.keys(keys).map(x => KEYS + x),
            algorithms: { hmac: [], kex: [], cipher: [], serverHostKey: [], compression: [] },
            forwardedPorts: [],
            ...options.profile,
        } })
        session.serviceMessage$.subscribe((text: string) => lines.push(text))
        session.securityKeyPrompt$.subscribe((prompt: any) => prompts.push(prompt))
        options.before?.(session)
        const error = await session.start().then(() => null, (e: Error) => e.message)
        // What is still listening now, beside the session itself, was left behind
        const left = [session.willDestroy.observers.length - 1, session.ssh.disconnect$ ? session.ssh.disconnect$.observers.length - 1 : 0]
        // The rest happens from timers
        await new Promise(resolve => { realTimeout(resolve, 5) })
        await flush()
        return {
            calls,
            error,
            left,
            /** What was printed from the first login method on. */
            lines: lines.slice(lines.indexOf('Host key fingerprint:') + 2),
            log,
            named: (name: string) => calls.filter(x => x[0] === name).map(x => x.slice(1)),
            prompts,
            session,
        }
    }

    return { AuthenticatedSSHClient, load: loader.load, login }
}
