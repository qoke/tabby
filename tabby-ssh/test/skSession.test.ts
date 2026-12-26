// A login with a security key file as SSHSession runs it: what is printed, asked, stored and thrown. The search for a
// helper and the login controller are scripted here; skIntegration.test.ts runs the real ones.
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'
import { createSessions, fixture, KEYS, passphraseId, REFUSED } from './helpers/skSession.ts'
import type { Login } from './helpers/skSession.ts'

const FACTS = JSON.parse(fixture('key-bytes.json').toString())
const PASSPHRASE = 'lab-passphrase'
const KEY = 'id_ecdsa_sk'
const OTHER_KEY = 'id_ed25519_sk'
/** Protected with one round of the key derivation, so that it opens at once. */
const PROTECTED = 'id_ecdsa_sk_pw_aes256-cbc'
const MARK = '[bgYellow.yellow.black: ! ] '
const REJECTED = 'Authentication rejected'
const blob = (key: string): Buffer => Buffer.from(fixture(`keys/${FACTS[key].publicKeyFile}`).toString().split(' ')[1], 'base64')

// --- The scripted modules ---

/** What the login controller answers. */
type Script = (options: any) => Promise<any>

const sources = createLoader()
const keyFile = sources.load('securityKey/keyFile')
let script: Script = async () => { throw new Error('no login was expected') }
let problem: any = null
let unlock = keyFile.unlockSecurityKey
let held: Buffer[]|null = null
let searches: any[][] = []
let logins: any[] = []
let lists: any[][] = []

const sessions = createSessions({
    'securityKey/discovery': {
        nodeDiscoveryHost: () => 'this machine',
        listBackendChoices: async (...args: any[]) => {
            searches.push(args)
            return problem ? { ok: false, problem } : { ok: true, choices: [] }
        },
    },
    'securityKey/login': {
        ...sources.load('securityKey/login'),
        runSecurityKeyLogin: (options: any) => {
            logins.push(options)
            return script(options)
        },
    },
    'securityKey/keyFile': { ...keyFile, unlockSecurityKey: (...args: unknown[]) => unlock(...args) },
    'securityKey/agentIdentities': {
        listAgentIdentities: async (...args: any[]) => {
            lists.push(args)
            return held
        },
    },
})

/** The key was offered, and `result` is what the library returned for it. */
const offered = (outcome: string, more: object = {}): Script => async options => ({ outcome, offered: true, result: await options.authenticate('/lab/login.sock'), ...more })
const notOffered = (outcome: string, more: object = {}): Script => async () => ({ outcome, offered: false, ...more })
/** The same, after the panel was on screen. */
const shown = (then: Script): Script => async options => {
    options.prompt.setState({ kind: 'touch', afterPin: false })
    options.prompt.setState({ kind: 'hidden' })
    return then(options)
}

/** The bytes of a key that only its security key may see. */
function keyHandle (key: string): Buffer {
    const serialized = Buffer.from(FACTS[key].serialized, 'hex')
    const start = blob(key).length + 1 + 4
    return serialized.subarray(start, start + serialized.readUInt32BE(start - 4))
}

/** One login. What has to hold for all of them is checked here. */
async function login (does: Script, options: Partial<Login> = {}): Promise<any> {
    script = does
    searches = []
    logins = []
    lists = []
    const run = await sessions.login({ keys: [KEY], ...options })
    assert.ok(run.left.every(x => x <= 0), 'the step still listens to the session or its connection')
    assert.ok(run.prompts.every((x: any) => x.state.kind === 'closed'))
    assert.ok(logins.every(x => x.key.serialized.every((byte: number) => byte === 0)), 'the opened key was not zero-filled')
    assert.doesNotMatch(run.lines.join('\n'), /undefined|\[object|\{\w+\}/)
    const written = [...run.lines, ...run.log].join('\n')
    for (const key of [KEY, OTHER_KEY, PROTECTED]) {
        for (const secret of [PASSPHRASE, ...(['latin1', 'hex', 'base64'] as const).map(form => keyHandle(key).toString(form))]) {
            assert.ok(!written.includes(secret), 'a secret was printed or logged')
        }
    }
    return { ...run, noRetry: run.prompts.some((x: any) => x.noRetry) }
}

// --- What a login ends with, and what the user reads ---

const ENDS_THE_LOOP: [string, Script, string[]][] = [
    ['the server does not know the key', offered('refused'), []],
    ['the server refuses the signature', offered('signature-refused'), [`${MARK}The server did not accept the signature from security key ${KEY}. It may require a key made with verify-required.`]],
    ['Skip this key before the offer', notOffered('skipped'), [`Security key ${KEY} skipped`]],
    ['Skip this key after the offer', offered('skipped'), [`Security key ${KEY} skipped`]],
    ['the security key is not plugged in', notOffered('absent'), [`Security key ${KEY} skipped: it is not plugged in, or another program is using it. Plug it in, or wait until it stops blinking, then reconnect.`]],
    ['too little time is left', notOffered('no-time'), [`${MARK}Security key ${KEY} skipped: too little time is left before the server's login time limit. Reconnect to try again.`]],
    ['no private socket', notOffered('no-socket', { error: new Error('/lab: EACCES; /tmp: \x1b[2Jpath too long') }), [`${MARK}Security key ${KEY} skipped: Tabby could not create a private socket for the login (/lab: EACCES; /tmp: [2Jpath too long).`]],
    ...Object.entries({
        'pin-invalid': `Wrong PIN for security key ${KEY}. Tabby did not try again. Reconnect to enter the PIN again. A security key locks after a few wrong PINs in a row.`,
        'pin-blocked': 'The PIN of this security key is blocked after too many wrong PINs. It has to be reset with the maker\'s tool, which erases the keys on it.',
        'pin-auth-blocked': 'The security key takes no more PINs until it is unplugged and plugged in again.',
        'pin-not-set': `Security key ${KEY} needs a PIN, and the security key has none. Set one with the key's own tool.`,
        'failed-after-pin': 'The PIN was sent, and the security key did not finish the login. Reconnect to try again.',
        denied: 'The security key refused the request.',
        unsupported: `The security key or its helper does not support ${KEY}.`,
        failed: `The security key did not sign the login with ${KEY} (what it said).`,
        'helper-failed': 'The security key helper /lab/helper failed (what it said).',
        contended: 'Another program connected to Tabby\'s private login socket, so no signature was made. Reconnect to try again.',
        'request-mismatch': 'The sign request did not match this login, so no signature was made.',
        'no-panel-pin': `Security key ${KEY} asks for its PIN, and this view cannot ask for one.`,
        'no-panel-token': `Security key ${KEY}: the security key is not plugged in or did not answer.`,
    }).map(([declineReason, line]): [string, Script, string[]] =>
        [`the key failed, ${declineReason}`, offered('declined', { declineReason, detail: 'what it said', backendDescription: '/lab/helper' }), [MARK + line]]),
]
for (const [name, does, expected] of ENDS_THE_LOOP) {
    test(`the login goes on without the key: ${name}`, async () => {
        const { error, lines, named, noRetry } = await login(does)
        assert.deepEqual(lines, expected)
        // No method is left, so the session gives up as it always has
        assert.deepEqual([error, named('deletePassword').length, named('disconnect').length], [REJECTED, 1, 1])
        assert.equal(noRetry, false, 'nothing was on screen, so the tab may connect again')
    })
}

const CANCELLED = 'Login cancelled at the security key prompt'
const CLOSED = 'The connection was closed during the security key login. The server may allow less time for a login than usual. Reconnect to try again.'
const ENDS_THE_LOGIN: [string, Script, string][] = [
    ['Cancel login', offered('ended', { endReason: 'cancelled' }), CANCELLED],
    ['the tab was closed', offered('ended', { endReason: 'tab-closed' }), CANCELLED],
    ['the session was destroyed', notOffered('ended', { endReason: 'session-closed' }), CANCELLED],
    ['a new attempt of the tab', offered('ended', { endReason: 'superseded' }), 'The earlier connection attempt was stopped.'],
    ['the deadline', offered('ended', { endReason: 'timeout' }), 'The security key was not used in time. Servers allow about 2 minutes for a login. Reconnect to try again.'],
    ['the server closed the connection', offered('connection-closed'), CLOSED],
    ['the library gave up', offered('connection-unusable', { error: new Error('Key(AgentFailure)') }), 'Security key sign-in failed and this connection can no longer be used. Reconnect to try again.'],
]
for (const [name, does, message] of ENDS_THE_LOGIN) {
    test(`the login ends: ${name}`, async () => {
        for (const server of [undefined, () => new sessions.AuthenticatedSSHClient()]) {
            // As many keys as it takes for the hint about too many keys, which would be wrong here
            const { error, lines, log, named, noRetry } = await login(does, { keys: [KEY, OTHER_KEY, PROTECTED], profile: { auth: null }, server: call => call === 'authenticateWithAgent' ? undefined : server?.() })
            assert.deepEqual([error, lines], [message, []], 'the tab prints the error, and nothing else is said')
            assert.deepEqual([logins.length, noRetry], [1, true])
            assert.deepEqual(named('deletePassword'), [], 'a stored password stays')
            assert.equal(named('disconnect').length, 1, 'also when the server let the login in after it had ended')
            assert.deepEqual(log.filter((x: string) => x.startsWith('error: ')), name === 'the library gave up' ? ['error: The SSH library ended the security key login: Error: Key(AgentFailure)'] : [])
        }
    })
}

test('the login works: the session takes over what the library returned', async () => {
    const client = new sessions.AuthenticatedSSHClient()
    const { error, lines, named, session } = await login(offered('authenticated'), { server: () => client })
    assert.deepEqual([error, lines, session.open], [null, [], true])
    assert.equal(session.ssh, client)
    const [[user, agent, publicKey]] = named('authenticateWithAgentIdentity')
    assert.deepEqual([user, agent, Buffer.from(publicKey.bytes())], ['alice', { kind: 'unix-socket', path: '/lab/login.sock' }, blob(KEY)])
    assert.deepEqual(logins[0].expected, { user: 'alice', keyType: FACTS[KEY].type, publicBlob: blob(KEY) })
    assert.deepEqual([named('disconnect'), session.isReusable], [[], true])
})

test('a server that wants a second factor took the signature: no line says otherwise, and the next key follows', async () => {
    const partial = { success: false, partialSuccess: true, remainingMethods: ['publickey'] }
    const answers = [partial, new sessions.AuthenticatedSSHClient()]
    const { error, lines } = await login(options => offered(logins.length === 1 ? 'signature-refused' : 'authenticated')(options), { keys: [KEY, OTHER_KEY], server: () => answers.shift() })
    assert.deepEqual([error, lines, logins.length], [null, [], 2])
})

test('a server that wants a code after the key gets to ask for it', async () => {
    const { error, named } = await login(offered('signature-refused'), { server: call => call === 'startKeyboardInteractiveAuthentication'
        ? { ...REFUSED, state: 'failure' }
        : { success: false, partialSuccess: true, remainingMethods: ['keyboard-interactive'] } })
    assert.deepEqual([error, named('startKeyboardInteractiveAuthentication')], [REJECTED, [['alice']]])
})

test('after a key that failed no other security key is offered on the connection, and after a skipped one it is', async () => {
    const keys = [KEY, OTHER_KEY]
    const { lines } = await login(offered('declined', { declineReason: 'denied' }), { keys })
    assert.equal(lines[1], `${MARK}Security key ${OTHER_KEY} skipped: signing in with another security key already failed on this connection. Reconnect to try this one.`)
    assert.deepEqual([lines.length, logins.length, searches.length], [2, 1, 1])
    for (const outcome of ['skipped', 'refused', 'signature-refused']) {
        await login(offered(outcome), { keys })
        assert.equal(logins.length, 2, outcome)
    }
})

test('the lines while the login controller works, each once', async () => {
    const { lines } = await login(async options => {
        for (const event of ['waiting-for-turn', 'offering', 'touch', 'pin', 'touch']) {
            options.onEvent({ type: event, afterPin: false })
        }
        return notOffered('skipped')(options)
    })
    assert.deepEqual(lines, [
        'Waiting for another login to finish with the security key',
        `Trying security key: ${KEY}`,
        `Touch your security key to log in to alice@lab.test with ${KEY} (${FACTS[KEY].fingerprint})`,
        'The security key asks for its PIN',
        `Security key ${KEY} skipped`,
    ])
})

test('after a prompt the tab is told not to connect a second time by itself, also when it was for a passphrase', async () => {
    const stored = { [passphraseId(fixture(`keys/${PROTECTED}`))]: PASSPHRASE }
    const keys = [PROTECTED]
    assert.equal((await login(shown(offered('refused')))).noRetry, true)
    assert.equal((await login(offered('refused'), { keys, dialogs: [{ value: PASSPHRASE }] })).noRetry, true)
    assert.equal((await login(offered('refused'), { keys, dialogs: ['cancel'] })).noRetry, true)
    assert.equal((await login(offered('refused'), { keys, stored })).noRetry, false)
})

test('the prompt goes to the tab and changes in the Angular zone. A view without one is not asked', async () => {
    let inZone = 0
    const states: string[] = []
    await login(shown(offered('refused')), { before: session => {
        session.injector.get('NgZone').run = (fn: () => unknown) => {
            inZone++
            fn()
            inZone--
        }
        session.securityKeyPrompt$.subscribe((prompt: any) => {
            assert.equal(inZone, 1)
            assert.deepEqual([prompt.info.user, prompt.info.host, prompt.info.keyName, prompt.info.fingerprint], ['alice', 'lab.test', KEY, FACTS[KEY].fingerprint])
            prompt.state$.subscribe((state: any) => states.push(`${state.kind} ${inZone}`))
        })
    } })
    assert.deepEqual(states, ['touch 1', 'hidden 1', 'closed 1'])
    assert.equal(logins[0].interactive, true)

    const { prompts } = await login(offered('refused'), { before: session => session.securityKeyPrompt.observers.splice(0) })
    assert.deepEqual([prompts, logins[0].interactive], [[], false])
})

// --- What rules a key out before anybody is asked for anything ---

const HELPER = 'ssh.securityKeyHelper'
const PROVIDER = 'ssh.securityKeyProvider'
const MAC_HINT = 'signing in with a security key needs a FIDO helper, and macOS\'s own OpenSSH has none built in. Install Homebrew OpenSSH (brew install openssh), or the provider for the system OpenSSH (brew install openssh-sk-provider), then reconnect.'
const PROBLEMS: [string, object, string][] = [
    ['Linux', { code: 'helper-not-found' }, 'ssh-sk-helper was not found. Install your distribution\'s OpenSSH client (8.2 or later), or set ssh.securityKeyHelper in Tabby\'s config file.'],
    ['macOS', { code: 'helper-not-found' }, MAC_HINT],
    ['macOS', { code: 'provider-not-found' }, MAC_HINT],
    ['Linux', { code: 'helper-setting-unusable', setting: HELPER, path: '/lab/x', why: 'missing' }, `${HELPER} points to /lab/x, which is not a program Tabby can run (it does not exist).`],
    ['Linux', { code: 'helper-setting-unusable', setting: 'SSH_SK_HELPER', path: 'x', why: 'not-absolute' }, 'SSH_SK_HELPER points to x, which is not a program Tabby can run (it is not an absolute path).'],
    ['Linux', { code: 'helper-setting-unusable', setting: HELPER, path: '/lab', why: 'not-a-file' }, `${HELPER} points to /lab, which is not a program Tabby can run (it is not a regular file).`],
    ['Linux', { code: 'helper-setting-unusable', setting: HELPER, path: '/lab/x', why: 'not-executable' }, `${HELPER} points to /lab/x, which is not a program Tabby can run (it is not executable).`],
    ['macOS', { code: 'provider-setting-unusable', setting: PROVIDER, path: '/lab/p\x1b]0;x\x07', why: 'writable-by-others' }, `${PROVIDER} points to /lab/p]0;x, which is not a library Tabby can use (other users can change it).`],
    ['Linux', { code: 'helper-cannot-start', helperPath: '/lab/h', detail: 'killed by SIGSEGV' }, '/lab/h does not work (killed by SIGSEGV).'],
    ['Linux', { code: 'no-internal-provider', helperPath: '/lab/h' }, `/lab/h has no FIDO support built in. Install an OpenSSH build that has it, or set ${PROVIDER} in Tabby's config file to a provider library.`],
    ['macOS', { code: 'provider-not-loaded', helperPath: '/lab/h', provider: '/lab/p', detail: 'dlopen failed' }, '/lab/h could not load the provider /lab/p (dlopen failed).'],
]
for (const [platform, found, text] of PROBLEMS) {
    test(`no usable helper on ${platform}: ${text.slice(0, 80)}`, async t => {
        t.after(() => { problem = null })
        problem = found
        // The passphrase is of no use without a helper, so nobody is asked for it. A profile can come from somebody
        // else, so what it says about the helper does not count
        const { calls, lines, prompts } = await login(offered('refused'), {
            keys: [PROTECTED], platform, config: { securityKeyHelper: '/lab/helper', securityKeyProvider: '/lab/provider' }, profile: { securityKeyHelper: '/profile/helper' },
        })
        assert.deepEqual(lines, [`${MARK}Security key ${PROTECTED} skipped: ${text}`])
        assert.deepEqual([prompts, logins, calls.map((x: any) => x[0])], [[], [], ['disconnect', 'deletePassword']])
        assert.deepEqual(searches, [[{ helper: '/lab/helper', provider: '/lab/provider' }, 'this machine']])

        // The same found out by the first run of the helper
        problem = null
        const later = await login(notOffered('unavailable', { problem: found }), { platform })
        assert.deepEqual(later.lines, [`${MARK}Security key ${KEY} skipped: ${text}`])
    })
}

/** An unprotected key file with changes in its contents. */
function changed (key: string, change: (contents: Buffer) => void): Buffer {
    const [begin, ...rest] = fixture(`keys/${key}`).toString('latin1').trim().split('\n')
    const contents = Buffer.from(rest.slice(0, -1).join(''), 'base64')
    change(contents)
    return Buffer.from(`${begin}\n${contents.toString('base64')}\n${rest.at(-1)}\n`, 'latin1')
}
function replaceAll (contents: Buffer, from: string, to: string): void {
    for (let at = contents.indexOf(from); at >= 0; at = contents.indexOf(from, at + 1)) {
        contents.write(to, at)
    }
}

test('Windows and Tabby Web, an unknown type of key, too little time: nothing is looked for', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_700_000_000_000 })
    const unknown = changed(OTHER_KEY, x => replaceAll(x, 'sk-ssh-ed25519@openssh.com', 'sk-ssh-ed44800@openssh.com'))
    const cases: [Partial<Login>, string][] = [
        [{ platform: 'Windows' }, 'Tabby cannot use security key files on Windows yet. Keys held by your SSH agent are not affected.'],
        [{ platform: 'Web' }, 'security keys need the desktop app.'],
        [{ keys: { [KEY]: unknown } }, 'key type sk-ssh-ed44800@openssh.com is not supported.'],
        [{ before: session => session.ssh ?? session.serviceMessage$.subscribe((x: string) => x === 'Host key fingerprint:' && t.mock.timers.tick(85001)) }, 'too little time is left before the server\'s login time limit. Reconnect to try again.'],
    ]
    for (const [options, text] of cases) {
        const { lines, prompts } = await login(offered('refused'), options)
        assert.deepEqual(lines, [`${MARK}Security key ${KEY} skipped: ${text}`])
        assert.deepEqual([searches, logins, prompts], [[], [], []])
    }
})

test('key files that Tabby cannot open: each says why, and nobody is asked for a passphrase', async () => {
    const reencrypt = 'Re-encrypt the file with: ssh-keygen -p'
    const { calls, lines } = await login(offered('refused'), { keys: {
        gcm: fixture('keys/id_ecdsa_sk_pw_aes256-gcm'),
        kdf: changed(PROTECTED, x => replaceAll(x, 'bcrypt', 'scrypt')),
        rounds: fixture('keys/id_ecdsa_sk_pw_rounds2000'),
        application: changed(KEY, x => replaceAll(x, 'ssh:', 'web:')),
        damaged: changed(KEY, x => { x[x.length - 1] ^= 1 }),
    } })
    assert.deepEqual(lines, [
        `gcm skipped: Tabby cannot decrypt aes256-gcm@openssh.com key files. ${reencrypt} -Z aes256-ctr -f <file>`,
        `kdf skipped: Tabby cannot decrypt scrypt key files. ${reencrypt} -Z aes256-ctr -f <file>`,
        `rounds skipped: its passphrase protection uses 2000 rounds and Tabby supports up to 1024. ${reencrypt} -a 100 -f <file>`,
        'application skipped: its application name does not start with "ssh:".',
        'damaged skipped: the key file could not be read (the padding of the private part is wrong).',
    ].map(x => `${MARK}Security key ${x}`))
    assert.deepEqual([logins, calls.map((x: any) => x[0])], [[], ['disconnect', 'deletePassword']])
})

// --- The passphrase of a key file ---

const ID = passphraseId(fixture(`keys/${PROTECTED}`))
const NOT_GIVEN = `${MARK}Security key ${PROTECTED} skipped: no passphrase given.`
const WRONG = `${MARK}Wrong passphrase for ${PROTECTED}`
const PASSPHRASES: [string, Partial<Login>, { opened: boolean, lines?: string[], store?: string[][] }][] = [
    ['stored and right: nobody is asked', { stored: { [ID]: PASSPHRASE } }, { opened: true }],
    ['stored and wrong: it is deleted, and the user is asked', { stored: { [ID]: 'stale' }, dialogs: [{ value: PASSPHRASE }] }, { opened: true, store: [['delete', ID]] }],
    ['Remember is ticked: saved once it has opened the file, and not before', { dialogs: [{ value: 'wrong', remember: true }, { value: PASSPHRASE, remember: true }] },
        { opened: true, lines: [WRONG], store: [['save', ID, PASSPHRASE]] }],
    ['the dialog is cancelled', { dialogs: ['cancel'] }, { opened: false, lines: [NOT_GIVEN] }],
    ['the dialog is dismissed after a wrong one', { dialogs: [{ value: 'wrong' }, 'dismiss'] }, { opened: false, lines: [WRONG, NOT_GIVEN] }],
    ['OK without a passphrase', { dialogs: [{ remember: true }] }, { opened: false, lines: [NOT_GIVEN] }],
]
for (const [name, options, { opened, lines = [], store = [] }] of PASSPHRASES) {
    test(`passphrase: ${name}`, async () => {
        const run = await login(offered('refused'), { keys: [PROTECTED], ...options })
        assert.deepEqual([run.lines, logins.length], [lines, opened ? 1 : 0])
        assert.deepEqual(run.calls.filter((x: any) => ['save', 'delete'].includes(x[0])), store)
        assert.deepEqual(run.named('dialog'), (options.dialogs ?? []).map(() => [{ prompt: `Passphrase for ${PROTECTED}`, password: true, showRememberCheckbox: true }]))
    })
}

test('passphrase: one that opens a file Tabby then refuses is not saved', async t => {
    t.after(() => { unlock = keyFile.unlockSecurityKey })
    unlock = async (_file, passphrase) => { throw new keyFile.KeyFileError(passphrase === null ? 'passphrase-required' : 'bad-application') }
    const { lines, named } = await login(offered('refused'), { keys: [PROTECTED], dialogs: [{ value: PASSPHRASE, remember: true }] })
    assert.deepEqual([lines, named('save')], [[`${MARK}Security key ${PROTECTED} skipped: its application name does not start with "ssh:".`], []])
})

test('a login cancelled while the key file is opened ends there, and the opened key is zero-filled', async t => {
    t.after(() => { unlock = keyFile.unlockSecurityKey })
    let prompt: any = null
    let key: any = null
    unlock = async (...args) => {
        key = await keyFile.unlockSecurityKey(...args)
        prompt.cancel()
        return key
    }
    const { error, lines } = await login(offered('refused'), { before: session => session.securityKeyPrompt$.subscribe((x: any) => { prompt = x }) })
    assert.deepEqual([error, lines, logins], [CANCELLED, [], []])
    assert.ok(key.serialized.every((byte: number) => byte === 0))
})

const CLOSES: [string, (session: any, prompt: any) => void, string][] = [
    ['the connection closes', session => session.ssh.disconnect$.next(), CLOSED],
    ['the session is destroyed', session => session.destroy(), CANCELLED],
    ['the login is cancelled', (_, prompt) => prompt.cancel(), CANCELLED],
    ['the tab starts a new attempt', (_, prompt) => prompt.supersede(), 'The earlier connection attempt was stopped.'],
]
for (const [name, close, message] of CLOSES) {
    test(`passphrase: ${name} while the dialog is open: it goes away and the login ends`, async () => {
        const { error, lines, named, noRetry } = await login(offered('refused'), { keys: [PROTECTED], dialogs: ['leave'], before: session => {
            let prompt: any = null
            session.securityKeyPrompt$.subscribe((x: any) => { prompt = x })
            const modals = session.injector.get('NgbModal')
            const { open } = modals
            modals.open = () => {
                setTimeout(() => close(session, prompt))
                return open()
            }
        } })
        assert.deepEqual([error, lines, logins, noRetry], [message, [], [], true])
        assert.equal(named('dismiss').length, 1)
    })
}

// --- Keys that are none of this feature's business ---

test('ordinary keys go their old way: no search, no login controller, no prompt', async () => {
    const files = readdirSync(new URL('./fixtures/securityKey/not-sk/', import.meta.url)).filter(x => !x.endsWith('.pub'))
    const keys = Object.fromEntries(files.map(x => [x, fixture(`not-sk/${x}`)]))
    const { lines, named, prompts } = await login(offered('refused'), { keys, beside: { 'ed25519.pub': fixture('not-sk/ed25519.pub') }, profile: { auth: null } })
    assert.deepEqual(lines, files.map(x => `Trying private key: ${KEYS}${x}`))
    assert.deepEqual([named('parse').length, named('authenticateWithKeyPair').length], [files.length, files.length])
    // The agent is asked for the one with a .pub file, then for all it has. Its list is not looked at
    assert.deepEqual([named('authenticateWithAgentIdentity').length, named('authenticateWithAgent').length], [1, 1])
    assert.deepEqual([searches, logins, lists, prompts], [[], [], [], []])
})

test('a security key never reaches the parser for ordinary keys, whatever its kind', async () => {
    const keys = Object.keys(FACTS)
    const { named } = await login(offered('refused'), { keys, dialogs: keys.map(() => 'cancel' as const) })
    assert.deepEqual([named('parse'), named('authenticateWithKeyPair')], [[], []])
    const open = keys.filter(x => !FACTS[x].passphrase)
    assert.deepEqual(logins.map(x => x.expected.publicBlob), open.map(blob))
    assert.equal(named('dialog').length, keys.filter(x => FACTS[x].passphrase && !FACTS[x].refused).length)
})

// --- Security keys that the user's agent holds ---

const FINGERPRINT = FACTS[KEY].fingerprint
const ASKING = `Asking your SSH agent for security key ${FINGERPRINT}. If the key blinks, touch it.`
const WITH_AGENT: Partial<Login> = { beside: { [`${KEY}.pub`]: fixture(`keys/${KEY}.pub`) }, profile: { auth: 'agent' } }
const PIPE = { agentType: 'other', agentPath: 'lab pipe' }

test('agent: it is asked for a security key that it holds, or may hold, after a word to the user', async t => {
    t.after(() => { held = null })
    const cases: [Buffer[]|null, Partial<Login>, any[][]][] = [
        [[blob(OTHER_KEY), blob(KEY)], {}, [['@lab', 2000]]],
        // It gives no list
        [null, {}, [['@lab', 2000]]],
        // It cannot be asked for one
        [[], { platform: 'Windows', config: PIPE }, []],
    ]
    for (const [holds, options, expected] of cases) {
        held = holds
        const { error, lines, named } = await login(offered('refused'), { ...WITH_AGENT, ...options, server: () => new sessions.AuthenticatedSSHClient() })
        assert.deepEqual([error, lines, lists], [null, [ASKING], expected])
        assert.equal(named('authenticateWithAgentIdentity').length, 1)
    }
})

test('agent: it is not asked for a security key that it does not hold, and the login goes on', async t => {
    t.after(() => { held = null })
    held = [blob(OTHER_KEY)]
    const { calls, lines } = await login(offered('refused'), WITH_AGENT)
    assert.deepEqual(lines, [`Your SSH agent does not hold security key ${FINGERPRINT}. Not asking the agent for it.`])
    assert.deepEqual(calls.map((x: any) => x[0]), ['authenticateWithAgent', 'disconnect', 'deletePassword'])
})

test('agent: when it fails to sign, a line says what else there is', async () => {
    const { lines } = await login(offered('refused'), { ...WITH_AGENT, server: call => call === 'authenticateWithAgentIdentity' ? Promise.reject(new Error('Key(AgentFailure)')) : undefined })
    assert.deepEqual(lines, [
        ASKING,
        `${MARK}Failed to authenticate using agent with identity ${FINGERPRINT}: Error: Key(AgentFailure)`,
        `${MARK}The SSH agent did not sign with security key ${FINGERPRINT}. If the agent cannot use this key, set the profile's authentication method to Key, so that Tabby uses the key file.`,
    ])
})

// --- The modules themselves ---

test('loading the modules opens no file or socket and starts no process, so the web build can load them', () => {
    const untouchable = (name: string): any => new Proxy({}, {
        get: (_, member) => typeof member === 'symbol' ? undefined : member === '__esModule' ? true : () => { throw new Error(`${name}.${member} was called`) },
    })
    const loader = createLoader({
        ...Object.fromEntries([
            'child_process', 'fs', 'net', 'os', '@angular/core', '@ng-bootstrap/ng-bootstrap', 'tabby-core', 'russh', 'services/passwordStorage.service', 'ansi-colors',
        ].map(name => [name, untouchable(name)])),
        '@biesbjerg/ngx-translate-extract-marker': { marker: (text: string) => text },
    })
    const modules = readdirSync(new URL('../src/securityKey/', import.meta.url)).map(x => `securityKey/${x.replace(/\.ts$/, '')}`)
    assert.ok(modules.includes('securityKey/login'))
    for (const module of ['session/securityKeyAuth', ...modules]) {
        loader.load(module)
    }
})
