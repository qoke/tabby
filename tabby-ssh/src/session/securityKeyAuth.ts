// The session side of a login with a security key file: the settings, the stored passphrases, the passphrase
// dialog, and every line and error the user gets to read. How the security key, its helper and the server are
// driven is in ../securityKey/login.ts.

import * as crypto from 'crypto'
import * as os from 'os'
import colors from 'ansi-colors'
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { Injector, NgZone } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { ConfigService, HostAppService, Logger, LogService, Platform, PromptModalComponent, TranslateService } from 'tabby-core'
import { Observable, Subject, Subscription } from 'rxjs'
import * as russh from 'russh'
import { PasswordStorageService } from '../services/passwordStorage.service'
import { socketBaseDirs, startAgentBridge } from '../securityKey/agentBridge'
import { listAgentIdentities } from '../securityKey/agentIdentities'
import { BackendChoice, DiscoveryProblem, listBackendChoices, nodeDiscoveryHost, PathProblem, selectBackend } from '../securityKey/discovery'
import {
    CONTROL_CHARACTERS, keyDisplayName, KeyFileError, MAX_KDF_ROUNDS, SecurityKeyFile, SK_FLAG_VERIFY, UnlockedSecurityKey, unlockSecurityKey,
} from '../securityKey/keyFile'
import {
    LOGIN_BUDGET_MS, MIN_START_MS, runSecurityKeyLogin, SecurityKeyDeclineReason, SecurityKeyLoginEvent, SecurityKeyLoginResult,
} from '../securityKey/login'
import { createSecurityKeyPrompt, SecurityKeyPrompt, SecurityKeyPromptControl } from '../securityKey/prompt'
import { createSkHelperBackend } from '../securityKey/skHelper'
import { windowTokenTurns } from '../securityKey/tokenTurn'
import type { AuthenticationFailure } from './authMethodSelection'
import type { SSHSession } from './ssh'

export { parseSecurityKeyFile, isSecurityKeyAlgorithm } from '../securityKey/keyFile'

export interface SecurityKeyMethod {
    name: string
    contents: Buffer
    file: SecurityKeyFile
    /** Epoch ms, taken before the connection was opened. */
    plannedAt: number
    /** The session's stream to the tab. */
    prompts: Subject<SecurityKeyPrompt>
}

const AGENT_LIST_TIMEOUT_MS = 2000

const NO_TIME = 'too little time is left before the server\'s login time limit. Reconnect to try again.'

const PATH_PROBLEMS: Record<PathProblem, string> = {
    missing: 'it does not exist',
    'not-absolute': 'it is not an absolute path',
    'not-a-file': 'it is not a regular file',
    'not-executable': 'it is not executable',
    'writable-by-others': 'other users can change it',
}

/** Sessions in which a key failed after the server had accepted it. The server has counted that as a wrong signature. */
const failedSessions = new WeakSet<SSHSession>()

function marked (text: string): string {
    return colors.bgYellow.yellow.black(' ! ') + ' ' + text
}

/** A stream that has ended before this call completes at once, which counts as closed too. */
function abortWhenClosed (closed$: Observable<unknown>, controller: AbortController): Subscription {
    const abort = (): void => controller.abort()
    return closed$.subscribe({ next: abort, error: abort, complete: abort })
}

function wrongPassphrase (opened: UnlockedSecurityKey|KeyFileError): boolean {
    return opened instanceof KeyFileError && opened.code === 'wrong-passphrase'
}

function describeKeyFileError ({ code, detail }: KeyFileError): string {
    switch (code) {
        case 'unsupported-cipher':
        case 'unsupported-kdf':
            return `Tabby cannot decrypt ${detail} key files. Re-encrypt the file with: ssh-keygen -p -Z aes256-ctr -f <file>`
        case 'too-many-rounds':
            return `its passphrase protection uses ${detail} rounds and Tabby supports up to ${MAX_KDF_ROUNDS}. Re-encrypt the file with: ssh-keygen -p -a 100 -f <file>`
        case 'bad-application':
            return 'its application name does not start with "ssh:".'
        default:
            return `the key file could not be read (${detail}).`
    }
}

function describeProblem (problem: DiscoveryProblem, mac: boolean): string {
    switch (problem.code) {
        case 'helper-setting-unusable':
            return `${problem.setting} points to ${problem.path}, which is not a program Tabby can run (${PATH_PROBLEMS[problem.why]}).`
        case 'provider-setting-unusable':
            return `${problem.setting} points to ${problem.path}, which is not a library Tabby can use (${PATH_PROBLEMS[problem.why]}).`
        case 'helper-cannot-start':
            return `${problem.helperPath} does not work (${problem.detail}).`
        case 'no-internal-provider':
            return `${problem.helperPath} has no FIDO support built in. Install an OpenSSH build that has it, or set ssh.securityKeyProvider in Tabby's config file to a provider library.`
        case 'provider-not-loaded':
            return `${problem.helperPath} could not load the provider ${problem.provider} (${problem.detail}).`
        default:
            return mac
                ? 'signing in with a security key needs a FIDO helper, and macOS\'s own OpenSSH has none built in. Install Homebrew OpenSSH (brew install openssh), or the provider for the system OpenSSH (brew install openssh-sk-provider), then reconnect.'
                : 'ssh-sk-helper was not found. Install your distribution\'s OpenSSH client (8.2 or later), or set ssh.securityKeyHelper in Tabby\'s config file.'
    }
}

/** The login with one key file. Good for one run. */
class SecurityKeyStep {
    private readonly name: string
    private readonly platform: Platform
    private readonly logger: Logger
    private readonly sessionClosed = new AbortController()
    private readonly connectionClosed = new AbortController()
    /** For the wait on the user's passphrase: aborted by the first thing from outside that ends the step. */
    private readonly interrupted = new AbortController()
    private interruption: SecurityKeyLoginResult|null = null
    private passphraseAsked = false
    private touchAnnounced = false

    constructor (
        private readonly session: SSHSession,
        private readonly injector: Injector,
        private readonly method: SecurityKeyMethod,
        private readonly ssh: russh.SSHClient,
        private readonly user: string,
    ) {
        this.name = keyDisplayName(method.name)
        this.platform = injector.get(HostAppService).platform
        this.logger = injector.get(LogService).create('ssh-security-key')
    }

    async run (): Promise<russh.AuthenticatedSSHClient|russh.AuthFailure|null> {
        const { file, prompts } = this.method
        const deadline = this.method.plannedAt + LOGIN_BUDGET_MS
        const reason = this.whyNotOffered(deadline)
        if (reason !== null) {
            return this.skip(reason)
        }
        const settings = this.injector.get(ConfigService).store.ssh
        const backends = await listBackendChoices({ helper: settings.securityKeyHelper, provider: settings.securityKeyProvider }, nodeDiscoveryHost())
        if (!backends.ok) {
            return this.skip(describeProblem(backends.problem, this.platform === Platform.macOS))
        }

        const zone = this.injector.get(NgZone)
        const prompt = createSecurityKeyPrompt({
            user: this.user,
            host: this.session.profile.options.host,
            keyName: this.name,
            fingerprint: file.fingerprint,
            deadline,
        }, fn => zone.run(fn))
        const subscriptions = this.watch(prompt)
        let key: UnlockedSecurityKey|null = null
        let loginEnded = false
        try {
            const interactive = prompts.observed
            if (interactive) {
                zone.run(() => prompts.next(prompt))
            }
            key = await this.openKey()
            if (this.interruption) {
                return this.conclude(this.interruption)
            }
            if (!key) {
                return null
            }
            return this.conclude(await this.signIn(key, prompt, interactive, deadline, backends.choices))
        } catch (e) {
            loginEnded = true
            // From a timer: SSHSession.handleAuth() puts a disconnect it sees down to too many keys, and by then it
            // has stopped listening. Not awaited: after a failed login the library may never answer
            setTimeout(() => { this.ssh.disconnect().catch(() => null) })
            throw e
        } finally {
            key?.wipe()
            subscriptions.unsubscribe()
            prompt.close(loginEnded || this.passphraseAsked)
        }
    }

    /** What rules the key out before anything is looked up or asked. */
    private whyNotOffered (deadline: number): string|null {
        if (this.platform === Platform.Windows) {
            return 'Tabby cannot use security key files on Windows yet. Keys held by your SSH agent are not affected.'
        }
        if (this.platform === Platform.Web) {
            return 'security keys need the desktop app.'
        }
        if (!this.method.file.supported) {
            return `key type ${this.method.file.type} is not supported.`
        }
        if (failedSessions.has(this.session)) {
            return 'signing in with another security key already failed on this connection. Reconnect to try this one.'
        }
        return deadline - Date.now() < MIN_START_MS ? NO_TIME : null
    }

    /** Notes what ends the step from outside. The first one counts. */
    private watch (prompt: SecurityKeyPromptControl): Subscription {
        const follow = (signal: AbortSignal, outcome: 'ended'|'connection-closed', endReason: () => SecurityKeyLoginResult['endReason']): void => {
            signal.addEventListener('abort', () => {
                this.interruption ??= { outcome, endReason: endReason(), offered: false }
                this.interrupted.abort()
            }, { once: true })
        }
        // Before the subscriptions: a session or connection that is closed already aborts its signal inside subscribe()
        follow(prompt.ended, 'ended', () => prompt.endReason ?? 'cancelled')
        follow(this.sessionClosed.signal, 'ended', () => 'session-closed')
        follow(this.connectionClosed.signal, 'connection-closed', () => undefined)
        const subscriptions = abortWhenClosed(this.session.willDestroy$, this.sessionClosed)
        subscriptions.add(abortWhenClosed(this.ssh.disconnect$, this.connectionClosed))
        return subscriptions
    }

    /** null when there is no key to go on with: the reason is printed, or the step was interrupted. */
    private async openKey (): Promise<UnlockedSecurityKey|null> {
        let opened: UnlockedSecurityKey|KeyFileError|null = await this.open(null)
        if (opened instanceof KeyFileError && opened.code === 'passphrase-required') {
            opened = await this.openWithPassphrase()
        }
        if (opened instanceof KeyFileError) {
            return opened.code === 'aborted' ? null : this.skip(describeKeyFileError(opened))
        }
        return opened
    }

    private open (passphrase: string|null): Promise<UnlockedSecurityKey|KeyFileError> {
        return unlockSecurityKey(this.method.file, passphrase, this.interrupted.signal).catch((e: KeyFileError) => e)
    }

    /** The stored passphrase first, then the dialog until the passphrase is right or the user gives up. */
    private async openWithPassphrase (): Promise<UnlockedSecurityKey|KeyFileError|null> {
        const storage = this.injector.get(PasswordStorageService)
        const storageFailed = (e: unknown): null => {
            this.logger.warn('Could not reach the stored passphrases:', String(e))
            return null
        }
        // The id that SSHSession.loadPrivateKeyWithPassphraseMaybe() uses for this file
        const id = crypto.createHash('sha512').update(this.method.contents.toString()).digest('hex')
        const stored = await storage.loadPrivateKeyPassword(id).catch(storageFailed)
        if (stored) {
            const opened = await this.open(stored)
            if (!wrongPassphrase(opened)) {
                return opened
            }
            await storage.deletePrivateKeyPassword(id).catch(storageFailed)
        }
        while (!this.interruption) {
            const entry = await this.askPassphrase()
            if (!entry?.value) {
                break
            }
            const opened = await this.open(entry.value)
            if (!wrongPassphrase(opened)) {
                if (entry.remember && !(opened instanceof KeyFileError)) {
                    storage.savePrivateKeyPassword(id, entry.value).catch(storageFailed)
                }
                return opened
            }
            this.warn(`Wrong passphrase for ${this.name}`)
        }
        return this.interrupted.signal.aborted ? null : this.skip('no passphrase given.')
    }

    private async askPassphrase (): Promise<{ value?: string, remember?: boolean }|null> {
        this.passphraseAsked = true
        const modal = this.injector.get(NgbModal).open(PromptModalComponent)
        modal.componentInstance.prompt = this.injector.get(TranslateService).instant(_('Passphrase for {name}'), { name: this.name })
        modal.componentInstance.password = true
        modal.componentInstance.showRememberCheckbox = true
        const dismiss = (): void => modal.dismiss()
        this.interrupted.signal.addEventListener('abort', dismiss, { once: true })
        try {
            return await modal.result.catch(() => null)
        } finally {
            this.interrupted.signal.removeEventListener('abort', dismiss)
        }
    }

    private signIn (key: UnlockedSecurityKey, prompt: SecurityKeyPromptControl, interactive: boolean, deadline: number, choices: BackendChoice[]): Promise<SecurityKeyLoginResult> {
        const { file } = this.method
        return runSecurityKeyLogin({
            key,
            expected: { user: this.user, keyType: file.type, publicBlob: file.publicBlob },
            prompt,
            interactive,
            turns: windowTokenTurns,
            chooseBackend: async presenceCheck => {
                const selection = await selectBackend(choices, (key.flags & SK_FLAG_VERIFY) !== 0, choice => presenceCheck(createSkHelperBackend(choice)))
                return selection.ok ? { ok: true, backend: createSkHelperBackend(selection.choice), absent: selection.absent } : selection
            },
            startBridge: startAgentBridge,
            baseDirs: socketBaseDirs(process.platform, process.env, os.tmpdir()),
            authenticate: async path => this.ssh.authenticateWithAgentIdentity(this.user, { kind: 'unix-socket', path }, russh.parsePublicKey(file.publicKeyLine)),
            isAuthenticated: result => result instanceof russh.AuthenticatedSSHClient,
            // A server that says no names the methods that are left. The library names none when the connection has ended
            isConnectionLost: result => {
                const failure = result as Partial<AuthenticationFailure>|undefined
                return failure?.partialSuccess === false && !failure.remainingMethods?.length
            },
            connectionClosed: this.connectionClosed.signal,
            sessionClosed: this.sessionClosed.signal,
            deadline,
            onEvent: event => this.onEvent(event),
        })
    }

    private onEvent (event: SecurityKeyLoginEvent): void {
        this.logger.debug('Security key login:', JSON.stringify(event))
        if (event.type === 'waiting-for-turn') {
            this.say('Waiting for another login to finish with the security key')
        } else if (event.type === 'offering') {
            this.say(`Trying security key: ${this.name}`)
        } else if (event.type === 'touch' && !this.touchAnnounced) {
            this.touchAnnounced = true
            this.say(`Touch your security key to log in to ${this.user}@${this.session.profile.options.host} with ${this.name} (${this.method.file.fingerprint})`)
        } else if (event.type === 'pin') {
            this.say('The security key asks for its PIN')
        }
    }

    /** Prints what there is to say, and gives the auth loop what it goes on with. Throws when the login ends here. */
    private conclude (answer: SecurityKeyLoginResult): russh.AuthenticatedSSHClient|russh.AuthFailure|null {
        const { outcome, declineReason, endReason, detail, backendDescription } = answer
        this.logger.debug('Security key login ended:', JSON.stringify({ outcome, declineReason, endReason, detail, backendDescription }))
        switch (outcome) {
            case 'authenticated':
                return answer.result as russh.AuthenticatedSSHClient
            case 'refused':
                return answer.result as russh.AuthFailure
            case 'signature-refused':
                // With partial success the server took the signature and wants another method as well
                if (!(answer.result as AuthenticationFailure).partialSuccess) {
                    this.warn(`The server did not accept the signature from security key ${this.name}. It may require a key made with verify-required.`)
                }
                return answer.result as russh.AuthFailure
            case 'skipped':
                this.say(`Security key ${this.name} skipped`)
                return answer.offered ? answer.result as russh.AuthFailure : null
            case 'declined':
                failedSessions.add(this.session)
                this.warn(this.whyDeclined(answer))
                return answer.result as russh.AuthFailure
            case 'unavailable':
                return this.skip(describeProblem(answer.problem ?? { code: 'helper-not-found' }, this.platform === Platform.macOS))
            case 'absent':
                this.say(`Security key ${this.name} skipped: it is not plugged in, or another program is using it. Plug it in, or wait until it stops blinking, then reconnect.`)
                return null
            case 'no-time':
                return this.skip(NO_TIME)
            case 'no-socket':
                return this.skip(`Tabby could not create a private socket for the login (${answer.error instanceof Error ? answer.error.message : answer.error}).`)
            case 'connection-closed':
                throw new Error('The connection was closed during the security key login. The server may allow less time for a login than usual. Reconnect to try again.')
            case 'connection-unusable':
                this.logger.error('The SSH library ended the security key login:', String(answer.error))
                throw new Error('Security key sign-in failed and this connection can no longer be used. Reconnect to try again.')
            case 'ended':
                switch (endReason) {
                    case 'timeout':
                        throw new Error('The security key was not used in time. Servers allow about 2 minutes for a login. Reconnect to try again.')
                    case 'superseded':
                        throw new Error('The earlier connection attempt was stopped.')
                    default:
                        throw new Error('Login cancelled at the security key prompt')
                }
        }
    }

    /** What went wrong with the key after the server had accepted it. */
    private whyDeclined ({ declineReason, detail, backendDescription }: SecurityKeyLoginResult): string {
        const name = this.name
        const texts: Record<SecurityKeyDeclineReason, string> = {
            'pin-invalid': `Wrong PIN for security key ${name}. Tabby did not try again. Reconnect to enter the PIN again. A security key locks after a few wrong PINs in a row.`,
            'pin-blocked': 'The PIN of this security key is blocked after too many wrong PINs. It has to be reset with the maker\'s tool, which erases the keys on it.',
            'pin-auth-blocked': 'The security key takes no more PINs until it is unplugged and plugged in again.',
            'pin-not-set': `Security key ${name} needs a PIN, and the security key has none. Set one with the key's own tool.`,
            'failed-after-pin': 'The PIN was sent, and the security key did not finish the login. Reconnect to try again.',
            denied: 'The security key refused the request.',
            unsupported: `The security key or its helper does not support ${name}.`,
            failed: `The security key did not sign the login with ${name}${detail ? ` (${detail})` : ''}.`,
            'helper-failed': `The security key helper ${backendDescription} failed (${detail}).`,
            contended: 'Another program connected to Tabby\'s private login socket, so no signature was made. Reconnect to try again.',
            'request-mismatch': 'The sign request did not match this login, so no signature was made.',
            'no-panel-pin': `Security key ${name} asks for its PIN, and this view cannot ask for one.`,
            'no-panel-token': `Security key ${name}: the security key is not plugged in or did not answer.`,
        }
        return texts[declineReason ?? 'failed']
    }

    /** The key is not used, and the login goes on with what is left. */
    private skip (reason: string): null {
        this.warn(`Security key ${this.name} skipped: ${reason}`)
        return null
    }

    // Names, paths and what a helper said end up in these lines. None of them can carry a terminal sequence

    private say (text: string): void {
        this.session.emitServiceMessage(text.replace(CONTROL_CHARACTERS, ''))
    }

    private warn (text: string): void {
        this.session.emitServiceMessage(marked(text.replace(CONTROL_CHARACTERS, '')))
    }
}

/**
 * Resolves like the binding's own authentication calls, or with null when the key was not offered.
 * Throws when the whole login has to end here, with the message for the tab.
 */
export async function authenticateWithSecurityKey (session: SSHSession, injector: Injector, method: SecurityKeyMethod): Promise<russh.AuthenticatedSSHClient|russh.AuthFailure|null> {
    const { ssh, authUsername: user } = session
    if (!(ssh instanceof russh.SSHClient) || !user) {
        return null
    }
    return new SecurityKeyStep(session, injector, method, ssh, user).run()
}

// Security keys held by an SSH agent. Tabby does not sign here, it only saves the user a wait for an agent that
// cannot help and says what to do when the agent fails.

/**
 * false only when an agent on a Unix socket gave its list within 2 s and the key is not in it.
 * Prints which of the two it is.
 */
export async function agentHoldsSecurityKey (session: SSHSession, agent: russh.AgentConnectionSpec, publicKey: russh.SshPublicKey): Promise<boolean> {
    const fingerprint = publicKey.fingerprint()
    if (agent.kind === 'unix-socket') {
        const held = await listAgentIdentities(agent.path, AGENT_LIST_TIMEOUT_MS)
        const wanted = Buffer.from(publicKey.bytes())
        if (held && !held.some(x => x.equals(wanted))) {
            session.emitServiceMessage(`Your SSH agent does not hold security key ${fingerprint}. Not asking the agent for it.`)
            return false
        }
    }
    session.emitServiceMessage(`Asking your SSH agent for security key ${fingerprint}. If the key blinks, touch it.`)
    return true
}

export function securityKeyAgentFailureHint (publicKey: russh.SshPublicKey): string {
    return marked(`The SSH agent did not sign with security key ${publicKey.fingerprint()}. If the agent cannot use this key, set the profile's authentication method to Key, so that Tabby uses the key file.`)
}
