// The tab around a login with a security key: which connection attempt a prompt belongs to, what ends it, and when
// the tab connects a second time by itself.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseTemplate } from '@angular/compiler'
import pug from 'pug'
import { createLoader } from './helpers/loadSource.ts'

const { Subject } = createRequire(import.meta.url)('rxjs')
const TOUCH = { kind: 'touch', afterPin: false }

// --- The tab class with a stand-in base class, a stand-in session and the services it asks for ---

class Client {
    forwards: unknown[] = []

    async openTCPForwardChannel (options: unknown): Promise<unknown> {
        this.forwards.push(options)
        return { to: options }
    }
}

/** What the tab uses of ConnectableTerminalTabComponent. Handlers are subscribed and dropped as the real class does it. */
class TabBase {
    destroyed$: any = new Subject()
    sessionChanged$: any = new Subject()
    frontend: any = { scrollToBottom: (): void => undefined }
    hasFocus = true
    size = { columns: 80, rows: 24 }
    translate = { instant: (text: string): string => text }
    notifications = { error: (...args: unknown[]): void => { this.injector.notices.push(args) } }
    injector: any
    profile: any
    session: any = null
    handlers: any[] = []

    constructor (injector: any) {
        this.injector = injector
        this.profile = injector.profile
    }

    attachSessionHandler (observable: any, handler: (value: any) => void): void {
        this.handlers.push(observable.subscribe(handler))
    }

    setSession (session: any): void {
        for (const handler of this.handlers) {
            handler.unsubscribe()
        }
        this.handlers = []
        this.session = session
        this.sessionChanged$.next(session)
    }

    write (data: string): void {
        this.injector.written.push(data)
    }

    startSpinner (): void { }

    stopSpinner (): void { }

    async initializeSession (): Promise<void> { }
}

// Colours left out, so that a printed line reads as its text
const plain: any = new Proxy((text: string) => text, { get: () => plain })

const loader = createLoader({
    russh: { AuthenticatedSSHClient: Client },
    '@biesbjerg/ngx-translate-extract-marker': { marker: (text: string) => text },
    'ansi-colors': plain,
    '@angular/core': { Component: () => (type: any) => type, HostListener: () => () => null },
    '@ng-bootstrap/ng-bootstrap': {},
    'tabby-core': { Platform: {} },
    'tabby-terminal': {
        BaseTerminalTabComponent: { template: '', styles: [], animations: [] },
        ConnectableTerminalTabComponent: TabBase,
    },
    // Each tab of a test brings its own sessions, through the injector it hands on
    'session/ssh': { SSHSession: class {
        constructor (injector: any, profile: any) {
            return injector.newSession(profile)
        }
    } },
    'session/shell': { SSHShellSession: class {
        constructor (injector: any, ssh: any) {
            return injector.newShell(ssh)
        }
    } },
    'components/sshPortForwardingModal.component': { SSHPortForwardingModalComponent: class { } },
})
const { SSHTabComponent } = loader.load('components/sshTab.component')
const { createSecurityKeyPrompt } = loader.load('securityKey/prompt')

const newPrompt = (): any => createSecurityKeyPrompt(
    { user: 'alice', host: 'target.example.org', keyName: 'id_ecdsa_sk', fingerprint: 'SHA256:lab', deadline: Date.now() + 100000 }, (fn: () => void) => fn())

const profile = (name: string, options: Record<string, unknown> = {}): any => ({
    id: `ssh:${name}`,
    name,
    options: { host: `${name}.example.org`, port: 22, reuseSession: true, ...options },
})

function createSession (of: any): any {
    return {
        profile: of,
        open: false,
        ssh: null,
        jumpChannel: null,
        serviceMessage$: new Subject(),
        willDestroy$: new Subject(),
        keyboardInteractivePrompt$: new Subject(),
        securityKeyPrompt$: new Subject(),
        ref: (): void => undefined,
        unref: (): void => undefined,
        destroy: (): void => undefined,
    }
}

function createTab (t: any, options: { profile?: any, profiles?: any[], shared?: any[], client?: Partial<Client> } = {}): any {
    const target = options.profile ?? profile('target')
    // In order: `lookup <profile>` when the tab asks the multiplexer, `start <profile>` when a session connects, `shell` when the shell opens
    const events: string[] = []
    const written: string[] = []
    const sessions: any[] = []
    const added: any[] = []
    const errors: unknown[][] = []
    const notices: unknown[][] = []
    const starts: ((session: any) => unknown)[] = []
    const shellStarts: (() => unknown)[] = []
    t.mock.method(console, 'error', (...args: unknown[]) => { errors.push(args) })

    const injector = {
        profile: target,
        written,
        notices,
        newSession: (of: any): any => {
            const session = createSession(of)
            session.start = async (): Promise<void> => {
                events.push(`start ${of.name}`)
                const script = starts.shift()
                if (!script) {
                    throw new Error(`The test expected no connection to ${of.name}`)
                }
                await script(session)
                session.open = true
                session.ssh = Object.assign(new Client(), options.client)
            }
            sessions.push(session)
            return session
        },
        newShell: (ssh: any): any => ({
            ssh,
            serviceMessage$: new Subject(),
            resize: (): void => undefined,
            start: async (): Promise<void> => {
                events.push('shell')
                await shellStarts.shift()?.()
            },
        }),
    }
    const shared = new Map<any, any>((options.shared ?? []).map(x => [x.profile, x]))
    const multiplexer = {
        getSession: async (of: any): Promise<any> => {
            events.push(`lookup ${of.name}`)
            return shared.get(of) ?? null
        },
        addSession: async (session: any): Promise<void> => { added.push(session) },
    }
    const profiles = {
        getProfiles: async (): Promise<any[]> => options.profiles ?? [target],
        getConfigProxyForProfile: (of: any): any => of,
    }
    const tab = new SSHTabComponent(injector, {}, {}, profiles, multiplexer)

    return {
        tab, events, written, sessions, added, errors, notices,
        /** What the next sessions do when they connect, one script for each in the order they start. */
        connect: (...scripts: ((session: any) => unknown)[]): void => { starts.push(...scripts) },
        openShell: (...scripts: (() => unknown)[]): void => { shellStarts.push(...scripts) },
        /** What BaseTabComponent.destroy() does. */
        close: (): void => {
            tab.destroyed$.next()
            tab.destroyed$.complete()
        },
    }
}

/** A place where a session stand-in waits until the test lets it go on or makes it fail. */
function hold (): any {
    const gate: any = {}
    gate.reached = new Promise<void>(resolve => { gate.arrive = resolve })
    const released = new Promise<void>((resolve, reject) => {
        gate.release = resolve
        gate.fail = reject
    })
    released.catch(() => null)
    gate.here = (): Promise<void> => {
        gate.arrive()
        return released
    }
    return gate
}

const fails = (message: string) => async (): Promise<void> => { throw new Error(message) }
const works = async (): Promise<void> => undefined
const connecting = (name = 'target'): string => `\r\n SSH  Connecting to ${name}\r\n`
const failed = (message: string): string => ` X  ${message}\r\n`

/** A login that shows a prompt, gets its touch, and then goes on with `then`. */
const asksForTouch = (then: () => Promise<void>, prompt = newPrompt()) => async (session: any): Promise<void> => {
    session.securityKeyPrompt$.next(prompt)
    prompt.setState(TOUCH)
    prompt.close(false)
    await then()
}

/** A login that waits at its prompt, and fails when the prompt is ended from outside. */
function waitsForTouch (prompt: any): any {
    const gate = hold()
    prompt.ended.addEventListener('abort', () => {
        prompt.close(true)
        gate.fail(new Error(`ended: ${prompt.endReason}`))
    })
    return Object.assign(gate, {
        login: async (session: any): Promise<void> => {
            session.securityKeyPrompt$.next(prompt)
            if (!prompt.ended.aborted) {
                prompt.setState(TOUCH)
            }
            await gate.here()
        },
    })
}

// --- Without a prompt nothing changes, the second attempt included. The same cases pass on the tab without this feature ---

test('without a security key: a failed attempt is followed by a second one, and the error of that one is printed', async t => {
    const { tab, events, written, sessions, added, errors, connect } = createTab(t)
    connect(fails('first failure'), fails('second failure'))
    await tab.initializeSession()

    assert.deepEqual(events, ['lookup target', 'start target', 'lookup target', 'start target'])
    assert.equal(sessions.length, 2)
    assert.deepEqual(written, [connecting(), connecting(), failed('second failure')])
    assert.deepEqual(errors.map(([text, error]: any) => [text, error.message]), [['SSH session initialization failed', 'second failure']])
    assert.deepEqual(added, [])
})

test('without a security key: a first or a second attempt that works connects the tab', async t => {
    for (const failures of [0, 1]) {
        const { tab, events, written, sessions, added, errors, connect } = createTab(t)
        connect(...Array(failures).fill(fails('first failure')), works)
        await tab.initializeSession()

        assert.deepEqual(events, [...Array(failures + 1).fill(['lookup target', 'start target']).flat(), 'shell'])
        assert.equal(tab.sshSession, sessions[failures])
        assert.deepEqual(added, [sessions[failures]])
        assert.deepEqual(written, Array(failures + 1).fill(connecting()))
        assert.deepEqual(errors, [])
    }
})

test('without a security key: a shared connection that is dead is replaced by a new one', async t => {
    const target = profile('target')
    const dead = { ...createSession(target), open: true, ssh: new Client() }
    const { tab, events, written, sessions, errors, connect, openShell } = createTab(t, { profile: target, shared: [dead] })
    openShell(fails('channel open failed'))
    connect(works)
    await tab.initializeSession()

    assert.deepEqual(events, ['lookup target', 'shell', 'lookup target', 'start target', 'shell'])
    assert.equal(tab.sshSession, sessions[0])
    assert.deepEqual(written, [connecting()])
    assert.deepEqual(errors, [])
})

test('without a security key: a failure behind a jump host connects through the whole chain again', async t => {
    const target = profile('target', { jumpHost: 'ssh:jump' })
    const { tab, events, written, sessions, connect } = createTab(t, { profile: target, profiles: [profile('jump'), target] })
    connect(works, fails('first failure'), works, fails('second failure'))
    await tab.initializeSession()

    const chain = ['lookup target', 'lookup jump', 'start jump', 'start target']
    assert.deepEqual(events, [...chain, ...chain])
    assert.deepEqual(written, [connecting('jump'), connecting(), connecting('jump'), connecting(), failed('second failure')])
    // The hop was asked for a channel to the target
    assert.deepEqual(sessions[1].ssh.forwards, [{ addressToConnectTo: 'target.example.org', portToConnectTo: 22, originatorAddress: '127.0.0.1', originatorPort: 0 }])
})

// --- With a prompt ---

test('after a prompt the tab does not connect again by itself, and prints what went wrong', async t => {
    const { tab, events, written, errors, connect } = createTab(t)
    connect(asksForTouch(fails('Authentication rejected')))
    await tab.initializeSession()
    assert.deepEqual(events, ['lookup target', 'start target'])
    assert.deepEqual(written, [connecting(), failed('Authentication rejected')])
    assert.equal(errors.length, 1)

    // Reconnect is an attempt like any other
    connect(fails('third failure'), fails('fourth failure'))
    await tab.initializeSession()
    assert.deepEqual(events.slice(2), ['lookup target', 'start target', 'lookup target', 'start target'])
    assert.deepEqual(written.slice(2), [connecting(), connecting(), failed('fourth failure')])
})

test('a shell that does not open after the touch is not reason enough to ask for a second one', async t => {
    const { tab, events, written, connect, openShell } = createTab(t)
    connect(asksForTouch(works))
    openShell(fails('channel open failed'))
    await tab.initializeSession()
    assert.deepEqual(events, ['lookup target', 'start target', 'shell'])
    assert.deepEqual(written, [connecting(), failed('channel open failed')])
})

test('a security key that asked for nothing leaves the second attempt as it is', async t => {
    const { tab, events, written, connect } = createTab(t)
    connect(async session => {
        const prompt = newPrompt()
        session.securityKeyPrompt$.next(prompt)
        prompt.close(false)
        throw new Error('first failure')
    }, asksForTouch(fails('second failure')))
    await tab.initializeSession()
    assert.deepEqual(events, ['lookup target', 'start target', 'lookup target', 'start target'])
    assert.deepEqual(written, [connecting(), connecting(), failed('second failure')])
})

test('a touch for the jump host counts for the target behind it', async t => {
    const target = profile('target', { jumpHost: 'ssh:jump' })
    const { tab, events, written, connect } = createTab(t, { profile: target, profiles: [profile('jump'), target] })
    connect(asksForTouch(works), fails('Authentication rejected'))
    await tab.initializeSession()
    assert.deepEqual(events, ['lookup target', 'lookup jump', 'start jump', 'start target'])
    assert.deepEqual(written, [connecting('jump'), connecting(), failed('Authentication rejected')])
})

test('a jump host that cannot reach the target is named in a notice, after the last attempt there is', async t => {
    const target = profile('target', { jumpHost: 'ssh:jump' })
    for (const [login, attempts] of [[works, 2], [asksForTouch(works), 1]] as const) {
        const { tab, events, written, notices, connect } = createTab(t, { profile: target, profiles: [profile('jump'), target], client: { openTCPForwardChannel: fails('ChannelOpenFailure') as any } })
        connect(login, login)
        await tab.initializeSession()
        assert.equal(events.filter((x: string) => x === 'start jump').length, attempts)
        assert.equal(written.at(-1), failed('ChannelOpenFailure'))
        assert.deepEqual(notices, [['Could not set up port forward on {host}', 'Error: ChannelOpenFailure']])
    }
})

test('Reconnect ends the login that still asks for its key. Each attempt prints its own end, and neither connects again', async t => {
    const { tab, events, written, connect } = createTab(t)
    const [earlier, later] = [newPrompt(), newPrompt()]
    const [first, second] = [waitsForTouch(earlier), waitsForTouch(later)]
    connect(first.login, second.login)
    const firstAttempt = tab.initializeSession()
    await first.reached
    assert.equal(tab.activeSecurityKeyPrompt, earlier)

    const secondAttempt = tab.initializeSession()
    await firstAttempt
    await second.reached
    assert.deepEqual([earlier.endReason, later.endReason], ['superseded', null])
    assert.equal(tab.activeSecurityKeyPrompt, later)
    // In either order: the text says that it is about the earlier one
    assert.deepEqual([...written].sort(), [connecting(), connecting(), failed('ended: superseded')].sort())

    later.cancel()
    await secondAttempt
    assert.deepEqual(written.slice(3), [failed('ended: cancelled')])
    assert.deepEqual(events, ['lookup target', 'start target', 'lookup target', 'start target'])
})

test('a prompt of an attempt that is no longer the newest is ended and not shown, whatever the newer one has reached', async t => {
    for (const newerIsConnected of [false, true]) {
        const { tab, connect } = createTab(t)
        const connectingSlowly = hold()
        const [late, current] = [newPrompt(), newPrompt()]
        const [lateLogin, currentLogin] = [waitsForTouch(late), waitsForTouch(current)]
        connect(async session => {
            await connectingSlowly.here()
            await lateLogin.login(session)
        }, newerIsConnected ? works : currentLogin.login)
        const older = tab.initializeSession()
        await connectingSlowly.reached
        const newer = tab.initializeSession()
        // An open shell takes the session handlers of every attempt with it
        await (newerIsConnected ? newer : currentLogin.reached)

        connectingSlowly.release()
        await older
        assert.deepEqual([late.endReason, late.visible, current.endReason], ['superseded', false, null])
        assert.equal(tab.activeSecurityKeyPrompt, newerIsConnected ? null : current)
        current.cancel()
        await newer
    }
})

test('closing the tab ends the login, also when no panel is on screen or the prompt comes too late', async t => {
    for (const closedFirst of [false, true]) {
        const { tab, events, connect, close } = createTab(t)
        const prompt = newPrompt()
        const login = hold()
        prompt.ended.addEventListener('abort', () => login.fail(new Error('ended')))
        connect(async session => {
            if (closedFirst) {
                close()
            }
            session.securityKeyPrompt$.next(prompt)
            await login.here()
        })
        const attempt = tab.initializeSession()
        await login.reached
        if (!closedFirst) {
            assert.deepEqual([prompt.visible, prompt.endReason], [false, null])
            close()
        }
        await attempt
        assert.equal(prompt.endReason, 'tab-closed')
        assert.deepEqual(events, ['lookup target', 'start target'], 'a closed tab does not connect a second time')
    }
})

test('the tab stops listening for prompts when the login is over', async t => {
    const { tab, sessions, connect } = createTab(t)
    connect(fails('first failure'), async session => {
        assert.equal(session.securityKeyPrompt$.observed, true)
    })
    await tab.initializeSession()
    assert.deepEqual(sessions.map((x: any) => x.securityKeyPrompt$.observed), [false, false])
})

// --- The tab template ---

/** pug-loader compiles with these options (doctype html, pretty); a template pug refuses takes the whole plugin away. */
function renderTemplate (name: string): string {
    const file = fileURLToPath(new URL(`../src/components/${name}`, import.meta.url))
    return pug.render(readFileSync(file, 'utf8'), { filename: file, doctype: 'html', pretty: true, globals: ['require'], require: () => '' })
}

test('the tab shows the panel below the others while the prompt asks for something, and gets the keyboard back from it', () => {
    const template = parseTemplate(renderTemplate('sshTab.component.pug'), 'sshTab.component.html')
    assert.equal(template.errors, null)
    const tags = template.nodes.map((x: any) => x.tagName ?? x.name).filter(Boolean)
    assert.deepEqual(tags.slice(-2), ['keyboard-interactive-auth-panel', 'security-key-prompt-panel'])
    const { templateAttrs, children: [panel] } = template.nodes.find((x: any) => x.tagName === 'security-key-prompt-panel') as any
    assert.deepEqual(templateAttrs.map((x: any) => [x.name, x.value.source]), [['ngIf', 'activeSecurityKeyPrompt?.visible']])
    assert.deepEqual(panel.inputs.map((x: any) => [x.name, x.value.source]), [['prompt', 'activeSecurityKeyPrompt'], ['tabHasFocus', 'hasFocus']])
    assert.deepEqual(panel.outputs.map((x: any) => [x.name, x.handler.source]), [['click', '$event.stopPropagation()'], ['done', 'frontend?.focus()']])
    // Long names wrap, and in a low pane the panel scrolls: its buttons stay within reach
    assert.deepEqual(panel.attributes.map((x: any) => x.value.split(' ').sort()), [['bg-dark', 'flex-shrink-0', 'mh-100', 'overflow-auto', 'text-break']])
})
