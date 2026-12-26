// The panel in the tab: what it shows for each state of a prompt, and what it does with the keyboard and the PIN.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseTemplate } from '@angular/compiler'
import pug from 'pug'
import { createLoader, flush } from './helpers/loadSource.ts'

const loader = createLoader({
    '@angular/core': {
        ...Object.fromEntries(['Input', 'Output', 'ViewChild', 'HostListener'].map(x => [x, () => () => undefined])),
        Component: () => (type: any) => type,
        EventEmitter: class {
            emitted = 0
            emit (): void { this.emitted++ }
        },
    },
    '@biesbjerg/ngx-translate-extract-marker': { marker: (text: string) => text },
    // The panel has no business with stored passwords, the session or anything else of Tabby: a use of it throws
    'tabby-core': {},
})
const { SecurityKeyPromptPanelComponent } = loader.load('components/securityKeyPromptPanel.component')
const { createSecurityKeyPrompt } = loader.load('securityKey/prompt')

const START = 1750000000000
const QUEUED = { kind: 'queued' }
const TOUCH = { kind: 'touch', afterPin: false }
const TOUCH_AFTER_PIN = { kind: 'touch', afterPin: true }
const PIN = { kind: 'pin' }
const ABSENT = { kind: 'absent' }
const NO_ANSWER = { kind: 'no-answer' }

interface Scene {
    panel: any
    prompt: any
    notices: string[]
    page: { dialogInFront: boolean }
    /** Lets time go by, and Angular look at the panel after it. */
    pass: (ms: number) => void
    /** What Angular does when the template shows another PIN field or Try again button, or none. */
    show: (control: any) => void
    /** A key that lands in the PIN field. */
    type: (text: string) => void
}

/** A panel on a prompt of the login's own kind, a page that can have a dialog in front, and a clock that stands still. */
function scene (t: any, state: any = PIN, tabHasFocus = true): Scene {
    let now = 5000
    t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'], now: START })
    t.mock.method(performance, 'now', () => now)
    const page = { dialogInFront: false }
    ;(globalThis as any).document = { querySelector: (selector: string) => selector === 'ngb-modal-window' && page.dialogInFront ? {} : null }
    t.after(() => { delete (globalThis as any).document })

    const prompt = createSecurityKeyPrompt(
        { user: 'alice', host: 'example.org', keyName: 'id_ecdsa_sk', fingerprint: 'SHA256:lab', deadline: START + 100000 }, (fn: () => void) => fn())
    prompt.setState(state)
    const notices: string[] = []
    const panel = new SecurityKeyPromptPanelComponent(
        { info: (text: string) => notices.push(text) },
        { instant: (text: string, values: any) => text.replace(/\{(\w+)\}/g, (_, name) => values[name]) },
    )
    Object.assign(panel, { prompt, tabHasFocus })
    panel.ngOnChanges()
    panel.ngOnInit()
    const pass = (ms: number): void => {
        now += ms
        t.mock.timers.tick(ms)
        panel.ngAfterViewChecked()
    }
    return {
        panel, prompt, notices, page, pass,
        show: control => {
            panel.control = control ? { nativeElement: control } : undefined
            panel.ngAfterViewChecked()
        },
        type: text => panel.pinChanged(text),
    }
}

const field = (): any => ({ focused: 0, focus () { this.focused++ } })

// ---- the keyboard ----

test('the PIN field gets the keyboard, once, and after the terminal has had its turn to take it', t => {
    const { show, pass } = scene(t)
    const control = field()
    show(control)
    assert.equal(control.focused, 0, 'the terminal takes the keyboard from a timer that is already set')
    pass(0)
    pass(1000)
    assert.equal(control.focused, 1)
    const next = field()
    show(next)
    pass(0)
    assert.deepEqual([control.focused, next.focused], [1, 1])
})

test('a panel behind another tab or behind a dialog leaves the keyboard alone until it is in front', t => {
    for (const behind of ['another tab', 'a dialog']) {
        const { panel, page, show, pass } = scene(t, PIN, behind !== 'another tab')
        page.dialogInFront = behind === 'a dialog'
        const control = field()
        show(control)
        pass(1000)
        assert.equal(control.focused, 0, behind)
        panel.tabHasFocus = true
        page.dialogInFront = false
        pass(0)
        pass(0)
        assert.equal(control.focused, 1, behind)
        t.mock.reset()
        t.mock.timers.reset()
    }
})

test('a field that has gone before its turn came does not get the keyboard', t => {
    const { show, pass } = scene(t)
    const control = field()
    show(control)
    show(null)
    pass(0)
    assert.equal(control.focused, 0)
})

test('what is typed in the field stays away from the hotkeys, and shortcuts do not', t => {
    const { panel } = scene(t)
    const heard = (event: any): boolean => {
        let reachesTheDocument = true
        panel.keepFromHotkeys({ ctrlKey: false, altKey: false, metaKey: false, ...event, stopPropagation: () => { reachesTheDocument = false } })
        return reachesTheDocument
    }
    assert.deepEqual(['1', 'a', 'Z', ' ', '\u00e9'].map(key => heard({ key })), [false, false, false, false, false])
    assert.deepEqual(['Enter', 'Escape', 'Tab', 'Backspace', 'F5'].map(key => heard({ key })), [true, true, true, true, true])
    assert.deepEqual([heard({ key: 't', ctrlKey: true }), heard({ key: 't', metaKey: true }), heard({ key: 't', altKey: true })], [true, true, true])
})

// ---- the PIN ----

test('a PIN goes to the login once, and the field is empty after it', async t => {
    const { panel, prompt, show, pass, type } = scene(t)
    const entry = prompt.waitForPin(new AbortController().signal)
    show(field())
    pass(0)
    pass(500)
    type('4')
    type('482913')
    panel.sendPin()
    assert.deepEqual([panel.pin, panel.refusal], ['', 'accepted'])
    assert.deepEqual(await entry, Buffer.from('482913'))
    type('482913')
    panel.sendPin()
    assert.equal(panel.refusal, 'not-asked')
})

test('text that was typed ahead is never sent as a PIN, however long it gets', async t => {
    const { panel, prompt, show, pass, type } = scene(t)
    let sent: unknown = null
    void prompt.waitForPin(new AbortController().signal).then((pin: unknown) => { sent = pin })
    show(field())
    pass(0)
    pass(499)
    type('l')
    pass(3000)
    type('ls -la')
    panel.sendPin()
    await flush()
    assert.deepEqual([panel.pin, panel.refusal, sent], ['', 'typed-ahead', null])

    // The user reads the hint and types the PIN
    type('482913')
    panel.sendPin()
    await flush()
    assert.deepEqual([panel.refusal, sent], ['accepted', Buffer.from('482913')])
})

test('the half second starts when the field gets the keyboard, and a field that was emptied starts afresh', t => {
    const { panel, show, pass, type } = scene(t, PIN, false)
    show(field())
    pass(60000)
    panel.tabHasFocus = true
    pass(0)
    pass(0)
    type('x')
    pass(500)
    type('')
    type('482913')
    panel.sendPin()
    assert.equal(panel.refusal, 'not-asked', 'handed to the prompt, where nobody waits in this test')
})

test('what the prompt refuses is said in the panel, and the field is empty again', t => {
    const { panel, prompt, show, pass, type } = scene(t)
    void prompt.waitForPin(new AbortController().signal)
    show(field())
    pass(0)
    pass(500)
    for (const [text, refusal] of [['123', 'bad-length'], ['cccccckdvvulgjvtkjdhtlrbjjctggdihuevikehtlih', 'one-time-password']]) {
        type(text)
        panel.sendPin()
        assert.deepEqual([panel.pin, panel.refusal], ['', refusal])
    }
})

test('the next prompt of the tab starts with an empty field and no hint', t => {
    const { panel, show, pass, type } = scene(t)
    show(field())
    pass(0)
    pass(500)
    type('12')
    panel.sendPin()
    type('48')
    const next = createSecurityKeyPrompt({ user: 'bob', host: 'next.org', keyName: 'k', fingerprint: 'f', deadline: START + 40000 }, (fn: () => void) => fn())
    panel.prompt = next
    panel.ngOnChanges()
    assert.deepEqual([panel.pin, panel.refusal, panel.secondsLeft], ['', null, 40])
})

// ---- the rest of the panel ----

test('a tab in the background says once that it needs the user', t => {
    const { panel, prompt, notices } = scene(t, QUEUED, false)
    assert.deepEqual(notices, [], 'waiting for another login needs nobody')
    for (const state of [TOUCH, PIN, TOUCH_AFTER_PIN, { kind: 'hidden' }, ABSENT, NO_ANSWER]) {
        prompt.setState(state)
    }
    // The panel comes and goes with the states, and a new one knows about the notice
    const again = new SecurityKeyPromptPanelComponent({ info: (text: string) => notices.push(text) }, { instant: () => 'a second notice' })
    Object.assign(again, { prompt, tabHasFocus: false })
    again.ngOnInit()
    assert.deepEqual(notices, ['Security key needed for alice@example.org'])
    panel.ngOnDestroy()
    again.ngOnDestroy()
})

test('a tab in front needs no notice', t => {
    const { prompt, notices } = scene(t, QUEUED)
    prompt.setState(TOUCH)
    assert.deepEqual(notices, [])
})

test('the panel counts down to the end of the login and not below 0', t => {
    const { panel, pass } = scene(t, TOUCH)
    assert.equal(panel.secondsLeft, 100)
    pass(1000)
    assert.equal(panel.secondsLeft, 99)
    pass(200000)
    assert.equal(panel.secondsLeft, 0)
})

test('a panel that goes away gives the keyboard back if it is in front, and ends nothing', t => {
    for (const inFront of [true, false]) {
        const { panel, prompt } = scene(t, PIN, inFront)
        panel.pin = '4829'
        panel.ngOnDestroy()
        assert.deepEqual([panel.done.emitted, panel.pin], [inFront ? 1 : 0, ''])
        assert.deepEqual([prompt.ended.aborted, prompt.skipped.aborted, prompt.noRetry], [false, false, true])
        prompt.setState(TOUCH)
        t.mock.reset()
        t.mock.timers.reset()
    }
})

// ---- the template, rendered as the plugin build renders it ----

/** pug-loader compiles with these options (doctype html, pretty); a template pug refuses takes the whole plugin away. */
function renderTemplate (name: string): string {
    const file = fileURLToPath(new URL(`../src/components/${name}`, import.meta.url))
    return pug.render(readFileSync(file, 'utf8'), { filename: file, doctype: 'html', pretty: true })
}

const template = parseTemplate(renderTemplate('securityKeyPromptPanel.component.pug'), 'securityKeyPromptPanel.component.html')

interface Shown {
    tag: string
    attributes: Record<string, string>
    inputs: Record<string, string>
    outputs: Record<string, string>
    text: string
}

/** A template expression, worked out the way Angular would for these plain ones. */
function evaluate (source: string, context: Record<string, unknown>): any {
    const names = Object.keys(context)
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    return new Function(...names, `return (${source})`)(...names.map(name => context[name]))
}

/** The elements that are on screen for these values of the panel, in order. */
function shown (context: Record<string, unknown>, nodes: any[] = template.nodes, out: Shown[] = []): Shown[] {
    for (const node of nodes) {
        if (node.templateAttrs) {
            assert.deepEqual(node.templateAttrs.map((x: any) => x.name), ['ngIf'], 'the template only uses *ngIf')
            if (evaluate(node.templateAttrs[0].value.source, context)) {
                shown(context, node.children, out)
            }
        } else if (node.attributes) {
            out.push({
                tag: node.name,
                attributes: Object.fromEntries(node.attributes.map((x: any) => [x.name, x.value])),
                inputs: Object.fromEntries(node.inputs.map((x: any) => [x.name, x.value.source])),
                outputs: Object.fromEntries(node.outputs.map((x: any) => [x.name, x.handler.source])),
                text: node.children.map((x: any) => typeof x.value === 'string' ? x.value : x.value?.source ?? '').join('').trim(),
            })
            shown(context, node.children, out)
        }
    }
    return out
}

/** The text an element hands to the translation: its translate attribute, or its content when that is empty. */
const message = (element: Shown): string|null => 'translate' in element.attributes ? element.attributes.translate || element.text : null
const values = (state: unknown, refusal: string|null = null): Record<string, unknown> => ({
    prompt: { state, info: { user: 'alice', host: 'example.org', keyName: 'id_ecdsa_sk', fingerprint: 'SHA256:lab' } }, pin: '', secondsLeft: 42, refusal,
})

const EVERY = ['Security key', '{seconds} s left', 'Skip this key', 'Cancel login']
const STATES: [any, string[]][] = [
    [QUEUED, ['Waiting for the security key', 'Another login is using it. This login continues when that one is done.']],
    [TOUCH, ['Touch your security key', 'It blinks when it is ready.']],
    [TOUCH_AFTER_PIN, ['Touch your security key', 'The PIN was sent. The key blinks when it is ready. If more than one key blinks, touch the one that holds {name}.']],
    [PIN, ['Enter the PIN of your security key', 'The security key that holds {name} asks for its PIN. A wrong PIN uses up one of the key\'s few attempts, so make sure the right key is plugged in. The PIN goes to the key once and is not saved.', 'Send PIN']],
    [ABSENT, ['Security key not found', 'Tabby found no security key that holds {name}. Plug it in, then choose Try again. If another program is using it, wait until it stops blinking.', 'Try again']],
    [NO_ANSWER, ['The security key did not answer', 'It may have stopped waiting for your touch, or it is busy with an earlier login or another program. Wait until it stops blinking, then choose Try again.', 'Try again']],
]
const HINTS: [string, string][] = [
    ['bad-length', 'A security key PIN has 4 to 63 characters.'],
    ['typed-ahead', 'Not sent, because typing started as this field appeared. Enter the PIN.'],
    ['one-time-password', 'Not sent: that was a one-time password from the key, not its PIN. Enter the PIN first, then touch the key.'],
]

test('each state shows its own words, and a refused PIN the reason', () => {
    assert.equal(template.errors, null)
    const words = (state: unknown, refusal: string|null): string[] => shown(values(state, refusal)).map(message).filter(x => x !== null).sort() as string[]
    for (const [state, texts] of STATES) {
        assert.deepEqual(words(state, null), [...EVERY, ...texts].sort())
        for (const [refusal, hint] of HINTS) {
            assert.deepEqual(words(state, refusal), [...EVERY, ...texts, ...state === PIN ? [hint] : []].sort())
        }
    }
})

test('Skip and Cancel stay in place when a button on the right comes and goes, so a double click hits neither', () => {
    for (const [state, texts] of STATES) {
        const elements = shown(values(state))
        const row = elements.slice(elements.findIndex(x => x.attributes.class === 'd-flex mt-3') + 1)
        const primary = ['Send PIN', 'Try again'].filter(x => texts.includes(x))
        assert.deepEqual(row.map(x => message(x) ?? x.attributes.class), ['Skip this key', 'Cancel login', 'ms-auto', ...primary])
        assert.deepEqual(row.filter(x => x.tag === 'button').map(x => x.outputs.click), ['skip()', 'cancel()', ...primary.map(x => x === 'Send PIN' ? 'sendPin()' : 'tryAgain()')])
    }
})

test('the PIN field hides what is typed, tells the panel of every key and sends on Enter', () => {
    for (const [state] of STATES) {
        const fields = shown(values(state)).filter(x => x.tag === 'input')
        assert.equal(fields.length, state === PIN ? 1 : 0)
        for (const { attributes, inputs, outputs } of fields) {
            assert.deepEqual([attributes.type, attributes.autocomplete, inputs.ngModel], ['password', 'off', 'pin'])
            // keydown, so that the Enter which closed a dialog cannot send what is in the field when the field comes up
            assert.deepEqual(outputs, { keydown: 'keepFromHotkeys($event)', keyup: 'keepFromHotkeys($event)', 'keydown.enter': 'sendPin()', ngModelChange: 'pinChanged($event)' })
        }
    }
})

test('every text is one whole string that the extraction script finds, with the values it names', () => {
    for (const [state] of STATES) {
        for (const [refusal] of HINTS) {
            const context = values(state, refusal)
            for (const element of shown(context)) {
                const text = message(element) ?? ''
                const names = [...text.matchAll(/\{(\w+)\}/g)].map(x => x[1])
                if (element.attributes.translate) {
                    // scripts/i18n-extract.mjs takes an attribute only when it holds a space
                    assert.ok(text.includes(' ') && element.text === '', text)
                } else {
                    assert.deepEqual(names, [], `${text}: a text with values needs the attribute form`)
                }
                const params = 'translateParams' in element.inputs ? evaluate(element.inputs.translateParams, context) : {}
                assert.deepEqual(Object.keys(params), names, text)
                assert.ok(names.every(x => ['string', 'number'].includes(typeof params[x])), text)
            }
        }
    }
})
