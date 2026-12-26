// Which ssh-sk-helper and which provider a login tries, in what order, and what it says when there is none.
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createLoader } from './helpers/loadSource.ts'

const { listBackendChoices, nodeDiscoveryHost, selectBackend } = createLoader().load('securityKey/discovery')

// The lists of the source, written out again so that a changed one does not pass unseen
const BREW_ARM = '/opt/homebrew/opt/openssh/libexec/ssh-sk-helper'
const BREW_INTEL = '/usr/local/opt/openssh/libexec/ssh-sk-helper'
const MACPORTS = '/opt/local/libexec/ssh-sk-helper'
const APPLE = '/usr/libexec/ssh-sk-helper'
const LINUX = [
    '/usr/lib/openssh/ssh-sk-helper',
    '/usr/libexec/openssh/ssh-sk-helper',
    '/usr/lib/ssh/ssh-sk-helper',
    '/usr/libexec/ssh-sk-helper',
    '/usr/local/libexec/ssh-sk-helper',
]
const LIBRARIES = [
    '/opt/homebrew/opt/openssh-sk-provider/lib/sk-libfido2.dylib',
    '/usr/local/opt/openssh-sk-provider/lib/sk-libfido2.dylib',
    '/usr/local/lib/libsk-libfido2.dylib',
    '/usr/local/lib/sk-libfido2.dylib',
    '/opt/homebrew/lib/libsk-libfido2.dylib',
    '/opt/homebrew/opt/libsk-libfido2/libexec/libsk-libfido2.dylib',
]
const NO_SETTINGS = { helper: null, provider: null }

type Files = Record<string, { isFile?: boolean, mode?: number }>
const programs = (...paths: string[]): Files => Object.fromEntries(paths.map(x => [x, { mode: 0o100755 }]))
const libraries = (...paths: string[]): Files => Object.fromEntries(paths.map(x => [x, { mode: 0o100644 }]))

/** A machine that exists only in the test. */
const machine = (platform: string, files: Files, env: Record<string, string> = {}): any => ({
    platform,
    env: { PATH: '/evil/bin', HOMEBREW_PREFIX: '/evil/brew', ...env },
    stat: async (path: string) => path in files ? { isFile: true, mode: 0o100755, ...files[path] } : null,
})

/** The choices in short, or the problem. */
async function choices (host: any, settings: any = NO_SETTINGS): Promise<any> {
    const list = await listBackendChoices(settings, host)
    return list.ok ? list.choices.map((x: any) => `${x.helperPath} + ${x.provider}`) : list.problem
}
const withInternal = (...paths: string[]): string[] => paths.map(x => `${x} + internal`)

// ---- what is there

test('Linux: the helpers that exist, in the order of the list, with their own FIDO support', async () => {
    assert.deepEqual(await choices(machine('linux', programs(...[...LINUX].reverse()))), withInternal(...LINUX))
    assert.deepEqual(await choices(machine('linux', { ...programs(LINUX[2]), ...libraries(...LIBRARIES) })), withInternal(LINUX[2]))
    assert.deepEqual(await choices(machine('linux', {})), { code: 'helper-not-found' })
})

test('macOS: Homebrew and MacPorts first. Apple\'s helper comes last and needs a library', async () => {
    const all = { ...programs(APPLE, MACPORTS, BREW_INTEL, BREW_ARM), ...libraries(...LIBRARIES) }
    assert.deepEqual(await choices(machine('darwin', all)), [...withInternal(BREW_ARM, BREW_INTEL, MACPORTS), ...LIBRARIES.map(x => `${APPLE} + ${x}`)])
    assert.deepEqual(await choices(machine('darwin', { ...programs(APPLE), ...libraries(LIBRARIES[2]) })), [`${APPLE} + ${LIBRARIES[2]}`])
    assert.deepEqual(await choices(machine('darwin', programs(APPLE))), { code: 'provider-not-found' })
    assert.deepEqual(await choices(machine('darwin', {})), { code: 'helper-not-found' })
})

test('a file of the lists that Tabby must not use is passed over', async () => {
    const files = { [LINUX[0]]: { mode: 0o100757 }, [LINUX[1]]: { mode: 0o100644 }, [LINUX[2]]: { isFile: false }, ...programs(LINUX[3]) }
    assert.deepEqual(await choices(machine('linux', files)), withInternal(LINUX[3]))
    assert.deepEqual(await choices(machine('darwin', { ...programs(APPLE), [LIBRARIES[0]]: { mode: 0o100666 } })), { code: 'provider-not-found' })
})

// ---- what the user names

test('a helper the user names is the only one tried. The setting goes before the variable of OpenSSH', async () => {
    const files = { ...programs('/my/helper', '/env/helper', LINUX[0], BREW_ARM), ...libraries(LIBRARIES[1]) }
    const env = { SSH_SK_HELPER: '/env/helper' }
    assert.deepEqual(await choices(machine('linux', files, env)), withInternal('/env/helper'))
    assert.deepEqual(await choices(machine('linux', files, env), { helper: '/my/helper', provider: null }), withInternal('/my/helper'))
    assert.deepEqual(await choices(machine('linux', files, env), { helper: '', provider: '' }), withInternal('/env/helper'), 'an empty setting is none')
    // On macOS it may be a build like Apple's
    assert.deepEqual(await choices(machine('darwin', files), { helper: '/my/helper', provider: null }), ['/my/helper + internal', `/my/helper + ${LIBRARIES[1]}`])
})

test('a provider the user names is used with every helper, and "internal" is one in any spelling of OpenSSH', async () => {
    const files = { ...programs(BREW_ARM, APPLE), ...libraries('/my/sk.dylib', '/env/sk.dylib', LIBRARIES[0]) }
    const env = { SSH_SK_PROVIDER: '/env/sk.dylib' }
    assert.deepEqual(await choices(machine('darwin', files, env)), [`${BREW_ARM} + /env/sk.dylib`, `${APPLE} + /env/sk.dylib`])
    assert.deepEqual(await choices(machine('darwin', files, env), { helper: null, provider: '/my/sk.dylib' }), [`${BREW_ARM} + /my/sk.dylib`, `${APPLE} + /my/sk.dylib`])
    assert.deepEqual(await choices(machine('darwin', files, env), { helper: null, provider: 'Internal' }), withInternal(BREW_ARM, APPLE))
    assert.deepEqual(await choices(machine('darwin', files, { SSH_SK_PROVIDER: 'INTERNAL' })), withInternal(BREW_ARM, APPLE))
})

test('a path the user named that cannot be used is reported and never replaced', async () => {
    const files: Files = {
        '/bin/directory': { isFile: false }, '/bin/not-executable': { mode: 0o100644 }, '/bin/open-to-all': { mode: 0o100757 }, ...programs(LINUX[0], BREW_ARM), ...libraries(...LIBRARIES),
    }
    const cases: [unknown, string, string|null][] = [
        ['/bin/missing', 'missing', 'missing'],
        ['bin/relative', 'not-absolute', 'not-absolute'],
        ['~/helper', 'not-absolute', 'not-absolute'],
        [42, 'not-absolute', 'not-absolute'],
        ['/bin/directory', 'not-a-file', 'not-a-file'],
        ['/bin/open-to-all', 'writable-by-others', 'writable-by-others'],
        ['/bin/not-executable', 'not-executable', null],
    ]
    for (const [path, helperWhy, providerWhy] of cases) {
        for (const platform of ['linux', 'darwin']) {
            const text = String(path)
            const helper = { code: 'helper-setting-unusable', path: text, why: helperWhy }
            assert.deepEqual(await choices(machine(platform, files), { helper: path, provider: null }), { ...helper, setting: 'ssh.securityKeyHelper' })
            assert.deepEqual(await choices(machine(platform, files, { SSH_SK_HELPER: text })), { ...helper, setting: 'SSH_SK_HELPER' })
            if (providerWhy) {
                const provider = { code: 'provider-setting-unusable', path: text, why: providerWhy }
                assert.deepEqual(await choices(machine(platform, files), { helper: null, provider: path }), { ...provider, setting: 'ssh.securityKeyProvider' })
                assert.deepEqual(await choices(machine(platform, files, { SSH_SK_PROVIDER: text })), { ...provider, setting: 'SSH_SK_PROVIDER' })
            }
        }
    }
})

test('the machine Tabby runs on: links are followed, and a missing file is no error', { skip: process.platform === 'win32' }, async t => {
    const directory = mkdtempSync(join(tmpdir(), 'sk-discovery-'))
    t.after(() => rmSync(directory, { recursive: true }))
    const [file, link] = [join(directory, 'helper'), join(directory, 'link')]
    writeFileSync(file, '')
    symlinkSync(file, link)
    const host = nodeDiscoveryHost()
    const settings = { helper: link, provider: 'internal' }
    chmodSync(file, 0o755)
    assert.deepEqual(await listBackendChoices(settings, host), { ok: true, choices: [{ helperPath: link, provider: 'internal' }] })
    chmodSync(file, 0o757)
    assert.equal((await listBackendChoices(settings, host)).problem.why, 'writable-by-others')
    assert.equal(await host.stat(join(directory, 'missing')), null)
    assert.deepEqual([host.platform, host.env], [process.platform, process.env])
})

// ---- the choice among them

const [A, B, C] = ['a', 'b', 'c'].map(x => ({ helperPath: `/${x}`, provider: 'internal' }))
const SIGNED = { ok: true, signature: Buffer.alloc(0), elapsedMs: 5 }
const says = (reason: string, detail = ''): any => ({ ok: false, reason, elapsedMs: 5, detail })

async function select (answers: any[], verifyRequired = false): Promise<any> {
    const checked: string[] = []
    const selection = await selectBackend([A, B, C], verifyRequired, async (choice: any) => {
        checked.push(choice.helperPath)
        return answers[checked.length - 1]
    })
    return { ...selection, checked }
}

test('the first helper that works is taken, and none is asked after it', async () => {
    assert.deepEqual(await select([SIGNED]), { ok: true, choice: A, absent: false, checked: ['/a'] })
    assert.deepEqual(await select([says('crashed'), says('no-internal-provider'), SIGNED]), { ok: true, choice: C, absent: false, checked: ['/a', '/b', '/c'] })
})

test('a security key that does not answer the check says nothing against the helper', async () => {
    for (const reason of ['pin-required', 'pin-blocked', 'pin-auth-blocked', 'pin-not-set', 'denied', 'touch-timeout', 'unsupported', 'failed', 'aborted']) {
        assert.deepEqual(await select([says(reason)]), { ok: true, choice: A, absent: false, checked: ['/a'] }, reason)
    }
})

test('absent: only for a key whose security key would have answered without its PIN', async () => {
    assert.deepEqual(await select([says('no-token')]), { ok: true, choice: A, absent: true, checked: ['/a'] })
    assert.deepEqual(await select([says('no-token')], true), { ok: true, choice: A, absent: false, checked: ['/a'] })
    assert.deepEqual(await select([says('busy')]), { ok: true, choice: A, absent: false, checked: ['/a'] })
})

test('when no helper works, the reason is that of the first', async () => {
    const problems: [any, any][] = [
        [says('no-internal-provider'), { code: 'no-internal-provider', helperPath: '/a' }],
        [says('provider-not-loaded', 'no such library'), { code: 'provider-not-loaded', helperPath: '/a', provider: 'internal', detail: 'no such library' }],
        ...['not-started', 'crashed', 'no-reply', 'garbage'].map((x): [any, any] => [says(x, `it ${x}`), { code: 'helper-cannot-start', helperPath: '/a', detail: `it ${x}` }]),
    ]
    for (const [answer, problem] of problems) {
        assert.deepEqual(await select([answer, says('crashed', 'another reason'), says('garbage')]), { ok: false, problem, checked: ['/a', '/b', '/c'] })
    }
})
