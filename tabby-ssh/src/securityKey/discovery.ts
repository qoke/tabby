// Finds ssh-sk-helper and the provider it should use, on this machine. The paths come from fixed lists, from
// Tabby's own config and from Tabby's own environment. Never from a profile, a key file or PATH: a helper is a
// program that gets the user's PIN on its stdin.

import * as fs from 'fs'
import { posix as path } from 'path'
import type { SecurityKeySignFailure, SecurityKeySignResult } from './backend'

export interface SecurityKeySettings { helper: string|null, provider: string|null }

/** The machine, so that tests can supply one. */
export interface DiscoveryHost {
    /** 'darwin' or 'linux'. The caller has turned the others away. */
    platform: string
    env: Record<string, string|undefined>
    /** Follows links. null when there is no such file. */
    stat: (path: string) => Promise<{ isFile: boolean, mode: number }|null>
}

export interface BackendChoice {
    helperPath: string
    /** 'internal' or an absolute path. */
    provider: string
}

export type PathProblem = 'not-absolute'|'missing'|'not-a-file'|'not-executable'|'writable-by-others'

export type DiscoveryProblem =
    | { code: 'helper-setting-unusable', setting: string, path: string, why: PathProblem }
    | { code: 'provider-setting-unusable', setting: string, path: string, why: PathProblem }
    | { code: 'helper-not-found' }
    /** Only Apple's helper exists, and no provider library. */
    | { code: 'provider-not-found' }
    | { code: 'helper-cannot-start', helperPath: string, detail: string }
    | { code: 'no-internal-provider', helperPath: string }
    | { code: 'provider-not-loaded', helperPath: string, provider: string, detail: string }

export type BackendChoiceList = { ok: true, choices: BackendChoice[] } | { ok: false, problem: DiscoveryProblem }

export type BackendSelection =
    /** absent: the security key is not plugged in. */
    | { ok: true, choice: BackendChoice, absent: boolean }
    | { ok: false, problem: DiscoveryProblem }

const INTERNAL = 'internal'
const APPLE_HELPER = '/usr/libexec/ssh-sk-helper'

// Homebrew on Apple silicon and on Intel, then MacPorts. Apple's comes last: it cannot work by itself
const MAC_HELPERS = [
    '/opt/homebrew/opt/openssh/libexec/ssh-sk-helper',
    '/usr/local/opt/openssh/libexec/ssh-sk-helper',
    '/opt/local/libexec/ssh-sk-helper',
    APPLE_HELPER,
]
// Debian and Ubuntu, Fedora, Arch, then the places a build from source uses
const LINUX_HELPERS = [
    '/usr/lib/openssh/ssh-sk-helper',
    '/usr/libexec/openssh/ssh-sk-helper',
    '/usr/lib/ssh/ssh-sk-helper',
    '/usr/libexec/ssh-sk-helper',
    '/usr/local/libexec/ssh-sk-helper',
]
// Apple's helper has no FIDO support of its own. These are the libraries that give it some.
const MAC_PROVIDERS = [
    '/opt/homebrew/opt/openssh-sk-provider/lib/sk-libfido2.dylib',
    '/usr/local/opt/openssh-sk-provider/lib/sk-libfido2.dylib',
    '/usr/local/lib/libsk-libfido2.dylib',
    '/usr/local/lib/sk-libfido2.dylib',
    '/opt/homebrew/lib/libsk-libfido2.dylib',
    '/opt/homebrew/opt/libsk-libfido2/libexec/libsk-libfido2.dylib',
]

export function nodeDiscoveryHost (): DiscoveryHost {
    return {
        platform: process.platform,
        env: process.env,
        stat: async file => {
            try {
                const stat = await fs.promises.stat(file)
                return { isFile: stat.isFile(), mode: stat.mode }
            } catch {
                return null
            }
        },
    }
}

/** The check every path passes before Tabby uses it: a helper gets the PIN, and a provider is code the helper loads. */
async function checkPath (host: DiscoveryHost, file: string, executable: boolean): Promise<PathProblem|null> {
    if (!path.isAbsolute(file)) {
        return 'not-absolute'
    }
    const stat = await host.stat(file)
    if (!stat) {
        return 'missing'
    }
    if (!stat.isFile) {
        return 'not-a-file'
    }
    if ((stat.mode & 0o002) !== 0) {
        return 'writable-by-others'
    }
    return executable && (stat.mode & 0o111) === 0 ? 'not-executable' : null
}

async function search (host: DiscoveryHost, files: string[], executable: boolean): Promise<string[]> {
    const problems = await Promise.all(files.map(x => checkPath(host, x, executable)))
    return files.filter((_, i) => problems[i] === null)
}

/** What the user named: in Tabby's config, or else in the variable that OpenSSH reads. */
function named (setting: string, value: string|null, variable: string, host: DiscoveryHost): { path: string, setting: string }|null {
    // A config file can hold anything, so the value is made a string here
    const [file, from] = value ? [String(value), setting] : [host.env[variable], variable]
    return file ? { path: file, setting: from } : null
}

/** The helpers to try, in order, each with a provider. Existing files only. Starts no program. */
export async function listBackendChoices (settings: SecurityKeySettings, host: DiscoveryHost): Promise<BackendChoiceList> {
    // A path the user named is never replaced behind their back: it is the only one tried
    const helper = named('ssh.securityKeyHelper', settings.helper, 'SSH_SK_HELPER', host)
    const provider = named('ssh.securityKeyProvider', settings.provider, 'SSH_SK_PROVIDER', host)
    const helperFault = helper && await checkPath(host, helper.path, true)
    if (helper && helperFault) {
        return { ok: false, problem: { code: 'helper-setting-unusable', ...helper, why: helperFault } }
    }
    const internal = provider?.path.toLowerCase() === INTERNAL
    const providerFault = provider && !internal ? await checkPath(host, provider.path, false) : null
    if (provider && providerFault) {
        return { ok: false, problem: { code: 'provider-setting-unusable', ...provider, why: providerFault } }
    }

    const mac = host.platform === 'darwin'
    const helpers = helper ? [helper.path] : await search(host, mac ? MAC_HELPERS : LINUX_HELPERS, true)
    if (!helpers.length) {
        return { ok: false, problem: { code: 'helper-not-found' } }
    }
    const libraries = mac && !provider ? await search(host, MAC_PROVIDERS, false) : []
    const choices: BackendChoice[] = []
    for (const helperPath of helpers) {
        let providers = [INTERNAL]
        if (provider) {
            providers = [internal ? INTERNAL : provider.path]
        } else if (mac && helperPath === APPLE_HELPER) {
            providers = libraries
        } else if (helper) {
            // On macOS this may be a build like Apple's
            providers = [INTERNAL, ...libraries]
        }
        choices.push(...providers.map(x => ({ helperPath, provider: x })))
    }
    return choices.length ? { ok: true, choices } : { ok: false, problem: { code: 'provider-not-found' } }
}

/** What a failed presence check says about the helper. null: it works, and the security key's answer is for the login to deal with. */
function helperProblem ({ helperPath, provider }: BackendChoice, reason: SecurityKeySignFailure, detail: string): DiscoveryProblem|null {
    switch (reason) {
        case 'no-internal-provider':
            return { code: 'no-internal-provider', helperPath }
        case 'provider-not-loaded':
            return { code: 'provider-not-loaded', helperPath, provider, detail }
        case 'not-started':
        case 'crashed':
        case 'no-reply':
        case 'garbage':
            return { code: 'helper-cannot-start', helperPath, detail }
        default:
            return null
    }
}

/** Runs the presence check on the choices in order until one works. If none does, the problem is that of the first. */
export async function selectBackend (choices: BackendChoice[], verifyRequired: boolean, check: (choice: BackendChoice) => Promise<SecurityKeySignResult>): Promise<BackendSelection> {
    let firstProblem: DiscoveryProblem|null = null
    for (const choice of choices) {
        const result = await check(choice)
        const problem = result.ok ? null : helperProblem(choice, result.reason, result.detail)
        if (!problem) {
            // A key made with verify-required gets 'no-token' with its security key plugged in too
            return { ok: true, choice, absent: !result.ok && result.reason === 'no-token' && !verifyRequired }
        }
        firstProblem ??= problem
    }
    return { ok: false, problem: firstProblem ?? { code: 'helper-not-found' } }
}
