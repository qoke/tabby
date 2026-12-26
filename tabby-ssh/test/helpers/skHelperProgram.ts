// fake-sk-helper.mjs as a program by itself: a helper is started by its path alone, without arguments.
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const FAKE = fileURLToPath(new URL('../fixtures/securityKey/fake-sk-helper.mjs', import.meta.url))
const quoted = (text: string): string => `'${text.replaceAll('\'', '\'\\\'\'')}'`

export interface HelperProgram {
    path: string
    /** What it saw, run by run. */
    records: () => any[]
    /** What happened later in a run. */
    notes: () => string[]
}

let programs = 0
/** `scenario` has one line per run, see fake-sk-helper.mjs. */
export function createHelperProgram (directory: string, ...scenario: string[]): HelperProgram {
    const path = join(directory, `helper-${programs++}`)
    writeFileSync(`${path}.scenario`, `${scenario.join('\n')}\n`)
    writeFileSync(path, `#!/bin/sh\nexec ${[process.execPath, FAKE, `${path}.scenario`].map(quoted).join(' ')}\n`, { mode: 0o700 })
    const log = `${path}.scenario.log`
    // Whole lines only: the last one may be in the middle of being written
    const entries = (): any[] => existsSync(log) ? readFileSync(log, 'utf8').split('\n').slice(0, -1).map(x => JSON.parse(x)) : []
    return {
        path,
        records: () => entries().filter(x => x.note === undefined),
        notes: () => entries().filter(x => x.note !== undefined).map(x => x.note),
    }
}

export function alive (pid: number): boolean {
    try {
        process.kill(pid, 0)
        return true
    } catch (e: any) {
        return e.code === 'EPERM'
    }
}
