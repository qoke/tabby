// Loads TypeScript sources of the plugin into a test, the way sshMultiplexer.test.ts does for one file:
// each file is transpiled with the project's TypeScript and evaluated as CommonJS. Relative imports are
// loaded the same way (one instance per file and loader), so source files keep the extension-less imports
// the app build needs. `stubs` replaces imports by specifier as written, or by path relative to tabby-ssh/src.
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const nodeRequire = createRequire(import.meta.url)
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../src')
const ASSETS = /\.(pug|scss|css|svg|html)$/

export interface SourceLoader {
    /** Loads a file below tabby-ssh/src, e.g. load('securityKey/keyFile'). */
    load: (path: string) => any
}

export function createLoader (stubs: Record<string, any> = {}): SourceLoader {
    const cache = new Map<string, { exports: any }>()
    const key = (file: string): string => relative(root, file).replace(/\\/g, '/').replace(/\.ts$/, '')

    function loadFile (file: string): any {
        const cached = cache.get(file)
        if (cached) {
            return cached.exports
        }
        const module = { exports: {} as any }
        cache.set(file, module)
        // ES2016 as in the plugin build. It turns an object spread into Object.assign(), which reads getters only once
        const compiled = ts.transpileModule(readFileSync(file, 'utf8'), { fileName: file, compilerOptions: {
            module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2016, esModuleInterop: true, experimentalDecorators: true,
        } }).outputText
        const require = (name: string): any => {
            if (name in stubs) {
                return stubs[name]
            }
            if (!name.startsWith('.')) {
                return nodeRequire(name)
            }
            if (ASSETS.test(name)) {
                return ''
            }
            const target = resolve(dirname(file), name)
            if (key(target) in stubs) {
                return stubs[key(target)]
            }
            for (const candidate of [target + '.ts', resolve(target, 'index.ts')]) {
                if (existsSync(candidate)) {
                    return loadFile(candidate)
                }
            }
            throw new Error(`Cannot resolve ${name} from ${key(file)}`)
        }
        // eslint-disable-next-line @typescript-eslint/no-implied-eval
        new Function('require', 'module', 'exports', compiled)(require, module, module.exports)
        return module.exports
    }

    return { load: path => loadFile(resolve(root, path + '.ts')) }
}

/** Lets everything that waits on nothing but promises run. */
export function flush (): Promise<void> {
    return new Promise(resolve => setImmediate(resolve))
}
