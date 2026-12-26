// The turns in which the logins of a window use the security key.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createLoader, flush } from './helpers/loadSource.ts'

const { createTokenTurns } = createLoader().load('securityKey/tokenTurn')

/** Logins that ask for the turn, by name. `got` tells who got it, in order, and who was told to wait. */
function createLogins (): any {
    const turns = createTokenTurns()
    const got: string[] = []
    const waits: string[] = []
    const held = new Map<string, any>()
    return {
        got,
        waits,
        ask: async (name: string, signal = new AbortController().signal, onWait = (): void => undefined): Promise<void> => {
            const asked = turns.acquire(signal, () => {
                waits.push(name)
                onWait()
            })
            void asked.then((turn: any) => {
                got.push(turn ? name : `nothing for ${name}`)
                held.set(name, turn)
            })
            await flush()
        },
        release: async (name: string): Promise<void> => {
            held.get(name).release()
            await flush()
        },
    }
}

test('the turn goes to the logins in the order they asked, and each that has to wait hears of it once', async () => {
    const { ask, got, release, waits } = createLogins()
    for (const name of ['a', 'b', 'c']) {
        await ask(name)
    }
    assert.deepEqual([got, waits], [['a'], ['b', 'c']])
    await release('a')
    assert.deepEqual(got, ['a', 'b'])
    // One that asks while others wait does not get in between
    await ask('d')
    await release('b')
    await release('c')
    assert.deepEqual([got, waits], [['a', 'b', 'c', 'd'], ['b', 'c', 'd']])
    await release('d')
    await ask('e')
    assert.deepEqual([got.at(-1), waits.at(-1)], ['e', 'd'])
})

test('a login that gives up gets nothing, and the turn passes it by', async () => {
    const { ask, got, release, waits } = createLogins()
    const leaving = new AbortController()
    await ask('a')
    await ask('b', leaving.signal)
    await ask('c')
    leaving.abort()
    await flush()
    assert.deepEqual(got, ['a', 'nothing for b'])
    await ask('b again', leaving.signal)
    const inBetween = new AbortController()
    await ask('d', inBetween.signal, () => inBetween.abort())
    assert.deepEqual(got.slice(2), ['nothing for b again', 'nothing for d'])
    await release('a')
    assert.deepEqual([got.slice(4), waits], [['c'], ['b', 'c', 'd']])
    await release('c')
    await ask('e')
    assert.equal(got.at(-1), 'e')
})

test('a turn that is given back twice is handed on once', async () => {
    const { ask, got, release } = createLogins()
    for (const name of ['a', 'b', 'c']) {
        await ask(name)
    }
    await release('a')
    await release('a')
    assert.deepEqual(got, ['a', 'b'])
    await release('b')
    await release('a')
    await ask('d')
    assert.deepEqual(got, ['a', 'b', 'c'])
})
