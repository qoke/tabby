// SSH wire data (RFC 4251, section 5): big-endian integers, and strings that carry their own length.
// Key files, agent frames and ssh-sk-helper frames are all made of these.

export class WireError extends Error { }

export interface WireReader {
    readonly offset: number
    readonly remaining: number
    u8: () => number
    u32: () => number
    /** A view, not a copy. */
    bytes: (length: number) => Buffer
    /** uint32 length, then that many bytes, as a view. */
    string: (maxLength?: number) => Buffer
    /** Throws WireError unless nothing remains. */
    end: () => void
}

/**
 * Reads `data` in order. Every read throws WireError instead of returning short data,
 * and a read that throws leaves the offset where it was.
 */
export function wireReader (data: Buffer): WireReader {
    let offset = 0

    const bytes = (length: number): Buffer => {
        if (!Number.isInteger(length) || length < 0 || length > data.length - offset) {
            throw new WireError(`${length} bytes wanted, ${data.length - offset} left`)
        }
        offset += length
        return data.subarray(offset - length, offset)
    }

    const string = (maxLength?: number): Buffer => {
        if (data.length - offset < 4) {
            throw new WireError(`string length wanted, ${data.length - offset} bytes left`)
        }
        const length = data.readUInt32BE(offset)
        if (maxLength !== undefined && length > maxLength) {
            throw new WireError(`string of ${length} bytes, ${maxLength} allowed`)
        }
        if (length > data.length - offset - 4) {
            throw new WireError(`string of ${length} bytes, ${data.length - offset - 4} left`)
        }
        offset += 4 + length
        return data.subarray(offset - length, offset)
    }

    return {
        get offset (): number { return offset },
        get remaining (): number { return data.length - offset },
        u8: () => bytes(1)[0],
        u32: () => bytes(4).readUInt32BE(),
        bytes,
        string,
        end: () => {
            if (offset !== data.length) {
                throw new WireError(`${data.length - offset} bytes left over`)
            }
        },
    }
}

export function u8 (value: number): Buffer {
    if (!Number.isInteger(value) || value < 0 || value > 0xff) {
        throw new WireError(`${value} does not fit in one byte`)
    }
    return Buffer.from([value])
}

export function u32 (value: number): Buffer {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw new WireError(`${value} does not fit in a uint32`)
    }
    const out = Buffer.alloc(4)
    out.writeUInt32BE(value)
    return out
}

/** uint32 length, then the bytes. Text is written as UTF-8. */
export function str (value: Buffer|string): Buffer {
    const data = typeof value === 'string' ? Buffer.from(value, 'utf8') : value
    return Buffer.concat([u32(data.length), data])
}

/** uint32 length, then the payload. */
export function frame (payload: Buffer): Buffer {
    return Buffer.concat([u32(payload.length), payload])
}
