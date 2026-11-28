// njs gives each request its own JS context. Keep the response as bytes so
// multibyte characters split across chunks survive unchanged.
const limit = 5 * 1024 * 1024;
let active = false;
let chunks = [];
let size = 0;

function headers(r) {
    const type = r.headersOut['Content-Type'] || '';
    const encoding = r.headersOut['Content-Encoding'] || '';
    if (r.parent || r.method === 'HEAD' || r.status === 206
            || !type.toLowerCase().includes('text/html')) {
        return;
    }
    const charset = /;\s*charset\s*=\s*["']?([^\s;"']+)/i.exec(type);
    if ((encoding && encoding.toLowerCase() !== 'identity')
            || (charset && !/^utf-?8$/i.test(charset[1]))) {
        r.warn('anti-fingerprint: leaving encoded or non-UTF-8 HTML unchanged');
        return;
    }
    if (Number(r.headersOut['Content-Length']) > limit) {
        r.warn('anti-fingerprint: leaving HTML larger than 5 MiB unchanged');
        return;
    }
    active = true;
    delete r.headersOut['Content-Length'];
    delete r.headersOut['ETag'];
    delete r.headersOut['Last-Modified'];
    delete r.headersOut['Accept-Ranges'];
}

function lastTag(buffer, tag) {
    for (let index = buffer.length - tag.length; index >= 0; index--) {
        if (buffer[index] !== 60) {
            continue;
        }
        let offset = 1;
        while (offset < tag.length) {
            const byte = buffer[index + offset];
            const lower = byte >= 65 && byte <= 90 ? byte + 32 : byte;
            if (lower !== tag.charCodeAt(offset)) {
                break;
            }
            offset++;
        }
        if (offset === tag.length) {
            return index;
        }
    }
    return -1;
}

function insert(buffer, offset, value) {
    return Buffer.concat([buffer.slice(0, offset), Buffer.from(value), buffer.slice(offset)]);
}

function filter(r, data, flags) {
    if (!active) {
        r.sendBuffer(data, flags);
        r.done();
        return;
    }
    size += data.length;
    if (size > limit) {
        r.warn('anti-fingerprint: leaving HTML larger than 5 MiB unchanged');
        for (let index = 0; index < chunks.length; index++) {
            r.sendBuffer(chunks[index], {last: false, flush: false});
        }
        chunks = [];
        r.sendBuffer(data, flags);
        r.done();
        return;
    }
    if (data.length) {
        chunks.push(Buffer.from(data));
    }
    if (flags.last) {
        let result = Buffer.concat(chunks);
        result = insert(result, Math.max(0, lastTag(result, '</head>')), head);
        if (body) {
            const index = lastTag(result, '</body>');
            result = insert(result, index < 0 ? result.length : index, body);
        }
        chunks = [];
        r.sendBuffer(result, flags);
    }
}

export default {headers, filter};
