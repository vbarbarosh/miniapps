#!/usr/bin/env node
import {Readable} from 'node:stream';
import {constants as flags} from 'node:fs';
import {createHash, randomBytes, randomUUID, timingSafeEqual} from 'node:crypto';
import {createInflateRaw} from 'node:zlib';
import {createServer} from 'node:http';
import {fileURLToPath} from 'node:url';
import {join, resolve} from 'node:path';
import {link, lstat, mkdir, open, readdir, rename, unlink} from 'node:fs/promises';
import {once} from 'node:events';
import {pipeline} from 'node:stream/promises';

// Bookbound runs on Node.js 22 or later. Use one process per books folder.
// Run "node pereplet-api.mjs ./books" and open the reader at the printed URL.
// Place pereplet.html next to this script to serve the reader at GET /.
// Copy the generated token from the terminal or, with redirected output,
// from .bookbound/token in the books folder. Set PEREPLET_TOKEN to reuse a token.
// PORT overrides the listening port. PEREPLET_ORIGIN allows one extra web origin.
let pending = Promise.resolve();

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT || 8787);
const API_PATH = '/api/v1';
const EXTRA_ORIGIN = process.env.PEREPLET_ORIGIN;
const FIXED_TOKEN = process.env.PEREPLET_TOKEN;
const ACCESS_TOKEN = FIXED_TOKEN || randomBytes(32).toString('base64url');
const AUTHORIZATION = Buffer.from(`Bearer ${ACCESS_TOKEN}`);
const BOOKS_DIRECTORY = resolve(process.argv[2] || './books');
const STATE_DIRECTORY = join(BOOKS_DIRECTORY, '.bookbound');
const TOKEN_PATH = join(STATE_DIRECTORY, 'token');
const HTML_PATH = fileURLToPath(new URL('./pereplet.html', import.meta.url));
const UPLOAD_LIMIT = 64*1024*1024;
const STATE_LIMIT = 512*1024;
const PREFIX_LIMIT = 128*1024;
const ARCHIVE_LIMIT = 128*1024*1024;
const ZIP_INDEX_LIMIT = 8*1024*1024;
const READ_FLAGS = flags.O_RDONLY | (flags.O_NOFOLLOW || 0) | (flags.O_NONBLOCK || 0);
const BOOK_EXTENSION = /(?:\.fb2)?\.zip$|\.fb2$/i;

const group_uid = randomUUID();
const allowed_origins = new Set(['null']);
const entry_by_filename = new Map();
const book_by_uid = new Map();

cli(main);

async function main()
{
    assert_valid_config();
    await prepare_directories();

    const server = createServer(request_handle);
    server.listen(PORT, HOST);
    await once(server, 'listening');
    try {
        const port = server.address().port;
        const origin = `http://${HOST}:${port}`;
        allowed_origins.add(origin);
        allowed_origins.add(`http://localhost:${port}`);
        if (EXTRA_ORIGIN) {
            allowed_origins.add(new URL(EXTRA_ORIGIN).origin);
        }

        if (!FIXED_TOKEN && !process.stdout.isTTY) {
            await state_write_atomic(TOKEN_PATH, `${ACCESS_TOKEN}\n`, 0o400);
        }
        process.stdout.write(format_startup(origin));
        server_log('server_listening', `port=${port}`);
        await once(server, 'close');
    }
    finally {
        if (server.listening) {
            server.close();
        }
    }
}

// The standalone executable includes its own CLI adapter so a downloaded copy
// works without an installed package tree.
async function cli(run)
{
    const keep_alive = setInterval(() => {}, 60000);
    server_log('group_spawn');
    try {
        await run();
    }
    catch (error) {
        process.exitCode = 1;
        const reason = format_startup_error(error);
        server_log('server_failed', `reason=${JSON.stringify(reason)}`);
    }
    finally {
        clearInterval(keep_alive);
        server_log('group_exit');
    }
}

function server_log(sender, details = '')
{
    const time = new Date().toISOString();
    const prefix = `[${time}][${group_uid}][${sender}]`;
    const line = details ? `${prefix} ${details}` : prefix;
    process.stderr.write(`${line}\n`);
}

function format_startup(origin)
{
    const lines = [
        `Bookbound    ${origin}/`,
        `API URL      ${origin}${API_PATH}`,
    ];
    if (FIXED_TOKEN) {
        lines.push('Use the access token set in PEREPLET_TOKEN.');
    }
    else if (process.stdout.isTTY) {
        lines.push(`Token        ${ACCESS_TOKEN}`);
    }
    else {
        lines.push('Copy the access token from .bookbound/token in the books folder.');
    }
    lines.push(`Books        ${JSON.stringify(BOOKS_DIRECTORY)}`);
    lines.push('');
    return lines.join('\n');
}

function format_startup_error(error)
{
    if (error.is_public) {
        return error.message;
    }
    switch (error.code) {
    case 'EADDRINUSE':
        return 'The port is already in use. Choose another port using PORT.';
    case 'EACCES':
    case 'EPERM':
        return 'Permission denied. Check the books directory and port.';
    case 'ENOTDIR':
    case 'EEXIST':
        return 'The books folder and .bookbound must be directories.';
    case 'EROFS':
        return 'Choose a writable books directory.';
    default:
        return 'Could not start Bookbound. Check the server settings and books folder.';
    }
}

function config_reject(message)
{
    throw Object.assign(new Error(message), {is_public: true});
}

function assert_valid_config()
{
    if (!is_integer_in_range(PORT, 0, 65535)) {
        config_reject('PORT must be an integer between 0 and 65535.');
    }
    if (!/^[A-Za-z0-9._~+/-]+=*$/.test(ACCESS_TOKEN)) {
        config_reject('PEREPLET_TOKEN contains invalid characters.');
    }
    if (!EXTRA_ORIGIN) {
        return;
    }
    if (!URL.canParse(EXTRA_ORIGIN)) {
        config_reject('Set PEREPLET_ORIGIN to a valid HTTP or HTTPS origin.');
    }
    const url = new URL(EXTRA_ORIGIN);
    const has_path = (url.pathname !== '/') || !!url.search || !!url.hash;
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || has_path) {
        config_reject('Set PEREPLET_ORIGIN to an HTTP or HTTPS origin without a path.');
    }
}

async function assert_directory(path)
{
    const stat = await lstat(path);
    if (!stat.isDirectory()) {
        config_reject('Choose a directory that is not a symbolic link.');
    }
}

function assert_authorized(request, response)
{
    const value = request.headers.authorization || '';
    const authorization = Buffer.from(value.replace(/^bearer /i, 'Bearer '));
    if ((authorization.length !== AUTHORIZATION.length) || !timingSafeEqual(authorization, AUTHORIZATION)) {
        response.setHeader('WWW-Authenticate', 'Bearer realm="pereplet"');
        request_reject(401, 'unauthorized', 'Check your access token.');
    }
}

async function prepare_directories()
{
    const paths = [BOOKS_DIRECTORY, STATE_DIRECTORY];
    for (const path of paths) {
        await mkdir(path, {recursive: true, mode: 0o700});
        await assert_directory(path);
    }
}

// OPTIONS /* (header:origin, header:access-control-request-method, header:access-control-request-headers)
function preflight_options(response)
{
    response.writeHead(204);
    response.end();
}

// GET /
async function reader_get(response)
{
    await response_send_file(response, HTML_PATH);
}

// GET /api/v1/books (header:authorization, q, offset, limit)
async function books_get(response, params)
{
    const query = params.get('q') || '';
    if ([...query].length > 200) {
        request_reject_invalid('Search queries can contain up to 200 characters.');
    }
    const offset = pagination_read(params, 'offset', 0, 0, Number.MAX_SAFE_INTEGER);
    const limit = pagination_read(params, 'limit', 30, 1, 100);
    const page = await catalog_run(() => books_list(query, offset, limit));
    response_send_json(response, 200, page);
}

// POST /api/v1/books (file, header:authorization, header:content-type)
async function books_post(request, response)
{
    const file = await upload_read(request);
    const result = await catalog_run(() => book_add(file));
    const item = item_from_book(result.book);
    response_send_json(response, result.status, item);
}

// GET /api/v1/books/<uid>/file (header:authorization)
async function book_file_get(response, uid)
{
    const book = await catalog_run(() => book_fetch(uid));
    const path = join(BOOKS_DIRECTORY, book.filename);
    await response_send_file(response, path, book);
}

// GET /api/v1/books/<uid>/state (header:authorization)
async function book_state_get(response, uid)
{
    const state = await catalog_run(() => state_fetch(uid));
    response_send_json(response, 200, state);
}

// PUT /api/v1/books/<uid>/state (revision, reading, header:authorization, header:content-type)
async function book_state_put(request, response, uid)
{
    const update = await update_from_request(request);
    const state = await catalog_run(() => state_save(uid, update));
    response_send_json(response, 200, state);
}

async function request_handle(request, response)
{
    try {
        await request_dispatch(request, response);
    }
    catch (error) {
        request.resume();
        if (response.headersSent || response.destroyed) {
            response.destroy();
            return;
        }
        response_send_error(response, error);
    }
}

async function request_dispatch(request, response)
{
    response_set_headers(response, request.headers.origin);
    if (request.method === 'OPTIONS') {
        return preflight_options(response);
    }
    if (!URL.canParse(request.url, 'http://localhost')) {
        request_reject_invalid('Invalid request URL.');
    }
    const url = new URL(request.url, 'http://localhost');
    if ((url.pathname === '/') && (request.method === 'GET')) {
        return reader_get(response);
    }
    assert_authorized(request, response);
    if (url.pathname === `${API_PATH}/books`) {
        switch (request.method) {
        case 'GET':
            return books_get(response, url.searchParams);
        case 'POST':
            return books_post(request, response);
        default:
            return request_reject_method(response, 'GET, POST, OPTIONS');
        }
    }

    const match = url.pathname.match(/^\/api\/v1\/books\/([0-9a-f]{64})\/(file|state)$/);
    if (!match) {
        request_reject_missing();
    }
    const [, uid, action] = match;
    if (action === 'file') {
        if (request.method === 'GET') {
            return book_file_get(response, uid);
        }
        return request_reject_method(response, 'GET, OPTIONS');
    }
    switch (request.method) {
    case 'GET':
        return book_state_get(response, uid);
    case 'PUT':
        return book_state_put(request, response, uid);
    default:
        return request_reject_method(response, 'GET, PUT, OPTIONS');
    }
}

function request_reject(status, code, message, current)
{
    throw Object.assign(new Error(message), {status, code, current});
}

function request_reject_invalid(message)
{
    request_reject(400, 'invalid_request', message);
}

function request_reject_missing()
{
    request_reject(404, 'not_found', 'Book or API endpoint not found.');
}

function request_reject_large()
{
    request_reject(413, 'payload_too_large', 'The request exceeds the size limit.');
}

function request_reject_method(response, methods)
{
    response.setHeader('Allow', methods);
    request_reject(405, 'method_not_allowed', 'This HTTP method is not supported.');
}

async function request_read_body(request, limit)
{
    if (Number(request.headers['content-length']) > limit) {
        request_reject_large();
    }
    let size = 0;

    const chunks = [];
    for await (const chunk of request.iterator({destroyOnReturn: false})) {
        size += chunk.length;
        if (size > limit) {
            request_reject_large();
        }
        chunks.push(chunk);
    }
    return Buffer.concat(chunks, size);
}

function response_set_headers(response, origin)
{
    response.setHeader('Vary', 'Origin');
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    if (origin !== undefined) {
        if (!allowed_origins.has(origin)) {
            request_reject(403, 'forbidden_origin', 'This origin is not allowed.');
        }
        response.setHeader('Access-Control-Allow-Origin', origin);
    }
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
    response.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
}

function response_send_error(response, error)
{
    if (error.status) {
        const body = {error: {code: error.code, message: error.message}};
        if (error.current) {
            body.current = error.current;
        }
        response_send_json(response, error.status, body);
        return;
    }
    if (['ENOENT', 'ELOOP', 'ENOTDIR'].includes(error.code)) {
        response_send_json(response, 404, {error: {code: 'not_found', message: 'File not found.'}});
        return;
    }
    server_log('server_request_failed', 'status=500');
    const message = 'The server could not process the request.';
    response_send_json(response, 500, {error: {code: 'internal_error', message}});
}

function response_send_json(response, status, value)
{
    response.writeHead(status, {'Content-Type': 'application/json; charset=utf-8'});
    response.end(JSON.stringify(value));
}

async function response_send_file(response, path, book)
{
    const handle = await open(path, READ_FLAGS);
    try {
        const stat = await handle.stat();
        if (!stat.isFile() || (book && !is_current_file(book.filename, stat))) {
            request_reject_missing();
        }
        response.setHeader('Content-Length', stat.size);
        if (book) {
            const extension = book.filename.match(BOOK_EXTENSION)[0].toLowerCase();
            response.setHeader('Content-Disposition', `attachment; filename="book${extension}"`);
            response.setHeader('Content-Type', 'application/octet-stream');
        }
        else {
            response.setHeader('Content-Type', 'text/html; charset=utf-8');
        }
        const stream = handle.createReadStream({autoClose: false});
        await pipeline(stream, response);
    }
    finally {
        await handle.close();
    }
}

// Catalog writes and revision checks share one queue. Downloads and request
// bodies stay outside it so a slow client cannot stall other readers.
function catalog_run(run)
{
    const out = pending.then(run);
    pending = out.catch(() => {});
    return out;
}

function signature_from_stat(stat)
{
    return [stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs].join('/');
}

function pagination_read(params, key, fallback, min, max)
{
    if (!params.has(key)) {
        return fallback;
    }
    const text = params.get(key);
    const out = Number(text);
    if (!/^\d+$/.test(text) || !is_integer_in_range(out, min, max)) {
        request_reject_invalid('Check the catalog pagination parameters.');
    }
    return out;
}

async function refresh()
{
    await assert_directory(BOOKS_DIRECTORY);
    const entries = await readdir(BOOKS_DIRECTORY, {withFileTypes: true});
    const filenames = [];
    for (const entry of entries) {
        if (entry.isFile() && BOOK_EXTENSION.test(entry.name)) {
            filenames.push(entry.name);
        }
    }
    const present = new Set(filenames);
    for (const filename of entry_by_filename.keys()) {
        if (!present.has(filename)) {
            entry_by_filename.delete(filename);
        }
    }

    // Stable file order chooses the same name for duplicate content on each scan.
    book_by_uid.clear();
    filenames.sort();
    for (const filename of filenames) {
        try {
            const book = await book_load(filename);
            if (book && !book_by_uid.has(book.uid)) {
                book_by_uid.set(book.uid, book);
            }
        }
        catch (error) {
            if (!['ENOENT', 'EACCES', 'ELOOP'].includes(error.code)) {
                throw error;
            }
        }
    }
}

async function books_list(query, offset, limit)
{
    await refresh();
    const text = query.toLowerCase();
    const books = [];
    for (const book of book_by_uid.values()) {
        const fields = [book.title, book.author, book.filename];
        if (fields.some(v => v.toLowerCase().includes(text))) {
            books.push(book);
        }
    }
    const books_sorted_by_title = books_sort_by_title(books);
    const items = books_sorted_by_title.slice(offset, offset + limit).map(item_from_book);
    return {items, total: books.length};
}

function books_sort_by_title(books)
{
    return books.toSorted((a, b) => a.title.localeCompare(b.title, 'en') || a.uid.localeCompare(b.uid));
}

function item_from_book({uid, title, author, filename, size})
{
    return {uid, title, author, filename, size};
}

async function book_fetch(uid)
{
    await assert_directory(BOOKS_DIRECTORY);
    const book = book_by_uid.get(uid);
    if (book) {
        const path = join(BOOKS_DIRECTORY, book.filename);
        const stat = await lstat(path).catch(() => null);
        if (stat?.isFile() && is_current_file(book.filename, stat)) {
            return book;
        }
    }
    await refresh();
    if (!book_by_uid.has(uid)) {
        request_reject_missing();
    }
    return book_by_uid.get(uid);
}

async function book_load(filename)
{
    const path = join(BOOKS_DIRECTORY, filename);
    const stat = await lstat(path);
    if (!stat.isFile()) {
        return null;
    }
    if (is_current_file(filename, stat)) {
        return entry_by_filename.get(filename).book;
    }

    const signature = signature_from_stat(stat);
    const handle = await open(path, READ_FLAGS);
    try {
        const metadata = await book_read_metadata(handle, filename, stat.size);
        if (!metadata) {
            entry_by_filename.set(filename, {signature, book: null});
            return null;
        }
        const uid = await uid_from_file(handle);
        const latest = await handle.stat();
        if (signature_from_stat(latest) !== signature) {
            return null;
        }
        const out = {uid, title: metadata.title, author: metadata.author, filename, size: stat.size};
        entry_by_filename.set(filename, {signature, book: out});
        return out;
    }
    finally {
        await handle.close();
    }
}

async function book_add(file)
{
    await refresh();
    await assert_directory(STATE_DIRECTORY);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const uid = uid_from_bytes(bytes);
    if (book_by_uid.has(uid)) {
        return {status: 200, book: book_by_uid.get(uid)};
    }

    const temporary_path = make_temporary_path();
    const book = await book_stage(temporary_path, uid, file.name, bytes);
    const path = join(BOOKS_DIRECTORY, book.filename);
    const stat = await lstat(path);
    const signature = signature_from_stat(stat);
    book_by_uid.set(uid, book);
    entry_by_filename.set(book.filename, {signature, book});
    return {status: 201, book};
}

async function book_stage(temporary_path, uid, name, bytes)
{
    const filename = filename_from_upload(name);
    const handle = await open(temporary_path, 'wx+', 0o600);
    try {
        await handle.writeFile(bytes);
        const metadata = await book_read_metadata(handle, filename, bytes.length);
        if (!metadata) {
            request_reject(415, 'unsupported_book', 'Choose an FB2 file or a ZIP archive containing one FB2 book.');
        }
        const stored_name = await upload_publish(temporary_path, filename);
        const uses_filename = metadata.title === filename.replace(BOOK_EXTENSION, '');
        const title = uses_filename ? stored_name.replace(BOOK_EXTENSION, '') : metadata.title;
        return {uid, title, author: metadata.author, filename: stored_name, size: bytes.length};
    }
    finally {
        await handle.close();
        await unlink(temporary_path);
    }
}

// The catalog only needs the document header. The reader parses the full book.
async function book_read_metadata(handle, filename, size)
{
    if (/\.zip$/i.test(filename)) {
        const bytes = await zip_read_prefix(handle, size);
        if (!bytes) {
            return null;
        }
        return metadata_from_bytes(bytes, filename);
    }
    const bytes = await file_read_part(handle, 0, Math.min(size, PREFIX_LIMIT));
    return metadata_from_bytes(bytes, filename);
}

async function upload_read(request)
{
    const type = request.headers['content-type'] || '';
    if (!/^multipart\/form-data\s*;/i.test(type)) {
        request_reject(415, 'unsupported_media_type', 'Use multipart/form-data for file uploads.');
    }
    const bytes = await request_read_body(request, UPLOAD_LIMIT + 65536);
    const entries = await entries_from_form(bytes, type);
    const [key, file] = entries[0] || [];
    if ((entries.length !== 1) || (key !== 'file') || !(file instanceof File) || !file.size) {
        request_reject_invalid('Submit one nonempty file in the "file" field.');
    }
    if (file.size > UPLOAD_LIMIT) {
        request_reject_large();
    }
    if (!BOOK_EXTENSION.test(file.name)) {
        request_reject(415, 'unsupported_media_type', 'Only FB2 and ZIP files are supported.');
    }
    return file;
}

// A hard link makes the finished upload visible without overwriting an existing book.
async function upload_publish(temporary_path, filename)
{
    try {
        await link(temporary_path, join(BOOKS_DIRECTORY, filename));
        return filename;
    }
    catch (error) {
        if (error.code !== 'EEXIST') {
            throw error;
        }
    }
    const base = filename.replace(BOOK_EXTENSION, '');
    const extension = filename.slice(base.length);
    const suffix = randomBytes(6).toString('hex');
    const out = `${base}-${suffix}${extension}`;
    await link(temporary_path, join(BOOKS_DIRECTORY, out));
    return out;
}

async function entries_from_form(bytes, type)
{
    const source = new Response(bytes, {headers: {'Content-Type': type}});
    try {
        const form = await source.formData();
        return Array.from(form.entries());
    }
    catch {
        request_reject_invalid('Could not parse the form data.');
    }
}

function filename_from_upload(name)
{
    const extension = name.match(BOOK_EXTENSION)[0].toLowerCase();
    const normalized = name.slice(0, -extension.length).normalize('NFC');
    const sanitized = normalized.replace(/[^\p{L}\p{M}\p{N} _().-]/gu, '_').replace(/^[. ]+|[. ]+$/g, '');
    const base = [...sanitized].slice(0, 48).join('');
    if (!base || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(base)) {
        return `book${extension}`;
    }
    return `${base}${extension}`;
}

function uid_from_bytes(bytes)
{
    return createHash('sha256').update(bytes).digest('hex');
}

async function uid_from_file(handle)
{
    const hash = createHash('sha256');
    const chunks = handle.createReadStream({start: 0, autoClose: false});
    for await (const chunk of chunks) {
        hash.update(chunk);
    }
    return hash.digest('hex');
}

function make_temporary_path()
{
    const suffix = randomBytes(16).toString('hex');
    return join(STATE_DIRECTORY, `${suffix}.tmp`);
}

function is_current_file(filename, stat)
{
    const signature = signature_from_stat(stat);
    return signature === entry_by_filename.get(filename)?.signature;
}

function is_integer_in_range(value, min, max)
{
    return Number.isSafeInteger(value) && (value >= min) && (value <= max);
}

function is_exact_record(value, fields)
{
    return (value !== null)
        && (typeof value === 'object')
        && !Array.isArray(value)
        && (Object.keys(value).length === fields.length)
        && fields.every(v => Object.hasOwn(value, v));
}

function is_reading_anchor(value)
{
    return is_exact_record(value, ['block', 'offset', 'line', 'start', 'heading'])
        && is_integer_in_range(value.block, 0, 2147483647)
        && is_integer_in_range(value.offset, 0, 2147483647)
        && Number.isFinite(value.line)
        && (Math.abs(value.line) <= 100000)
        && (typeof value.start === 'boolean')
        && (typeof value.heading === 'boolean');
}

function is_reading_update(value)
{
    if (!is_exact_record(value, ['reading', 'revision'])) {
        return false;
    }
    if (!is_integer_in_range(value.revision, 0, Number.MAX_SAFE_INTEGER)) {
        return false;
    }
    const reading = value.reading;
    return is_exact_record(reading, ['position', 'bookmarks', 'percent'])
        && is_integer_in_range(reading.percent, 0, 100)
        && is_reading_anchor(reading.position)
        && Array.isArray(reading.bookmarks)
        && (reading.bookmarks.length <= 1000)
        && reading.bookmarks.every(is_reading_anchor);
}

async function update_from_request(request)
{
    const type = request.headers['content-type'] || '';
    if (!/^application\/json(?:\s*;|$)/i.test(type)) {
        request_reject(415, 'unsupported_media_type', 'Use application/json for reading state updates.');
    }
    const bytes = await request_read_body(request, STATE_LIMIT);
    const decoder = new TextDecoder('utf-8', {fatal: true});

    let out;
    try {
        out = JSON.parse(decoder.decode(bytes));
    }
    catch {
        request_reject_invalid('Could not parse the JSON request body.');
    }
    if (!is_reading_update(out)) {
        request_reject_invalid('Check the revision, reading position, bookmarks, and percentage.');
    }
    return out;
}

async function state_fetch(uid)
{
    await book_fetch(uid);
    await assert_directory(STATE_DIRECTORY);
    const path = join(STATE_DIRECTORY, `${uid}.json`);
    const handle = await state_open(path);
    if (!handle) {
        return {revision: 0, reading: null};
    }
    try {
        const stat = await handle.stat();
        if (!stat.isFile() || (stat.size > STATE_LIMIT)) {
            throw new Error('Invalid reading state file.');
        }
        const text = await handle.readFile('utf8');
        const out = JSON.parse(text);
        if (!is_reading_update(out) || (out.revision < 1)) {
            throw new Error('Invalid reading state format.');
        }
        return out;
    }
    finally {
        await handle.close();
    }
}

async function state_open(path)
{
    try {
        return await open(path, READ_FLAGS);
    }
    catch (error) {
        if (error.code !== 'ENOENT') {
            throw error;
        }
        return null;
    }
}

async function state_save(uid, update)
{
    const current = await state_fetch(uid);
    if (current.revision !== update.revision) {
        request_reject(409, 'conflict', 'A newer reading position is available on the server.', current);
    }
    if (current.revision >= Number.MAX_SAFE_INTEGER) {
        throw new Error('The reading state has reached the maximum revision number.');
    }
    const path = join(STATE_DIRECTORY, `${uid}.json`);
    const out = {revision: current.revision + 1, reading: update.reading};
    await state_write_atomic(path, `${JSON.stringify(out)}\n`, 0o600);
    return out;
}

async function state_write_atomic(path, text, mode)
{
    await assert_directory(STATE_DIRECTORY);
    const temporary_path = make_temporary_path();
    const handle = await open(temporary_path, 'wx', mode);
    try {
        try {
            await handle.writeFile(text);
            await handle.sync();
        }
        finally {
            await handle.close();
        }
        await rename(temporary_path, path);
    }
    catch (error) {
        await unlink(temporary_path).catch(() => {});
        throw error;
    }
}

async function file_read_part(handle, offset, length)
{
    const buffer = Buffer.alloc(length);
    const result = await handle.read(buffer, 0, length, offset);
    return buffer.subarray(0, result.bytesRead);
}

function encoding_from_header(header)
{
    if (/^(?:\xff\xfe|<\x00)/.test(header)) {
        return 'utf-16le';
    }
    if (/^(?:\xfe\xff|\x00<)/.test(header)) {
        return 'utf-16be';
    }
    const match = header.match(/^\s*<\?xml[^>]*?encoding\s*=\s*['"]([^'"]+)/i);
    if (!match) {
        return 'utf-8';
    }
    return /^(?:cp|win)[-_]?1251$/i.test(match[1]) ? 'windows-1251' : match[1];
}

function text_from_bytes(bytes)
{
    const header = bytes.toString('latin1', 0, 512);
    const encoding = encoding_from_header(header);
    try {
        const decoder = new TextDecoder(encoding, {fatal: true});
        return decoder.decode(bytes, {stream: true});
    }
    catch {
        return new TextDecoder('windows-1251').decode(bytes);
    }
}

function metadata_from_bytes(bytes, filename)
{
    const text = text_from_bytes(bytes);
    const xml = text.replace(/<(\/?)\w[\w.-]*:/g, '<$1');
    if (!/<FictionBook(?:\s|>)/i.test(xml)) {
        return null;
    }
    const info = info_from_xml(xml);
    const title = field_from_xml(info, 'book-title') || filename.replace(BOOK_EXTENSION, '') || 'Untitled';
    const author = author_from_xml(info);
    return {title, author};
}

function info_from_xml(xml)
{
    const begin = xml.search(/<title-info\b/i);
    if (begin < 0) {
        return '';
    }
    const end = xml.indexOf('</title-info>', begin);
    return xml.slice(begin, (end < 0) ? undefined : end);
}

function author_from_xml(info)
{
    const names = [];
    const matches = info.matchAll(/<author\b[^>]*>([\s\S]*?)<\/author\s*>/gi);
    for (const match of matches) {
        const fields = ['first-name', 'middle-name', 'last-name'];
        const words = fields.map(v => field_from_xml(match[1], v));
        const name = words.filter(Boolean).join(' ') || field_from_xml(match[1], 'nickname');
        if (name) {
            names.push(name);
        }
        if (names.length === 20) {
            break;
        }
    }
    return names.join(', ');
}

function field_from_xml(source, tag)
{
    const opening = source.search(new RegExp(`<${tag}(?:\\s|>)`, 'i'));
    if (opening < 0) {
        return '';
    }
    const begin = source.indexOf('>', opening);
    const end = source.indexOf(`</${tag}>`, begin + 1);
    if ((begin < 0) || (end < 0)) {
        return '';
    }
    const character_by_entity = {lt: '<', gt: '>', amp: '&', apos: "'", quot: '"', nbsp: ' '};
    const contents = source.slice(begin + 1, end).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
    const text = contents.replace(/<[^<>]*>/g, ' ');
    const decoded = text.replace(/&(lt|gt|amp|apos|quot|nbsp);/g, (match, entity) => character_by_entity[entity]);
    return decoded.replace(/\s+/g, ' ').trim().slice(0, 512);
}

// ZIP entries stay in memory. Reading just the FB2 prefix bounds decompression
// even when the archive lies about the uncompressed size.
async function zip_read_prefix(handle, size)
{
    const directory = await zip_read_directory(handle, size);
    if (!directory) {
        return null;
    }
    const entry = zip_find_book(directory);
    if (!entry) {
        return null;
    }
    const offset = await zip_read_offset(handle, entry, directory.offset);
    if (offset === null) {
        return null;
    }
    switch (entry.method) {
    case 0:
        return file_read_part(handle, offset, Math.min(PREFIX_LIMIT, entry.length));
    case 8:
        return zip_inflate_prefix(handle, offset, entry.length);
    default:
        return null;
    }
}

async function zip_read_directory(handle, size)
{
    const offset = Math.max(0, size - 65557);
    const tail = await file_read_part(handle, offset, size - offset);
    for (let i = tail.length - 22; i >= 0; --i) {
        if ((tail.readUInt32LE(i) !== 0x06054b50) || (i + 22 + tail.readUInt16LE(i + 20) !== tail.length)) {
            continue;
        }
        const begin = tail.readUInt32LE(i + 16);
        const length = tail.readUInt32LE(i + 12);
        if ((begin + length > offset + i) || (length > ZIP_INDEX_LIMIT)) {
            return null;
        }
        const count = tail.readUInt16LE(i + 10);
        const bytes = await file_read_part(handle, begin, length);
        return {bytes, count, offset: begin};
    }
    return null;
}

function zip_find_book(directory)
{
    let out = null;
    let offset = 0;

    const bytes = directory.bytes;
    for (let i = 0, end = directory.count; i < end; ++i) {
        if ((offset + 46 > bytes.length) || (bytes.readUInt32LE(offset) !== 0x02014b50)) {
            return null;
        }
        const length = bytes.readUInt16LE(offset + 28);
        const filename = bytes.toString('utf8', offset + 46, offset + 46 + length);
        if (/\.fb2$/i.test(filename) && !/(^|\/)(?:__MACOSX\/|\._)/.test(filename)) {
            if (out || (bytes.readUInt16LE(offset + 8) & 1) || (bytes.readUInt32LE(offset + 24) > ARCHIVE_LIMIT)) {
                return null;
            }
            out = {
                method: bytes.readUInt16LE(offset + 10),
                length: bytes.readUInt32LE(offset + 20),
                offset: bytes.readUInt32LE(offset + 42),
            };
        }
        offset += 46 + length + bytes.readUInt16LE(offset + 30) + bytes.readUInt16LE(offset + 32);
    }
    return out;
}

async function zip_read_offset(handle, entry, limit)
{
    if (!entry.length || (entry.offset + 30 > limit)) {
        return null;
    }
    const header = await file_read_part(handle, entry.offset, 30);
    if ((header.length < 30) || (header.readUInt32LE(0) !== 0x04034b50)) {
        return null;
    }
    const out = entry.offset + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
    if (out + entry.length > limit) {
        return null;
    }
    return out;
}

async function* zip_read_chunks(handle, offset, length)
{
    let position = 0;
    while (position < length) {
        const chunk = await file_read_part(handle, offset + position, Math.min(16384, length - position));
        if (!chunk.length) {
            break;
        }
        position += chunk.length;
        yield chunk;
    }
}

async function zip_inflate_prefix(handle, offset, length)
{
    const input = zip_read_chunks(handle, offset, length);
    const stream = Readable.from(input);
    const inflater = createInflateRaw();
    stream.on('error', e => inflater.destroy(e));
    stream.pipe(inflater);
    try {
        let size = 0;

        const chunks = [];
        for await (const chunk of inflater) {
            chunks.push(chunk);
            size += chunk.length;
            if (size >= PREFIX_LIMIT) {
                break;
            }
        }
        return Buffer.concat(chunks).subarray(0, PREFIX_LIMIT);
    }
    catch {
        return null;
    }
    finally {
        stream.destroy();
        inflater.destroy();
    }
}
