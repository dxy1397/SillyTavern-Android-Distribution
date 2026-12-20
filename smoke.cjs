'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { spawn } = require('node:child_process');
const { setTimeout: wait } = require('node:timers/promises');
const semver = require('/usr/local/lib/node_modules/npm/node_modules/semver');

const version = process.argv[2];
const pkg = JSON.parse(fs.readFileSync('/input/package.json', 'utf8'));
assert.equal(process.versions.node, '24.22.1');
assert.equal(pkg.version, version);
assert(semver.satisfies(process.versions.node, pkg.engines.node));

// 只在无网络的临时文件系统里允许服务器写入。探针与服务器分进程，避免导入上游模块。
fs.cpSync('/input', '/tmp/server', { recursive: true });
fs.mkdirSync('/tmp/data');
fs.writeFileSync('/tmp/config.yaml', JSON.stringify({
    listen: true, listenAddress: { ipv4: '127.0.0.1' }, protocol: { ipv4: true, ipv6: false }, port: 18761,
    browserLaunch: { enabled: false }, whitelistMode: true, whitelist: ['127.0.0.1'], whitelistDockerHosts: false,
    enableServerPlugins: false, enableDownloadableTokenizers: false, disableCsrfProtection: false,
    extensions: { autoUpdate: false, models: { autoDownload: false } },
}));
const server = spawn(process.execPath, ['server.js', '--configPath', '/tmp/config.yaml', '--dataRoot', '/tmp/data'], {
    cwd: '/tmp/server', stdio: 'ignore',
});

async function get(path) {
    const response = await fetch('http://127.0.0.1:18761' + path, { redirect: 'error', signal: AbortSignal.timeout(10000) });
    assert.equal(response.status, 200);
    return response;
}

async function test() {
    const deadline = Date.now() + 120000;
    while (true) {
        assert(server.exitCode === null && !server.signalCode, '启动进程提前退出');
        try {
            const response = await get('/version');
            assert.equal((await response.json()).pkgVersion, version);
            break;
        } catch (err) {
            if (err.cause?.code !== 'ECONNREFUSED' || Date.now() >= deadline) throw err;
            await wait(500);
        }
    }
    assert.match(await (await get('/')).text(), /<html\b/i);
    const session = await get('/csrf-token');
    const csrf = await session.json();
    assert(typeof csrf.token === 'string' && csrf.token.length >= 16);
    const cookie = session.headers.getSetCookie().map(s => s.split(';')[0]).join('; ');
    async function post(route, data = {}) {
        const response = await fetch('http://127.0.0.1:18761/api/' + route, {
            method: 'POST', headers: { cookie, 'x-csrf-token': csrf.token, 'content-type': 'application/json' },
            redirect: 'error', signal: AbortSignal.timeout(15000), body: JSON.stringify(data),
        });
        assert.equal(response.status, 200, route);
        return response.json();
    }
    assert(Array.isArray(await post('characters/all')));
    const settings = await post('settings/get');
    assert(Array.isArray(settings.world_names));
    const parsed = JSON.parse(settings.settings);
    assert.equal((await post('settings/save', parsed)).result, 'ok');
    assert.equal(typeof await post('secrets/read'), 'object');
    assert(fs.statSync('/tmp/data/default-user').isDirectory());
    assert(server.exitCode === null && !server.signalCode);
}

test().then(() => process.exit(0), error => {
    console.error('服务器启动或 HTTP 接口预检未通过', error.message);
    process.exit(1);
});
