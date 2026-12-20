import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

NODE = '24.22.1'
IMAGE = f'node:{NODE}-bookworm-slim'
VERSION = r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}'
OUT = Path('payload')
SOURCE = OUT / 'source.zip'
DEPS = OUT / 'deps.zip'
ROOT = Path('work')
INSTALL = Path('install')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(file):
    with file.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def output(key, value):
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        print(f'{key}={value}', file=stream)


def unpack(archive, dest, source):
    # 不依赖 ZIP 的目录顺序、时间戳、压缩方式或 GitHub 根目录名。
    root = None
    entries = set()
    tree = hashlib.sha256()
    with ZipFile(archive) as z:
        check(sum(i.file_size for i in z.infolist()) <= 1024**3, '解压体积超限')
        for item in sorted(z.infolist(), key=lambda i: i.filename.encode('utf-8')):
            name = item.filename
            parts = name.removesuffix('/').split('/')
            check(name == item.orig_filename and '\\' not in name and ':' not in name
                  and all(p not in ('', '.', '..') for p in parts), '非法 ZIP 路径')
            check(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG), '禁止链接或特殊文件')
            check(name not in entries, '重复 ZIP 条目')
            entries.add(name)
            if source:
                root = root or parts[0]
                check(root == parts.pop(0) and (parts or item.is_dir()), '源包必须只有一个顶层目录')
                check(not any(p == 'node_modules' or p.startswith('.st-manifest') for p in parts), '源包包含保留路径')
            else:
                check(parts[0] == 'node_modules' and '.bin' not in parts and (len(parts) > 1 or item.is_dir()), '依赖包布局不符')
            if item.is_dir():
                continue
            target = dest.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(item) as stream, target.open('xb') as out:
                shutil.copyfileobj(stream, out)
            if source:
                tree.update('/'.join(parts).encode('utf-8') + b'\0' + bytes.fromhex(sha(target)))
            else:
                check_native(target)
    return tree.hexdigest()


def check_native(path):
    # 仅支持可移植 JS/WASM；未知原生插件也需要人工验收。
    with path.open('rb') as stream:
        magic = stream.read(4)
    check(not re.search(r'\.(node|so(?:\.\d+)*|dylib|dll|exe|a|o)$', path.name, re.I)
          and path.name != 'binding.gyp' and not magic.startswith((b'\x7fELF', b'MZ'))
          and magic not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce'), '发现原生依赖')


def check_entry(base):
    def text(file):
        return (base / file).read_text(encoding='utf-8')

    check('server-main.js' in text('server.js') and (base / 'public/index.html').is_file(), '启动入口改变')
    cli = text('src/command-line.js')
    check(all(re.search(rf'''\.option\(\s*['"]{arg}['"]''', cli) for arg in ('configPath', 'dataRoot')), '启动参数改变')
    check('/api/backends/chat-completions' in text('src/server-startup.js'), '聊天接口改变')
    # Chat、Responses 和 Anthropic 共用 CUSTOM，后两者由 Android 在 node-fetch 边界转换。
    chat = text('src/endpoints/backends/chat-completions.js')
    check(re.search(r'''(?m)^import\s+fetch\s+from\s+['"]node-fetch['"]''', chat), 'node-fetch hook 失效')
    for route, suffix, variable in [('status', '/models', 'modelsUrl'), ('generate', '/chat/completions', 'endpointUrl')]:
        match = re.search(rf'''router\.post\(\s*['"]/{route}['"]''', chat)
        check(match, '缺少聊天路由')
        body = chat[match.end():].split('router.post(')[0]
        check('CHAT_COMPLETION_SOURCES.CUSTOM' in body and 'request.body.custom_url' in body
              and suffix in body and re.search(rf'\bfetch\(\s*{variable}\s*,', body), '自定义渠道请求结构改变')


def fingerprint(pkg, lock, npm):
    # 不修改实际交给 npm ci 的文件，仅从指纹排除项目自身版本。
    lock.pop('version', None)
    lock['packages'][''].pop('version', None)
    inputs = {k: pkg[k] for k in ('dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'overrides', 'engines') if k in pkg}
    data = [1, lock, inputs, NODE, npm, IMAGE, 'android-arm64-api28', 'omit-dev,ignore-scripts,no-bin-links']
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def prepare(version):
    check(re.fullmatch(VERSION, version), '非稳定版本')
    tree = unpack(SOURCE, ROOT, True)
    check_entry(ROOT)
    # 只复制清单，避免读取上游 .npmrc、工作区脚本或本地依赖。
    INSTALL.mkdir()
    for filename in ('package.json', 'package-lock.json'):
        shutil.copyfile(ROOT / filename, INSTALL / filename)
    pkg, lock = (json.loads((INSTALL / f).read_bytes()) for f in ('package.json', 'package-lock.json'))
    check(pkg['version'] == version and pkg['type'] == 'module' and not pkg.get('workspaces'), '项目版本或类型不符')
    check(lock['lockfileVersion'] == 3 and pkg['engines']['node'], '缺少引擎或锁文件')
    for name, dep in lock['packages'].items():
        if name:
            check(name.startswith('node_modules/') and not dep.get('link') and '..' not in name.split('/')
                  and dep.get('resolved', '').startswith('https://registry.npmjs.org/')
                  and dep.get('integrity', '').startswith('sha512-'), '拒绝非锁定的 registry 依赖')
    subprocess.run(['docker', 'pull', IMAGE], check=True)
    npm = subprocess.check_output(['docker', 'run', '--rm', '--network=none', IMAGE, 'npm', '--version'], text=True).strip()
    check(re.fullmatch(VERSION, npm), '未知 npm 版本')
    output('fingerprint', fingerprint(pkg, lock, npm))
    output('tree', tree)


def pack():
    modules = INSTALL / 'node_modules'
    with ZipFile(DEPS, 'x') as z:
        for path in sorted(modules.rglob('*')):
            if '.bin' in path.relative_to(INSTALL).parts:
                continue
            check(not path.is_symlink(), '依赖中存在链接')
            if path.is_dir():
                continue
            check(path.is_file(), '依赖中存在特殊文件')
            info = ZipInfo(path.relative_to(INSTALL).as_posix())
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            with z.open(info, 'w') as out, path.open('rb') as stream:
                shutil.copyfileobj(stream, out)


def smoke(version):
    if not DEPS.exists():
        subprocess.run(['docker', 'run', '--rm', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                        '--user', f'{os.getuid()}:{os.getgid()}', '-e', 'HOME=/tmp', '-v', f'{INSTALL.resolve()}:/install',
                        '-w', '/install', IMAGE, 'npm', 'ci', '--omit=dev', '--ignore-scripts', '--engine-strict',
                        '--os=android', '--cpu=arm64', '--no-bin-links', '--no-audit', '--no-fund'], check=True)
        pack()
    # 即使命中缓存，也要重新检查最终 ZIP 并用它实际启动；容器与外网、宿主权限和凭据隔离。
    unpack(DEPS, ROOT, False)
    check((ROOT / 'node_modules/node-fetch/package.json').is_file(), '缺少 node-fetch')
    subprocess.run(['docker', 'run', '--rm', '--network=none', '--user=65534:65534', '--read-only',
                    '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=256', '--memory=4g',
                    '--tmpfs=/tmp:rw,nosuid,nodev,size=2g,mode=1777', '-e', 'HOME=/tmp', '-v', f'{ROOT.resolve()}:/input:ro',
                    '-v', f'{Path("smoke.cjs").resolve()}:/smoke.cjs:ro', IMAGE, 'node', '/smoke.cjs', version],
                   check=True, timeout=240)
    output('source', sha(SOURCE))
    output('deps', sha(DEPS))


if __name__ == '__main__':
    {'prepare': prepare, 'smoke': smoke}[sys.argv[1]](sys.argv[2])
