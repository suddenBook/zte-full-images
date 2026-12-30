#!/usr/bin/env python3
#
# SPDX-License-Identifier: Apache-2.0
#
"""Tests zte-full-images.py without network and without a phone: python3 tests/test_zte_full_images.py

A pretend server behaves towards the tool as ZTE's does towards the updater. A pretend adb runs the tool's commands in a
folder that looks like a phone. The packages are tiny, with real lists of partitions and real signatures, and a stand-in
for ota_extractor puts them onto the old images: new image = old image + data of the package.
"""

import base64
import contextlib
import gzip
import hashlib
import importlib.util
import io
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

TOOL = Path(__file__).resolve().parent.parent / 'zte-full-images.py'
spec = importlib.util.spec_from_file_location('tool', TOOL)
tool = importlib.util.module_from_spec(spec)
sys.modules['tool'] = tool
spec.loader.exec_module(tool)
tool.PAUSE, tool.TRIES, tool.WITHOUT_TLS = 0, (0, 0, 0), ('127.0.0.1',)


# ----------------------------------------------------------------------------------------------------------------------
# Keys and signatures


def prime(bits):
    while True:
        n = random.getrandbits(bits) | 3 << (bits - 2) | 1
        if n % 65537 != 1 and all(pow(random.randrange(2, n - 1), n - 1, n) == 1 for _ in range(20)):
            return n


def der(kind, *inside):
    data = b''.join(inside)
    size = bytes([len(data)]) if len(data) < 128 else b'\x82' + struct.pack('>H', len(data))
    return bytes([kind]) + size + data


def integer(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1, 'big'))


class Key:
    """An RSA key that lives as long as the tests"""

    def __init__(self):
        p, q = prime(512), prime(512)
        self.modulus, self.secret = p * q, pow(65537, -1, (p - 1) * (q - 1))

    def certificates(self):
        """An otacerts.zip"""
        rsa = der(0x30, der(6, bytes.fromhex('2a864886f70d010101')), der(5))
        key = der(0x30, rsa, der(3, b'\0', der(0x30, integer(self.modulus), integer(65537))))
        empty = der(0x30)
        inside = der(0x30, der(0xA0, integer(2)), integer(1), empty, empty, empty, empty, key)
        text = base64.encodebytes(der(0x30, inside, empty, der(3, b'\0')))
        return make_zip(
            {'releasekey.x509.pem': b'-----BEGIN CERTIFICATE-----\n' + text + b'-----END CERTIFICATE-----\n'}
        )

    def sign(self, data):
        """A PKCS #7 structure with the signature, as signapk makes it"""
        end = b'\0' + bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(data).digest()
        block = int.from_bytes(b'\0\1'.ljust(128 - len(end), b'\xff') + end, 'big')
        signer = der(
            0x30,
            integer(1),
            der(0x30),
            der(0x30),
            der(0x30),
            der(4, pow(block, self.secret, self.modulus).to_bytes(128, 'big')),
        )
        content = der(0x30, integer(1), der(0x31), der(0x30), der(0x31, signer))
        return der(0x30, der(6, bytes.fromhex('2a864886f70d010702')), der(0xA0, content))


ZTE, STRANGER = Key(), Key()


# ----------------------------------------------------------------------------------------------------------------------
# Packages


def number(value):
    out = b''
    while value > 127:
        out, value = out + bytes([value & 127 | 128]), value >> 7
    return out + bytes([value])


def message(*pairs):
    """A protobuf message"""
    return b''.join(
        number(key << 3) + number(value)
        if isinstance(value, int)
        else number(key << 3 | 2) + number(len(value)) + value
        for key, value in pairs
    )


def about(image):
    return message((1, len(image)), (2, hashlib.sha256(image).digest()))


def make_zip(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


def make_package(new, old=None, build=2, key=ZTE, partial=False, shown=None, comment=b'signed\0', kind=5, **metadata):
    """A signed package to the version with this number. Without old images it is a complete one."""
    parts, blobs = [], b''
    for name, image in new.items():
        before = (old or {}).get(name)
        data = image if before is None else image[len(before) :]
        operation = [(1, 0 if before is None else kind), (2, len(blobs)), (3, len(data))]
        fields = [(1, name.encode()), (7, about(image))]
        if before is not None:
            operation.append((4, message((1, 0), (2, 1))))
            fields.append((6, about(before)))
        parts.append((13, message(*fields, (8, message(*operation)))))
        blobs += data
    head = message((3, 4096), *([(16, 1)] if partial else []), *parts)
    facts = {
        'pre-device': 'X1DEV',
        'post-build': f'zte/X1-EEA/X1DEV:16/{build}',
        'post-build-incremental': f'2026.{build}',
        'post-timestamp': str(1000 + build),
    }
    if old:
        facts['pre-build-incremental'] = f'2026.{build - 1}'
    facts.update({name.replace('_', '-'): value for name, value in metadata.items()})
    data = make_zip(
        {
            'META-INF/com/android/metadata': '\n'.join(f'{k}={v}' for k, v in facts.items()),
            'payload.bin': struct.pack('>4sQQI', b'CrAU', 2, len(head), 0) + head + blobs,
            'build.prop': f'# comment\nro.build.display.id={shown or f"OS{build}"}\n'
            f'ro.build.sw_internal_version=IN_XV1.0.0B0{build}',
        }
    )[:-2]
    signature = key.sign(data)
    comment += signature
    comment += struct.pack('<HHH', len(signature) + 6, 0xFFFF, len(comment) + 6)
    return data + struct.pack('<H', len(comment)) + comment


def images(build, names=('vbmeta', 'init_boot', 'system', 'product')):
    """The images of a version. Those of the next one are the same with something added."""
    return {
        name: b''.join(f'{name} of build {b}. '.encode() * (4 + len(name)) for b in range(1, build + 1))
        for name in names
    }


ONE, TWO, THREE = images(1), images(2), images(3)

EXTRACTOR = f'''#!{sys.executable} -IS
import os, sys

def number(data, at):
    value = shift = 0
    while True:
        value |= (data[at] & 127) << shift
        shift, at = shift + 7, at + 1
        if data[at - 1] < 128:
            return value, at

def fields(data):
    at = 0
    while at < len(data):
        key, at = number(data, at)
        value, at = number(data, at)
        if key & 7 == 2:
            value, at = data[at:at + value], at + value
        yield key >> 3, value

def read(path):
    with open(path, 'rb') as file:
        return file.read()

given = dict(zip(sys.argv[1::2], sys.argv[2::2]))
data = read(given['-payload'])[int(given['-payload_offset']):]
start = 24 + int.from_bytes(data[12:20], 'big')
for key, value in fields(data[24:start]):
    part = dict(fields(value)) if key == 13 else {{}}
    name = part.get(1, b'').decode()
    if name == given['-partitions']:
        operation = dict(fields(part[8]))
        old = read(given['-input_dir'] + '/' + name + '.img')[:dict(fields(part[6]))[1]] if 6 in part else b''
        new = old + data[start + operation[2]:][:operation[3]]
        with open(given['-output_dir'] + '/' + name + '.img', 'wb') as file:
            file.write(b'broken' if name == os.environ.get('BREAK') else new)
'''


# ----------------------------------------------------------------------------------------------------------------------
# The pretend phone


ADB = '''#!/bin/sh
echo "$*" >> "$PHONE/log"
[ -e "$PHONE/getprop.txt" ] || { echo "error: no devices/emulators found" >&2; exit 1; }
[ "$1" = -s ] && shift 2
command=$(echo "$2" | sed "s#$PHONE##g; s#/dev/block#$PHONE&#g; s#/data/#$PHONE&#g; s#/system/#$PHONE&#g")
PATH="$PHONE/bin:$PATH" exec sh -c "$command"
'''
PROGRAMS = {
    'getprop': 'cat "$PHONE/getprop.txt"',
    'pm': '[ -e "$PHONE/system/updater.apk" ] && echo package:/system/updater.apk',
    'id': 'echo ${ROOT:-2000}',
    'su': '[ -e "$PHONE/rooted" ] && ROOT=0 exec sh -c "$2"',
}
PROPERTIES = {
    'ro.product.model': 'X1',
    'ro.build.display.id': 'OS1',
    'ro.build.sw_internal_version': 'IN_XV1.0.0B01',
    'ro.build.version.incremental': '2026.1',
    'ro.boot.slot_suffix': '_b',
    'ro.product.device': 'X1DEV',
    'ro.build.date.utc': '1001',
    'ro.serialno': 'SERIAL99',
    'ro.build.fingerprint': 'zte/X1-EEA/X1DEV:16/FINGERPRINT',
    'ro.vendor.feature.zte_feature_transform': 'true',
    'ro.oem.key1': 'VAR',
}


def updater(server, kind='HMAC', name='com.zte.zdm'):
    """An updater app with a login of its own"""

    def leaves(**values):
        return ''.join(f'<leaf><name>{k}</name><value>{v}</value></leaf>' for k, v in values.items())

    other = leaves(AAuthLevel='CLCRED', AAuthType='syncml:auth-MD5', AAuthName='other', AAuthSecret='x', AAuthData='')
    right = leaves(AAuthLevel='CLCRED', AAuthType=kind, AAuthName='me', AAuthSecret='secret', AAuthData='Zmlyc3Q=')
    return make_zip(
        {
            'AndroidManifest.xml': bytes([len(name), 0]) + name.encode('utf-16-le') + b'\0\0',
            'assets/tree/tree.xml': f'<t><node><name>a</name>{other}</node><node><name>b</name>{right}</node></t>',
            'assets/config/zdm.xml': f'<map><string name="server_addr">{server}/dm</string></map>',
        }
    )


# ----------------------------------------------------------------------------------------------------------------------
# The pretend server


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(('127.0.0.1', 0), Handler)
        self.address = f'http://127.0.0.1:{self.server_port}'
        self.offers = {}  # version: (name of the package, package, version that the description names)
        self.asked, self.received, self.nonces = [], [], {}
        self.models = {('ZTE', 'X1')}
        self.cut = 0  # ends every download after so many bytes
        self.odd = None  # the same answer to every message
        self.reply_to = self.address  # where the next message has to go

    def handle_error(self, *_):
        pass  # the tool hangs up when it has seen enough


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, data, **headers):
        self.send_response(code)
        for name, value in {'Content-Length': len(data), **headers}.items():
            self.send_header(name.replace('_', '-'), str(value))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        server, body = self.server, self.rfile.read(int(self.headers['Content-Length']))
        server.received.append(str(self.headers) + body.decode())
        if server.odd is not None:
            return self.reply(200, server.odd)
        root = tool.without_namespaces(body)
        if b'1226' in body and b'<Data></Data>' not in body:
            return self.reply(500, b'Processing of business failure!')
        session = parse_qs(urlsplit(self.path).query).get('sid', [str(len(server.nonces))])[0]
        nonce = server.nonces.get(session, b'first')
        key = tool.digest(tool.digest(b'me:secret') + b':' + nonce + b':' + tool.digest(body)).decode()
        accepted = self.headers['x-syncml-hmac'] == f'algorithm=MD5, username="me", mac={key}' and root.findtext(
            'SyncHdr/Target/LocURI'
        ).endswith('sid=' + session)
        server.nonces[session] = b'nonce of ' + session.encode()
        self.reply(
            200,
            f'''<SyncML><SyncHdr><MsgID>1</MsgID><Source><LocURI>server</LocURI></Source>
            <RespURI>{server.reply_to}/dm?sid={session}</RespURI></SyncHdr>
            <SyncBody><Status><CmdID>1</CmdID><Cmd>SyncHdr</Cmd>
            <Chal><Meta><NextNonce>{base64.b64encode(server.nonces[session]).decode()}</NextNonce></Meta></Chal>
            <Data>{200 if accepted else 401}</Data></Status>{self.commands(root) if accepted else ''}<Final/></SyncBody>
            </SyncML>'''.encode(),
        )

    def commands(self, root):
        """What ZTE's server does at this point of a session"""

        def command(name, node, value=''):
            item = f'<Item><Target><LocURI>{node}</LocURI></Target><Data>{value}</Data></Item>'
            return f'<{name}><CmdID>5</CmdID>{item}</{name}>'

        told = {i.findtext('Source/LocURI'): i.findtext('Data') for i in root.iter('Item')}
        done = {s.findtext('Cmd') for s in root.iter('Status')}
        load = './FUMO/FirmwareUpdate/DownloadAndUpdate'
        if './DevDetail/SwV' in told:
            self.server.asked.append(told['./DevDetail/SwV'])
            offer = self.server.offers.get(self.server.asked[-1])
            return command('Replace', load + '/PkgURL', f'{self.server.address}/dd?{offer[0]}') if offer else ''
        if done & {'Replace', 'Exec'}:
            return command('Exec', load) if 'Replace' in done else ''
        known = (told.get('./DevInfo/Man'), told.get('./DevInfo/Mod')) in self.server.models
        return command('Get', './DevDetail/SwV') if known else ''

    def do_GET(self):
        kind, _, name = self.path.removesuffix('&getDD').partition('?')
        data, version = next(o[1:] for o in self.server.offers.values() if o[0] == name)
        if kind == '/dd':
            description = escape(f'<TargetVersion>{version}</TargetVersion>')
            return self.reply(
                200,
                f'''<media xmlns="http://www.openmobilealliance.org/xmlns/dd"><name>{name}.dd</name><size>{len(data)}
                </size><objectURI>{self.server.address}/up?{name}</objectURI>
                <description>{description}</description></media>'''.encode(),
            )
        first, last = re.fullmatch(r'bytes=(\d+)-(\d*)', self.headers['Range']).groups()
        first, last = int(first), min(int(last or len(data)), len(data) - 1)
        piece = data[first : last + 1]
        self.send_response(206)
        self.send_header('Content-Range', f'bytes {first}-{last}/{len(data)}')
        self.send_header('Content-Length', str(len(piece)))
        self.end_headers()
        self.wfile.write(piece[: self.server.cut or None])


# ----------------------------------------------------------------------------------------------------------------------


class Base(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home)
        self.addCleanup(os.chdir, os.getcwd())
        self.work, self.phone = self.home / 'work', self.home / 'phone'
        for folder in (
            self.work,
            self.home / 'bin',
            *(self.phone / f for f in ('bin', 'dev/block/by-name', 'dev/block/mapper', 'system/etc/security', 'data')),
        ):
            folder.mkdir(parents=True)
        for path, text in (
            (self.home / 'bin/adb', ADB),
            (self.home / 'extractor', EXTRACTOR),
            *((self.phone / 'bin' / name, '#!/bin/sh\n' + text) for name, text in PROGRAMS.items()),
        ):
            path.write_text(text)
            path.chmod(0o755)
        os.chdir(self.work)
        environment = mock.patch.dict(os.environ, PHONE=str(self.phone), PATH=f'{self.home}/bin:{os.environ["PATH"]}')
        environment.start()
        self.addCleanup(environment.stop)
        # Where nothing may be started in the temporary folder, the next adb in PATH would be the real one
        self.assertEqual(shutil.which('adb'), f'{self.home}/bin/adb')

        self.properties(PROPERTIES)
        (self.phone / 'rooted').touch()
        (self.phone / 'system/updater.apk').write_bytes(updater(self.server.address))
        (self.phone / 'system/etc/security/otacerts.zip').write_bytes(ZTE.certificates())
        for name, image in ONE.items():
            # Partitions are larger than what an update knows of them, and the other slot holds something else
            folder = self.phone / 'dev/block' / ('mapper' if name in ('system', 'product') else 'by-name')
            (folder / f'{name}_b').write_bytes(image + bytes(5000))
            (folder / f'{name}_a').write_bytes(b'another version')
        self.server.offers = {
            'OS1_IN_XV1.0.0B01_VAR': ('IN_XV1.0.0B01_TO_IN_XV1.0.0B02', make_package(TWO, ONE), 'OS2'),
            'OS2_IN_XV1.0.0B02_VAR': ('IN_XV1.0.0B02_TO_IN_XV1.0.0B03', make_package(THREE, TWO, 3), 'OS3'),
        }

    def properties(self, values):
        (self.phone / 'getprop.txt').write_text(''.join(f'[{k}]: [{v}]\n' for k, v in values.items()))

    def run_tool(self, *words, code=0):
        """Runs the tool and returns what it says"""
        said = io.StringIO()
        if words[0] == 'build':
            words += '--extractor', str(self.home / 'extractor')
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            result = tool.main(list(words))
        self.assertEqual(result, code, said.getvalue())
        return said.getvalue()

    def put(self, folder, files):
        """Writes files into a folder"""
        Path(folder).mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            Path(folder, name).write_bytes(data)

    def made(self, build, expected):
        """Compares a folder of finished images with what should be in it"""
        folder = Path('images', f'2026.{build}')
        self.assertEqual({p.stem: p.read_bytes() for p in folder.glob('*.img')}, expected)
        sums = dict(reversed(line.split('  ')) for line in (folder / 'SHA256SUMS').read_text().splitlines())
        self.assertEqual(sums, {f'{name}.img': hashlib.sha256(image).hexdigest() for name, image in expected.items()})


class Asking(Base):
    def test_versions_that_follow(self):
        said = self.run_tool('check')
        self.assertEqual(
            self.server.asked, [f'OS{b}_IN_XV1.0.0B0{b}_VAR{w}' for b in (1, 2, 3) for w in ('_SDCARD', '')]
        )
        self.assertIn('incremental, for build 2026.1', said)
        self.assertIn('IN_XV1.0.0B03 (2026.3)', said)

    def test_nothing_private_is_sent(self):
        self.run_tool('check')
        everything = ''.join(self.server.received)
        self.assertIn('IMEI:cannotgetimei', everything)
        self.assertIn('User-Agent: zte-full-images', everything)
        for secret in ('SERIAL99', 'FINGERPRINT', 'secret'):
            self.assertNotIn(secret, everything)

    def test_name_of_the_next_version(self):
        """The description is wrong or missing, or the package only knows the general name of the version"""
        for described, inside in (('OS7', 'OS2'), ('', 'OS2'), ('OS2', 'OS_GENERAL')):
            with self.subTest(described=described, inside=inside):
                name, *_ = self.server.offers['OS1_IN_XV1.0.0B01_VAR']
                self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = name, make_package(TWO, ONE, shown=inside), described
                self.assertIn('(2026.3)', self.run_tool('check'))

    def test_only_forward(self):
        for metadata in ({'ota_downgrade': 'yes', 'post_timestamp': '9999'}, {}):
            back = make_package(TWO, THREE, **metadata, pre_build_incremental='2026.3')
            self.server.offers['OS3_IN_XV1.0.0B03_VAR'] = 'IN_XV1.0.0B03_TO_IN_XV1.0.0B02', back, 'OS2'
            said = self.run_tool('check')
            self.assertIn('names IN_XV1.0.0B02 (2026.2), which is not newer', said)
            self.assertEqual(said.count('partitions'), 2)

    def test_older_than_the_phone(self):
        """A complete package can be older than what the phone runs"""
        self.server.offers = {'OS1_IN_XV1.0.0B01_VAR_SDCARD': ('IN_XV1.0.0B00', make_package(ONE, build=0), 'OS0')}
        self.assertIn('which is not newer', self.run_tool('check', code=3))
        said = self.run_tool('download', f'{self.server.address}/up?IN_XV1.0.0B00', code=1)
        self.assertIn('leads back to an older version', said)
        self.put('packages', {'a.zip': make_package(ONE, build=0)})
        self.assertIn('leads back to an older version', self.run_tool('build', code=1))
        (self.phone / 'getprop.txt').unlink()
        self.put('packages', {'a.zip': make_package(ONE, build=5, ota_downgrade='yes')})
        self.assertIn('only goes forward', self.run_tool('build', '--unsigned', code=1))

    def test_circle_comes_to_an_end(self):
        self.server.offers['OS2_IN_XV1.0.0B02_VAR'] = 'A_TO_B', make_package(TWO, TWO, 2), 'OS2'
        self.run_tool('check')
        self.assertLess(len(self.server.asked), 10)

    def test_nothing_to_offer(self):
        self.server.offers = {}
        self.assertIn('names no update', self.run_tool('check', code=3))
        self.server.models = set()
        self.assertIn('doesn\'t know the model X1 of the maker ZTE', self.run_tool('check', code=1))

    def test_without_phone(self):
        shutil.copy(self.phone / 'getprop.txt', 'props.txt')
        shutil.copy(self.phone / 'system/updater.apk', 'updater.apk')
        (self.phone / 'getprop.txt').unlink()
        self.assertIn('(2026.3)', self.run_tool('check', '--props', 'props.txt', '--updater', 'updater.apk'))
        self.assertIn(
            '(2026.3)',
            self.run_tool(
                'check', '--model', 'X1', '--software', 'OS1_IN_XV1.0.0B01_VAR_SDCARD', '--updater', 'updater.apk'
            ),
        )
        self.assertFalse((self.phone / 'log').exists())
        self.assertIn('no devices', self.run_tool('check', code=1))

    def test_other_phones(self):
        self.properties({**PROPERTIES, 'ro.boot.slot_suffix': ''})
        self.assertIn('no A/B slots', self.run_tool('check', code=1))
        self.properties(PROPERTIES)
        (self.phone / 'system/updater.apk').write_bytes(updater(self.server.address, 'other'))
        self.assertIn('in a way that this tool doesn\'t know', self.run_tool('check', code=1))
        (self.phone / 'system/updater.apk').unlink()
        self.assertIn('doesn\'t have com.zte.zdm', self.run_tool('check', code=1))

    def test_other_server(self):
        self.server.reply_to = self.server.address.replace('127.0.0.1', 'localhost')
        with mock.patch.object(tool, 'WITHOUT_TLS', ('127.0.0.1', 'localhost')):
            self.assertIn('wants to go on at another one', self.run_tool('check', code=1))

    def test_control_characters(self):
        """A terminal would obey them"""
        name, *_ = self.server.offers['OS1_IN_XV1.0.0B01_VAR']
        self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = name, make_package(TWO, ONE, shown='OS\x1b[2J'), ''
        self.assertIn('OS?[2J', self.run_tool('check'))

    def test_strange_answers(self):
        for odd in (b'', b'<a', b'<SyncML/>', b'<SyncML><SyncHdr/><SyncBody/></SyncML>'):
            self.server.odd = odd
            self.run_tool('check', code=1)

    def test_version_as_the_updater_puts_it_together(self):
        base = {k: v for k, v in PROPERTIES.items() if 'feature' not in k}
        on = {'ro.vendor.feature.zte_feature_transform': '1'}
        for extra, expected in (
            ({}, ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01')),
            (on, ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01_VAR')),
            ({**on, 'persist.vendor.custom.variant.id': 'MINE'}, ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01_MINE')),
            ({**on, 'ro.oem.key1': ''}, ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01_GEN')),
            ({**on, 'ro.vendor.feature.zte_feature_transform_legacy': 'true'}, ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01')),
            (
                {'ro.vendor.feature.cust_name': 'CUST', 'ro.vendor.oemcust.version': 'V7'},
                ('ZTE', 'X1', 'OS1_IN_XV1.0.0B01_CUST_V7'),
            ),
            ({'ro.build.sw_internal_version': ''}, ('ZTE', 'X1', 'OS1_2026.1')),
            ({'ro.build.sw_internal_version': '', 'ro.build.inner.version': 'INNER'}, ('ZTE', 'X1', 'OS1_INNER')),
            ({'apps.setting.product.release': 'SHOWN'}, ('ZTE', 'X1', 'SHOWN_IN_XV1.0.0B01')),
            ({'ro.os.ota.version': 'WHOLE'}, ('ZTE', 'X1', 'WHOLE')),
            (
                {'ro.vendor.feature.feature_nubia_project': 'true', 'ro.vendor.feature.fota_base_model': 'BASE'},
                ('NUBIA', 'BASE', 'OS1_IN_XV1.0.0B01'),
            ),
        ):
            with self.subTest(extra):
                phone = tool.Phone.of({**base, **extra})
                self.assertEqual((phone.maker, phone.model, phone.software), expected)
        self.assertEqual(tool.Phone.of(base, 'ROM5').software, 'OS1_IN_XV1.0.0B01_ROM5')

    def test_next_version_of_a_whole_text(self):
        """Some names of packages begin with random signs"""
        phone = tool.Phone('ZTE', 'X1', 'OS1_IN_XV1.0.0B01_VAR')
        offer = tool.Offer('A999OvekIN_XV1.0.0B01_TO_IN_XV1.0.0B02', '', 1, 'OS2')
        self.assertEqual([p.software for p in phone.after(offer, {})], ['OS2_IN_XV1.0.0B02_VAR'])

    def test_addresses(self):
        for address, expected in (
            ('http://a.com:80/x?y=1', 'https://a.com/x?y=1'),
            ('https://a.com/x', 'https://a.com/x'),
        ):
            self.assertEqual(tool.encrypted(address), expected)
        for address in ('http://a.com:8080/x', 'ftp://a.com/x', 'file:///etc/passwd', 'x', 'http://a:b/', 'http://['):
            self.assertRaises(tool.Trouble, tool.encrypted, address)


class Loading(Base):
    def test_download(self):
        self.run_tool('download')
        self.assertEqual(
            {p.name for p in Path('packages').iterdir()},
            {'IN_XV1.0.0B01_TO_IN_XV1.0.0B02.zip', 'IN_XV1.0.0B02_TO_IN_XV1.0.0B03.zip', 'otacerts.zip'},
        )
        self.assertIn('is there already', self.run_tool('download'))

    def test_goes_on_after_a_cut(self):
        name, package, _ = self.server.offers['OS1_IN_XV1.0.0B01_VAR']
        path, address = Path('part'), f'{self.server.address}/up?{name}'
        self.server.cut = 100
        self.assertRaisesRegex(tool.Trouble, 'Start the same command again', tool.fetch, address, path, len(package))
        self.assertEqual(path.read_bytes(), package[:400])
        self.server.cut = len(package) // 3
        tool.fetch(address, path, len(package))
        self.assertEqual(path.read_bytes(), package)
        self.assertRaisesRegex(tool.Trouble, 'another file', tool.fetch, address, path, len(package) + 1)

    def test_addresses_from_elsewhere(self):
        """The phone's log or a website names the address of a package or of its description"""
        self.run_tool('download', f'{self.server.address}/dd?IN_XV1.0.0B01_TO_IN_XV1.0.0B02&amp;getDD')
        self.run_tool('download', f'{self.server.address}/up?IN_XV1.0.0B02_TO_IN_XV1.0.0B03')
        self.assertEqual(
            {p.name for p in Path('packages').glob('*[!s].zip')},
            {'IN_XV1.0.0B01_TO_IN_XV1.0.0B02.zip', '2026.2_TO_2026.3.zip'},
        )
        self.assertEqual(self.server.asked, [])
        self.run_tool('build')
        self.made(3, THREE)

    def test_only_signed_packages(self):
        name, good, version = self.server.offers['OS1_IN_XV1.0.0B01_VAR']
        middle = good.index(b'of build 2')
        for bad in (make_package(TWO, ONE, key=STRANGER), good[:middle] + b'X' + good[middle + 1 :], good + b'PK\5\6'):
            self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = name, bad, version
            said = self.run_tool('download', code=1)
            self.assertTrue(Path('packages', f'{name}.wrong').exists() or 'ZIP' in said, said)
            self.assertFalse(Path('packages', f'{name}.zip').exists())
            shutil.rmtree('packages')
        self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = name, make_package(TWO, ONE, key=STRANGER), version
        self.assertIn('signature not checked', self.run_tool('download', '--unsigned'))
        shutil.rmtree('packages')
        self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = name, good[:middle] + b'X' + good[middle + 1 :], version
        self.assertIn('is damaged', self.run_tool('download', '--unsigned', code=1))

    def test_second_directory(self):
        """The signature doesn't cover the comment, so nobody may find other files through it"""
        self.put('.', {'good.zip': make_package(TWO), 'bad.zip': make_package(TWO, comment=b'PK\5\6' + bytes(18))})
        keys = tool.read_keys(ZTE.certificates(), '')
        self.assertTrue(tool.signed('good.zip', keys))
        self.assertFalse(tool.signed('bad.zip', keys))

    def test_the_phone_says_who_may_sign(self):
        """A forged package can bring its own certificates along, and a folder can be from another phone"""
        self.put('packages', {'a.zip': make_package(TWO, key=STRANGER), 'otacerts.zip': STRANGER.certificates()})
        for command in 'download', 'build':
            self.assertIn('is not from the phone on the cable', self.run_tool(command, code=1))
        os.remove('packages/otacerts.zip')
        self.assertIn('not signed by somebody who may', self.run_tool('build', code=1))
        (self.phone / 'getprop.txt').unlink()
        self.put('packages', {'a.zip': make_package(TWO)})
        said = self.run_tool('build')
        self.assertIn('no devices/emulators found\nSo packages/otacerts.zip says who may sign', said)
        self.assertIn('No phone has confirmed this file', said.splitlines()[-3])
        self.assertIn('Nothing here says which phone you have', said.splitlines()[-2])

    def test_certificates(self):
        (self.phone / 'system/etc/security/otacerts.zip').unlink()
        self.assertIn('--certificates', self.run_tool('download', code=1))
        self.put('.', {'certs.zip': ZTE.certificates(), 'empty.zip': make_zip({'a': b''})})
        self.assertIn('no certificate', self.run_tool('download', '--certificates', 'empty.zip', code=1))
        self.run_tool('download', '--certificates', 'certs.zip')

    def test_complete_package(self):
        """Where ZTE has a complete package, no older one is needed, and nothing of the phone"""
        self.server.offers['OS1_IN_XV1.0.0B01_VAR_SDCARD'] = 'IN_XV1.0.0B02_SD_WO_ERA', make_package(TWO), 'OS2'
        self.assertIn('  complete\n', self.run_tool('download'))
        self.assertEqual(
            {p.name for p in Path('packages').glob('IN*')},
            {'IN_XV1.0.0B02_SD_WO_ERA.zip', 'IN_XV1.0.0B02_TO_IN_XV1.0.0B03.zip'},
        )
        (self.phone / 'rooted').unlink()
        self.run_tool('build')
        self.made(3, THREE)


class Building(Base):
    def setUp(self):
        super().setUp()
        self.put(
            'packages',
            {'b.zip': make_package(TWO, ONE), 'a.zip': make_package(THREE, TWO, 3), 'otacerts.zip': ZTE.certificates()},
        )

    def log(self):
        return (self.phone / 'log').read_text() if (self.phone / 'log').exists() else ''

    def test_from_the_phone(self):
        said = self.run_tool('build')
        self.made(3, THREE)
        self.assertIn('images/2026.3 holds 4 images of IN_XV1.0.0B03 (2026.3) for zte/X1-EEA/X1DEV, sec', said)
        self.assertEqual([p.name for p in Path('images').iterdir()], ['2026.3'])
        self.assertNotRegex(self.log(), r'dd if=\S+_a ')

    def test_keep(self):
        self.run_tool('build', '--keep')
        self.assertEqual({p.name for p in Path('images').iterdir()}, {'2026.1.taken', '2026.2', '2026.3'})
        self.assertEqual({p.stem: p.read_bytes() for p in Path('images/2026.1.taken').glob('*.cut')}, ONE)
        self.made(2, TWO)
        # A later run doesn't delete what this one has kept
        for build in 2, 3:
            shutil.rmtree(f'images/2026.{build}')
        self.run_tool('build')
        self.assertEqual({p.name for p in Path('images').iterdir()}, {'2026.1.taken', '2026.3'})
        # Nor does one that reads more than was kept
        shutil.rmtree('images/2026.3')
        os.remove('images/2026.1.taken/system.cut')
        self.run_tool('build')
        self.assertEqual({p.stem for p in Path('images/2026.1.taken').iterdir()}, set(ONE) - {'system'})

    def test_another_region(self):
        self.assertNotIn('CAREFUL', self.run_tool('build'))
        shutil.rmtree('images')
        self.put('packages', {'z.zip': make_package(TWO, build=9, post_build='zte/X1-UN/X1DEV:16/9')})
        said = self.run_tool('build', '--into', 'new/images')
        self.assertIn('made for zte/X1-UN/X1DEV, but the phone on the cable is zte/X1-EEA/X1DEV', said)

    def test_one_run_at_a_time(self):
        with tool.alone(Path()):
            for command in 'download', 'build':
                self.assertIn('Another run is at work', self.run_tool(command, code=1))
        self.run_tool('build')

    def test_package_of_another_phone(self):
        self.put('packages', {'z.zip': make_package(TWO, build=9, pre_device='Y2DEV', post_timestamp='1')})
        os.remove('packages/a.zip')
        os.remove('packages/b.zip')
        self.assertIn('is made for Y2DEV, but the phone on the cable is X1DEV', self.run_tool('build', code=1))
        self.assertFalse(Path('images').exists())

    def test_what_was_read_is_used_again(self):
        with mock.patch.dict(os.environ, BREAK='system'):
            self.run_tool('build', code=1)
        (self.phone / 'getprop.txt').unlink()
        self.assertIn('images/2026.1.taken is left from an earlier run', self.run_tool('build'))
        self.made(3, THREE)

    def test_from_folders(self):
        self.put(
            'old',
            {'vbmeta_a.img': b'other', 'vbmeta_b.img': ONE['vbmeta'], 'init_boot.bin': ONE['init_boot'] + bytes(99)},
        )
        self.put('more', {'any name': ONE['system'] + bytes(99), 'product.img': ONE['product'], 'x.img': b''})
        self.run_tool('build', '--images', 'old', '--images', 'more', '--keep')
        self.made(2, TWO)
        self.made(3, THREE)
        self.assertNotIn('dd if=', self.log())

    def test_folder_first_then_phone(self):
        (self.phone / 'dev/block/by-name/init_boot_b').write_bytes(b'patched' * 99)
        self.put('old', {'init_boot.img': b'of another version' * 99, 'my file': ONE['init_boot']})
        self.run_tool('build', '--images', 'old')
        self.made(3, THREE)
        shutil.rmtree('images')
        self.run_tool('build', '--images', 'old/my file')
        self.made(3, THREE)
        shutil.rmtree('images')
        said = self.run_tool('build', '--images', 'old/init_boot.img', code=1)
        self.assertIn('init_boot on the phone is not ZTE\'s original of build 2026.1, root has changed it', said)
        self.assertIn('The original isn\'t in old/init_boot.img either', said)
        self.assertIn('nowhere doesn\'t exist', self.run_tool('build', '--images', 'nowhere', code=1))

    def test_goes_on_from_earlier_images(self):
        os.rename('packages/a.zip', 'a.zip')
        self.run_tool('build')
        (self.phone / 'getprop.txt').unlink()
        os.rename('a.zip', 'packages/a.zip')
        self.run_tool('build')
        self.made(3, THREE)
        self.assertIn('is there already', self.run_tool('build', code=1))

    def test_folder_in_the_way(self):
        self.run_tool('build', '--keep', '--only', 'vbmeta')
        shutil.rmtree('images/2026.3')
        self.assertIn('images/2026.2 is there already', self.run_tool('build', code=1))
        self.assertNotIn('dd if=/dev/block/mapper/system_b', self.log().replace(str(self.phone), ''))

    def test_packages_that_are_not_needed(self):
        self.put('packages', {'c.zip': make_package(ONE, build=1, post_build_incremental='2020.1')})
        self.assertIn('Not used, because it doesn\'t lead to IN_XV1.0.0B03', self.run_tool('build'))

    def test_package_that_lacks_something(self):
        self.put('packages', {'c.zip': make_package(images(1, ('vbmeta', 'init_boot', 'system')), build=1)})
        self.assertIn('There is no image of product from build 2026.1.', self.run_tool('build', code=1))

    def test_phone_already_updated(self):
        """The phone runs a version in the middle of the packages"""
        self.properties({**PROPERTIES, 'ro.build.version.incremental': '2026.2'})
        for name, image in TWO.items():
            next(self.phone.glob(f'dev/block/*/{name}_b')).write_bytes(image)
        self.run_tool('build')
        self.made(3, THREE)
        self.properties({**PROPERTIES, 'ro.build.version.incremental': '2026.7'})
        shutil.rmtree('images')
        self.assertIn('The phone runs build 2026.7', self.run_tool('build', code=1))

    def test_wrong_old_image(self):
        (self.phone / 'dev/block/mapper/system_b').write_bytes(ONE['system'].replace(b'build', b'BUILD'))
        self.assertIn('system on the phone is not ZTE\'s original', self.run_tool('build', code=1))
        self.put('old', {f'{name}.img': image for name, image in ONE.items()})
        self.put('old', {'system.img': b'\x3a\xff\x26\xed'})
        (self.phone / 'getprop.txt').unlink()
        shutil.rmtree('images')
        said = self.run_tool('build', '--images', 'old', code=1)
        self.assertIn('There is no image of system from build 2026.1 in old. old/system.img is a sparse image', said)
        self.assertFalse(Path('images').exists())

    def test_wrong_result(self):
        with mock.patch.dict(os.environ, BREAK='init_boot'):
            said = self.run_tool('build', code=1)
        self.assertIn('init_boot doesn\'t come out with the checksum', said)
        self.assertEqual({p.stem for p in Path('images/2026.2.part').glob('*.img')}, {'vbmeta'})
        self.assertFalse(Path('images/2026.2').exists())
        self.put('images/2026.2.part', {'left.img': b'from the run before'})
        self.run_tool('build', '--keep')
        self.made(2, TWO)
        self.made(3, THREE)

    def test_changed_by_root(self):
        (self.phone / 'dev/block/by-name/init_boot_b').write_bytes(b'patched' * 99)
        said = self.run_tool('build', code=1)
        self.assertIn('root has changed it', said)
        for name, data in (
            ('data/magisk_backup_1/boot.img.gz', gzip.compress(ONE['init_boot'] + bytes(7))),
            ('data/adb/ksu/ksun_backup_1', ONE['init_boot'] + bytes(7)),
        ):
            path = self.phone / name
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            self.assertIn('its original was found', self.run_tool('build'))
            self.made(3, THREE)
            shutil.rmtree('images')
            path.unlink()

    def test_verified_boot_switched_off(self):
        old = dict(ONE, vbmeta=b'AVB0' + bytes(200))
        self.put('packages', {'b.zip': make_package(TWO, old)})
        os.remove('packages/a.zip')
        (self.phone / 'dev/block/by-name/vbmeta_b').write_bytes(b'AVB0' + bytes(119) + b'\3' + bytes(80))
        self.put('packages', {'b.zip': make_package(dict(TWO, vbmeta=old['vbmeta'] + b'new'), old)})
        self.run_tool('build')
        self.made(2, dict(TWO, vbmeta=old['vbmeta'] + b'new'))

    def test_no_root(self):
        (self.phone / 'rooted').unlink()
        self.assertIn('no root', self.run_tool('build', code=1))
        (self.phone / 'getprop.txt').unlink()
        said = self.run_tool('build', code=1)
        self.assertIn('There is no image of system, vbmeta, product, init_boot from build 2026.1.', said)
        self.assertIn('Such images can come from the rooted phone', said)
        self.assertIn('no devices', said)

    def test_partitions_of_one_phone(self):
        for name in (
            'nvram',
            'nvdata',
            'persist',
            'modemst1',
            'modemst2_a',
            'protect1',
            'proinfo',
            'frp',
            'fsg',
            'seccfg',
            'l_fixnv1_a',
            'userdata',
            'metadata',
            'ztecfg',
            'dram_para',
            'otp',
            'flashinfo',
            'md_sec',
            'sec1',
            'nvcfg',
        ):
            self.assertIn('belongs to this one phone', self.run_tool('build', '--only', name, code=1))
        for name in (
            'boot',
            'modem',
            'preloader_raw',
            'l_modem',
            'l_deltanv_a',
            'splash',
            'vbmeta_system',
            'mcupm',
            'dpm',
        ):
            self.assertIsNone(tool.PERSONAL.fullmatch(name), name)
        old, new = dict(ONE, persist=b'private'), dict(TWO, persist=b'private too')
        (self.phone / 'dev/block/by-name/persist_b').write_bytes(b'private')
        shutil.rmtree('packages')
        self.put('packages', {'b.zip': make_package(new, old), 'otacerts.zip': ZTE.certificates()})
        self.assertIn('Left out, because they belong to one single phone: persist', self.run_tool('build'))
        self.made(2, TWO)
        self.assertNotIn('persist', self.log())

    def test_only_some_partitions(self):
        self.run_tool('build', '--only', 'init_boot,vbmeta')
        self.made(3, {name: THREE[name] for name in ('init_boot', 'vbmeta')})
        self.assertNotIn('system_b', self.log())
        self.assertIn('has no partition boot', self.run_tool('build', '--only', 'boot', code=1))

    def test_package_with_some_partitions(self):
        """Such a package leaves the other partitions as they are"""
        some = make_package({'system': THREE['system']}, {'system': TWO['system']}, 3, partial=True)
        self.put('packages', {'a.zip': some})
        self.run_tool('build')
        self.made(3, dict(TWO, system=THREE['system']))
        # The same if the run was stopped after the version in between
        shutil.rmtree('images')
        with mock.patch.object(tool.shutil, 'copyfile', side_effect=OSError('no space left')):
            self.assertIn('no space left', self.run_tool('build', code=1))
        self.assertEqual({p.name for p in Path('images').glob('*3*')}, {'2026.3.part'})
        self.run_tool('build')
        self.made(3, dict(TWO, system=THREE['system']))
        # Without the version in between there is nothing to take the others from
        shutil.rmtree('images')
        self.put('old', {'system.img': TWO['system'], 'vbmeta.img': TWO['vbmeta']})
        said = self.run_tool('build', '--images', 'old')
        self.assertIn('a.zip brings only some partitions. Missing here: vbmeta, init_boot, product.', said)
        os.remove('packages/b.zip')
        shutil.rmtree('images')
        self.assertIn('those that no package here names', self.run_tool('build', '--images', 'old'))

    def test_only_proven_images_are_taken_over(self):
        """Somebody has changed the images of the version in between, or put others beside them"""
        self.put(
            'packages', {'a.zip': make_package({'system': THREE['system']}, {'system': TWO['system']}, 3, partial=True)}
        )
        self.run_tool('build', '--keep')
        shutil.rmtree('images/2026.3')
        self.put(
            'images/2026.2', {'init_boot.img': b'patched', 'product.img': TWO['product'][:-9], 'nvram.img': b'IMEI'}
        )
        self.assertIn('Missing here: init_boot, product.', self.run_tool('build'))
        self.made(3, {'vbmeta': TWO['vbmeta'], 'system': THREE['system']})

    def test_partition_that_is_gone(self):
        less = {name: image for name, image in THREE.items() if name != 'product'}
        self.put('packages', {'a.zip': make_package(less, TWO, 3)})
        self.assertIn('No longer in this version: product.', self.run_tool('build'))
        self.made(3, less)

    def test_dump_with_partitions_of_one_phone(self):
        """They aren't even opened when the tool looks for an image by its checksum"""
        self.put('old', {f'{name}.bin': image for name, image in ONE.items()})
        self.put('old', {'system.bin': b'other' * 99, 'x.bin': ONE['system']})
        self.put('old', {'nvram.bin': b'IMEI' * 999, 'persist_a.img': b'private' * 999})
        with mock.patch.object(tool, 'hash_of', wraps=tool.hash_of) as read:
            self.run_tool('build', '--images', 'old')
        names = {Path(call.args[0]).name for call in read.call_args_list}
        self.assertLessEqual({'vbmeta.bin', 'system.bin', 'x.bin'}, names)
        self.assertFalse(names & {'nvram.bin', 'persist_a.img'})

    def test_other_files(self):
        shutil.rmtree('packages')
        self.assertIn('no package in packages', self.run_tool('build', code=1))
        self.put(
            'packages',
            {'a.zip': make_zip({'system.new.dat.br': b'', 'META-INF/com/google/android/updater-script': b''})},
        )
        self.assertIn('isn\'t an update for a phone with A/B slots', self.run_tool('build', code=1))
        for strange in (
            b'',
            b'text',
            make_package(TWO)[:300],
            make_zip({'payload.bin': b'CrAU' + bytes(99)}),
            make_package(TWO, ONE, pre_build_incremental=''),
        ):
            self.put('packages', {'a.zip': strange})
            self.run_tool('build', code=1)
        self.put('packages', {'a.zip': make_package(TWO, key=STRANGER), 'otacerts.zip': ZTE.certificates()})
        self.assertIn('not signed by somebody who may', self.run_tool('build', code=1))
        self.assertIn('Nobody has checked who signed', self.run_tool('build', '--unsigned'))

    def test_kind_that_the_extractor_does_not_know(self):
        self.put('packages', {'b.zip': make_package(TWO, ONE, kind=14)})
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(tool.main(['build']), 1)
        self.assertIn('doesn\'t know yet', said.getvalue())
        self.run_tool('build')
        self.made(3, THREE)

    def test_phone_is_only_read(self):
        self.run_tool('build')
        allowed = (
            r'''exec-out cat /system/etc/security/otacerts.zip|shell (getprop|id -u|su -c 'id -u'|'''
            r'''su -c 'for d in [\w/ -]+; do \[ -e \$d \] && echo \$d && break; done')|'''
            r'''exec-out su -c 'dd if=[\w/-]+ bs=\d+ count=\d+ 2>/dev/null\''''
        )
        for line in self.log().splitlines():
            self.assertRegex(line.replace(str(self.phone), ''), f'^({allowed})$')


# ----------------------------------------------------------------------------------------------------------------------
# Images instead of a phone


PROGRAMS_PATH = os.environ['PATH'] + ':/usr/sbin:/sbin'
MAKERS = {name: shutil.which(name, path=PROGRAMS_PATH) for name in ('mke2fs', 'debugfs', 'mkfs.erofs')}


def make_filesystem(files, maker, *options):
    """An image with these files, made by the program that is usual for it"""
    with tempfile.TemporaryDirectory() as home:
        image = Path(home, 'image')
        for path, data in files.items():
            place = Path(home, 'files' + path)
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_bytes(data)
        if maker == 'mke2fs':
            words = ['-q', '-t', 'ext4', '-b', '4096', *options, '-d', f'{home}/files', image, '8M']
        else:
            words = ['--quiet', *options, image, f'{home}/files']
        subprocess.run([MAKERS[maker], *words], check=True, capture_output=True)
        return image.read_bytes()


def make_super(*lists):
    """A dump of super with a list of partitions for each slot, and every partition in two places"""
    blobs, metadata = b'', b''
    for partitions in lists:
        names = extents = b''
        for i, (name, image) in enumerate(partitions.items()):
            half = len(image) // 1024 * 512
            names += struct.pack('<36sIIII', name.encode(), 1, i * 2, 2, 0)
            for data in (image[half:], image[:half]):  # what comes first lies behind
                blobs += data
            begin = 2048 + (len(blobs) - len(image)) // 512
            extents += struct.pack('<QIQI', half // 512, 0, begin + (len(image) - half) // 512, 0)
            extents += struct.pack('<QIQI', (len(image) - half) // 512, 0, begin, 0)
        tables = ((0, len(partitions), 52), (len(names), len(partitions) * 2, 24), (0, 0, 48), (0, 0, 64))
        head = struct.pack('<IHHI32sI', 0x414C5030, 10, 2, 256, b'', len(names + extents))
        head += hashlib.sha256(names + extents).digest() + b''.join(struct.pack('<III', *table) for table in tables)
        metadata += (summed(head.ljust(256, b'\0'), 12) + names + extents).ljust(65536, b'\0')
    geometry = summed(struct.pack('<II32sIII', 0x616C4467, 52, b'', 65536, len(lists), 4096), 8).ljust(4096, b'\0')
    return (bytes(4096) + geometry * 2 + metadata).ljust(2048 * 512, b'\0') + blobs


def summed(data, at):
    """The same with its own checksum at this place"""
    return data[:at] + hashlib.sha256(data).digest() + data[at + 32 :]


class Reading(unittest.TestCase):
    """The filesystems that images can have"""

    FILES = {
        '/empty': b'',
        '/one': b'1',
        **{f'/deep/er/{size}': random.randbytes(size) for size in (4095, 4096, 4097, 99999)},
        '/deep/text': b''.join(b'line %d of a long text\n' % (i * i) for i in range(30000)),
        '/deep/runs': b'a' * 99999 + random.randbytes(5000) + b'bc' * 70000 + bytes(300000),
        **{f'/many/{i} {"x" * 60}': str(i).encode() * i for i in range(400)},
    }

    def compare(self, image):
        files = tool.Filesystem.of(io.BytesIO(image))
        for path, data in self.FILES.items():
            self.assertEqual(files.read(path), data, path)
        self.assertEqual(files.names('/many'), sorted(path[6:] for path in self.FILES if path.startswith('/many/')))
        for absent in ('/none', '/none/at/all', '/deep/none'):
            self.assertIsNone(files.read(absent))
            self.assertEqual(files.names(absent), [])
        return files

    @unittest.skipUnless(MAKERS['mke2fs'], 'needs e2fsprogs')
    def test_ext4(self):
        for options in ((), ('-O', '^64bit'), ('-O', '^has_journal', '-I', '128', '-g', '256')):
            with self.subTest(options):
                self.compare(make_filesystem(self.FILES, 'mke2fs', *options))

    @unittest.skipUnless(MAKERS['mke2fs'], 'needs e2fsprogs')
    def test_ext4_with_holes(self):
        """So many pieces that their list needs blocks of its own"""
        with tempfile.TemporaryDirectory() as home:
            Path(home, 'files').mkdir()
            with open(Path(home, 'files/holes'), 'wb') as file:
                for i in range(0, 900, 2):
                    file.seek(i * 4096)
                    file.write(b'%d' % i * 1000)
            with open(Path(home, 'files/reserved'), 'wb') as file:
                file.truncate(16384)
            data = Path(home, 'files/holes').read_bytes()
            words = ['-q', '-t', 'ext4', '-b', '4096', '-d', f'{home}/files', f'{home}/image', '8M']
            subprocess.run([MAKERS['mke2fs'], *words], check=True, capture_output=True)
            # Blocks that belong to a file, but that nothing was written to yet
            words = ['-w', '-R', 'fallocate /reserved 0 3', f'{home}/image']
            subprocess.run([MAKERS['debugfs'], *words], check=True, capture_output=True)
            image = bytearray(Path(home, 'image').read_bytes())
            files = tool.Filesystem.of(io.BytesIO(image))
            self.assertEqual(files.read('/holes'), data)
            self.assertEqual(files.read('/reserved'), bytes(16384))
            # A list that names itself as the next one
            block = next(i for i in range(0, len(image), 4096) if image[i : i + 2] == b'\x0a\xf3')
            image[block : block + 24] = struct.pack('<4HIIIHH', 0xF30A, 1, 340, 1, 0, 0, block // 4096, 0, 0)
            self.assertRaises(ValueError, tool.Filesystem.of(io.BytesIO(image)).read, '/holes')

    @unittest.skipUnless(MAKERS['mkfs.erofs'], 'needs erofs-utils')
    def test_erofs(self):
        for options in ((), ('-zlz4hc',), ('-zlz4', '-Elegacy-compress'), ('-zlz4hc', '-C65536'), ('-T0', '-zlz4hc')):
            with self.subTest(options):
                self.compare(make_filesystem(self.FILES, 'mkfs.erofs', *options))

    @unittest.skipUnless(MAKERS['mkfs.erofs'], 'needs erofs-utils')
    def test_erofs_of_an_unknown_kind(self):
        """A file is read rightly or refused, never read wrongly"""
        for option in ('-Eztailpacking', '-Eall-fragments', '-Ededupe', '-b16384', '-zdeflate'):
            with self.subTest(option):
                words = [option] if option.startswith('-z') else ['-zlz4hc', option]
                files = tool.Filesystem.of(io.BytesIO(make_filesystem(self.FILES, 'mkfs.erofs', *words)))
                for path, data in self.FILES.items():
                    with contextlib.suppress(ValueError):
                        self.assertEqual(files.read(path), data, path)

    def test_damaged_archives(self):
        """Certificates and updater come from a file that can be damaged anywhere"""
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, 'w', zipfile.ZIP_DEFLATED) as archive:
            for data in ZTE.certificates(), updater('https://dms.ztems.com'):
                with zipfile.ZipFile(io.BytesIO(data)) as plain:
                    for name in plain.namelist():
                        archive.writestr(name, plain.read(name))
        good = packed.getvalue()
        self.assertEqual(tool.read_keys(good, ''), tool.read_keys(ZTE.certificates(), ''))
        self.assertEqual(tool.Login.of(good).server, 'https://dms.ztems.com/dm')
        for _ in range(2000):
            bad = bytearray(good)
            bad[random.randrange(len(bad))] ^= 1 << random.randrange(8)
            with contextlib.suppress(tool.Trouble):
                tool.read_keys(bad, '')
            with contextlib.suppress(tool.Trouble):
                tool.Login.of(bad)
        for strange in ('http://[', 'http://a:b', 'dms', ''):
            self.assertRaises(tool.Trouble, tool.Login.of, updater(strange))

    def test_archives_that_unpack_to_a_lot(self):
        large = io.BytesIO()
        with zipfile.ZipFile(large, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name in 'cert.pem', 'assets/tree/tree.xml', 'assets/config/zdm.xml':
                archive.writestr(name, bytes(60 << 20))
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        for parse in lambda data: tool.read_keys(data, ''), tool.Login.of:
            self.assertRaises(tool.Trouble, parse, large.getvalue())
        self.assertLess(tracemalloc.get_traced_memory()[1], 20 << 20)

    def test_damaged_packs(self):
        for bad in (b'', b'\xf0', b'\x10a', b'\x10a\x05\x00', b'\x10a\x00\x00'):
            self.assertRaises((ValueError, IndexError), tool.unpack_lz4, bad, 100)


@unittest.skipUnless(MAKERS['mke2fs'], 'needs e2fsprogs')
class WithoutPhone(Base):
    """A folder with images is enough for every command"""

    def setUp(self):
        super().setUp()
        (self.phone / 'getprop.txt').unlink()
        self.old = self.version('OS1', '1001')
        self.new = {name: image + b'more' * 128 for name, image in self.old.items()}
        self.server.offers = {
            'OS1_IN_XV1.0.0B01_VAR': ('IN_XV1.0.0B01_TO_IN_XV1.0.0B02', make_package(self.new, self.old), 'OS2')
        }
        self.where = '--images', 'base', '--server', self.server.address + '/dm'

    def version(self, shown, built, **more):
        """The images of a version, with system and vendor as they are on a phone"""
        told = {k: v for k, v in PROPERTIES.items() if 'build' in k and 'fingerprint' not in k}
        told.update({'ro.build.display.id': shown, 'ro.build.date.utc': built, 'ro.product.system.model': 'X1'})
        system = {
            '/system/build.prop': '\n'.join(f'{k}={v}' for k, v in told.items()).encode(),
            '/system/etc/security/otacerts.zip': ZTE.certificates(),
            '/system/priv-app/a_dm/shop.apk': updater('http://shop', name='com.zte.zdm.app'),
            '/system/priv-app/dm/dm.apk': updater(self.server.address),
            '/system/priv-app/dm/oat/dm.odex': b'',
            **{
                f'/system/carrier/projects/{name}/prop_fixed.txt': f'ro.oem.key1={name} \n{text}'.encode()
                for name, text in (
                    ('ABC', 'ro.build.display.id=O0 '),
                    ('OTHER', 'ro.build.display.id=OS1X'),
                    ('VAR', ''),
                )
            },
        }
        vendor = {
            '/build.prop': b'ro.vendor.feature.zte_feature_transform=true\nro.build.display.id=VENDOR\n'
            b'ro.product.vendor.device=X1DEV\nro.vendor.build.fingerprint=zte/X1-EEA/X1DEV:16/1'
        }
        return {
            'vbmeta': f'vbmeta of {shown}'.encode() * 99,
            'system': make_filesystem({**system, **more}, 'mke2fs'),
            'vendor': make_filesystem(vendor, 'mke2fs'),
        }

    def untouched(self):
        """Nobody has even looked for a phone"""
        self.assertFalse((self.phone / 'log').exists())

    def test_every_command(self):
        self.put('base', {'a.img': self.old['vbmeta'], 'b': self.old['system'], 'c.bin': self.old['vendor']})
        said = self.run_tool('check', *self.where)
        self.assertIn('These images serve 3 sales variants', said)
        self.assertIn('nothing for OS1X_IN_XV1.0.0B01_OTHER\n  found for OS1_IN_XV1.0.0B01_VAR\n', said)
        next_step = 'download --software OS1_IN_XV1.0.0B01_VAR --images base'
        self.assertIn(f'Next: python3 zte-full-images.py {next_step}\n', said)
        asked = [f'{v}{w}' for v in ('OS1_IN_XV1.0.0B01_VAR', 'OS2_IN_XV1.0.0B02_VAR') for w in ('_SDCARD', '')]
        self.assertEqual([a for a in self.server.asked if 'OTHER' not in a], asked)
        self.server.asked.clear()
        self.run_tool(*next_step.split(), *self.where[2:], '--into', 'other place')
        self.assertEqual(self.server.asked, asked)
        self.assertIn('Next: python3 zte-full-images.py build --images base', self.run_tool('download', *self.where))
        self.assertFalse(Path('packages/otacerts.zip').exists(), 'only a phone may leave this file')
        said = self.run_tool('build', '--images', 'base')
        self.assertIn('was only compared with base/b, not with a phone', said)
        self.made(2, self.new)
        self.untouched()

    def test_super(self):
        """Lists can be out of date: they name an old system, or the present one without its end and so no updater"""
        older = self.version('OS0', '1000')
        without_end = self.version('OS1', '1001', **{'/system/priv-app/dm/dm.apk': b''})
        private = make_filesystem({'/build.prop': b'ro.vendor.feature.cust_name=PRIVATE'}, 'mke2fs')
        now = {'persist_a': private, 'system_b': self.old['system'], 'vendor_b': self.old['vendor']}
        dump = make_super(
            {'system_a': older['system'], 'vendor_a': b'no longer here' * 512},
            {'system_a': without_end['system']},
            now,
        )
        self.put('base', {'super.img': dump, 'vbmeta_b.img': self.old['vbmeta'], 'nvram.img': b'private'})
        self.put('packages', {'a.zip': make_package(self.new, self.old)})
        self.assertIn('(2026.2)', self.run_tool('check', *self.where))
        self.assertNotIn('PRIVATE', ''.join(self.server.received))
        self.assertIn('Taking system_b', self.run_tool('build', '--images', 'base', '--keep'))
        self.made(2, self.new)
        kept = {path.name: path.read_bytes() for path in Path('images/2026.1.taken').iterdir()}
        self.assertEqual(kept, {f'{name}.cut': self.old[name] for name in ('system', 'vendor')})
        shutil.rmtree('images')
        self.run_tool('build', '--images', 'base')
        self.assertEqual([p.name for p in Path('images').iterdir()], ['2026.2'])
        self.put('base', {'super.img': dump[:-600000]})
        self.assertIn('gave only', self.run_tool('build', '--images', 'base', '--into', 'again/images', code=1))
        self.put('base', {'super.img': dump[:12300]})
        self.assertIn('is damaged', self.run_tool('check', *self.where, code=1))
        # What isn't there is said before anything is copied
        self.put('base', {'super.img': dump, 'vbmeta_b.img': b'changed' * 999})
        said = self.run_tool('build', '--images', 'base', '--into', 'third/images', code=1)
        self.assertIn('There is no image of vbmeta from build 2026.1 in base', said)
        self.assertFalse(Path('third/images').exists())
        self.untouched()

    def test_damaged_list_of_super(self):
        dump = make_super({'system_a': b'x' * 4096})
        for bit in (*range(4096 * 8, 4148 * 8, 7), *range(12288 * 8, 12420 * 8, 7), *range(12544 * 8, 12644 * 8, 7)):
            image = io.BytesIO(dump)
            image.name = 'super'
            image.getbuffer()[bit // 8] ^= 1 << bit % 8
            with self.subTest(bit), contextlib.suppress(tool.Trouble):
                self.assertEqual([*tool.partitions_in(image)], [])

    def test_phone_on_the_cable(self):
        """It has nothing to do with the dump"""
        self.properties({**PROPERTIES, 'ro.product.device': 'Y2DEV', 'ro.build.date.utc': '9999'})
        self.put('base', self.old)
        self.run_tool('download', *self.where)
        self.run_tool('build', '--images', 'base')
        self.made(2, self.new)
        shutil.rmtree('images')
        os.remove('base/vbmeta')
        self.assertIn('no image of vbmeta', self.run_tool('build', '--images', 'base', code=1))
        self.untouched()
        # Unless the dump can't be read
        self.put('base', {'system': b'\x3a\xff\x26\xed' + bytes(9999)})
        said = self.run_tool('build', '--images', 'base', code=1)
        self.assertIn('base/system is a sparse image, simg2img turns it into a plain one. So the phone on the', said)
        self.assertIn('but the phone on the cable is Y2DEV', said)

    def test_files_of_another_phone(self):
        """They are compared with the packages, and not the phone on the cable"""
        self.properties({**PROPERTIES, 'ro.product.device': 'Y2DEV'})
        lines = {**PROPERTIES, 'ro.product.device': '', 'ro.product.vendor.device': 'X1DEV'}
        self.put(
            '.',
            {
                'props': '\n'.join(f'{k}={v}' for k, v in lines.items() if v).encode(),
                'app': updater(self.server.address),
                'certs': ZTE.certificates(),
            },
        )
        files = '--props', 'props', '--updater', 'app', '--certificates', 'certs'
        self.run_tool('download', *files)
        self.server.offers['OS1_IN_XV1.0.0B01_VAR'] = 'A_TO_B', make_package(self.new, self.old, pre_device='Z3'), ''
        self.assertIn('is made for Z3, but props is X1DEV', self.run_tool('download', *files, code=1))
        self.untouched()

    def test_complete_package_beside_a_part_of_a_dump(self):
        self.put('base', {name: self.old[name] for name in ('system', 'vendor')})
        self.put('packages', {'a.zip': make_package(self.new, self.old)})
        self.assertIn('no image of vbmeta', self.run_tool('build', '--images', 'base', code=1))
        self.put('packages', {'b.zip': make_package(self.old, build=1)})
        self.run_tool('build', '--images', 'base')
        self.made(2, self.new)

    def test_dump_of_both_slots(self):
        """The other slot holds the small images of a newer version, for an update that waited for a restart"""
        small = {f'p{i}': b'%d' % i * (i + 9) for i in range(12)}
        one, two = {**self.old, **small}, {**self.new, **{name: image + b'2' for name, image in small.items()}}
        three = {name: image + b'3' for name, image in two.items()}
        self.put('base', {f'{name}_a.img': image for name, image in one.items()})
        self.put('base', {f'{name}_b.img': two[name] for name in small})
        self.put('packages', {'a.zip': make_package(two, one), 'b.zip': make_package(three, two, 3)})
        self.run_tool('build', '--images', 'base')
        self.made(3, three)

    def test_only_servers_of_zte(self):
        self.put('base', self.old)
        said = self.run_tool('check', '--images', 'base', code=1)
        self.assertIn(f'asks {self.server.address}/dm, which is no server of ZTE', said)
        self.assertFalse(self.server.received)

    def test_packages_for_other_images(self):
        self.put('base', self.old)
        self.put('packages', {'a.zip': make_package(self.new, self.old, key=STRANGER)})
        self.assertIn('not signed by somebody who may', self.run_tool('build', '--images', 'base', code=1))
        self.put('packages', {'a.zip': make_package({'vbmeta': b'x' * 99}, {'vbmeta': b'x'})})
        said = self.run_tool('build', '--images', 'base', code=1)
        self.assertIn('There is no image of vbmeta from build 2026.1 in base', said)
        self.put('packages', {'a.zip': make_package(self.new, build=0)})
        self.assertIn('leads back to an older version', self.run_tool('build', '--images', 'base', code=1))
        self.put('packages', {'a.zip': make_package(self.new, build=9, pre_device='Y2DEV')})
        said = self.run_tool('build', '--images', 'base', code=1)
        self.assertIn('is made for Y2DEV, but base/system is X1DEV', said)
        self.put('packages', {'a.zip': make_package(self.new, build=9, post_build='zte/X1-UN/X1DEV:16/9')})
        said = self.run_tool('build', '--images', 'base')
        self.assertIn('CAREFUL: these images are made for zte/X1-UN/X1DEV, but base/system is zte/X1-EEA/X1DEV', said)

    def test_images_that_say_nothing(self):
        self.put('base', {'system.img': b'\x3a\xff\x26\xed' + bytes(9999), 'vendor.img': self.old['vendor']})
        said = self.run_tool('check', *self.where, code=1)
        self.assertIn('no image of system in base', said)
        self.assertIn('base/system.img is a sparse image', said)
        self.put('base', {'system.img': self.old['system'][:200000]})
        self.assertIn('base/system.img can\'t be read', self.run_tool('download', *self.where, code=1))
        self.put('base', {'system.img': self.old['system'], 'vendor.img': b''})
        self.assertIn('no image of vendor in base', self.run_tool('check', *self.where, code=1))
        self.assertIn('nowhere doesn\'t exist', self.run_tool('check', '--images', 'nowhere', code=1))
        self.untouched()

    def test_updater_that_is_not_there(self):
        without = self.version('OS1', '1001', **{'/system/priv-app/dm/dm.apk': b'not an app'})
        self.put('base', without)
        self.assertIn('base/system doesn\'t have com.zte.zdm', self.run_tool('check', *self.where, code=1))
        self.put('.', {'app': updater(self.server.address)})
        self.assertIn('(2026.2)', self.run_tool('check', *self.where, '--updater', 'app'))


if __name__ == '__main__':
    unittest.main()
