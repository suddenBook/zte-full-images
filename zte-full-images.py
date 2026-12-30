#!/usr/bin/env python3
#
# SPDX-License-Identifier: Apache-2.0
#
"""Makes complete stock images of a newer version for ZTE, nubia and REDMAGIC phones, whose update server gives only
incremental packages.

  check      asks ZTE's server which packages lead from the version on the phone to the newest one
  download   loads these packages and checks who has signed them
  build      puts them onto the images of the present version and compares every new image with ZTE's checksum

Everything happens on this computer. The phone is only read: its version, the name and password that are built into its
updater, and for build the images of the present version. Whoever has these images already can name them with --images,
and then no phone is needed. Nothing is flashed.
"""

import argparse
import base64
import contextlib
import dataclasses
import functools
import gzip
import hashlib
import html
import http.client
import io
import itertools
import os
import platform
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib
from pathlib import Path
from xml.sax.saxutils import escape

try:
    import fcntl
except ImportError:
    sys.exit('This tool needs Linux.')

NAME = 'zte-full-images'
HELP = f'https://github.com/suddenBook/{NAME}/blob/main/docs/help.md'
UPDATER = 'com.zte.zdm'  # ZTE's updater app, on every phone that asks the server used here

# Android's own program for update packages. LineageOS builds it for everybody and keeps it in a public repository.
EXTRACTOR = (
    'https://raw.githubusercontent.com/LineageOS/android_prebuilts_extract-tools/'
    'aaeb969a477321411279c03799f45ae9f94f770b/linux-x86/bin/ota_extractor'
)
EXTRACTOR_HASH = '7cf65d6c557cc6e761082e88aa225123d445be26dd1a18f618f87c142afaff8c'
EXTRACTOR_KINDS = 13  # the newest kind of operation in a package that it knows, LZ4DIFF_PUFFDIFF

# Partitions that belong to one single phone: IMEI, serial numbers, calibration, keys, state of the lock, the owner's
# data. They are never read and never made, whoever names them. ZTE's packages name none of them.
PERSONAL = re.compile(
    r'''(
    proinfo | nvram | nvdata | nvcfg | protect\w* | seccfg | dram_para | md_sec | sec1 | otp | flashinfo |  # MediaTek
    modemst\w* | fsg | fsc | ssd | devinfo | keystore | secdata | ddr | cdt |                               # Qualcomm
    prodnv | miscdata | (\w+_)?(fix|runtime)nv\d? |                                                         # Unisoc
    persist\w* | ztecfg | blackbox | frp | misc | para | metadata | userdata
    )(_[ab])?''',
    re.VERBOSE,
)

PAUSE = 5  # seconds between two questions to ZTE's server
TRIES = (2, 10, 30)  # seconds to wait before the next try when a connection breaks
SMALL = 1 << 20  # bytes, more than any message, descriptor or list of properties needs
STEPS = 30  # versions that may follow one another
SUPER, SPARSE = b'gDla', b'\x3a\xff\x26\xed'  # how a dump of super (from byte 4096 on) and a sparse image begin
WITHOUT_TLS = ()  # hosts that may be asked without encryption, only for the tests


class Trouble(Exception):
    """What went wrong, in words for the person at the keyboard"""


def say(text='', end='\n', to=None):
    """Prints a text. What a server or a package says could hold control characters, which a terminal would obey."""
    print(''.join(c if c.isprintable() or c == '\n' else '?' for c in text), end=end, file=to, flush=True)


# ----------------------------------------------------------------------------------------------------------------------
# The phone


class Adb:
    """The phone on the cable, which is only read"""

    name = 'the phone on the cable'
    proof = 'The packages are signed with a key that the phone trusts.'
    variants = ({},)  # it knows which one it is

    def __init__(self, serial=None):
        self.program = ['adb', *(['-s', serial] if serial else [])]
        self.as_root = None
        self.properties = properties(self.shell('getprop'))
        self.build = self.properties.get('ro.build.version.incremental', '')
        self.slot = self.properties.get('ro.boot.slot_suffix', '')
        if not self.slot:
            raise Trouble('This phone has no A/B slots. Its updates are of another kind, which this tool can\'t read.')

    def run(self, *words, check=True):
        try:
            done = subprocess.run([*self.program, *words], stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        except FileNotFoundError:
            raise Trouble('adb isn\'t installed. It is part of Android\'s SDK Platform-Tools.') from None
        except subprocess.TimeoutExpired:
            raise Trouble('The phone doesn\'t answer.') from None
        if check and done.returncode:
            fault = (done.stderr or done.stdout).decode(errors='replace').strip()[:300]
            raise Trouble(f'adb can\'t read the phone: {fault}' + ' (--serial names one)' * ('more than one' in fault))
        return done.stdout

    def shell(self, command, check=True):
        return self.run('shell', command, check=check).decode(errors='replace')

    def archive(self, path):
        """A ZIP file from the phone"""
        data = self.run('exec-out', f'cat {path}')
        if not data.startswith(b'PK'):
            raise Trouble(f'The phone doesn\'t give {path}.')
        return data

    def updater(self):
        """The updater app"""
        path = self.shell(f'pm path {UPDATER}', check=False).partition('package:')[2].partition('\n')[0].strip()
        if not path:
            raise Trouble(
                f'This phone doesn\'t have {UPDATER}, the updater of ZTE\'s newer phones. How the updates of other '
                'updaters are asked for, this tool doesn\'t know.'
            )
        return self.archive(path)

    def certificates(self):
        """The keys that may sign its updates"""
        return self.archive('/system/etc/security/otacerts.zip')

    def rom(self):
        """A part of the version that only some phones have"""
        return properties(self.shell('cat /system/etc/fota.conf 2>/dev/null', check=False)).get('ROM', '')

    def root(self, command):
        """A command as root"""
        if self.as_root is None:
            self.as_root = next(
                (way for way in ('{}', "su -c '{}'") if self.shell(way.format('id -u'), check=False).strip() == '0'),
                None,
            )
        if self.as_root is None:
            raise Trouble(
                'adb has no root on this phone. If the phone is rooted, allow it for "Shell" in Magisk or KernelSU. '
                'Otherwise the images of its version have to come from somewhere else (--images, or a complete '
                'package).'
            )
        return self.as_root.format(command)

    def read(self, name, size, path):
        """Writes the first bytes of a partition of the running slot into a file and returns their checksum"""
        places = ' '.join(f'/dev/block/{folder}/{name}{self.slot}' for folder in ('mapper', 'by-name'))
        device = self.shell(
            self.root(f'for d in {places}; do [ -e $d ] && echo $d && break; done'), check=False
        ).strip()
        if not device:
            raise Trouble(f'The phone has no partition {name}.')
        command = self.root(f'dd if={device} bs=1048576 count={-(-size >> 20)} 2>/dev/null')
        with subprocess.Popen(
            [*self.program, 'exec-out', command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                return copy(process.stdout, 'The phone', name, size, path)
            finally:
                process.kill()

    def kept(self):
        """The original boot images that Magisk, KernelSU and KernelSU Next keep when they change them"""
        names = self.shell(
            self.root('ls /data/magisk_backup_*/*.img.gz /data/adb/ksu/ksu*_backup_* 2>/dev/null'), check=False
        )
        for name in names.split():
            data = self.run('exec-out', self.root(f'cat {name}'))
            try:
                yield gzip.decompress(data) if name.endswith('.gz') else data
            except (OSError, EOFError, zlib.error):
                pass


def properties(text):
    """The properties in the output of getprop, or in a build.prop"""
    lines = (re.match(r'\[(.+?)\]: \[(.*)\]$|([\w.-]+)=(.*)', line.strip()) for line in text.splitlines())
    return {line[1] or line[3]: (line[2] or line[4] or '').strip() for line in lines if line}


def at_run_time(found):
    """Properties from build.prop, with two that a phone puts together only when it starts"""
    for name, *others in (
        ('ro.product.device', 'ro.product.vendor.device', 'ro.product.system.device'),
        ('ro.build.fingerprint', 'ro.vendor.build.fingerprint', 'ro.system.build.fingerprint'),
    ):
        found.setdefault(name, next((found[other] for other in others if found.get(other)), ''))
    return found


@dataclasses.dataclass(frozen=True)
class Phone:
    """What the server is told about a phone. It compares the whole version, so this has to be the updater's own."""

    maker: str
    model: str
    shown: str  # the version that the settings show
    internal: str = ''  # ZTE's own name for it
    rest: str = ''  # sales variant, and what else may follow

    @property
    def software(self):
        return '_'.join(part for part in (self.shown, self.internal, self.rest) if part)

    @classmethod
    def of(cls, found, rom=''):
        """The phone with these properties"""

        def first(*names):
            return next((found[n] for n in names if found.get(n) not in (None, '', 'UNKNOWN')), '')

        def feature(name):
            return found.get('ro.vendor.feature.' + name, '')

        def on(name):
            return feature(name).lower() in ('1', 'y', 'yes', 'on', 'true')

        variant = feature('cust_name')
        if not variant and on('zte_feature_transform') and not on('zte_feature_transform_legacy'):
            # adb can't read the first one without root. The second one has the same value.
            variant = (
                first(
                    'persist.vendor.custom.variant.id', 'ro.oem.key1', 'ro.vendor.feature.transform_default_variant_id'
                )
                or 'GEN'
            )
        phone = cls(
            'NUBIA' if on('feature_nubia_project') else 'ZTE',
            feature('fota_base_model') or first('ro.product.model', 'ro.product.system.model'),
            first('apps.setting.product.release', 'ro.build.display.id'),
            first('ro.build.sw_internal_version', 'ro.build.inner.version', 'ro.build.version.incremental'),
            '_'.join(part for part in (variant, first('ro.vendor.oemcust.version'), rom) if part),
        )
        if whole := first('ro.os.ota.version'):
            phone = dataclasses.replace(phone, shown=whole, internal='', rest='')
        if not phone.model or not phone.shown:
            raise Trouble('These properties name no model or no version.')
        return phone

    def after(self, offer, found):
        """The phone after an update, as the server may know it. The package's own properties name the version, but not
        always as the variant shows it, and the server's description isn't always right. So there can be two."""
        if whole := found.get('ro.os.ota.version'):
            return [dataclasses.replace(self, shown=whole, internal='', rest='')]
        before, _, after = offer.name.partition('_TO_')
        phone, internal = self, found.get('ro.build.sw_internal_version') or after
        if not phone.internal:
            # Only the whole version is known. The name of the package shows where the internal one stands in it.
            known = next((before[i:] for i in range(len(before) - 5) if before[i:] in phone.shown), '')
            shown, _, rest = phone.shown.partition(known) if known else ('', '', '')
            phone = dataclasses.replace(phone, shown=shown.strip('_'), internal=known, rest=rest.strip('_'))
        if not phone.internal or not internal:
            return []
        names = dict.fromkeys((offer.version, found.get('ro.build.display.id', '')))
        return [dataclasses.replace(phone, shown=n, internal=internal) for n in names if n and n.isprintable()]


# ----------------------------------------------------------------------------------------------------------------------
# ZTE's server: OMA Device Management 1.2 (SyncML) with the object for firmware updates (FUMO)


@dataclasses.dataclass(frozen=True)
class Login:
    """How the updater logs in: the same on every phone, and read from the updater itself"""

    name: str
    secret: str
    nonce: bytes  # that the first message is signed with
    server: str

    @classmethod
    def of(cls, app):
        """The login in an updater app"""
        try:
            with zipfile.ZipFile(io.BytesIO(app)) as archive:
                tree, settings = (
                    ElementTree.fromstring(archive.open(name).read(SMALL))
                    for name in ('assets/tree/tree.xml', 'assets/config/zdm.xml')
                )
            for node in tree.iter('node'):
                leaves = {
                    leaf.findtext('name'): (leaf.findtext('value') or '').strip() for leaf in node.findall('leaf')
                }
                if leaves.get('AAuthLevel') == 'CLCRED' and leaves.get('AAuthType') == 'HMAC':
                    server = next(s.text for s in settings.iter('string') if s.get('name') == 'server_addr')
                    nonce = base64.b64decode(leaves['AAuthData'])
                    return cls(leaves['AAuthName'], leaves['AAuthSecret'], nonce, encrypted(server.strip()))
        except Exception:  # whatever a damaged or strange app does to the parsers
            pass
        raise Trouble('This updater app talks to the server in a way that this tool doesn\'t know.')

    def key(self):
        return digest(f'{self.name}:{self.secret}'.encode())


def digest(data):
    return base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest())


class Element(str):
    """Finished XML"""


def tag(name, *inside, kind=None):
    """An XML element. Plain text in it is escaped."""
    text = ''.join(i if isinstance(i, Element) else escape(i) for i in inside)
    return Element(f'<{name}' + (f' xmlns="{kind}"' if kind else '') + f'>{text}</{name}>')


def meta(**what):
    return tag('Meta', *(tag(name, value, kind='syncml:metinf') for name, value in what.items()))


class Session:
    """One question: the phone reports, the server asks for the version and then names a package, or nothing"""

    def __init__(self, login, phone, wanted=''):
        self.login, self.address, self.nonce = login, encrypted(login.server), login.nonce
        self.server = self.address
        # The updater sends the IMEI, and "cannotgetimei" on a device that has none. This tool never sends an IMEI.
        self.device = 'IMEI:cannotgetimei'
        self.nodes = {
            './DevInfo/DevId': self.device,
            './DevInfo/Mod': phone.model,
            './DevInfo/Man': phone.maker,
            './DevInfo/Lang': 'en_US',
            './DevInfo/DmV': '1.2',
            './DevDetail/SwV': phone.software + wanted,
        }
        self.message = self.command = 0
        self.written = {}
        self.model_known = False  # the server asks for the version only if it knows the model

    def run(self):
        """What the server has written into the phone's tree"""
        refused = False
        body = self.report(first=True)
        for _ in range(12):
            root = self.send(body)
            self.command = 0
            head, commands = root.find('SyncHdr'), root.find('SyncBody')
            if head is None or commands is None:
                raise Trouble('The server\'s answer is not SyncML.')
            self.follow(head.findtext('RespURI'))
            code = next(
                (c.findtext('Data') for c in commands if c.tag == 'Status' and c.findtext('Cmd') == 'SyncHdr'), None
            )
            for nonce in root.iter('NextNonce'):
                self.nonce = base64.b64decode(nonce.text or '')
            if code in ('401', '407') and not refused:
                # The first message is always refused, because only this answer brings the nonce that the next one needs
                refused = True
                body = self.report(status=self.header_status(head, '401'))
                continue
            if code in ('401', '407'):
                raise Trouble('The server doesn\'t accept the login of this updater app.')
            if code not in ('200', '212'):
                raise Trouble(f'The server answers message {self.message} with status {code}.')
            body = self.header_status(head, '200')
            replies, work = self.obey(commands, head.findtext('MsgID'))
            if not work:
                return self.written
            body += replies
        raise Trouble('The server doesn\'t come to an end.')

    def follow(self, address):
        """The server names the address of the next message. It has to be the same server."""
        if address:
            address = encrypted(address)
            if urllib.parse.urlsplit(address).hostname != urllib.parse.urlsplit(self.server).hostname:
                raise Trouble('The server wants to go on at another one: ' + address[:100])
            self.address = address

    def number(self):
        self.command += 1
        return tag('CmdID', str(self.command))

    def item(self, node):
        return tag('Item', tag('Source', tag('LocURI', node)), meta(Format='chr'), tag('Data', self.nodes[node]))

    def report(self, first=False, status=''):
        """Who the phone is, and that somebody asks for an update. The server fails if Data is missing in the item."""
        begin = tag('Alert', self.number(), tag('Data', '1201')) if first else ''
        request = tag(
            'Alert',
            self.number(),
            tag(
                'Item',
                meta(Format='int', Type='org.openmobilealliance.dm.firmwareupdate.userrequest', Mark='indeterminate'),
                tag('Data'),
            ),
            tag('Data', '1226'),
        )
        about = [self.item(node) for node in self.nodes if node.startswith('./DevInfo/')]
        return begin + request + status + tag('Replace', self.number(), *about)

    def header_status(self, head, code):
        challenge = tag(
            'Chal', meta(Format='b64', Type='syncml:auth-MAC', NextNonce=base64.b64encode(os.urandom(16)).decode())
        )
        return tag(
            'Status',
            self.number(),
            tag('MsgRef', head.findtext('MsgID')),
            tag('CmdRef', '0'),
            tag('Cmd', 'SyncHdr'),
            tag('TargetRef', self.device),
            tag('SourceRef', head.findtext('Source/LocURI')),
            challenge,
            tag('Data', code),
        )

    def obey(self, commands, message):
        """Status and results for the commands of the server, and whether there were any"""
        status = results = ''
        work = False
        for command in commands:
            if command.tag in ('Sequence', 'Atomic'):
                inner, _ = self.obey(list(command), message)
                status, work = status + self.status(command, message, '200') + inner, True
            if command.tag not in ('Get', 'Replace', 'Add', 'Exec', 'Delete', 'Copy', 'Alert'):
                continue
            work = True
            for item in command.findall('Item') or [command]:
                node, code = item.findtext('Target/LocURI'), '405'
                if command.tag == 'Get':
                    code = '200' if node in self.nodes else '404'
                    if node in self.nodes:
                        self.model_known |= node == './DevDetail/SwV'
                        results += tag(
                            'Results',
                            self.number(),
                            tag('MsgRef', message),
                            tag('CmdRef', command.findtext('CmdID')),
                            self.item(node),
                        )
                elif command.tag in ('Replace', 'Add') and node:
                    self.written[node] = self.nodes[node] = item.findtext('Data') or ''
                    code = '200'
                elif command.tag == 'Exec':
                    code = '202'  # accepted, the phone would now load and install
                elif command.tag == 'Alert':
                    code = '200'
                status += self.status(command, message, code, node)
        return status + results, work

    def status(self, command, message, code, node=None):
        return tag(
            'Status',
            self.number(),
            tag('MsgRef', message),
            tag('CmdRef', command.findtext('CmdID') or '0'),
            tag('Cmd', command.tag),
            tag('TargetRef', node) if node else Element(),
            tag('Data', code),
        )

    def send(self, commands):
        self.message += 1
        head = tag(
            'SyncHdr',
            tag('VerDTD', '1.2'),
            tag('VerProto', 'DM/1.2'),
            tag('SessionID', '1000'),
            tag('MsgID', str(self.message)),
            tag('Target', tag('LocURI', self.address)),
            tag('Source', tag('LocURI', self.device)),
            meta(MaxMsgSize='5000', MaxObjSize='100000'),
        )
        body = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            + tag('SyncML', head, tag('SyncBody', Element(commands), tag('Final')), kind='SYNCML:SYNCML1.2')
        ).encode()
        mac = digest(self.login.key() + b':' + self.nonce + b':' + digest(body)).decode()
        kind = 'application/vnd.syncml.dm+xml'
        try:
            data = load(
                self.address,
                body,
                {
                    'Content-Type': kind,
                    'Accept': kind + ', */*',
                    'x-syncml-hmac': f'algorithm=MD5, username="{self.login.name}", mac={mac}',
                },
            )
            return without_namespaces(data)
        except ElementTree.ParseError:
            raise Trouble('The server\'s answer is not SyncML.') from None


def without_namespaces(data):
    root = ElementTree.fromstring(data)
    for element in root.iter():
        element.tag = element.tag.rpartition('}')[2]
    return root


@dataclasses.dataclass
class Offer:
    """What the server says about a package"""

    name: str
    address: str
    size: int
    version: str = ''

    @classmethod
    def of(cls, data):
        """The offer in a download descriptor, whose description holds tags of ZTE's own"""
        try:
            root = without_namespaces(data)
            name, size, address = (root.findtext(n).strip() for n in ('name', 'size', 'objectURI'))
            name = name.removesuffix('.dd')
            version = (
                (root.findtext('description') or '').partition('<TargetVersion>')[2].partition('</TargetVersion>')[0]
            )
            if not re.fullmatch(r'[\w-][\w.-]*', name, re.ASCII) or int(size) <= 0:
                raise ValueError
        except (ElementTree.ParseError, AttributeError, ValueError):
            raise Trouble('The server\'s description of the package can\'t be read.') from None
        return cls(name, encrypted(address), int(size), version.strip())

    @classmethod
    def at(cls, address):
        """The package at an address, or at the one of its description, which the server calls DD, and what it says"""
        address = html.unescape(address)  # the updater's log holds pieces of XML
        if 'getDD' in address:
            offer = cls.of(load(address))
            return offer, Package.of(offer.address)
        package = Package.of(address)
        name = '_TO_'.join([*package.needs[:1], package.build])
        return cls(name, encrypted(address), Remote(address).size), package


def ask(login, phone, wanted=''):
    """The offer for a phone, or None, and whether the server knows the model"""
    session = Session(login, phone, wanted)
    try:
        written = session.run()
    except (AttributeError, TypeError, ValueError, RecursionError) as fault:
        raise Trouble(f'The server answers something that this tool doesn\'t understand ({fault}).') from None
    address = next((value for node, value in written.items() if node.endswith('/PkgURL') and value), None)
    return Offer.of(load(address)) if address else None, session.model_known


def way_to_newest(login, phones, built):
    """Every package that the server offers, one after the other, with what each says about itself. The way begins at
    the first of these phones that the server has something for.

    For each version the updater can ask for two kinds of packages. The one for the SD card is complete, but ZTE has it
    only for some phones."""
    seen, newest = set(), built
    for _ in range(STEPS):
        after = []
        for phone in phones:
            for wanted in ('_SDCARD', ''):
                if seen:
                    time.sleep(PAUSE)
                offer, known = ask(login, phone, wanted)
                if not seen and not known:
                    raise Trouble(f'ZTE\'s server doesn\'t know the model {phone.model} of the maker {phone.maker}.')
                seen.add(phone.software)
                if not offer:
                    continue
                package = Package.of(offer.address)
                if package.leads_back(newest):
                    say(f'The server also names {package.title}, which is not newer. This tool only goes forward.\n')
                    continue
                newest = package.time
                yield phone, offer, package
                after = phone.after(offer, package.properties) or after
            if after:
                break
            if len(phones) > 2:
                say(f'  nothing for {phone.software}')
        phones = [p for p in after if p.software not in seen]
        if not phones:
            return


# ----------------------------------------------------------------------------------------------------------------------
# Loading


class Redirects(urllib.request.HTTPRedirectHandler):
    """A message stays with its server. A file may lie elsewhere, but only behind encryption."""

    def redirect_request(self, request, answer, code, text, headers, address):
        return (
            None if request.data else super().redirect_request(request, answer, code, text, headers, encrypted(address))
        )


OPENER = urllib.request.build_opener(Redirects)


def encrypted(address):
    """The address with encryption. ZTE's server still names some without, though they work with it too."""
    try:
        parts = urllib.parse.urlsplit(address)
        if parts.scheme == 'http' and parts.port in (None, 80) and parts.hostname:
            parts = parts._replace(scheme='https', netloc=parts.hostname)
    except ValueError:
        raise Trouble('This is no address: ' + address[:100]) from None
    if parts.scheme != 'https' and parts.hostname not in WITHOUT_TLS:
        raise Trouble('This address has no encryption: ' + address[:100])
    return parts.geturl()


def request(address, data=None, headers=None):
    try:
        return OPENER.open(
            urllib.request.Request(encrypted(address), data, {'User-Agent': NAME, **(headers or {})}), timeout=60
        )
    except urllib.error.HTTPError as fault:
        reason = fault.read(300).decode(errors='replace').strip() if data else ''
        raise Trouble(
            f'{urllib.parse.urlsplit(address).hostname} refuses with HTTP {fault.code}. {reason}'.strip()
        ) from None


def content(answer, most):
    """What an answer holds, unless it is larger or takes longer than it should"""
    data, end = bytearray(), time.monotonic() + 600
    while block := answer.read1(1 << 16):
        data += block
        if len(data) > most or time.monotonic() > end:
            raise Trouble('An answer is too large or too slow.')
    return bytes(data)


def load(address, data=None, headers=None, most=SMALL):
    try:
        with request(address, data, headers) as answer:
            return content(answer, most)
    except (OSError, http.client.HTTPException) as fault:
        raise Trouble(f'No answer from {urllib.parse.urlsplit(address).hostname}: {fault}') from None


def part(address, start, end=None):
    """The open answer for the bytes from start up to, not including, end"""
    answer = request(address, headers={'Range': f'bytes={start}-{end - 1 if end else ""}'})
    if answer.status != 206:
        answer.close()
        raise Trouble('This server doesn\'t give parts of a file.')
    return answer


class Readable(io.RawIOBase):
    """Something of a known size that can be read from any place in it"""

    size = at = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.at

    def seek(self, offset, whence=0):
        self.at = offset + (0, self.at, self.size)[whence]
        return self.at


class Remote(Readable):
    """A file on a server, read in pieces without loading the whole"""

    def __init__(self, address):
        self.address, self.at = address, 0
        self.size = self.patiently(self.measure)

    def measure(self):
        with part(self.address, 0, 1) as answer:
            return int(answer.headers['Content-Range'].rpartition('/')[2])

    def patiently(self, what):
        for wait in (*TRIES, None):
            try:
                return what()
            except (OSError, ValueError, AttributeError, http.client.HTTPException) as fault:
                if wait is None:
                    raise Trouble(f'The package can\'t be read: {fault}') from None
                time.sleep(wait)

    def readinto(self, buffer):
        size = max(min(len(buffer), self.size - self.at), 0)

        def piece():
            with part(self.address, self.at, self.at + size) as answer:
                got = content(answer, size)
            if len(got) != size:
                raise OSError('it ends too early')
            return got

        if size:
            buffer[:size] = self.patiently(piece)
            self.at += size
        return size


def fetch(address, path, size):
    """Loads a file and goes on where an earlier try has stopped"""
    have = path.stat().st_size if path.exists() else 0
    room(path.parent, size - have)
    waits, shown = list(TRIES), time.monotonic()
    path.touch()
    while have < size:
        begin, fault = have, 'the connection ended'
        try:
            with part(address, have) as answer, open(path, 'ab') as file:
                if answer.headers.get('Content-Range') != f'bytes {have}-{size - 1}/{size}':
                    raise Trouble('The server sends another file than the one that it has announced.')
                while have < size and (block := answer.read(min(SMALL, size - have))):
                    file.write(block)
                    have += len(block)
                    if time.monotonic() - shown > 10:
                        shown = time.monotonic()
                        say(f'    {have * 100 // size} %')
        except (OSError, http.client.HTTPException) as error:
            fault = error
        have = path.stat().st_size  # a full disk may have taken only a part of a block
        if have > begin + SMALL:
            waits = list(TRIES)
        if have < size:
            if not waits:
                raise Trouble(f'The download stopped ({fault}). Start the same command again to go on.')
            time.sleep(waits.pop(0))


def room(folder, size):
    if shutil.disk_usage(folder).free < size:
        raise Trouble(f'{folder} needs {size / 1e9:.1f} GB of free space.')


# ----------------------------------------------------------------------------------------------------------------------
# Packages


@dataclasses.dataclass
class Partition:
    """A partition in a package: size and hash after the update, and before it if the old image is needed"""

    name: str = ''
    new: tuple = (0, b'')
    old: tuple = None
    reads_old: bool = False
    newest_kind: int = 0  # of its operations


@dataclasses.dataclass
class Package:
    """What an update package says about itself"""

    place: str
    metadata: dict
    properties: dict
    partitions: list
    partial: bool  # it leaves the other partitions as they are
    offset: int  # where the payload begins in the file

    @property
    def needs(self):
        """The builds that it can be put onto, none for a complete package"""
        return [b for b in self.metadata.get('pre-build-incremental', '').split('|') if b]

    @property
    def build(self):
        return self.metadata.get('post-build-incremental', '')

    @property
    def complete(self):
        return not (self.needs or self.partial or any(p.old for p in self.partitions))

    @property
    def time(self):
        """Seconds since 1970 at which the new version was built"""
        return int(self.metadata.get('post-timestamp') or 0)

    def leads_back(self, built):
        """Whether it leads to an older version than one that was built at this time. Android compares the same way."""
        return self.metadata.get('ota-downgrade') == 'yes' or self.time < built

    @property
    def devices(self):
        """The phones that it is made for, by their property ro.product.device"""
        return [d for d in re.split('[|,]', self.metadata.get('pre-device', '')) if d]

    @property
    def product(self):
        """Brand, product and device in the fingerprint. The product often names the region, such as NX769J-EEA."""
        return self.metadata.get('post-build', '').partition(':')[0]

    @property
    def patch_level(self):
        return self.metadata.get('post-security-patch-level', 'unknown')

    @property
    def title(self):
        return f'{self.properties.get("ro.build.sw_internal_version") or "build"} ({self.build})'

    @classmethod
    def of(cls, place):
        """Reads list of partitions, metadata and properties, of a file or an address"""
        name = str(place).rpartition('/')[2]
        try:
            with io.BufferedReader(Remote(place), 1 << 16) if '://' in str(place) else open(place, 'rb') as file:
                return cls.read(place, name, file)
        except (Trouble, OSError):
            raise
        except zipfile.BadZipFile:
            raise Trouble(f'{name} is not a ZIP file, or only a part of one.') from None
        except Exception as fault:  # whatever a damaged or strange file does to the parsers
            raise Trouble(f'{name} can\'t be read ({type(fault).__name__}: {fault}).') from None

    @classmethod
    def read(cls, place, name, file):
        with zipfile.ZipFile(file) as archive:
            names = archive.namelist()
            if 'payload.bin' not in names:
                raise Trouble(
                    f'{name} has no payload.bin, so it isn\'t an update for a phone with A/B slots. This tool only '
                    'knows those.'
                )
            payload = archive.getinfo('payload.bin')
            metadata, found = (
                {} if n not in names else properties(archive.open(n).read(SMALL).decode(errors='replace'))
                for n in ('META-INF/com/android/metadata', 'build.prop')
            )
        file.seek(payload.header_offset + 26)
        offset = payload.header_offset + 30 + sum(struct.unpack('<HH', file.read(4)))
        file.seek(offset)
        magic, major, size, _ = struct.unpack('>4sQQI', file.read(24))
        if payload.compress_type != zipfile.ZIP_STORED or magic != b'CrAU' or major != 2 or size > 1 << 26:
            raise Trouble(f'{name} has a payload of a kind that this tool doesn\'t know.')
        partitions, partial = manifest(file.read(size))
        package = cls(str(place), metadata, found, partitions, partial, offset)
        builds = [package.build, *package.needs]
        proven = all(p.new[1] and (p.old or not p.reads_old) for p in partitions)
        based = package.needs or not any(p.old for p in partitions)
        if not (
            partitions and package.time and proven and based and all(re.fullmatch(r'\w[\w.-]*', b) for b in builds)
        ):
            raise Trouble(f'{name} doesn\'t say what it holds or what it is made for.')
        return package


def number(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def fields(data):
    """Numbers and values of the fields of a protobuf message"""
    at = 0
    while at < len(data):
        key, at = number(data, at)
        if key & 7 == 0:
            value, at = number(data, at)
        elif key & 7 in (1, 2, 5):
            size, at = number(data, at) if key & 7 == 2 else (8 if key & 7 == 1 else 4, at)
            value, at = data[at : at + size], at + size
            if len(value) != size:
                raise ValueError('cut off')
        else:
            raise ValueError('not a protobuf message')
        yield key >> 3, value


def manifest(data):
    """The partitions in the list of a payload, and whether it is a partial one. Android describes the format in
    system/update_engine/update_metadata.proto."""
    partitions, partial = [], False
    for key, value in fields(data):
        if key == 16:
            partial = bool(value)
        elif key == 13:
            partition = Partition()
            for part_key, inside in fields(value):
                if part_key == 1:
                    partition.name = inside.decode()
                elif part_key in (6, 7):
                    about = dict(fields(inside))
                    setattr(partition, {6: 'old', 7: 'new'}[part_key], (about.get(1, 0), about.get(2, b'')))
                elif part_key == 8:
                    # Field 1 is the kind, 4 and 9 are blocks and hash of what an operation reads from the old partition
                    operation = dict(fields(inside))
                    partition.newest_kind = max(partition.newest_kind, operation.get(1, 0))
                    partition.reads_old |= 4 in operation or 9 in operation
            if not re.fullmatch(r'\w[\w-]*', partition.name):
                raise ValueError('a partition with a strange name')
            partitions.append(partition)
    return partitions, partial


# ----------------------------------------------------------------------------------------------------------------------
# Signatures: RSA with SHA-256 over the whole package, in the comment of the ZIP file, as Android's signapk writes it


def der(data):
    """Kind and content of the DER elements that follow one another"""
    at, found = 0, []
    while at < len(data):
        kind, size, at = data[at], data[at + 1], at + 2
        if size & 128:
            count = size & 127
            size, at = int.from_bytes(data[at : at + count], 'big'), at + count
        if at + size > len(data):
            raise ValueError('cut off')
        found.append((kind, data[at : at + size]))
        at += size
    return found


def read_keys(data, source):
    """Modulus and exponent of the RSA keys in an otacerts.zip"""
    keys = []
    with contextlib.suppress(Exception), zipfile.ZipFile(io.BytesIO(data)) as archive:  # whatever a damaged file does
        for name in archive.namelist():
            text = archive.open(name).read(SMALL).decode(errors='replace')
            text = re.search(r'-----BEGIN CERTIFICATE-----(.+?)-----END', text, re.S)
            if not text:
                continue
            inside = der(der(der(base64.b64decode(text[1]))[0][1])[0][1])
            # The key is the sixth element after the optional version: number, algorithm, issuer, validity, subject, key
            algorithm, key = der(inside[5 + (inside[0][0] == 0xA0)][1])
            if der(algorithm[1])[0][1] == bytes.fromhex('2a864886f70d010101'):
                keys.append(tuple(int.from_bytes(n, 'big') for _, n in der(der(key[1][1:])[0][1])))
    if not keys:
        raise Trouble(f'This tool finds no certificate for updates in {source}.')
    return sorted(keys)


def fits(key, signature, hashed):
    """Whether a signature of the kind PKCS #1 v1.5 belongs to a key and a SHA-256 hash"""
    modulus, exponent = key
    size = (modulus.bit_length() + 7) // 8
    end = b'\0' + bytes.fromhex('3031300d060960864801650304020105000420') + hashed
    return (
        len(signature) == size
        and pow(int.from_bytes(signature, 'big'), exponent, modulus).to_bytes(size, 'big')
        == b'\0\1'.ljust(size - len(end), b'\xff') + end
    )


def signed(path, keys):
    """Whether one of the keys has signed the package. The signature covers everything before the comment with it."""
    size = os.path.getsize(path)
    try:
        with open(path, 'rb') as file:
            file.seek(size - 6)
            start, mark, comment = struct.unpack('<HHH', file.read(6))
            file.seek(size - comment - 22)
            end = file.read()
            if mark != 0xFFFF or not end.startswith(b'PK\5\6') or end.count(b'PK\5\6') > 1:
                return False  # a second directory in the comment would show other files than the signed ones
            content_info = der(der(end[-start:-6])[0][1])
            signer = der(der(der(der(content_info[1][1])[0][1])[-1][1])[0][1])
            signature = next(value for kind, value in reversed(signer) if kind == 4)
        hashed = hash_of(path, size - comment - 2)
        return any(fits(key, signature, hashed) for key in keys)
    except (ValueError, IndexError, StopIteration, OSError, struct.error):
        return False


def proven(path, keys):
    """Whether a package is whole and signed with one of the keys. Without keys only its own checksums can tell."""
    if keys is not None:
        return signed(path, keys)
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.testzip() is None
    except Exception:  # whatever a damaged file does to the parser
        return False


def digest_of(data):
    return hashlib.sha256(data).digest()


def hash_of(path, size=None):
    """The hash of the first bytes of a file, or None if it has fewer"""
    hashed, left = hashlib.sha256(), os.path.getsize(path) if size is None else size
    with open(path, 'rb') as file:
        while left and (block := file.read(min(left, 1 << 22))):
            hashed.update(block)
            left -= len(block)
    return None if left else hashed.digest()


# ----------------------------------------------------------------------------------------------------------------------
# Files inside images: as much of super, ext4 and EROFS as it takes to read a few files without root and other programs


class Piece(Readable):
    """A partition in a dump of super, where it can lie in several places. Each is given with its size."""

    def __init__(self, image, places):
        self.image, self.places, self.size = image, places, sum(size for _, size in places)

    def readinto(self, buffer):
        begin = 0
        for place, size in self.places:
            if self.at < begin + size:
                self.image.seek(place + self.at - begin)
                data = self.image.read(min(len(buffer), begin + size - self.at))
                buffer[: len(data)] = data
                self.at += len(data)
                return len(data)
            begin += size
        return 0


def partitions_in(image):
    """Names and pieces of the partitions in a dump of super, nothing if it is another image. Android describes the
    format in system/core/fs_mgr/liblp/include/liblp/metadata_format.h. Each slot has a list of its own. The one of the
    slot that doesn't run can be out of date, so a name can come twice, and what it stands for has to be checked. What
    belongs to one single phone is left out."""
    image.seek(4096)
    head = image.read(52)
    if not head.startswith(SUPER):
        return

    def intact(data, at):
        """Whether data has the checksum that it holds itself, counted with zeros in its place"""
        return digest_of(data[:at] + bytes(32) + data[at + 32 :]) == data[at : at + 32]

    try:
        most, slots = struct.unpack_from('<II', head, 40)
        if not intact(head, 8) or most > SMALL or slots > 8:
            raise ValueError
        for slot in range(slots):
            image.seek(12288 + slot * most)
            data = image.read(most)
            if data[:4] != b'0PLA':
                continue
            tables, size = struct.unpack_from('<I32xI', data, 8)
            if not intact(data[:tables], 12) or digest_of(data[tables : tables + size]) != data[48:80]:
                raise ValueError
            (names, count, step), (extents, _, width) = struct.iter_unpack('<III', data[80:104])
            for at in range(tables + names, tables + names + count * step, step):
                name, first, many = struct.unpack_from('<36s4xII', data, at)
                name = name.rstrip(b'\0').decode()
                rows = range(tables + extents + first * width, tables + extents + (first + many) * width, width)
                found = [struct.unpack_from('<QIQI', data, row) for row in rows]
                usual = found and not any(kind or device or sector >> 48 for _, kind, sector, device in found)
                if usual and not PERSONAL.fullmatch(name):
                    yield name, Piece(image, [(sector * 512, sectors * 512) for sectors, _, sector, _ in found])
    except (ValueError, struct.error):
        raise Trouble(f'The list of the partitions in {image.name} is damaged.') from None


class Filesystem:
    """The files in an image. A node is the number that a file or a folder has in it."""

    def __init__(self, image):
        self.image = image

    @staticmethod
    def of(image):
        """The filesystem in an image, None if it is none that this tool knows"""
        image.seek(1024)
        head = image.read(1024)
        if head.startswith(b'\xe2\xe1\xf5\xe0'):
            return Erofs(image, head)
        return Ext4(image, head) if head[56:58] == b'\x53\xef' else None

    def at(self, place, size):
        if size > 1 << 30:
            raise ValueError('too large')
        self.image.seek(place)
        data = self.image.read(size)
        if len(data) != size:
            raise ValueError('cut off')
        return data

    def find(self, path):
        node = self.root
        for name in path.split('/')[1:]:
            node = None if node is None else self.folder(node).get(name)
        return node

    def read(self, path):
        """What is in a file, None if there is no such file"""
        node = self.find(path)
        return None if node is None else self.content(node)

    def names(self, path):
        """What is in a folder, nothing if there is no such folder"""
        node = self.find(path)
        return [] if node is None else sorted(self.folder(node).keys() - {'.', '..'})


class Ext4(Filesystem):
    """https://docs.kernel.org/filesystems/ext4/"""

    root = 2

    def __init__(self, image, head):
        super().__init__(image)
        first, shift, self.per_group = struct.unpack_from('<II12xI', head, 20)
        self.block, self.groups = 1024 << shift, (first + 1) * (1024 << shift)
        self.size, self.wide = struct.unpack_from('<H', head, 88)[0], head[96] >> 7
        self.step = struct.unpack_from('<H', head, 254)[0] if self.wide else 32

    def content(self, node):
        group, index = divmod(node - 1, self.per_group)
        about = self.at(self.groups + group * self.step, self.step)
        table = int.from_bytes(about[8:12] + about[40:44] * self.wide, 'little')
        about = self.at(table * self.block + index * self.size, 128)
        size = int.from_bytes(about[4:8] + about[108:112], 'little')
        if not about[34] & 8 or size > 1 << 30:
            raise ValueError('a file without extents, or a very large one')
        data, trees, seen = bytearray(size), [about[40:100]], set()
        while trees:
            tree = trees.pop()
            count, depth = struct.unpack_from('<2xH2xH', tree)
            for i in range(12, 12 + count * 12, 12):
                if depth:
                    low, high = struct.unpack_from('<4xIH', tree, i)
                    if (high, low) in seen:
                        raise ValueError('a list that leads back to itself')
                    seen.add((high, low))
                    trees.append(self.at((high << 32 | low) * self.block, self.block))
                    continue
                begin, blocks, high, low = struct.unpack_from('<IHHI', tree, i)
                if blocks <= 1 << 15:  # more stand for room that nothing was written to
                    begin, blocks = begin * self.block, blocks * self.block
                    data[begin : begin + blocks] = self.at((high << 32 | low) * self.block, blocks)
        return bytes(data[:size])

    def folder(self, node):
        data, at, found = self.content(node), 0, {}
        while at < len(data):
            node, step, size = struct.unpack_from('<IHB', data, at)
            if step < 8:
                raise ValueError('not a folder')
            if node:
                found[data[at + 8 : at + 8 + size].decode()] = node
            at += step
        return found


class Erofs(Filesystem):
    """https://docs.kernel.org/filesystems/erofs.html, with files that are packed with LZ4 or not at all"""

    def __init__(self, image, head):
        super().__init__(image)
        self.block = 1 << head[12]
        self.root, nodes = struct.unpack_from('<H24xI', head, 14)
        self.nodes = nodes * self.block

    def content(self, node):
        at = self.nodes + node * 32
        about = self.at(at, 32)
        form, marks = struct.unpack_from('<HH', about)
        kind, long = form >> 1 & 7, form & 1
        size = int.from_bytes(about[8 : 16 if long else 12], 'little')
        at += (64 if long else 32) + (8 + marks * 4 if marks else 0)
        if kind in (1, 3):
            return self.unpack(at + 7 & ~7, size, short=kind == 3)
        if kind not in (0, 2):
            raise ValueError('a file of an unknown kind')
        # With kind 2, what doesn't fill a block lies right behind the node
        whole = size if kind == 0 or not size else (size - 1) // self.block * self.block
        place = int.from_bytes(about[16:20], 'little') * self.block if whole else 0
        return self.at(place, whole) + self.at(at, size - whole)

    def folder(self, node):
        data, found = self.content(node), {}
        for start in range(0, len(data), self.block):
            block = data[start : start + self.block]
            first = struct.unpack_from('<H', block, 8)[0]
            entries = [struct.unpack_from('<QH', block, i) for i in range(0, first, 12)]
            for (node, begin), (_, end) in itertools.pairwise([*entries, (0, len(block))]):
                found[block[begin:end].rstrip(b'\0').decode()] = node
        return found

    def unpack(self, at, size, short):
        """A packed file. An index says for each of its blocks whether a pack begins in it, where, and in which block of
        the image the pack lies."""
        advice, packing, larger = struct.unpack('<4xHBB', self.at(at, 8))
        if advice > 7 or packing or larger or self.block != 4096 or size > 1 << 30:
            raise ValueError('a file that is packed in an unknown way')
        count, packs = -(-size // self.block), []
        for i, (kind, low, place) in enumerate(
            self.short_index(at + 8, count, advice) if short else self.long_index(at + 16, count)
        ):
            if kind != 2:
                packs.append([i * self.block + low, kind, place, 1])
            elif low & 2048 and advice & 6:
                packs[-1][3] = low & 2047  # the pack takes more than one block
        data = bytearray()
        for (begin, kind, place, blocks), (end, *_) in itertools.pairwise([*packs, (size,)]):
            if begin < end:  # an empty one can stand at the end, without a block of its own
                pack = self.at(place * self.block, blocks * self.block)
                data += unpack_lz4(pack.lstrip(b'\0'), end - begin) if kind else pack[: end - begin]
        if len(data) != size:
            raise ValueError('cut off')
        return bytes(data)

    def long_index(self, at, count):
        for kind, low, place in struct.iter_unpack('<HHI', self.at(at, count * 8)):
            yield kind & 3, place & 0xFFFF if kind & 3 == 2 else low, place

    def short_index(self, at, count, advice):
        """Pairs of 16 bits, or if there are enough of them groups of 16 with 14 bits. Each pair or group ends with the
        place that the packs in it are counted from."""
        done, pairs = 0, (32 - at % 32) // 4 % 8
        grouped = max(count - pairs, 0) // 16 * 16 if advice & 1 else 0
        while done < count:
            many, bits, length = (16, 14, 32) if pairs <= done < pairs + grouped else (2, 16, 8)
            data = self.at(at, length)
            entries, place = int.from_bytes(data[:-4], 'little'), int.from_bytes(data[-4:], 'little')
            step = not advice & 6
            for i in range(many):
                kind, low = entries >> bits * i + 12 & 3, entries >> bits * i & 4095
                if kind != 2:
                    place, step = place + step, 1
                elif low & 2048 and advice & 6:
                    place, step = place + (low & 2047), 0
                if done + i < count:
                    yield kind, low, place
            done, at = done + many, at + length


def unpack_lz4(data, size):
    """https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md"""
    out, at = bytearray(), 0

    def number(begun):
        """If its four bits are full, a number goes on in the next bytes"""
        nonlocal at
        more = 255 * (begun == 15)
        while more == 255:
            more, at = data[at], at + 1
            begun += more
        return begun

    while len(out) < size:
        both, at = data[at], at + 1
        new = number(both >> 4)
        out += data[at : at + new]
        at += new
        if len(out) < size:
            back, at = data[at] | data[at + 1] << 8, at + 2
            again = number(both & 15) + 4
            begin = len(out) - back
            if not 0 <= begin < len(out):
                raise ValueError('damaged')
            piece = out[begin : begin + again]
            out += (piece * -(-again // len(piece)))[:again]
    return bytes(out[:size])


class Base:
    """The images of a version, which say what the phone says otherwise. Only which of the sales variants the phone was,
    they don't know."""

    def __init__(self, path, system):
        def read(name):
            return properties((system.read(name) or b'').decode(errors='replace'))

        self.name = path
        self.proof = (
            f'Who signed the packages and which phone they are for was only compared with {path}, not with a phone. If '
            'you don\'t trust this file, don\'t trust these images.'
        )
        self.properties = read('/system/build.prop')
        self.build = self.properties.get('ro.build.version.incremental', '')
        folder = '/system/carrier/projects'
        self.variants = [read(f'{folder}/{name}/prop_fixed.txt') for name in system.names(folder)] or [{}]
        # Those with the same version as the image itself come first, because the others were made for another one
        name, shown = 'ro.build.display.id', self.properties.get('ro.build.display.id', '')
        self.variants.sort(key=lambda variant: -len(os.path.commonprefix([variant.get(name, shown), shown])))
        self.keys = system.read('/system/etc/security/otacerts.zip') or b''
        self.rom_part = read('/system/etc/fota.conf').get('ROM', '')
        self.app = next(self.updaters(system), None)

    @staticmethod
    def updaters(system):
        """The apps that are ZTE's updater by the name in their manifest. Shops have a second one with another name."""
        package = b'\x0b\0' + UPDATER.encode('utf-16-le') + b'\0\0'
        for folder in ('/system/priv-app', '/system/app'):
            for name in system.names(folder):
                if re.search('(?<!re)dm', name, re.I):  # some are very large, but none of those is called like this
                    for file in system.names(f'{folder}/{name}'):
                        with contextlib.suppress(Exception):  # whatever another file does to the parser
                            app = system.read(f'{folder}/{name}/{file}')
                            with zipfile.ZipFile(io.BytesIO(app)) as archive:
                                if package in archive.open('AndroidManifest.xml').read(SMALL):
                                    yield app

    @classmethod
    def of(cls, places):
        """The version that the images in these places are from. A dump can also hold a part of an older one, or a list
        in super that is out of date and shows the same system without its end."""
        found, vendor, strange = [], {}, ''
        for path in files_in(places):
            with open(path, 'rb') as image:
                for part in (image, *(io.BufferedReader(piece) for _, piece in partitions_in(image))):
                    try:
                        files = Filesystem.of(part)
                        if files and files.find('/system/build.prop') is not None:
                            found.append(cls(path, files))
                        elif files and (text := files.read('/build.prop')):
                            vendor = {**properties(text.decode(errors='replace')), **vendor}
                    except Exception as fault:  # whatever a damaged or strange image does to the parsers
                        strange += f' {path} can\'t be read ({type(fault).__name__}: {fault}).'
        if not found or not vendor:
            raise Trouble(
                f'There is no image of {"vendor" if found else "system"} in {" or ".join(map(str, places))} that this '
                f'tool can read, to say which version this is.{strange}{sparse(places)}'
            )
        base = max(found, key=lambda base: (built(base.properties), bool(base.app), bool(base.keys)))
        if any(other.build != base.build for other in found):
            say(
                f'There is more than one version of system in {" or ".join(map(str, places))}. The newest counts, ',
                end='',
            )
            say(f'build {base.build}, out of {base.name}.')
        base.properties = at_run_time({**vendor, **base.properties})
        return base

    def updater(self):
        if not self.app:
            raise Trouble(f'{self.name} doesn\'t have {UPDATER} where this tool looks for it. --updater names the app.')
        return self.app

    def certificates(self):
        return self.keys

    def rom(self):
        return self.rom_part


# ----------------------------------------------------------------------------------------------------------------------
# Images


def copy(source, whose, name, size, path):
    """Writes the first bytes of a partition into a file and returns their checksum"""
    hashed, left, shown = hashlib.sha256(), size, time.monotonic()
    with open(path, 'wb') as file:
        while left and (block := source.read(min(left, SMALL))):
            file.write(block)
            hashed.update(block)
            left -= len(block)
            if time.monotonic() - shown > 10:
                shown = time.monotonic()
                say(f'    {(size - left) * 100 // size} %')
    if left:
        raise Trouble(f'{whose} gave only {size - left:,} of {size:,} bytes of {name}.')
    return hashed.digest()


def in_order(packages):
    """The packages that lead to the newest version, each after the one that it needs"""
    way = [max(packages, key=lambda p: (p.time, p.complete))]
    while not way[0].complete:
        earlier = [p for p in packages if p.build in way[0].needs and p not in way]
        if not earlier:
            break
        way.insert(0, max(earlier, key=lambda p: p.complete))
    return way


def old_image(partition, places):
    """The image that a package is put onto. It is known by the checksum that the package names, so the file may have
    any name. Those with a fitting one are looked at first."""
    size, checksum = partition.old
    files = [f for f in files_in(places) if f.stat().st_size >= size and not has(f, SUPER, 4096)]
    files.sort(key=lambda f: (f.stem not in named(partition), f.stat().st_size))
    return next((f for f in files if hash_of(f, size) == checksum), None)


def named(partition):
    """What a partition can be called, with and without its slot"""
    return {partition.name + slot for slot in ('', '_a', '_b')}


def files_in(places):
    """The files in some folders. A place can also be a file itself. A dump may hold partitions that belong to one
    single phone, and those stay unread."""
    files = [f for place in places for f in (sorted(place.iterdir()) if place.is_dir() else [place])]
    return [f for f in files if f.is_file() and not PERSONAL.fullmatch(f.stem)]


def has(path, mark, at=0):
    """Whether a file has this mark at this place"""
    with open(path, 'rb') as file:
        file.seek(at)
        return file.read(len(mark)) == mark


def sparse(places):
    """A hint if there is an image that has to be unpacked first"""
    path = next((f for f in files_in(places) if has(f, SPARSE)), None)
    return f' {path} is a sparse image, simg2img turns it into a plain one.' if path else ''


def old_images(package, wanted, own, given, into, adb=None):
    """All images that a package is put onto, by name: from the tool's own folders, from the places that the user has
    given, or read from the phone. An image with another checksum than the package names is never used."""
    olds = sorted((p for p in wanted if p.old), key=lambda p: p.old)
    found = {p.name: path for p in olds if (path := old_image(p, [*own, *given]))}
    missing = [p for p in olds if p.name not in found]
    if not missing:
        return found
    folder, inside = taken_folder(into, package.needs[0]), {name for _, name, _ in in_super(given)}
    # What isn't anywhere has to be said before the large images are copied out of super
    absent = [p for p in missing if adb is None and not named(p) & inside]
    if not absent:
        found.update({p.name: path for p in missing if (path := from_super(p, given, folder))})
        absent = [p for p in missing if p.name not in found]
    if not absent:
        return found
    missing, build = absent, ' or '.join(package.needs)
    names = ', '.join(p.name for p in missing[:5]) + ' and others' * (len(missing) > 5)
    reason = f'There is no image of {names} from build {build}{" in " * bool(given)}{" or ".join(map(str, given))}.'
    reason += sparse(given)
    if folder.is_dir():
        reason += f' What was found until now is in {folder}, for the next try.'
    if adb is None:
        raise Trouble(reason)
    try:
        phone = adb()
    except Trouble as trouble:
        raise Trouble(
            f'{reason} Such images can come from the rooted phone, from ZTE\'s complete package of this build or from '
            f'a dump (--images). {trouble}'
        ) from None
    if phone.build not in package.needs:
        raise Trouble(f'{reason} The phone runs build {phone.build}, and no package here leads from there on.')
    folder = taken_folder(into, phone.build)
    folder.mkdir(parents=True, exist_ok=True)
    room(folder, sum(p.old[0] for p in missing))
    say(f'Reading {len(missing)} partitions from the phone into {folder}')
    for partition in missing:
        found[partition.name] = from_phone(phone, partition, folder, given)
    return found


def taken_folder(into, build):
    """The folder for what is read from the phone or taken out of super. This is no backup, so neither the folder nor
    the files in it are called like finished images: of each partition there is only as much as the package needs, and
    the image can be longer."""
    return into / f'{build}.taken'


def in_super(places):
    """All partitions in dumps of super, each with the file that it lies in and its name"""
    for path in files_in(places):
        with open(path, 'rb') as image:
            for name, piece in partitions_in(image):
                yield path, name, piece


def from_super(partition, places, folder):
    """Takes the image of a partition out of a dump of super, None if none holds it"""
    size, checksum = partition.old
    for path, name, piece in in_super(places):
        if name not in named(partition) or piece.size < size:
            continue
        folder.mkdir(parents=True, exist_ok=True)
        room(folder, size)
        say(f'Taking {name}, {size:,} bytes, out of {path}')
        begun = folder / f'{partition.name}.part'
        if copy(piece, path, name, size, begun) == checksum:
            return begun.rename(begun.with_suffix('.cut'))
        begun.unlink()
    return None


def from_phone(phone, partition, folder, given):
    """Reads the image of a partition. If root has changed it, the original may still be found."""
    size, checksum = partition.old
    path = folder / f'{partition.name}.cut'
    begun = path.with_suffix('.part')
    say(f'  {partition.name}, {size:,} bytes')
    if phone.read(partition.name, size, begun) != checksum:
        original = next((o for o in originals(phone, partition.name, begun) if digest_of(o[:size]) == checksum), None)
        begun.unlink()
        if original is None:
            raise Trouble(
                f'{partition.name} on the phone is not ZTE\'s original of build {phone.build}'
                + (', root has changed it. ' if 'boot' in partition.name else ', something has changed it. ')
                + (f'The original isn\'t in {" or ".join(map(str, given))} either. ' if given else '')
                + 'Add --images and the original file, the one that was once patched or replaced. Its name doesn\'t '
                'matter. Without it you can still make the other partitions with --only.'
            )
        say('    changed on the phone, but its original was found there')
        begun.write_bytes(original[:size])
    begun.rename(path)
    return path


def originals(phone, name, path):
    """What a changed image may have been before"""
    if name == 'vbmeta':
        # fastboot can switch verified boot off with the flags at byte 120. In the original they are zero.
        data = path.read_bytes()
        yield data[:120] + bytes(4) + data[124:]
    if 'boot' in name:
        yield from phone.kept()


def make_images(package, wanted, old, kept, extractor, folder):
    """Makes the images of the version after a package, one after the other. The first wrong one stops everything. What
    the package leaves untouched is copied, and only a folder that is whole gets its name."""
    begun = folder.with_name(folder.name + '.part')
    if begun.exists():
        shutil.rmtree(begun)
    begun.mkdir(parents=True)
    room(begun, sum(p.new[0] for p in wanted) + sum(path.stat().st_size for path in kept.values()))
    say(f'Making {len(wanted)} images of {package.title} with {Path(package.place).name}')
    sums = {}
    with tempfile.TemporaryDirectory(dir=begun) as links:
        for name, path in old.items():
            os.symlink(path.resolve(), Path(links, f'{name}.img'))
        for partition in wanted:
            path = begun / f'{partition.name}.img'
            patience = ', takes a while' * (partition.new[0] > 1 << 30)
            say(f'  {partition.name}, {partition.new[0]:,} bytes{patience}', end='')
            command = [
                extractor,
                '-payload',
                package.place,
                '-payload_offset',
                str(package.offset),
                '-input_dir',
                links,
            ]
            command += ['-output_dir', begun, '-partitions', partition.name]
            done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if done.returncode or not path.is_file() or (path.stat().st_size, hash_of(path)) != partition.new:
                say(', WRONG')
                path.unlink(missing_ok=True)
                last = '\n'.join(done.stdout.decode(errors='replace').strip().splitlines()[-2:])
                raise Trouble(
                    f'{partition.name} doesn\'t come out with the checksum that the package names. No image after it '
                    f'was made.\n{last}'
                )
            sums[path.name] = partition.new[1]
            say(', right')
    for path in kept.values():
        sums[path.name] = hash_of(path)
        shutil.copyfile(path, begun / path.name)
        if hash_of(begun / path.name) != sums[path.name]:
            raise Trouble(f'{path} can\'t be copied.')
    if {f.name for f in begun.iterdir()} != set(sums):
        raise Trouble(f'Something else has changed {begun} meanwhile.')
    (begun / 'SHA256SUMS').write_text(''.join(f'{checksum.hex()}  {name}\n' for name, checksum in sums.items()))
    begun.rename(folder)


def remove(folder):
    """Deletes a folder. It loses its name first, so that nobody takes the rest of it for the whole."""
    gone = folder.with_name(folder.name + '.part')
    if gone.exists():
        shutil.rmtree(gone)
    folder.rename(gone)
    shutil.rmtree(gone)


def find_extractor(path):
    """Android's ota_extractor: the user's own, or the one that LineageOS publishes"""
    if path:
        if not path.is_file() or not os.access(path, os.X_OK):
            raise Trouble(f'{path} is not a program.')
        return path.resolve()
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise Trouble(
            'build needs Linux on an x86-64 processor. Elsewhere, build ota_extractor from Android\'s source and name '
            'it with --extractor.'
        )
    folder = Path(os.environ.get('XDG_CACHE_HOME') or Path.home() / '.cache') / NAME
    program = folder / f'ota_extractor-{EXTRACTOR_HASH[:8]}'
    if not program.is_file() or hash_of(program).hex() != EXTRACTOR_HASH:
        say(f'Loading Android\'s ota_extractor from {EXTRACTOR}')
        data = load(EXTRACTOR, most=1 << 26)
        if hashlib.sha256(data).hexdigest() != EXTRACTOR_HASH:
            raise Trouble('The file at this address is not the program that this tool was tested with.')
        folder.mkdir(parents=True, exist_ok=True)
        program.write_bytes(data)
    program.chmod(0o755)
    return program


# ----------------------------------------------------------------------------------------------------------------------
# Commands


@contextlib.contextmanager
def alone(folder):
    """Lets only one run at a time work in a folder"""
    place = os.open(folder, os.O_RDONLY)
    try:
        fcntl.flock(place, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise Trouble(f'Another run is at work in {folder.resolve()}. Wait until it is done.') from None
    finally:
        os.close(place)


def dump_in(options):
    """The images that the user has named, if system and vendor are among them. Then they say which version it is and
    who may sign the packages, and no phone is asked for anything."""
    if not options.images:
        return None
    try:
        return Base.of(options.images)
    except Trouble as trouble:
        if options.run is not build:  # it can read from the phone what isn't there
            raise
        say(f'{trouble} So the phone on the cable is asked.\n')
        return None


def to_compare(options, known):
    """Name and properties of the phone that the packages have to fit: the saved ones, if there are some, those in the
    images, or those of the phone on the cable"""
    if getattr(options, 'props', None):
        return ' and '.join(map(str, options.props)), at_run_time(saved(options.props))
    source = reach(known)
    return (source.name, source.properties) if source else ('', {})


def saved(paths):
    return properties('\n'.join(path.read_text(errors='replace') for path in paths))


def who_asks(options, known):
    """The phone, its login and its properties, from the options, and from the images or the phone for the rest. For
    images it can be one phone for each sales variant."""
    rom, variants = '', [{}]
    if options.props:
        found = saved(options.props)
    elif options.model and options.software:
        found = {}
    else:
        found, rom, variants = known().properties, known().rom(), known().variants
    phones = [Phone.of({**found, **v}, rom) if found else Phone('ZTE', options.model, '') for v in variants]
    said = {name: value for name in ('model', 'maker') if (value := getattr(options, name))}
    if options.software:
        # The updater may have put a wish behind the version, on a rooted phone always the one for a complete package
        whole = re.sub('(_SDCARD|_SWITCH|_TurnOffPolling)+$', '', options.software)
        said.update(shown=whole, internal='', rest='')
    login = Login.of(options.updater.read_bytes() if options.updater else known().updater())
    # Phones for some regions name another server than the updater does
    server = options.server or found.get('ro.vendor.feature.zte_feature_fota_server', '')
    if options.server or re.fullmatch(r'https://\w+\.ztems\.com/zxmdmp/dm', server):
        login = dataclasses.replace(login, server=server)
    elif options.images and not (urllib.parse.urlsplit(login.server).hostname or '').endswith('.ztems.com'):
        raise Trouble(f'This updater app asks {login.server}, which is no server of ZTE. Is it genuine?')
    return list(dict.fromkeys(dataclasses.replace(phone, **said) for phone in phones)), login, found


def look(options, known):
    """Asks for the way to the newest version and prints it. Returns the offers, and which of several versions it was
    that the server knew."""
    phones, login, found = who_asks(options, known)
    one, many = phones[0], len(phones)
    say(f'Asking {urllib.parse.urlsplit(login.server).hostname} for {one.maker} {one.model}', end='')
    if many == 1:
        say(f' with version {one.software}. This takes a minute or two.\n')
    else:
        say(
            f'. These images serve {many} sales variants, for countries or network operators, and don\'t say which one '
            'the phone was. So the server is asked for one after the other, until it has an update. Any of them will '
            f'do, because the images are the same. This takes up to {many * 2 * (PAUSE + 2) // 60 + 1} minutes.\n'
        )
    offers, matching = [], ''
    for phone, offer, package in way_to_newest(login, phones, built(found)):
        if many > 1 and not offers:
            matching = phone.software
            say(f'  found for {matching}\n')
        version = offer.version or package.properties.get('ro.build.display.id', 'Unknown version')
        kind = 'complete' if package.complete else 'incremental, for build ' + (' or '.join(package.needs) or 'unknown')
        say(f'{version}, {package.title}')
        say(f'  {kind}')
        say(f'  {len(package.partitions)} partitions, {offer.size:,} bytes, security patch level {package.patch_level}')
        say(f'  {offer.address}\n')
        offers.append((offer, package))
    if not offers:
        say(
            'The server knows this model, but names no update for exactly this version. Either it is the newest one, '
            f'or the server wants to know something that this tool doesn\'t send: see {HELP}#if-it-stops'
        )
    return offers, matching


def built(found):
    """When the version with these properties was built, in seconds since 1970"""
    date = found.get('ro.build.date.utc', '')
    return int(date) if date.isdecimal() and len(date) < 20 else 0


def check(options, known, _):
    offers, version = look(options, known)
    if not offers:
        return 3
    if len(offers) > 1:
        say(f'These {len(offers)} packages belong together, each leads one version further.')
    next_step('download', options, *(['--software', version] if version else []))
    return 0


def reach(known):
    """The phone or the images of its version, None if there is neither"""
    with contextlib.suppress(Trouble):
        return known()


def suits(package, name, mine):
    """Stops if a package is not for the phone with this name and these properties, or leads back to an older version"""
    device = mine.get('ro.product.device', '')
    if device and package.devices and device not in package.devices:
        made_for = ', '.join(package.devices)
        raise Trouble(f'{package.title} is made for {made_for}, but {name} is {device}.')
    if package.leads_back(built(mine)):
        raise Trouble(f'{package.title} leads back to an older version. This tool only goes forward.')


def other_region(package, name, mine):
    """A warning if a package is for another product than the phone. That can be another region of the same model. It is
    no reason to stop, because some people change these names on a rooted phone."""
    product = mine.get('ro.build.fingerprint', '').partition(':')[0]
    if not product or not package.product:
        return ['Nothing here says which phone you have. Make sure yourself that it is the one that is named above.']
    if product == package.product:
        return []
    return [f'CAREFUL: these images are made for {package.product}, but {name} is {product}. Is it another region?']


def certificates(options, known, folder):
    """The keys that may sign the phone's updates, None if nobody wants to know, and in words what a signature then
    proves. The phone itself knows best, or its images: a file beside the packages may have come from the same place as
    they did. So only a phone leaves such a file there."""
    if options.unsigned:
        return None, 'Nobody has checked who signed the packages.'
    if options.certificates:
        keys = read_keys(options.certificates.read_bytes(), options.certificates)
        return keys, f'The packages are signed with a key from {options.certificates}.'
    kept = folder / 'otacerts.zip'
    try:
        source = known()
        data = source.certificates()
    except Trouble as trouble:
        if not kept.is_file():
            raise Trouble(
                f'{trouble} The file /system/etc/security/otacerts.zip of the phone says who may sign its updates. '
                'Connect the phone, name a copy of the file with --certificates, or go on without this check with '
                '--unsigned.'
            ) from None
        say(f'{trouble}\nSo {kept} says who may sign the packages.')
        return read_keys(kept.read_bytes(), kept), (
            f'The packages are signed with a key from {kept}. No phone has confirmed this file now, so trust it only '
            'if it is from your own phone.'
        )
    keys = read_keys(data, source.name)
    if kept.exists():
        if read_keys(kept.read_bytes(), kept) != keys:
            raise Trouble(f'{kept} is not from {source.name}. Take a folder of its own for each phone.')
    elif isinstance(source, Adb):
        kept.write_bytes(data)
    return keys, source.proof


def next_step(command, options, *more):
    """The command that comes now, ready to be copied"""
    words = [command, *more, *(word for place in options.images for word in ('--images', str(place)))]
    say(f'\nNext: python3 {NAME}.py ' + ' '.join(map(shlex.quote, words)))


def download(options, known, _):
    options.into.mkdir(parents=True, exist_ok=True)
    keys, _ = certificates(options, known, options.into)
    offers = [Offer.at(address) for address in options.addresses]
    if not offers:
        offers, _ = look(options, known)
        way = in_order([package for _, package in offers]) if offers else []
        offers = [(offer, package) for offer, package in offers if package in way]
    for _, package in offers:
        suits(package, *to_compare(options, known))
    for offer, _ in offers:
        path = options.into / f'{offer.name}.zip'
        if path.exists():
            say(f'{path} is there already.')
            continue
        say(f'Loading {path}')
        begun = path.with_suffix('.part')
        fetch(offer.address, begun, offer.size)
        if not proven(begun, keys):
            wrong = path.with_suffix('.wrong')
            begun.rename(wrong)
            raise Trouble(
                'The package is damaged, or not signed by somebody who may sign updates for this phone. It is '
                f'{wrong} now.'
            )
        begun.rename(path)
        say('  complete, signature ' + ('not checked' if keys is None else 'checked'))
    if not offers:
        return 3
    next_step('build', options, *([str(options.into)] if options.into != Path('packages') else []))
    return 0


def build(options, known, adb):
    files = [f for f in files_in(options.packages) if f.suffix == '.zip' and f.name != 'otacerts.zip']
    if not files:
        raise Trouble(f'There is no package in {options.packages[0]}. Load them first, with the command download.')
    packages = [Package.of(path) for path in files]
    way = in_order(packages)
    for package in packages:
        if package not in way:
            say(f'Not used, because it doesn\'t lead to {way[-1].title}: {package.place}, {package.title}')
    name, mine = to_compare(options, known)
    suits(way[-1], name, mine)
    notes = other_region(way[-1], name, mine)
    only = {name for names in options.only for name in names.split(',')}
    for name in only:
        if PERSONAL.fullmatch(name):
            raise Trouble(f'{name} belongs to this one phone. This tool neither reads nor makes it.')
        if name not in {p.name for p in way[-1].partitions}:
            raise Trouble(f'{Path(way[-1].place).name} has no partition {name}.')

    def chosen(name):
        return not PERSONAL.fullmatch(name) and (not only or name in only)

    steps = [(package, [p for p in package.partitions if chosen(p.name)]) for package in way]

    def own(package):
        """The tool's own folders with images of the version that a package needs"""
        return [f for b in package.needs for f in (options.into / b, taken_folder(options.into, b)) if f.is_dir()]

    def newest(places):
        """The last step whose old images are there. The smallest are enough to tell, because vbmeta is among them,
        which is another one in every version."""
        for i, (package, wanted) in reversed([*enumerate(steps)]):
            needed = sorted((p for p in wanted if p.old), key=lambda p: p.old)[:10]
            if needed and all(old_image(p, [*own(package), *places]) for p in needed):
                return i
        return None

    def present(source):
        """The step that begins at the version that the dump or the phone says it is"""
        return next((i for i, package in enumerate(way) if source and source.build in package.needs), None)

    # The way begins at the newest version that this tool has made already, otherwise at that of the dump. This one says
    # it itself, because the small images in it can be newer, if an update was waiting for the phone's next start. A
    # complete package at the beginning needs neither dump nor phone.
    start = newest([])
    if start is None and adb is None and not way[0].complete:
        start = present(known())
    if start is None:
        start = newest(options.images)
    if start is None and not way[0].complete:
        start = present(reach(known))
    steps = steps[start or 0 :]
    for package, wanted in steps:
        folder = options.into / package.build
        if folder.exists():
            lacking = {p.name for p in wanted} - {f.stem for f in folder.glob('*.img')}
            raise Trouble(
                f'{folder} is there already'
                + (f', but without {len(lacking)} of {len(wanted)} images' if lacking else '')
                + '. Move it away to make it again.'
            )

    keys, proof = certificates(options, known, Path(way[0].place).parent)
    for package in way:
        if not proven(package.place, keys):
            raise Trouble(f'{package.place} is damaged, or not signed by somebody who may sign updates for this phone.')
    if not options.extractor and any(p.newest_kind > EXTRACTOR_KINDS for _, wanted in steps for p in wanted):
        raise Trouble(
            'These packages hold data of a kind that LineageOS\'s ota_extractor doesn\'t know yet. Build a newer one '
            'from Android\'s source and name it with --extractor.'
        )
    extractor = find_extractor(options.extractor)
    before = None
    for count, (package, wanted) in enumerate(steps, len(way) - len(steps)):
        reading = [taken_folder(options.into, build) for build in package.needs]
        read_before = files_in(reading)
        old = old_images(package, wanted, own(package), options.images, options.into, adb if before is None else None)
        # What the packages before have named and this one doesn't
        others = {p.name: p for earlier in way[:count] for p in earlier.partitions if chosen(p.name)}
        others = [p for name, p in others.items() if name not in {q.name for q in package.partitions}]
        kept = untouched(others, own(package)) if package.partial else {}
        make_images(package, wanted, old, kept, extractor, options.into / package.build)
        lacking = ', '.join(p.name for p in others if p.name not in kept)
        if package.partial and (lacking or not others):
            lacking = lacking or 'those that no package here names'
            notes.append(f'{Path(package.place).name} brings only some partitions. Missing here: {lacking}.')
        elif lacking:
            notes.append(f'No longer in this version: {lacking}.')
        if not options.keep:
            if before:
                remove(before)
            clear(reading, read_before)
            notes += [
                f'{f} is left from an earlier run. It is no backup, you can delete it.' for f in reading if f.is_dir()
            ]
        before = options.into / package.build
    report(way[-1], before, proof, notes)
    return 0


def untouched(partitions, folders):
    """The images of these partitions that are still exactly what the packages before have made of them, by name"""
    found = {}
    for partition in partitions:
        for path in (folder / f'{partition.name}.img' for folder in folders):
            if path.is_file() and (path.stat().st_size, hash_of(path)) == partition.new:
                found[partition.name] = path
    return found


def clear(folders, before):
    """Deletes what this run has read from the phone or taken out of super, but nothing that was there before"""
    for path in set(files_in(folders)) - set(before):
        path.unlink()
    for folder in folders:
        with contextlib.suppress(OSError):  # it is not there, or not empty
            folder.rmdir()


def report(package, folder, proof, notes):
    """What there is now, and what it is not"""
    count, shown = len(list(folder.glob('*.img'))), package.properties.get('ro.build.display.id', 'version unknown')
    say(f'\n{folder} holds {count} images of {package.title} for {package.product or "an unknown phone"},', end=' ')
    say(f'security patch level {package.patch_level}.')
    say(f'The settings of a phone call this version {shown}, or by a similar name for its sales variant.')
    say(f'Each image has the checksum that the package names. {proof}')
    if left := [p.name for p in package.partitions if PERSONAL.fullmatch(p.name)]:
        notes.append(f'Left out, because they belong to one single phone: {", ".join(left)}.')
    for text in notes:
        say(text)
    say(
        'This is the newest version that these packages lead to. Nothing was written to a phone. Before you flash any '
        f'of it, read {HELP}#it-doesnt-flash'
    )


def arguments(words=None):
    parser = argparse.ArgumentParser(
        prog=f'{NAME}.py',
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f'Every command has its own help: {NAME}.py build --help',
    )
    commands = parser.add_subparsers(dest='command', required=True, metavar='command')

    def command(run, text, more=''):
        sub = commands.add_parser(run.__name__, help=text, description=f'{text[0].upper()}{text[1:]}.{more}')
        sub.set_defaults(run=run)
        sub.add_argument('--serial', help='serial number of the phone, if several are connected')
        return sub

    def images(sub, text):
        text += '; may be given several times'
        sub.add_argument('--images', type=Path, action='append', default=[], metavar='PLACE', help=text)

    def question(sub):
        about = sub.add_argument_group('instead of the phone on the cable')
        images(
            about, 'folder or file with images of the present version, with those of system and vendor or with super'
        )
        about.add_argument(
            '--props',
            type=Path,
            action='append',
            metavar='FILE',
            help='saved output of "adb shell getprop", or a build.prop; may be given several times',
        )
        about.add_argument('--updater', type=Path, metavar='FILE', help=f'the updater app, {UPDATER}')
        about.add_argument('--model', help='ro.product.model, such as Z2572N')
        about.add_argument('--maker', help='ZTE (default) or NUBIA, as the updater says it')
        about.add_argument('--software', metavar='TEXT', help='the whole version that the updater sends')
        about.add_argument('--server', metavar='ADDRESS', help='another server than the one of the updater')

    def proof(sub):
        about = sub.add_argument_group('who may sign the packages')
        about.add_argument(
            '--certificates',
            type=Path,
            metavar='FILE',
            help='copy of the phone\'s /system/etc/security/otacerts.zip, otherwise the phone or its images are asked',
        )
        about.add_argument('--unsigned', action='store_true', help='don\'t check the signatures')

    question(
        command(
            check,
            'ask which packages lead from the version on the phone to the newest one',
            ' Exit code 3: there are none.',
        )
    )
    sub = command(
        download,
        'load these packages and check their signatures',
        ' A download that was interrupted goes on where it stopped. Exit code 3: there are none.',
    )
    sub.add_argument(
        'addresses', nargs='*', metavar='ADDRESS', help='load what lies at these addresses instead of asking the server'
    )
    sub.add_argument('--into', type=Path, default=Path('packages'), metavar='FOLDER', help='default: packages')
    question(sub)
    proof(sub)
    sub = command(
        build,
        'put the packages onto the images of the present version',
        ' Every image has to have the checksum that ZTE names, before and after.',
    )
    sub.add_argument(
        'packages',
        type=Path,
        nargs='*',
        default=[Path('packages')],
        metavar='PACKAGE',
        help='packages, or folders with packages, in any order; default: packages',
    )
    images(
        sub,
        'folder or file with images of the present version, under any name, also super; what isn\'t there is read from '
        'the phone',
    )
    sub.add_argument(
        '--into',
        type=Path,
        default=Path('images'),
        metavar='FOLDER',
        help='where the images go, in a folder for each build; default: images',
    )
    sub.add_argument(
        '--only', action='append', default=[], metavar='NAMES', help='only these partitions, such as init_boot,boot'
    )
    sub.add_argument(
        '--keep',
        action='store_true',
        help='keep the versions in between, and what was read from the phone or out of super, which is no backup',
    )
    sub.add_argument(
        '--extractor', type=Path, metavar='FILE', help='your own ota_extractor instead of the one of LineageOS'
    )
    proof(sub)
    return parser.parse_args(words)


def main(words=None):
    options = arguments(words)
    try:
        if 'into' in options:
            options.into.parent.mkdir(parents=True, exist_ok=True)
        if absent := next((path for path in options.images if not path.exists()), None):
            raise Trouble(f'{absent} doesn\'t exist.')
        phone, dump = functools.cache(lambda: Adb(options.serial)), dump_in(options)
        with alone(options.into.parent) if 'into' in options else contextlib.nullcontext():
            return options.run(options, lambda: dump or phone(), None if dump else phone)
    except Trouble as trouble:
        say(f'\n{trouble}', to=sys.stderr)
    except OSError as fault:
        say(f'\n{fault}', to=sys.stderr)
    except KeyboardInterrupt:
        say('\nStopped.', to=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
