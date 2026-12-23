#!/usr/bin/env python3
"""Windows-local Lumix G95 service-USB probe and program capture.

Read-only tooling for the G95 key-recovery session (docs/key-recovery.md).
Uses the pinned official libusb DLL and the WinUSB driver. No network
connection, USB reset, driver installation, write command or automatic
retry. Every USB exchange is logged; the tool stops at the first error.

Protocol ops are the GX9-proven safe set ONLY:
  0x35  indexed settings word read (the known-control establishment)
  0x5c  absolute 1 KiB block read (class-one, 1,030-byte frames)
  0x9c  two-byte RAM write -- OPT-IN via --write, never automatic; requires
        --expect-original guard bytes, single attempt, ACK check, block
        readback and control re-read (layout proven on GX9, see
        lumix-firmware-research docs/gx9-ram-write.md)
0x70 is deliberately absent: it timed out and froze the owner's GX9.
0x38 is absent: GX9 returned error frames for it.

G95 RAM-map evidence (Panasonic's published G90/G91/G95/G99 Linux 3.18.18
source, arch/arm/boot/dts/pvc02v-dsc.dts): Linux memory@90200000 (47 MB),
slram0@93100000 (+4 MB), slram1@93500000 (+9 MB). The GX9's analogous
layout put the ThreadX main program at slram-end + 0x80000; the G95
program-component extent is 9,895,936 B (same as the GX9's), giving the
working hypothesis program base 0x93E80000 — to be verified by bounded
probe, never assumed.

Usage:
    python3 tools/g95_usb_probe_windows.py --selftest
    python3 tools/g95_usb_probe_windows.py --identify
    python3 tools/g95_usb_probe_windows.py --control
    python3 tools/g95_usb_probe_windows.py --probe 0x90200000 0x93E80000
    python3 tools/g95_usb_probe_windows.py --capture-program 0x93E80000 G95__V12.bin
    python3 tools/g95_usb_probe_windows.py --write 0x08A9CB4C --write-data 0100 \
        --expect-original 0000 --write-dry-run
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

LIBUSB_SHA = '7cbf37e76dae9c840c7e8dbf7348ee8897dcc86c8ba45e46ada60b89411569f7'
VID, PID = 0x04DA, 0x2370
MODELS = ('DC-G95', 'DC-G90', 'DC-G91', 'DC-G99')  # G90/G91/G95/G99 share one image
CONTROL_INDEX, CONTROL_SELECTOR = 0x2000, 0x0010   # GX9-proven control request
BLOCK = 1024

U8, U16 = C.c_uint8, C.c_uint16


class Device(C.Structure):
    _fields_ = [(name, typ) for name, typ in [
        ('length', U8), ('type', U8), ('usb', U16), ('cls', U8), ('sub', U8), ('protocol', U8),
        ('packet0', U8), ('vid', U16), ('pid', U16), ('release', U16), ('manufacturer', U8),
        ('product', U8), ('serial', U8), ('configurations', U8)]]


class Endpoint(C.Structure):
    _fields_ = [('length', U8), ('type', U8), ('address', U8), ('attributes', U8),
                ('packet', U16), ('interval', U8), ('refresh', U8), ('synch', U8),
                ('extra', C.c_void_p), ('extra_length', C.c_int)]


class Alternate(C.Structure):
    _fields_ = [('length', U8), ('type', U8), ('number', U8), ('alternate', U8),
                ('count', U8), ('cls', U8), ('sub', U8), ('protocol', U8), ('string', U8),
                ('endpoint', C.POINTER(Endpoint)), ('extra', C.c_void_p), ('extra_length', C.c_int)]


class Interface(C.Structure):
    _fields_ = [('alternate', C.POINTER(Alternate)), ('count', C.c_int)]


class Configuration(C.Structure):
    _fields_ = [('length', U8), ('type', U8), ('total', U16), ('count', U8), ('value', U8),
                ('string', U8), ('attributes', U8), ('power', U8),
                ('interface', C.POINTER(Interface)), ('extra', C.c_void_p), ('extra_length', C.c_int)]


def descriptor_selftest():
    assert C.sizeof(Device) == 18
    if C.sizeof(C.c_void_p) == 8:
        assert (C.sizeof(Endpoint), C.sizeof(Alternate), C.sizeof(Interface),
                C.sizeof(Configuration)) == (32, 40, 16, 40)
    data = bytes.fromhex('1201000200000040da047023000101020001')
    descriptor = Device.from_buffer_copy(data)
    assert descriptor.vid == VID and descriptor.pid == PID and descriptor.configurations == 1


# --- protocol frames (GX9-proven layout; see docs/key-recovery.md) ---
def word_packet(index=CONTROL_INDEX, selector=CONTROL_SELECTOR):
    request = bytearray(16)
    request[:4] = bytes((8, 0, 0xFF, 0x35))
    request[4:6] = index.to_bytes(2, 'little')
    request[6:8] = selector.to_bytes(2, 'little')
    request[14] = sum(request[1:14]) & 255
    return bytes(request)


def word_response(data):
    if (len(data) != 16 or data[:4] != b'\x08\0\xff\x36'
            or any(data[6:14]) or data[15]
            or data[14] != sum(data[1:14]) & 255):
        raise ValueError('Invalid word-read response')
    return data[4:6]


def block_packet(address):
    if address % BLOCK:
        raise ValueError('Block address must be 1 KiB aligned')
    request = bytearray(1030)
    request[:4] = bytes((1, 0, 0xFF, 0x5C))
    request[4:8] = address.to_bytes(4, 'little')
    request[8:12] = (address + BLOCK).to_bytes(4, 'little')
    request[-2] = sum(request[1:-2]) & 255
    return bytes(request)


def block_response(reply, request):
    if (len(reply) != 1030 or reply[:4] != bytes((1, 0, 255, 5))
            or reply[-1] or reply[-2] != sum(reply[1:-2]) & 255):
        raise ValueError('Invalid block response; stopped without retry')
    if reply[4:-2] == request[4:-2]:
        raise ValueError('Source payload unchanged from request; no read claimed')
    return reply[4:-2]


def error_status(reply):
    """Best-effort status extraction from a class-8 error frame (16 B)."""
    if len(reply) != 16:
        return None
    return {'hex': reply.hex(), 'status_bytes': reply[4:8].hex()}


# --- guarded RAM write (operation 0x9c; layout proven on GX9, see
# lumix-firmware-research docs/gx9-ram-write.md) ---
WRITE_ACK = bytes.fromhex('0800ff01000000000000000000000000')


def write_packet(address, data):
    """16-byte class-8 write frame: 08 00 ff 9c <addr LE32> <2 data bytes>
    <zeros 10..13> <checksum[14]> <00[15]>. Exactly two bytes per write."""
    if len(data) != 2:
        raise ValueError('Write is exactly two bytes')
    if address % 2:
        raise ValueError('Write address must be even (halfword-aligned)')
    request = bytearray(16)
    request[:4] = bytes((8, 0, 0xFF, 0x9C))
    request[4:8] = address.to_bytes(4, 'little')
    request[8:10] = data
    request[14] = sum(request[1:14]) & 255
    return bytes(request)


def write_ack_response(reply):
    """Validate the documented success ACK; anything else is a failure (no retry)."""
    if len(reply) != 16:
        raise ValueError('Invalid write response length')
    if reply != WRITE_ACK:
        raise ValueError('Write not acknowledged: ' + reply.hex()
                         + (' ' + json.dumps(error_status(reply)) if reply[:4] != WRITE_ACK[:4] else ''))
    return True


class Reader:
    def __init__(self, dll, event, model):
        if hashlib.sha256(Path(dll).read_bytes()).hexdigest() != LIBUSB_SHA:
            raise ValueError('Official DLL hash differs')
        self.lib = C.CDLL(str(Path(dll).resolve()))
        if model not in MODELS:
            raise ValueError(f'Unrecognized PnP camera model: {model!r}')
        self.model = model
        self.event = event
        self.ctx, self.handle = C.c_void_p(), C.c_void_p()
        self.device_list = C.POINTER(C.c_void_p)()
        self.claimed = False
        self.requests = self.validated = 0

    def function(self, name, result, args):
        value = getattr(self.lib, name)
        value.restype, value.argtypes = result, args
        return value

    def check(self, label, code):
        self.event('api', step=label, status=code)
        if code < 0:
            raise RuntimeError(label + ' failed: ' + str(code))

    def open(self):
        self.check('init', self.function('libusb_init', C.c_int, [C.POINTER(C.c_void_p)])(
            C.byref(self.ctx)))
        count = self.function('libusb_get_device_list', C.c_ssize_t,
            [C.c_void_p, C.POINTER(C.POINTER(C.c_void_p))])(self.ctx, C.byref(self.device_list))
        self.check('enumerate', count)
        if count > 4096:
            raise ValueError('Enumeration bounds exceeded')
        candidates = []
        get = self.function('libusb_get_device_descriptor', C.c_int, [C.c_void_p, C.POINTER(Device)])
        for index in range(count):
            descriptor = Device()
            if get(self.device_list[index], C.byref(descriptor)) == 0 and \
                    (descriptor.vid, descriptor.pid) == (VID, PID):
                candidates.append((self.device_list[index], descriptor))
        if len(candidates) != 1:
            raise ValueError(f'Expected exactly one service VID/PID, found {len(candidates)}')
        device, descriptor = candidates[0]
        cfg = C.POINTER(Configuration)()
        self.check('get_configuration_descriptor',
                   self.function('libusb_get_config_descriptor', C.c_int,
                                 [C.c_void_p, C.c_uint8, C.POINTER(C.POINTER(Configuration))])(
                       device, 0, C.byref(cfg)))
        try:
            value = cfg.contents
            # After a reconnect the device may advertise a second (full-speed)
            # configuration alongside the high-speed one; config index 0 must
            # still match the documented service profile exactly.
            if descriptor.configurations not in (1, 2) or value.value != 1 or value.count != 1:
                raise ValueError('Configuration geometry differs')
            interface = value.interface[0]
            if interface.count != 1:
                raise ValueError('Alternate geometry differs')
            alt = interface.alternate[0]
            if (alt.number, alt.alternate, alt.cls, alt.sub, alt.protocol, alt.count) != \
                    (0, 0, 255, 160, 176, 3):
                raise ValueError('Service interface differs from the documented profile')
            endpoints = sorted((alt.endpoint[i].address, alt.endpoint[i].attributes & 3,
                                alt.endpoint[i].packet) for i in range(3))
            if ([(a, t) for a, t, _ in endpoints] != [(1, 2), (0x82, 2), (0x83, 3)]
                    or any(size not in (64, 512) for _, _, size in endpoints)):
                raise ValueError('Service endpoints differ from the documented profile')
            self.event('descriptor_profile', configuration=value.value, endpoints=endpoints)
        finally:
            self.function('libusb_free_config_descriptor', None, [C.POINTER(Configuration)])(cfg)
        self.check('open', self.function('libusb_open', C.c_int,
            [C.c_void_p, C.POINTER(C.c_void_p)])(device, C.byref(self.handle)))
        current = C.c_int()
        self.check('get_active_configuration', self.function('libusb_get_configuration', C.c_int,
            [C.c_void_p, C.POINTER(C.c_int)])(self.handle, C.byref(current)))
        if current.value != 1:
            raise ValueError('Active configuration differs; no configuration change attempted')
        self.check('claim_interface', self.function('libusb_claim_interface', C.c_int,
            [C.c_void_p, C.c_int])(self.handle, 0))
        self.claimed = True

    def prepare(self, index):
        if index not in (0, 1):
            raise ValueError('Unreviewed direction preparation')
        self.event('prepare', setup_hex='40000000' + index.to_bytes(2, 'little').hex() + '0000')
        status = self.function('libusb_control_transfer', C.c_int,
            [C.c_void_p, C.c_uint8, C.c_uint8, C.c_uint16, C.c_uint16, C.c_void_p, C.c_uint16, C.c_uint])(
                self.handle, 0x40, 0, 0, index, None, 0, 1500)
        self.check('prepare', status)
        if status:
            raise ValueError('Unexpected control length')

    def bulk(self, endpoint, data, size):
        buffer = (C.c_ubyte * size)()
        if data is not None:
            buffer[:] = data
        count = C.c_int()
        status = self.function('libusb_bulk_transfer', C.c_int,
            [C.c_void_p, C.c_ubyte, C.c_void_p, C.c_int, C.POINTER(C.c_int), C.c_uint])(
                self.handle, endpoint, buffer, size, C.byref(count), 1500)
        self.event('bulk', endpoint=endpoint, status=status, bytes=count.value,
                   hex=bytes(buffer[:max(0, min(count.value, size))]).hex())
        self.check('bulk', status)
        if count.value != size:
            raise ValueError('Unexpected transfer length')
        return bytes(buffer)

    def word(self, index=CONTROL_INDEX, selector=CONTROL_SELECTOR):
        request = word_packet(index, selector)
        self.prepare(0)
        self.requests += 1
        self.bulk(1, request, 16)
        time.sleep(0.1)
        self.prepare(1)
        if self.bulk(0x82, None, 1) != b'\x08':
            raise ValueError('Unexpected response type')
        self.prepare(1)
        value = word_response(self.bulk(0x82, None, 16))
        self.validated += 1
        return value

    def block(self, address):
        request = block_packet(address)
        self.prepare(0)
        self.requests += 1
        self.bulk(1, request, len(request))
        time.sleep(0.01)
        self.prepare(1)
        kind = self.bulk(0x82, None, 1)[0]
        if kind not in (1, 8):
            raise ValueError('Unexpected response class')
        self.prepare(1)
        reply = self.bulk(0x82, None, 1030 if kind == 1 else 16)
        if kind == 8:
            raise ValueError('Camera rejected the block read: ' + json.dumps(error_status(reply)))
        return block_response(reply, request)

    def write(self, address, data):
        """Send one guarded 0x9c write. No retry, ever; caller must have
        verified the original value and must read back afterwards."""
        request = write_packet(address, data)
        self.event('write_request', address=hex(address), data=data.hex())
        self.prepare(0)
        self.requests += 1
        self.bulk(1, request, len(request))
        time.sleep(0.1)
        self.prepare(1)
        kind = self.bulk(0x82, None, 1)[0]
        if kind != 8:
            raise ValueError('Unexpected write response class ' + str(kind) + '; stopped, no retry')
        self.prepare(1)
        reply = self.bulk(0x82, None, 16)
        self.validated += 1
        write_ack_response(reply)
        self.event('write_ack', address=hex(address), ack=reply.hex())
        return True

    def close(self):
        if self.handle:
            if self.claimed:
                self.function('libusb_release_interface', C.c_int, [C.c_void_p, C.c_int])(
                    self.handle, 0)
            self.function('libusb_close', None, [C.c_void_p])(self.handle)
        if self.device_list:
            self.function('libusb_free_device_list', None, [C.POINTER(C.c_void_p), C.c_int])(
                self.device_list, 1)
        if self.ctx:
            self.function('libusb_exit', None, [C.c_void_p])(self.ctx)


def pnp_rows():
    script = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$rows=@(Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -like 'USB\VID_04DA*'} | ForEach-Object {
$d=$_
function P($key) { (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName $key -ErrorAction Stop).Data }
[pscustomobject]@{id=$d.InstanceId;status=$d.Status;model=(P 'DEVPKEY_Device_BusReportedDeviceDesc');service=(P 'DEVPKEY_Device_Service');problem=(P 'DEVPKEY_Device_ProblemCode')}
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
"""
    process = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                             capture_output=True, timeout=30)
    if process.returncode:
        raise RuntimeError(process.stderr.decode('utf-8', 'replace')[:1000])
    rows = json.loads(process.stdout.decode('utf-8-sig'))
    return rows if isinstance(rows, list) else [rows]


def service_camera():
    rows = pnp_rows()
    service = [r for r in rows if 'PID_2370' in r['id']]
    if len(service) != 1:
        raise ValueError(f'Expected exactly one 04da:2370 service device, found {len(service)}.\n'
                         f'All Panasonic USB devices: ' + json.dumps(rows, indent=2))
    row = service[0]
    if (row['model'] not in MODELS
            or row['status'] != 'OK' or (row['service'] or '').lower() != 'winusb'
            or row['problem'] != 0):
        raise ValueError('Camera PnP model, service or status differs: ' + json.dumps(row, indent=2))
    return row


def selftest():
    descriptor_selftest()
    assert word_packet().hex() == '0800ff35002010000000000000006400'
    assert word_response(bytes.fromhex('0800ff36f2b00000000000000000d700')) == bytes.fromhex('f2b0')
    actual = block_packet(0x80208000)
    assert actual[:12].hex() == '0100ff5c0080208000842080'
    assert actual[-2:] == bytes.fromhex('9f00')
    assert hashlib.sha256(actual).hexdigest() == \
        '0826cc0ef0b0f96ebce4d2b0dc7a9f2f553ed09c547ba68c49eb8943b889d7c9'
    # GX9-proven write frame (docs/gx9-ram-write.md): 0x9c write of a55a to 0x85370020
    assert write_packet(0x85370020, bytes.fromhex('a55a')).hex() == \
        '0800ff9c20003785a55a000000007600'
    try:
        write_packet(0x85370021, bytes.fromhex('a55a'))
    except ValueError:
        pass
    else:
        raise AssertionError('Odd write address accepted')
    try:
        write_packet(0x85370020, bytes.fromhex('a55a00'))
    except ValueError:
        pass
    else:
        raise AssertionError('Three-byte write accepted')
    write_ack_response(WRITE_ACK)
    try:
        write_ack_response(bytes.fromhex('0800ff02000000000000000000000000'))
    except ValueError:
        pass
    else:
        raise AssertionError('Non-success write ACK accepted')
    # G95 hypothesis address: header and checksum derived independently
    g95 = block_packet(0x93E80000)
    assert g95[:12].hex() == '0100ff5c0000e8930004e893'
    assert g95[-2] == (0x00 + 0xFF + 0x5C + 0x00 + 0x00 + 0xE8 + 0x93
                       + 0x00 + 0x04 + 0xE8 + 0x93) & 255
    for address in (0x93E80001, 0x90200001):
        try:
            block_packet(address)
        except ValueError:
            pass
        else:
            raise AssertionError('Unaligned address accepted')
    fake = bytearray(actual)
    fake[3] = 5
    fake[-2] = sum(fake[1:-2]) & 255
    for reply in (actual, bytes(fake), actual[:-1]):
        try:
            block_response(reply, actual)
        except ValueError:
            pass
        else:
            raise AssertionError('Echo, unchanged payload or truncation accepted')
    print('Descriptor, packet and address guards passed; no device or network accessed.')


class Session:
    def __init__(self, args):
        self.args = args
        self.workspace = Path(os.environ.get('LUMIX_G95_WORKSPACE',
                                             r'E:\Hermes\lumix-g95-research'))
        self.dll = args.dll or self.workspace / 'libusb-1.0.dll'
        stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
        self.directory = self.workspace / 'captures' / f'{stamp}-{args.mode_name}'
        self.directory.mkdir(parents=True, exist_ok=True)
        self.events_file = self.directory / 'events.jsonl'
        self.events = self.events_file.open('x')
        self.reader = None
        self.power = None
        self.t0 = time.monotonic()

    def event(self, kind, **fields):
        self.events.write(json.dumps(
            {'event': kind, 'monotonic_ns': time.monotonic_ns(), **fields}) + '\n')
        self.events.flush()

    def awake(self):
        self.power = C.WinDLL('kernel32', use_last_error=True).SetThreadExecutionState
        self.power.argtypes, self.power.restype = [C.c_uint32], C.c_uint32
        if not self.power(0x80000001):
            raise OSError('Temporary system-awake request failed')

    def open_camera(self):
        row = service_camera()
        self.event('camera', **row)
        print('camera: ' + json.dumps(row))
        self.reader = Reader(self.dll, self.event, row['model'])
        self.reader.open()
        self.event('opened', model=row['model'])

    def finish(self, result):
        result['elapsed_seconds'] = time.monotonic() - getattr(self, 't0', time.monotonic())
        if self.reader is not None:
            result['service_requests'] = self.reader.requests
            result['validated_words'] = self.reader.validated
            self.reader.close()
            self.reader = None
        if self.power is not None:
            self.power(0x80000000)
        self.events.close()
        (self.directory / 'capture-source.py').write_bytes(Path(__file__).read_bytes())
        (self.directory / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
        with zipfile.ZipFile(self.directory / 'session.zip', 'x', zipfile.ZIP_DEFLATED) as archive:
            for name in ('report.json', 'events.jsonl', 'memory.bin', 'capture-source.py'):
                path = self.directory / name
                if path.is_file():
                    archive.write(path, name)
        print('session: ' + str(self.directory / 'session.zip'))
        return result


def run_control(session):
    values = [session.reader.word().hex() for _ in range(session.args.repeats)]
    stable = len(set(values)) == 1
    print(f'control word 0x35 index {CONTROL_INDEX:#06x} selector {CONTROL_SELECTOR:#06x}: '
          f'{values} -> {"STABLE" if stable else "UNSTABLE"}')
    return {'ok': stable, 'control_values': values}


def run_probe(session):
    result = {'ok': True, 'probes': []}
    for address in session.args.probe:
        data = session.reader.block(address)
        entry = {'address': hex(address), 'sha256': hashlib.sha256(data).hexdigest(),
                 'head': data[:32].hex()}
        result['probes'].append(entry)
        print(f"0x{address:08X}: sha256 {entry['sha256'][:16]}...  head {entry['head']}")
    return result


def run_write(session):
    """Guarded two-byte RAM write. Sequence: control read -> block read ->
    original-value guard -> single 0x9c write -> ACK check -> block readback
    -> control re-read. Any mismatch stops the session; there is no retry."""
    address = session.args.write
    data = session.args.write_data
    expect = session.args.expect_original
    result = {'ok': False, 'mode': 'write', 'address': hex(address),
              'requested_data': data.hex() if data else None,
              'dry_run': bool(session.args.write_dry_run)}
    control_before = session.reader.word()
    result['control_before'] = control_before.hex()
    block_addr = address & ~(BLOCK - 1)
    before = session.reader.block(block_addr)
    offset = address - block_addr
    current = before[offset:offset + 2]
    result['original'] = current.hex()
    if expect is not None and current != expect:
        result['error'] = 'Original-value guard failed; NO write attempted'
        print(f"guard: at {address:#x} found {current.hex()}, expected {expect.hex()}; "
              'no write attempted')
        return result
    print(f"guard OK: {address:#x} currently {current.hex()}")
    if session.args.write_dry_run:
        result['ok'] = True
        print('dry run: guard pipeline validated, no write sent')
        return result
    if expect is None:
        result['error'] = '--expect-original is REQUIRED for a real write'
        print(result['error'])
        return result
    session.reader.write(address, data)
    after = session.reader.block(block_addr)
    result['readback'] = after[offset:offset + 2].hex()
    result['readback_ok'] = after[offset:offset + 2] == data
    changed = [i for i in range(BLOCK) if before[i] != after[i]]
    result['changed_block_offsets'] = [hex(i) for i in changed]
    # Subset check, NOT equality: a same-value write changes nothing (changed==[]),
    # a changed-value write changes exactly the target pair. Both are clean. What
    # must FAIL is any change to bytes OUTSIDE the target pair (collateral damage).
    # (The old `changed == [offset, offset+1]` false-negative'd every same-value write.)
    result['block_unchanged_except_target'] = set(changed) <= {offset, offset + 1}
    control_after = session.reader.word()
    result['control_after'] = control_after.hex()
    result['control_stable'] = control_before == control_after
    result['ok'] = (result['readback_ok'] and result['block_unchanged_except_target']
                    and result['control_stable'])
    print(f"write {address:#x}: {current.hex()} -> {result['readback']}  "
          f"readback {'OK' if result['readback_ok'] else 'MISMATCH'}; "
          f"block diff {result['changed_block_offsets']}; "
          f"control {'STABLE' if result['control_stable'] else 'CHANGED'}")
    if not result['ok']:
        print(f"RESTORE HINT: to revert, write {current.hex()} back to {address:#x}")
    return result


def run_capture(session):
    start, end, expect = session.args.range
    result = {'ok': False, 'start': hex(start), 'end_exclusive': hex(end),
              'expect_sha256': expect, 'bytes_saved': 0, 'blocks_saved': 0}
    control = session.reader.word()
    result['control_before'] = control.hex()
    digest = hashlib.sha256()
    with (session.directory / 'memory.bin').open('xb') as stream:
        for address in range(start, end, BLOCK):
            data = session.reader.block(address)
            stream.write(data)
            stream.flush()
            digest.update(data)
            result['bytes_saved'] += len(data)
            result['blocks_saved'] += 1
            if result['blocks_saved'] % 256 == 0:
                check = session.reader.word()
                if check != control:
                    raise ValueError(f'Control word changed mid-capture: {check.hex()}')
                print(f"{result['bytes_saved']:,} bytes saved (control OK)", flush=True)
    result['sha256'] = digest.hexdigest()
    check = session.reader.word()
    if check != control:
        raise ValueError(f'Post-capture control word differs: {check.hex()}')
    result['control_after'] = check.hex()
    result['control_repeat_exact'] = True
    if expect:
        result['sha256_match'] = result['sha256'] == expect
        result['ok'] = result['sha256_match']
        print(f"capture sha256 {'MATCHES' if result['ok'] else 'DOES NOT MATCH'} the expected value")
    else:
        result['ok'] = True
    return result


def program_target(image_path, base):
    sys.path.insert(0, str(Path(__file__).parent))
    from analyze_g95 import parse
    image = open(image_path, 'rb').read()
    comp = next(c for c in parse(image) if c['name'] == 'program')
    return base, base + comp['size'], comp['sha'].hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('--identify', action='store_true',
                        help='list Panasonic USB devices and PnP state; no USB requests')
    parser.add_argument('--control', action='store_true',
                        help='read the settings control word (default 3 reads)')
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--probe', nargs='+', type=lambda s: int(s, 0), metavar='ADDR',
                        help='one 1 KiB block read per address (hex)')
    parser.add_argument('--capture', nargs=2, type=lambda s: int(s, 0), metavar=('START', 'END'),
                        help='capture [START, END) by 1 KiB reads')
    parser.add_argument('--capture-program', nargs=2, metavar=('BASE', 'IMAGE'),
                        help='capture the program extent at BASE, verified against IMAGE')
    parser.add_argument('--write', type=lambda s: int(s, 0), metavar='ADDR',
                        help='guarded two-byte RAM write (op 0x9c) at ADDR (hex, even)')
    parser.add_argument('--write-data', type=lambda s: bytes.fromhex(s), metavar='HEX',
                        help='exactly two hex bytes to write, e.g. 0100')
    parser.add_argument('--expect-original', type=lambda s: bytes.fromhex(s), metavar='HEX',
                        help='two hex bytes that MUST be present before writing (guard)')
    parser.add_argument('--write-dry-run', action='store_true',
                        help='run the full guard pipeline but never send the write')
    parser.add_argument('--dll', type=Path)
    args = parser.parse_args()
    modes = [bool(m) for m in (args.control, bool(args.probe), bool(args.capture),
                               bool(args.capture_program), bool(args.write))]
    args.mode_name = ('control' if args.control else 'probe' if args.probe else
                      'capture' if args.capture else 'capture-program'
                      if args.capture_program else 'write' if args.write else 'none')

    selftest()
    if args.selftest:
        return 0
    if args.identify:
        print(json.dumps(pnp_rows(), indent=2))
        return 0
    if sum(modes) != 1:
        parser.error('choose exactly one of --control, --probe, --capture, '
                     '--capture-program, --write')
    if sys.platform != 'win32':
        parser.error('Run locally on the Windows PC connected to the G95')

    if args.capture_program:
        base = int(args.capture_program[0], 0)
        args.range = program_target(args.capture_program[1], base)
        print(f'program extent: [{args.range[0]:#x}, {args.range[1]:#x}) '
              f'expect sha256 {args.range[2]}')
    elif args.capture:
        args.range = (args.capture[0], args.capture[1], None)

    session = Session(args)
    result = {'ok': False, 'mode': args.mode_name}
    try:
        session.awake()
        session.open_camera()
        if args.control:
            result.update(run_control(session))
        elif args.probe:
            result.update(run_probe(session))
        elif args.write:
            result.update(run_write(session))
        else:
            result.update(run_capture(session))
    except (Exception, KeyboardInterrupt) as error:
        result['error'] = type(error).__name__ + ': ' + str(error)
        print('ERROR: ' + result['error'], file=sys.stderr)
    finally:
        result = session.finish(result)
    print(json.dumps(result, indent=2))
    return 0 if result.get('ok') else 1


if __name__ == '__main__':
    raise SystemExit(main())
