"""Disposable, offline C99 wire interoperability fixtures; no keys or services.

Run: python3 signed_protocol_test.py
Uses the normal build/ directory and removes its shared object after testing.
Expected bytes are independently expressed in the established wire field order.
"""
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent
SIGN = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t)


class Identity(C.Structure):
    _fields_ = [(n, C.c_char_p) for n in ('account_id', 'public_key_hex', 'client_id')]


class Registration(C.Structure):
    _fields_ = [(n, C.c_char_p) for n in
                ('account_id', 'app_id', 'device_key_id', 'client_id', 'public_key_hex', 'nonce')]
    _fields_ += [('now', C.c_int64)]


class Transaction(C.Structure):
    _fields_ = [(n, C.c_char_p) for n in
                ('account_id', 'app_id', 'device_key_id', 'tx_id', 'nonce', 'method', 'path')]
    _fields_ += [('body_sha256', C.c_void_p), ('expires_at', C.c_int64)]


def compact(value):
    return json.dumps(value, separators=(',', ':')).encode()


class WireTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = C.CDLL(str(ROOT / 'build/signed_protocol_test.so'))
        cls.body = cls.lib.zx_mesh_wire_login_body
        cls.body.argtypes = [C.c_int, C.POINTER(Identity), C.c_void_p, C.c_size_t]
        cls.login = cls.lib.zx_mesh_wire_login_signature
        cls.login.argtypes = [C.c_int, C.c_void_p, C.c_char_p, SIGN, C.c_void_p, C.c_void_p, C.c_size_t]
        cls.reg = cls.lib.zx_mesh_wire_registration
        cls.reg.argtypes = [C.c_int, C.POINTER(Registration), SIGN, C.c_void_p, C.c_void_p, C.c_size_t]
        cls.tx = cls.lib.zx_mesh_wire_transaction
        cls.tx.argtypes = [C.c_int, C.POINTER(Transaction), SIGN, C.c_void_p, SIGN,
                          C.c_void_p, C.c_void_p, C.c_size_t]

    def setUp(self):
        self.account, self.device, self.nonce, self.txid = [c * 64 for c in (b'a', b'b', b'c', b'd')]
        self.public, self.client, self.app = b'e' * 2624, b'fixture-device', b'fixture'
        self.out = C.create_string_buffer(8192)
        self.messages = []
        self.account_sign = self.signer(b'1' * 4840)
        self.device_sign = self.signer(b'2' * 128)

    def signer(self, value, result=1):
        @SIGN
        def callback(context, message, length, out, capacity):
            self.messages.append((context, C.string_at(message, length)))
            if len(value) < capacity:
                C.memmove(out, value + b'\0', len(value) + 1)
            return result
        return callback

    def test_login_exact_body_and_transcript(self):
        identity = Identity(self.account, self.public, self.client)
        self.assertEqual(self.body(1, C.byref(identity), self.out, len(self.out)), 1)
        expected = compact(dict(user_id_hash=self.account.decode(), client_id=self.client.decode(),
                                public_key=self.public.decode()))
        self.assertEqual(self.out.value, expected)
        digest = C.create_string_buffer(hashlib.sha256(expected).digest())
        self.assertEqual(self.login(1, digest, self.nonce, self.account_sign, 17,
                                    self.out, len(self.out)), 1)
        self.assertEqual(self.messages, [(17, b'daochi-sync-v1\nPOST\n/api/v1/sync/login\n' +
                                         hashlib.sha256(expected).hexdigest().encode() +
                                         b'\n' + self.nonce + b'\n')])
        self.assertEqual(self.out.value, b'1' * 4840)
        identity.client_id = b'bad"client'
        self.assertEqual(self.body(1, C.byref(identity), self.out, len(self.out)), 0)
        self.assertEqual(self.out.value, b'')

    def test_login_challenge_hex_case_is_preserved(self):
        digest = C.create_string_buffer(hashlib.sha256(b'fixture').digest())
        for nonce in (b'AB' * 32, b'aB' * 32, b'01aBcD89' * 8):
            self.messages.clear()
            self.assertEqual(self.login(1, digest, nonce, self.account_sign, 17,
                                        self.out, len(self.out)), 1)
            expected = (b'daochi-sync-v1\nPOST\n/api/v1/sync/login\n' +
                        hashlib.sha256(b'fixture').hexdigest().encode() + b'\n' + nonce + b'\n')
            self.assertEqual(self.messages, [(17, expected)])
        for nonce in (b'G' * 64, b'ab' * 31, b'ab' * 33, b'AB\n' + b'a' * 61):
            self.messages.clear()
            self.assertEqual(self.login(1, digest, nonce, self.account_sign, 17,
                                        self.out, len(self.out)), 0)
            self.assertEqual((self.out.value, self.messages), (b'', []))

    def test_registration_exact_body_transcript_and_expiry(self):
        r = Registration(self.account, self.app, self.device, self.client, b'f' * 64,
                         self.nonce, 2000000000)
        for now in (1, 2000000000, 9007199254740691):
            r.now = now
            self.messages.clear()
            self.assertEqual(self.reg(1, C.byref(r), self.account_sign, 19, self.out, len(self.out)), 1)
            expected = dict(app_id='fixture', device_key_id=self.device.decode(),
                            client_id=self.client.decode(), public_key='f' * 64,
                            nonce=self.nonce.decode(), expires_at=now + 300, signature='1' * 4840)
            self.assertEqual(self.out.value, compact(expected))
            message = b'\n'.join([b'daochi-device-registration-v1', self.account, self.app,
                                   self.device, self.client, b'f' * 64, self.nonce,
                                   str(now + 300).encode(), b''])
            self.assertEqual(self.messages, [(19, message)])
        for now in (0, -1, 9007199254740692, 2**63 - 1):
            r.now = now
            self.assertEqual(self.reg(1, C.byref(r), self.account_sign, None, self.out, len(self.out)), 0)
            self.assertEqual(self.out.value, b'')

    def transaction(self, method=b'POST', path=b'/api/v1/sync', body=b'{}', expires=2000000000):
        digest = C.create_string_buffer(hashlib.sha256(body).digest())
        t = Transaction(self.account, self.app, self.device, self.txid, self.nonce,
                        method, path, C.cast(digest, C.c_void_p), expires)
        t.digest_fixture = digest
        return t

    def call_tx(self, t, account=None, device=None, protocol=1, capacity=8192):
        return self.tx(protocol, C.byref(t), account or self.account_sign, 23,
                       device or self.device_sign, 29, self.out, capacity)

    def test_all_methods_exact_transcript_and_header(self):
        for method, path, body in (
            (b'GET', b'/api/v1/records?since=42&limit=1', b''),
            (b'POST', b'/api/v1/sync', 'Unicode fixture 📷'.encode()),
            (b'PUT', b'/api/v1/blobs/fixture/' + b'a' * 64, bytes(range(256))),
            (b'HEAD', b'/api/v1/blobs/fixture/' + b'a' * 64, b''),
            (b'DELETE', b'/api/v1/records?key=fixture', b''),
        ):
            for expires in (1, 2000000000, 2**63 - 1):
                self.messages.clear()
                t = self.transaction(method, path, body, expires)
                self.assertEqual(self.call_tx(t), 1)
                digest = hashlib.sha256(body).hexdigest()
                message = b'\n'.join([b'daochi-tx-v1', b'6', self.txid, self.account, self.app,
                                       self.device, method, path, digest.encode(), self.nonce,
                                       str(expires).encode(), b''])
                self.assertEqual(self.messages, [(23, message), (29, message)])
                expected = dict(protocol_version=6, tx_id=self.txid.decode(),
                                account_id=self.account.decode(), app_id='fixture',
                                device_key_id=self.device.decode(), method=method.decode(),
                                path=path.decode(), body_sha256=digest, nonce=self.nonce.decode(),
                                expires_at=expires, signature_context='daochi-tx-v1',
                                signature='1' * 4840, device_signature='2' * 128)
                self.assertEqual(self.out.value, compact(expected))

    def test_failures_emit_nothing_and_never_substitute_signer(self):
        for path in (b'relative', b'/bad\npath', b'/bad\\path', b'/bad"path', b'/' + b'x' * 1024):
            self.messages.clear()
            self.assertEqual(self.call_tx(self.transaction(path=path)), 0)
            self.assertEqual((self.out.value, self.messages), (b'', []))
        for field, value in (('nonce', b'bad'), ('tx_id', b'F' * 64), ('method', b'PATCH'),
                             ('expires_at', 0), ('body_sha256', None)):
            t = self.transaction()
            setattr(t, field, value)
            self.assertEqual(self.call_tx(t), 0)
            self.assertEqual(self.out.value, b'')
        for signer in (self.signer(b'', 0), self.signer(b'1' * 128), self.signer(b'Z' * 4840), SIGN()):
            self.messages.clear()
            self.assertEqual(self.tx(1, C.byref(self.transaction()), signer, None,
                                     self.device_sign, None, self.out, len(self.out)), 0)
            self.assertLessEqual(len(self.messages), 1)
            self.assertEqual(self.out.value, b'')
        self.assertEqual(self.call_tx(self.transaction(), device=self.signer(b'', 0)), 0)
        self.assertEqual(self.out.value, b'')
        for protocol, capacity in ((0, 8192), (2, 8192), (1, 1)):
            self.assertEqual(self.call_tx(self.transaction(), protocol=protocol, capacity=capacity), 0)
            self.assertEqual(self.out.value, b'')

    def test_capacity_and_maximum_valid_inputs(self):
        t = self.transaction(path=b'/' + b'x' * 1023)
        t.app_id = b'x' * 128
        self.assertEqual(self.call_tx(t), 1)
        size = len(self.out.value)
        self.assertEqual(self.call_tx(t, capacity=size), 0)
        self.assertEqual(self.out.value, b'')
        self.assertEqual(self.call_tx(t, capacity=size + 1), 1)
        identity = Identity(self.account, self.public, b'x' * 128)
        self.assertEqual(self.body(1, C.byref(identity), self.out, len(self.out)), 1)
        size = len(self.out.value)
        self.assertEqual(self.body(1, C.byref(identity), self.out, size), 0)
        self.assertEqual(self.out.value, b'')
        self.assertEqual(self.body(1, C.byref(identity), self.out, size + 1), 1)


if __name__ == '__main__':
    artifact = ROOT / 'build/signed_protocol_test.so'
    artifact.parent.mkdir(exist_ok=True)
    try:
        subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-pedantic',
                        '-fPIC', '-shared', str(ROOT / 'signed_protocol.c'), '-o', str(artifact)], check=True)
        unittest.main()
    finally:
        artifact.unlink(missing_ok=True)
