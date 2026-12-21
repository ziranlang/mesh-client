"""Offline byte fixtures for the shared v1 serializer; no crypto or accounts."""
import base64
import ctypes as C
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent


class Metadata(C.Structure):
    _fields_ = [(name, C.c_char_p) for name in ('account_id', 'app_id', 'collection', 'id', 'schema')]


def compact(value):
    return json.dumps(value, separators=(',', ':')).encode()


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=')


class RecordWireTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = C.CDLL(str(ROOT / 'build/record_wire_test.so'))
        cls.aad = cls.lib.fixture_aad
        cls.aad.argtypes = [C.POINTER(Metadata), C.c_void_p, C.c_size_t]
        cls.aad.restype = C.c_size_t
        cls.envelope = cls.lib.fixture_envelope
        cls.envelope.argtypes = [C.POINTER(Metadata), C.c_char_p, C.c_void_p, C.c_void_p,
                                C.c_size_t, C.c_void_p, C.c_size_t]
        cls.envelope.restype = C.c_size_t
        cls.encoded = cls.lib.fixture_encoded
        cls.encoded.argtypes = [C.POINTER(Metadata), C.c_char_p, C.c_char_p, C.c_char_p,
                               C.c_void_p, C.c_size_t]
        cls.encoded.restype = C.c_size_t

    def setUp(self):
        self.m = Metadata(b'a' * 64, b'fixture', b'items', b'item-1', b'fixture.v1')
        self.metadata = dict(account_id='a' * 64, app_id='fixture', collection='items',
                             id='item-1', schema='fixture.v1')
        self.out = C.create_string_buffer(8192)
        self.nonce = bytes(range(24))

    def test_aad_exact_and_sizing(self):
        expected = compact(self.metadata)
        self.assertEqual(self.aad(C.byref(self.m), None, 0), len(expected))
        self.assertEqual(self.aad(C.byref(self.m), self.out, len(expected)), 0)
        self.assertEqual(self.out.value, b'')
        self.assertEqual(self.aad(C.byref(self.m), self.out, len(expected) + 1), len(expected))
        self.assertEqual(self.out.value, expected)

    def test_envelope_exact_all_base64_remainders_and_adapter(self):
        for size in (16, 17, 18, 19, 31, 32, 33, 65, 272, 4112):
            sealed = bytes(i % 256 for i in range(size))
            expected = compact(dict(aad=self.metadata, alg='xchacha20poly1305',
                                    ciphertext=b64(sealed).decode(), key_id='main',
                                    nonce=b64(self.nonce).decode(), profile='daochi-record-v1'))
            n = self.envelope(C.byref(self.m), b'main', self.nonce, sealed, size, None, 0)
            self.assertEqual(n, len(expected))
            self.assertEqual(self.envelope(C.byref(self.m), b'main', self.nonce, sealed,
                                           size, self.out, n), 0)
            self.assertEqual(self.out.value, b'')
            self.assertEqual(self.envelope(C.byref(self.m), b'main', self.nonce, sealed,
                                           size, self.out, n + 1), n)
            self.assertEqual(self.out.value, expected)
            self.assertEqual(self.encoded(C.byref(self.m), b'main', b64(self.nonce),
                                          b64(sealed), self.out, n + 1), n)
            self.assertEqual(self.out.value, expected)

    def test_validation_preserves_limits(self):
        for field, value in (('account_id', b'A' * 64), ('account_id', b'a' * 63),
                             ('app_id', b'x' * 65), ('collection', b'x' * 129),
                             ('id', b'x' * 257), ('schema', b'x' * 129),
                             ('id', b'bad/id'), ('schema', b'bad"schema'), ('app_id', b'')):
            original = getattr(self.m, field)
            setattr(self.m, field, value)
            self.assertEqual(self.aad(C.byref(self.m), self.out, len(self.out)), 0)
            self.assertEqual(self.out.value, b'')
            setattr(self.m, field, original)
        for key, nonce, sealed, size in ((b'', self.nonce, b'a' * 16, 16),
                                         (b'bad key', self.nonce, b'a' * 16, 16),
                                         (b'main', None, b'a' * 16, 16),
                                         (b'main', self.nonce, None, 16),
                                         (b'main', self.nonce, b'a', 15),
                                         (b'main', self.nonce, b'a', 8388625)):
            self.assertEqual(self.envelope(C.byref(self.m), key, nonce, sealed, size,
                                           self.out, len(self.out)), 0)
            self.assertEqual(self.out.value, b'')
        for nonce, sealed in ((b'A' * 31, b'A' * 22), (b'A' * 32, b'A' * 21),
                              (b'A' * 32, b'A' * 21 + b'B'),
                              (b'A' * 32, b'A' * 22 + b'=')):
            self.assertEqual(self.encoded(C.byref(self.m), b'main', nonce, sealed,
                                          self.out, len(self.out)), 0)
            self.assertEqual(self.out.value, b'')

    def test_maximum_metadata_and_ciphertext(self):
        self.m.app_id, self.m.collection, self.m.id, self.m.schema = b'x' * 64, b'y' * 128, b'z' * 256, b'q' * 128
        self.assertGreater(self.aad(C.byref(self.m), self.out, len(self.out)), 0)
        sealed = b'\xff' * 8388624
        n = self.envelope(C.byref(self.m), b'k' * 128, self.nonce, sealed, len(sealed), None, 0)
        self.assertGreater(n, 11184832)
        out = C.create_string_buffer(n + 1)
        self.assertEqual(self.envelope(C.byref(self.m), b'k' * 128, self.nonce, sealed,
                                       len(sealed), out, n + 1), n)
        value = json.loads(out.value)
        self.assertEqual(value['ciphertext'].encode(), b64(sealed))
        self.assertEqual(value['key_id'], 'k' * 128)


if __name__ == '__main__':
    artifact = ROOT / 'build/record_wire_test.so'
    artifact.parent.mkdir(exist_ok=True)
    wrapper = '''#include "record_wire.h"
size_t fixture_aad(const ZxMeshRecordMetadata*m,char*out,size_t cap){return zx_mesh_record_v1_aad(m,out,cap);}
size_t fixture_envelope(const ZxMeshRecordMetadata*m,const char*k,const unsigned char*n,const unsigned char*s,size_t z,char*out,size_t cap){return zx_mesh_record_v1_envelope(m,k,n,s,z,out,cap);}
size_t fixture_encoded(const ZxMeshRecordMetadata*m,const char*k,const char*n,const char*s,char*out,size_t cap){return zx_mesh_record_v1_encoded(m,k,n,s,out,cap);}
'''
    try:
        subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-pedantic',
                        '-fPIC', '-shared', '-I', str(ROOT), '-x', 'c', '-', '-o', str(artifact)],
                       input=wrapper.encode(), check=True)
        unittest.main()
    finally:
        artifact.unlink(missing_ok=True)
