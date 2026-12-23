"""Offline tests for the signing probe's framing and CRC.

These need no device. They check the probe against the frame layout in
README.md ("Signing protocol") and against the CRC check value used by the C code.

Run from this directory:  python3 -m unittest -v test_sign_probe
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sign_probe as probe  # noqa: E402  (path set above)

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


class Crc16Test(unittest.TestCase):
    def test_check_value_matches_c_code(self):
        # CRC-16/CCITT-FALSE check value; the C test in tests/host/test_core.c uses the same.
        self.assertEqual(probe.crc16(b"123456789"), 0x29B1)

    def test_empty_input_is_initial_value(self):
        self.assertEqual(probe.crc16(b""), 0xFFFF)


class FrameTest(unittest.TestCase):
    def test_hello_frame_layout(self):
        f = probe.frame(probe.HELLO)
        self.assertEqual(f[0], probe.MAGIC)
        self.assertEqual(f[1], probe.HELLO)
        self.assertEqual(f[2:4], b"\x00\x00")  # length 0, little-endian
        self.assertEqual(len(f), 4 + 2)

    def test_length_is_little_endian_and_crc_covers_header(self):
        payload = b"\x01" * 300
        f = probe.frame(probe.SIGN_REQUEST, payload)
        self.assertEqual(f[2:4], (300).to_bytes(2, "little"))
        body = f[:-2]
        self.assertEqual(f[-2:], probe.crc16(body).to_bytes(2, "little"))

    def test_bad_crc_flips_only_the_checksum(self):
        good = probe.frame(probe.HELLO, b"abc")
        bad = probe.frame(probe.HELLO, b"abc", bad_crc=True)
        self.assertEqual(good[:-2], bad[:-2])
        self.assertNotEqual(good[-2:], bad[-2:])

    def test_sign_request_payload_layout(self):
        req = probe.sign_request(7, b"host", b"data")
        # magic, type, len(2), request id (4), label len (1), label (4), data len (2), data (4), crc (2)
        self.assertEqual(req[1], probe.SIGN_REQUEST)
        self.assertEqual(req[4:8], (7).to_bytes(4, "little"))
        self.assertEqual(req[8], 4)
        self.assertEqual(req[9:13], b"host")
        self.assertEqual(req[13:15], (4).to_bytes(2, "little"))
        self.assertEqual(req[15:19], b"data")
        self.assertEqual(len(req), 19 + 2)


class ResponseTest(unittest.TestCase):
    def test_approved_response_carries_64_byte_signature(self):
        payload = (5).to_bytes(4, "little") + bytes([0x00]) + b"\xAB" * 64
        request_id, status, sig = probe.parse_response(payload)
        self.assertEqual((request_id, status, len(sig)), (5, 0x00, 64))

    def test_denied_response_has_no_signature(self):
        payload = (5).to_bytes(4, "little") + bytes([0x01])
        request_id, status, sig = probe.parse_response(payload)
        self.assertEqual((request_id, status, sig), (5, 0x01, None))

    def test_status_names_cover_spec_codes(self):
        self.assertEqual(
            [probe.STATUS[c] for c in range(5)],
            ["APPROVED", "DENIED", "TIMEOUT", "BAD_REQUEST", "BUSY"],
        )


class SignatureCheckTest(unittest.TestCase):
    """The probe verifies with cryptography; a signature over the same bytes must pass, a changed one must fail."""

    def test_good_signature_verifies_and_tampered_fails(self):
        key = Ed25519PrivateKey.generate()
        pk = key.public_key()
        message = b"probe data"
        sig = key.sign(message)
        pk.verify(sig, message)
        with self.assertRaises(InvalidSignature):
            pk.verify(sig, message + b"!")


if __name__ == "__main__":
    unittest.main()
