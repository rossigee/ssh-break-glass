#!/usr/bin/env python3
"""Probe the signing protocol (README.md, "Signing protocol") on a Flipper Zero.

Run on the laptop with the app in Sign over USB mode. This is a test tool. It is
not the agent shim, which Scope in the README defers.

  sign_probe.py <serial-port> [--busy] [--bad-crc]

Default: HELLO, then one SIGN_REQUEST. Approve on the Flipper with OK, or let it time out.
  --busy     send a second request while the first is pending, expect BUSY
  --bad-crc  send a frame with a wrong CRC, expect BAD_REQUEST with request ID 0

Requires: pyserial, cryptography.
"""

import argparse
import struct
import sys
import time

import serial
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAGIC = 0xA5
HELLO = 0x01
HELLO_RESPONSE = 0x81
SIGN_REQUEST = 0x02
SIGN_RESPONSE = 0x82

STATUS = {0x00: "APPROVED", 0x01: "DENIED", 0x02: "TIMEOUT", 0x03: "BAD_REQUEST", 0x04: "BUSY"}


def crc16(data: bytes) -> int:
    """CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no final XOR."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def frame(msg_type: int, payload: bytes = b"", bad_crc: bool = False) -> bytes:
    body = bytes([MAGIC, msg_type]) + struct.pack("<H", len(payload)) + payload
    crc = crc16(body) ^ (0x0001 if bad_crc else 0)
    return body + struct.pack("<H", crc)


def read_frame(ser: serial.Serial, timeout: float):
    """Returns (type, payload) for the next complete frame, or None on timeout."""
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        byte = ser.read(1)
        if not byte:
            continue
        buf += byte
        if buf[0] != MAGIC:
            buf.clear()
            continue
        if len(buf) >= 4:
            plen = struct.unpack("<H", buf[2:4])[0]
            if len(buf) == 4 + plen + 2:
                return buf[1], bytes(buf[4 : 4 + plen])
    return None


def sign_request(request_id: int, label: bytes, data: bytes) -> bytes:
    payload = struct.pack("<I", request_id) + bytes([len(label)]) + label
    payload += struct.pack("<H", len(data)) + data
    return frame(SIGN_REQUEST, payload)


def parse_response(payload: bytes):
    request_id = struct.unpack("<I", payload[:4])[0]
    status = payload[4]
    signature = payload[5:] if status == 0x00 else None
    return request_id, status, signature


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port")
    parser.add_argument("--busy", action="store_true")
    parser.add_argument("--bad-crc", action="store_true")
    args = parser.parse_args()

    ser = serial.Serial(args.port, timeout=0.1)
    try:
        ser.write(frame(HELLO))
        hello = read_frame(ser, 5)
        if hello is None or hello[0] != HELLO_RESPONSE:
            print("FAIL: no HELLO_RESPONSE")
            return 1
        version, pk_bytes = hello[1][0], hello[1][1:33]
        print(f"protocol version {version}, public key {pk_bytes.hex()}")
        pk = Ed25519PublicKey.from_public_bytes(pk_bytes)

        if args.bad_crc:
            ser.write(frame(SIGN_REQUEST, b"\x00" * 9, bad_crc=True))
            reply = read_frame(ser, 5)
            ok = reply is not None and reply[0] == SIGN_RESPONSE and parse_response(reply[1])[1] == 0x03
            print("bad CRC:", "BAD_REQUEST as expected" if ok else f"FAIL: {reply}")
            return 0 if ok else 1

        data = b"probe " + str(time.time()).encode()
        label = b"probe-host"
        print("Approve on the Flipper (OK) or let it time out (30 s).")
        ser.write(sign_request(1, label, data))

        if args.busy:
            ser.write(sign_request(2, label, b"second request"))

        pending = {1, 2} if args.busy else {1}
        results = {}
        deadline = time.monotonic() + 45
        while pending and time.monotonic() < deadline:
            reply = read_frame(ser, 1)
            if reply is None or reply[0] != SIGN_RESPONSE:
                continue
            request_id, status, signature = parse_response(reply[1])
            results[request_id] = (status, signature)
            pending.discard(request_id)

        ok = True
        for request_id in sorted(results):
            status, signature = results[request_id]
            print(f"request {request_id}: {STATUS.get(status, hex(status))}")
            if request_id == 1 and status == 0x00:
                try:
                    pk.verify(signature, data)
                    print("  signature verifies against the public key")
                except InvalidSignature:
                    print("  FAIL: signature does not verify")
                    ok = False
            if args.busy and request_id == 2 and status != 0x04:
                print("  FAIL: expected BUSY for the second request")
                ok = False
        if pending:
            print(f"FAIL: no response for request(s) {sorted(pending)}")
            ok = False
        return 0 if ok else 1
    finally:
        ser.close()


if __name__ == "__main__":
    sys.exit(main())
