# Signing protocol

This is the contract between the Flipper Zero device and any host that talks to
it over USB serial. The device defines it. Host software, including the agent
shim tracked in issue #1, must follow it exactly.

Protocol version: **1** (`BG_PROTOCOL_VERSION` in `lib/bg_core/bg_frame.h`).

The protocol runs only in USB serial mode (see README.md, Signing, item 5). The
device signs the bytes it is given. It does not parse SSH messages. Wrapping the
signature in the SSH signature format is the host's job.

## Framing

All integers are little-endian. Each frame has this layout:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Magic, `0xA5` |
| 1 | 1 | Message type |
| 2 | 2 | Payload length, at most 1100 |
| 4 | N | Payload |
| 4+N | 2 | CRC-16/CCITT-FALSE over bytes 0 to 4+N-1 (poly 0x1021, init 0xFFFF, no reflection, no final XOR; check value of "123456789" is 0x29B1) |

The CRC detects transmission errors only. It is not a security control. The host
verifies the signature itself.

## Messages

| Type | Direction | Payload |
|---|---|---|
| `0x01` HELLO | host to device | none |
| `0x81` HELLO_RESPONSE | device to host | protocol version (1 byte, value `1`), Ed25519 public key (32 bytes) |
| `0x02` SIGN_REQUEST | host to device | request ID (4 bytes), label length (1 byte), label (ASCII, at most 64 bytes), data length (2 bytes), data (at most 1024 bytes) |
| `0x82` SIGN_RESPONSE | device to host | request ID (4 bytes), status (1 byte), signature (64 bytes, present only when status is `0x00`) |

Status codes: `0x00` APPROVED, `0x01` DENIED on device, `0x02` TIMEOUT, `0x03` BAD_REQUEST, `0x04` BUSY.

If the device cannot parse a frame, it answers with a SIGN_RESPONSE of status BAD_REQUEST and request ID `0`.

## Device behaviour

1. Check the magic byte, CRC, and length limits. On failure, answer BAD_REQUEST.
2. Accept one pending request at a time. A second request while one is pending gets BUSY.
3. Show the label, and the SHA256 of the data as 64 lowercase hex characters in four lines of 16. Show "OK approves, Back denies."
4. Wait up to 30 seconds. OK approves. Back denies, and the response is DENIED. If no button is pressed within 30 seconds, the response is TIMEOUT.
5. On approval, sign the full data with the Ed25519 key, and send the signature. The data is the signed input, so the hash shown on screen must match the data the host sent.
6. Clear the data buffer and the key material copied for signing after each request, whatever the outcome.
7. Each approval covers one request. The device has no "always allow" option and caches no approvals.
8. If the USB connection drops while a request is pending, abort the request, clear the buffers, and send nothing.

The hash on screen lets the operator compare the request with what the laptop
reports. It does not verify the request by itself. Checking the request against
the laptop's own view is an operator duty, and the host should display the same
hash to make that possible.

## Open items

- The 1100-byte payload limit and the 1024-byte data limit are proposals. Confirm them against the USB CDC buffer sizes and the memory left after the Ed25519 library is loaded.
- The 30-second timeout is a proposal.

## Test vectors

`tests/vectors/protocol-v1.json` holds exact frames for protocol version 1, with
the payload, the frame in hex, and the reject cases. Both sides check against it:

- The device's host tests (`tests/host/test_core.c`, `test_vectors`) encode the
  same inputs with `lib/bg_core` and compare the bytes.
- The probe's offline tests (`tests/hw/test_sign_probe.py`, `ProtocolVectorTest`)
  build the same frames with the probe and compare them.

Any host implementation should check its encoder and decoder against the same
file before it talks to a device.

## Versioning

- HELLO_RESPONSE carries the protocol version. A host must refuse a version it
  does not implement, rather than guessing the layout.
- Any change that alters a frame layout, a message type, a status code or a
  device behaviour is a new protocol version. Version 1 is not changed in place.
- Adding a version means adding a new vector file, such as
  `tests/vectors/protocol-v2.json`, and keeping the old file so that version 1
  devices and hosts still pass their checks.
- The P-384 wishlist item (README.md, Wishlist) changes the public key length in
  HELLO_RESPONSE, so it needs a new protocol version.
