---
title: "Flipper Zero offline SSH key: specification"
description: "Specification for an offline hardware device that generates and holds an ED25519 SSH key, in two versions: version 1 without readout protection, version 2 with it"
doc_id: "[redacted]"
doc_type: "guide"
domains: ["information"]
status: "draft"
owner: "Ross Golder"
related: ["[redacted] emergency SSH key", "[redacted] roles and authority", "[redacted] encryption standard", "[redacted] access ledger design"]
tags: ["ssh", "hardware", "flipper-zero", "emergency-key"]
---

> **Specification only.** Nothing in this document is implemented. Version 1 is specified in full. Version 2 is specified as a later step, and is not part of the first build.

## Purpose

This specifies an offline device that holds an ED25519 SSH key as a break-glass emergency login key for the platform. The key normally stays on the device. In an emergency it can be exported once to a microSD card, so that it can be loaded into a laptop for the emergency procedure. After the emergency, the key is retired and a new one is generated and published. It is intended to replace the RSA emergency key recorded as [redacted], which is covered by the urgent issue ([redacted]).

## Scope

This covers the device, its firmware application, how its public key is delivered, and how it signs when it is connected to a laptop. It does not cover the nodes' `authorized_keys` deployment, which is part of [redacted]. The host-side agent shim that connects `ssh` to the device's USB serial interface is deferred. It is not part of the first build.

## Versions

| | Version 1 | Version 2 |
|---|---|---|
| Key storage | Internal flash, no readout protection | Internal flash, readout protection level 2 set at provisioning |
| Debug access | Possible with a debug probe and physical access | Disabled permanently |
| Reversibility | Full: the device can be reflashed | Not reversible: a mistake in the option bytes cannot be undone |
| Status | Specified here | Specified here, not implemented |

The difference matters. In version 1, anyone with the device and a debug probe can read the key from flash. Version 1 is therefore acceptable only while the device is kept in a safe and not connected to any network. Version 2 removes that exposure.

## Version 1 requirements

### Key generation

1. The application generates the seed on the device, using the hardware random number generator through `furi_hal_random_fill_buf()`. Confirm this function's signature in the current firmware header before implementing it.
2. The seed is 32 bytes. The ED25519 key pair is derived from it on the device.
3. The seed is stored through the firmware storage API on the internal path (`/int/`). It is never written to the microSD card (`/ext/`).
4. Generation happens once per device. The application has no import function for the seed. The only export is the break-glass export described below.

### Public key delivery

1. The public key is shown as an OpenSSH line, `ssh-ed25519 <base64> <comment>`.
2. The line is typed into the laptop by the device acting as a USB keyboard (Bad USB, JavaScript module). No driver is needed.
3. The device also shows the SHA256 fingerprint on screen. The operator checks the typed key against it before adding it to any `authorized_keys` file.

### Two independent keys

1. Two devices are provisioned, each generating its own key. Their seeds are never copied between devices.
2. Both public keys are added to `authorized_keys` on each node, so either device can log in.
3. Each device is recorded separately in the key register.

### Signing

1. Signing is only possible while the device is connected to a laptop over USB.
2. For each signing request, the device shows the request's hash and the requesting host on screen.
3. The device signs only after a physical button press. A request that is not approved on the device is refused.
4. No signing happens without a connection, and no key material is sent to the laptop.
5. The USB mode is selected on the device at runtime, according to the action the user chooses. Typing the public key uses USB keyboard (HID) mode. Signing uses USB serial mode. The two are never active at the same time.

### Signing protocol

This protocol runs only in USB serial mode (see Signing, item 5). The device signs the bytes it is given. It does not parse SSH messages. Wrapping the signature in the SSH signature format is the host's job, in the agent shim, which is deferred.

#### Framing

All integers are little-endian. Each frame has this layout:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Magic, `0xA5` |
| 1 | 1 | Message type |
| 2 | 2 | Payload length, at most 1100 |
| 4 | N | Payload |
| 4+N | 2 | CRC-16/CCITT-FALSE over bytes 0 to 4+N-1 (poly 0x1021, init 0xFFFF, no reflection, no final XOR; check value of "123456789" is 0x29B1) |

The CRC detects transmission errors only. It is not a security control. The host verifies the signature itself.

#### Messages

| Type | Direction | Payload |
|---|---|---|
| `0x01` HELLO | host to device | none |
| `0x81` HELLO_RESPONSE | device to host | protocol version (1 byte, value `1`), Ed25519 public key (32 bytes) |
| `0x02` SIGN_REQUEST | host to device | request ID (4 bytes), label length (1 byte), label (ASCII, at most 64 bytes), data length (2 bytes), data (at most 1024 bytes) |
| `0x82` SIGN_RESPONSE | device to host | request ID (4 bytes), status (1 byte), signature (64 bytes, present only when status is `0x00`) |

Status codes: `0x00` APPROVED, `0x01` DENIED on device, `0x02` TIMEOUT, `0x03` BAD_REQUEST, `0x04` BUSY.

If the device cannot parse a frame, it answers with a SIGN_RESPONSE of status BAD_REQUEST and request ID `0`.

#### Device behaviour

1. Check the magic byte, CRC, and length limits. On failure, answer BAD_REQUEST.
2. Accept one pending request at a time. A second request while one is pending gets BUSY.
3. Show the label, and the SHA256 of the data as 64 hex characters across two lines. Show "OK approves, Back denies."
4. Wait up to 30 seconds. OK approves. Back denies, and the response is DENIED. If no button is pressed within 30 seconds, the response is TIMEOUT.
5. On approval, sign the full data with the Ed25519 key, and send the signature. The data is the signed input, so the hash shown on screen must match the data the host sent.
6. Clear the data buffer and the key material copied for signing after each request, whatever the outcome.
7. Each approval covers one request. The device has no "always allow" option and caches no approvals.
8. If the USB connection drops while a request is pending, abort the request, clear the buffers, and send nothing.

The hash on screen lets the operator compare the request with what the laptop reports. It does not verify the request by itself. Checking the request against the laptop's own view is an operator duty, and the shim should display the same hash to make it possible.

#### Open items for this section

- The 1100-byte payload limit and the 1024-byte data limit are proposals. Confirm them against the USB CDC buffer sizes and the memory left after the Ed25519 library is loaded.
- The 30-second timeout is a proposal.
- The Ed25519 library is not chosen. Its memory use and signing time on the WB55 are open, as noted under Open questions.

### Break-glass export

Break-glass is a deliberate emergency action. It is the only way the seed leaves the device.

1. The export is started on the device. It needs a long press, and a confirmation screen showing the public key's fingerprint.
2. The device writes the private key to the microSD card in OpenSSH format (`openssh-key-v1`), encrypted with a passphrase using `bcrypt_pbkdf` for key derivation and `aes256-ctr` for encryption, at 16 rounds or more. These are proposed for approval. The key is never written unencrypted.
3. The passphrase is set at provisioning. It is held separately from the device and the card, and its location is recorded in the key register. The passphrase itself is not recorded in any document or register.
4. The device writes an export record to the card: a timestamp, the public key's fingerprint and the device's identifier. The record contains no seed.
5. Each export is recorded as an incident under [redacted], with the reason for it.

### Break-glass use

1. Insert the card in the laptop and load the key with `ssh-add`, entering the passphrase when prompted.
2. Use the key for the emergency task only.
3. Remove the card when the task is complete, and unload the key from the agent.

### Retirement after break-glass

Once a key has been exported, it is treated as compromised.

1. Remove the old public key from `authorized_keys` on every node. Nodes keep the second device's key, so no node loses access.
2. Delete the key file from the card, and clear the export record of it.
3. On the device, generate a new key. This overwrites the old seed.
4. Publish the new public key using the version 1 delivery rules, and add it to `authorized_keys` on every node.
5. Update the key register: retire the old key, record the new one, and record the incident number.

### Storage and handling

1. A device is kept in a safe when not in use. Its storage location is recorded in the key register.
2. Neither device is kept with the other.

## Version 2 requirements

Version 2 adds readout protection level 2 at provisioning, after the key is generated and tested.

1. Level 2 is set only after both keys have been generated, delivered and tested. Setting it earlier would make the device unusable for testing.
2. Setting level 2 is irreversible. Provisioning is written down, and performed with a second person present.
3. A device at level 2 cannot be recovered if its application is damaged. Its replacement is a new key, recorded in the register and added to `authorized_keys` before the old one is removed.
4. Setting level 2 requires control of the device's option bytes. Confirm the procedure against RM0434 for the WB55 and the Flipper's own firmware before attempting it.

## Known limits

- **Version 1:** the key can be read through the debug port by anyone with physical access and a probe. Mitigated by the safe and by having no network connection.
- **Break-glass export:** once exported, the key exists on the card. It is protected only by the passphrase, so a weak passphrase makes the card a weak point. The passphrase is at least six words drawn at random from a published word list, about 77 bits. This is proposed for approval. A card that is lost or not wiped after use is treated as a compromised key.
- **Signing over USB:** a compromised laptop can request a signature while the device is connected. The button press on the device is what stops it. A request the operator did not start is refused.
- **Loss:** a lost device cannot be recovered. The second device is the recovery path.
- **Firmware:** the stock firmware may not allow this application to set readout protection. Version 2 may require custom firmware.

## Open questions

- Confirmed in the SDK 1.5.1 header `furi_hal_random.h`: `void furi_hal_random_fill_buf(uint8_t* buf, uint32_t len)`. The device build links against it. Still to confirm on hardware.
- Confirm that the device can run `bcrypt_pbkdf` and `aes256-ctr` within its memory and time limits. Nothing has been checked on the device.
- Confirm that the USB serial interface can carry the signing requests and responses.
- Confirm the Trezor option, if it is to be considered: its model, whether it can hold an Ed25519 key for SSH, and whether it can sign through an SSH agent.
- Confirm that `ssh-keygen` loads the exported file and the on-screen fingerprint matches its public key. This is part of verification.

## Verification

Before version 1 is accepted, the following must be shown:

- A key is generated on the device, and its public key matches the fingerprint on screen.
- The typed public key is accepted by a node's `authorized_keys`.
- A signing request is refused without a button press, and accepted with one.
- The seed is never written to the microSD card unencrypted. The only file written there is a passphrase-protected key from a break-glass export, and an export record.
- A break-glass export is recorded, and the retirement procedure removes the exported key from every node.

## Wishlist

Not in version 1 or version 2. Recorded here so it is not lost.

### ECDSA P-384 key support

Add an ECDSA key on the NIST P-384 curve as an alternative to ED25519. [redacted] allows both ED25519 and ECDSA for SSH keys, so this would not conflict with the standard. ED25519 stays the default.

Points to settle before this is planned:

1. The key type would be selectable at provisioning. Version 1 behaviour must not change for ED25519 devices.
2. Key generation needs a P-384 scalar from the hardware RNG. The Ed25519 seed rules (line 36 onward) would need a P-384 equivalent.
3. Signing needs a per-signature nonce. Whether it comes from the hardware RNG or is derived deterministically (RFC 6979) is open, and it matters for signing security. The choice must be made before any implementation.
4. The public key line would be `ecdsa-sha2-nistp384`, and the break-glass export would use the OpenSSH format for ECDSA keys. The passphrase and encryption rules in line 67 would apply unchanged.
5. The signing protocol (lines 63 onward) carries raw signature bytes only. The SSH signature encoding for ECDSA is host-side, in the deferred shim.
6. Whether the device's crypto library supports P-384 is open. It is not checked.

## Related

- [redacted]: the RSA emergency key this would replace (urgent issue [redacted]).
- [redacted]: roles and authority, including key custody and break-glass.
- [redacted]: incident response procedure, for recording each export.
- [redacted]: encryption standard, which requires ED25519 or ECDSA for SSH keys.
- [redacted]: access ledger design. A device's public key is one of the identities it records.

