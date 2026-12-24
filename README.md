# SSH break-glass key for Flipper Zero

An offline break-glass SSH key on a Flipper Zero. The device generates an ED25519
key from its hardware RNG, types the public key into a laptop as a USB keyboard,
signs requests over USB serial after a button press, and can export the key once
to the SD card.

Status: version 1 builds and links for the Flipper SDK 1.5.1 (`ufbt build`). The
portable core passes host tests against the real OpenSSH tools. The device
behaviour has **not** been run on hardware. The hardware checklist below is what
remains.

## Purpose

This describes an offline device that holds an ED25519 SSH key as a break-glass emergency login key for the platform. The key normally stays on the device. In an emergency it can be exported once to a microSD card, so that it can be loaded into a laptop for the emergency procedure. After the emergency, the key is retired and a new one is generated and published. It is intended to replace the existing RSA emergency key.

## Advantages over a Flipper U2F key

Compared with the stock U2F app on a Flipper Zero:

- **Ed25519 SSH key.** The device holds an OpenSSH Ed25519 key. A U2F credential is ECDSA P-256 under the U2F standard, so the two are not interchangeable for SSH.
- **Offline emergency use.** Once exported, the key works without the device, so it is usable when the device is lost or unavailable. A U2F key cannot be used this way.
- **Visible approval.** Each signing request shows the SHA256 of its data on the device before the button press. A U2F touch shows nothing to the operator.
- **Key stays on the device in normal use.** Signing over USB sends no key material to the host. The host-side shim that makes this usable from `ssh` is deferred (see Scope), so this advantage is not yet available end to end.

These advantages have costs, set out under Known limits. The version 1 key can be read from flash with a debug probe, and the break-glass export copies the key to the card and to the laptop.

## Scope

This covers the device, its firmware application, how its public key is delivered, and how it signs when it is connected to a laptop. It does not cover the nodes' `authorized_keys` deployment, which is handled separately. The host-side agent shim that connects `ssh` to the device's USB serial interface is deferred. It is not part of the first build.

## Versions

| | Version 1 | Version 2 |
|---|---|---|
| Key storage | Internal flash, no readout protection | Internal flash, readout protection level 2 set at provisioning |
| Debug access | Possible with a debug probe and physical access | Disabled permanently |
| Reversibility | Full: the device can be reflashed | Not reversible: a mistake in the option bytes cannot be undone |
| Status | Built, not run on hardware | Specified, not implemented |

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
5. Each export is recorded as an incident in the incident register, with the reason for it.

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

The hardware checklist below lists the steps for each of these.

## Wishlist

Not in version 1 or version 2. Recorded here so it is not lost.

### ECDSA P-384 key support

Add an ECDSA key on the NIST P-384 curve as an alternative to ED25519. The encryption standard allows both ED25519 and ECDSA for SSH keys, so this would not conflict with it. ED25519 stays the default.

Points to settle before this is planned:

1. The key type would be selectable at provisioning. Version 1 behaviour must not change for ED25519 devices.
2. Key generation needs a P-384 scalar from the hardware RNG. The key generation rules (see Key generation) would need a P-384 equivalent.
3. Signing needs a per-signature nonce. Whether it comes from the hardware RNG or is derived deterministically (RFC 6979) is open, and it matters for signing security. The choice must be made before any implementation.
4. The public key line would be `ecdsa-sha2-nistp384`, and the break-glass export would use the OpenSSH format for ECDSA keys. The passphrase and encryption rules (see Break-glass export) would apply unchanged.
5. The signing protocol (see Signing protocol) carries raw signature bytes only. The SSH signature encoding for ECDSA is host-side, in the deferred shim.
6. Whether the device's crypto library supports P-384 is open. It is not checked.

## Layout

| Path | Contents |
|---|---|
| `application.fam` | Flipper app manifest (`ufbt`) |
| `src/` | App: menu and screens, keystore, USB signing worker, HID typing |
| `lib/bg_core/` | Portable core: framing, OpenSSH key encoding, export, bcrypt_pbkdf |
| `lib/openssh/`, `lib/ed25519-donna/` | Vendored crypto, with provenance in [lib/README.md](lib/README.md) |
| `tests/host/` | Host unit tests and `run.sh`, which checks output against `ssh-keygen` |
| `tests/hw/` | Signing probe for hardware, its offline unit tests, and pinned requirements |
| `tests/ui/` | Host UI harness: runs the app's own screens and USB logic against an SDK model |
| `.github/workflows/ci.yml` | CI: whitespace, host and UI tests (strict and sanitized), probe tests, FAP build, tagged release |

## Build

Use `ufbt` (Flipper's build tool). In a virtualenv, `pip install ufbt`, then:

```sh
ufbt update    # downloads the SDK the first time
ufbt build     # writes the app to ~/.ufbt/build/ssh_break_glass.fap
```

## Install

Connect the Flipper over USB and run `ufbt launch`. To copy by hand instead,
put the `.fap` at `/ext/apps/Tools/ssh_break_glass.fap` on the SD card.

## Host tests

Needs `gcc`, OpenSSL development headers (`libssl-dev`), and `ssh-keygen` (OpenSSH 8.x or later).

```sh
sh tests/host/run.sh                # strict build (-Wall -Wextra -Werror)
sh tests/host/run.sh --sanitize     # same, with AddressSanitizer and UBSan
```

This builds the core with `-Werror`, then runs unit tests for base64, the CRC,
the public key line, the fingerprint, frames, and the sign-response encoding.
It also checks the following with the real OpenSSH tools:

- `ssh-keygen -y` loads the export with the passphrase and derives the same
  public key as the device code.
- `ssh-keygen -lf` gives the same fingerprint.
- A wrong passphrase is refused.
- OpenSSH signs with the exported key and verifies the signature against the
  device's public key line.

## UI harness

`tests/ui/run.sh` runs the app's own code on the host. The sources in `src/`
compile unchanged against `tests/ui/stubs/fake_sdk.h`, which declares the Flipper
SDK 1.5.1 functions the app uses, with signatures copied from the SDK headers.
The scenario in `tests/ui/test_ui.c` presses buttons, sends serial frames as a
laptop would, and checks what each screen shows and what the USB output carries.

```sh
sh tests/ui/run.sh              # strict build
sh tests/ui/run.sh --sanitize   # with AddressSanitizer and UBSan
```

The run has two phases, and the OpenSSH checks run between them:

1. A fresh device: generate, show, type, sign (approve, deny, busy, bad CRC,
   timeout, disconnect), export with a passphrase, and the card contents.
   `ssh-keygen` then loads the export, derives the typed key, and matches the
   record's fingerprint.
2. A restart: the exported state and the key persist, a retire without the card
   is refused, then a retire with the card removes the export and changes the key.

The harness prints each screen with its device coordinates (`y=9` is the title
row, `y=63` the hint row), so the layout can be read from the output.

What the model does not cover, so the device checklist still applies:

- Display layout and text metrics: the harness knows only the text and the row
  it is drawn at, not glyph widths. Line wraps are at 23 characters, as in the app.
- USB mode switching timing, HID key timing, and what a real host accepts.
- Storage: a host directory stands in for `/int` and `/ext`. The card is a flag.
- Text input: the minimum length is enforced by the harness (OK does nothing below
  it). The device's own behaviour at that point is not modelled.
- Threads: real threads and real time are used, so the approval timeout runs in
  one second in tests (`BG_APPROVE_TIMEOUT_MS=1000`). The device uses 30 seconds.

## Probe tests

The signing probe's framing and CRC have offline unit tests. They need no device:

```sh
python3 -m pip install -r tests/hw/requirements.txt
cd tests/hw && python3 -m unittest -v test_sign_probe
```

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `master` and on pull requests.
Tags matching `vMAJOR.MINOR.PATCH` also run the release job:

| Job | What it checks |
|---|---|
| `hygiene` | No trailing whitespace in project-owned files (vendored code excluded) |
| `host` | Host tests, strict and with sanitizers, against OpenSSH |
| `ui` | UI harness, strict and with sanitizers, including the OpenSSH checks |
| `probe` | Probe unit tests and compilation |
| `device` | `ufbt build` of the FAP; the built `.fap` is uploaded as an artifact |
| `release` | Tags only, after all the above pass: checks the tag is semver and starts with `fap_version` in `application.fam`, builds the FAP, and publishes it with `SHA256SUMS` |

CI does not run on hardware. The hardware checklist below still applies.

## Hardware checklist

Run these on a device with the `.fap` installed. Each item maps to a
verification point in Verification above.

1. **Generate.** Menu → Generate key → hold OK. The fingerprint on screen must
   equal `ssh-keygen -lf` of the line typed in step 2.
2. **Type.** Menu → Type public key. Connect the USB cable and wait for the
   laptop to see a keyboard. Press OK. Save the typed line to a file. Check it
   with `ssh-keygen -lf <file>`, then add it to a test node's `authorized_keys`
   and log in. Check the keyboard layout: the typed text assumes US.
3. **Signing refused without a press.** Menu → Sign over USB. Run
   `tests/hw/sign_probe.py <port>` on the laptop, and do not press a button. The
   response must be TIMEOUT after 30 seconds.
4. **Signing accepted with a press.** Run the probe again and press OK when the
   approval appears. The probe must verify the signature against the key.
5. **Second request while one is pending.** The probe's `--busy` option sends
   two requests. The second must get BUSY.
6. **Disconnect while pending.** Start a request and unplug the cable. The
   request must be cancelled and nothing sent.
7. **Seed never on the card.** Insert the card, then do an export. Check that
   the card holds only `export.key` and `export.record` under
   `ssh_break_glass/`, and that `export.record` has no seed.
8. **Export.** Menu → Break-glass export → hold OK. Enter the passphrase. The
   card must hold the encrypted key. Check it with `ssh-keygen -y -f` and the
   passphrase, as in the host tests.
9. **Retire.** Menu → Retire after export → hold OK. The card's export files
   must be gone, the menu must offer Generate again only after retirement, and
   the new fingerprint must differ from the old one.
10. **Export timing.** Time how long the export takes at 16 rounds. The
    requirements leave this open (see Open questions).
11. **Memory.** Check that the app runs through an export and a signing session
    without a crash. Stack use is set at 8 KB for the app and 6 KB for the
    signing worker.
12. **USB restore.** After leaving signing or typing mode, the Flipper must
    return to its previous USB mode.

## Decisions made in the build

Where the requirements were silent or unsettled, these are the choices taken. Each one
needs your confirmation.

- **Passphrase entry.** The requirements say the passphrase is "set at provisioning"
  and "held separately from the device and the card". The device cannot both
  keep it and not keep it. The build asks for the passphrase on the device at
  export time, and does not store it. Minimum length is 20 characters; the
  requirements give no minimum.
- **Regeneration.** The requirements say the key is generated once, and also that
  retirement generates a new key. The build allows "Generate key" only when no
  seed exists, and allows regeneration only through Retire after export.
- **Export parameters.** `bcrypt_pbkdf` with 16 rounds, `aes256-ctr`, and the
  OpenSSH format. The requirements mark these as proposed for approval. They are
  implemented as written.
- **CRC.** The requirements say CRC-16/CCITT. The build uses CRC-16/CCITT-FALSE
  (poly 0x1021, init 0xFFFF, no reflection, no final XOR). The check value for
  "123456789" is 0x29B1.
- **Internal signing failure.** The requirements have no status code for it. The build
  reports DENIED and shows "Signing failed" on the device.
- **Retire.** Retire deletes the card's export files, then generates a new key,
  then clears the exported flag. If the card is not present, it refuses. The
  steps "remove the old key from authorized_keys" and "record the incident" are
  shown as text, not done by the app.
- **Incidents.** Each export shows a reminder to log the incident. The app does
  not record it.
- **Typing.** The line is followed by a newline. Host keyboard layout must be US.
- **USB mode.** Typing uses HID mode. Signing uses serial mode. The two are
  never active together, as the requirements say. The app saves and restores the
  previous mode.

## Not done

- The host-side agent shim, which Scope defers.
- ECDSA P-384 (see Wishlist).
- Version 2 (readout protection).
- Anything on the device has only been compiled and linked, not run.

## Licence

The project code is licensed under the GNU General Public License v3.0 (see
[LICENSE](LICENSE)). The vendored code keeps its own licences, which are
compatible with GPL-3.0 (see [lib/README.md](lib/README.md)).
