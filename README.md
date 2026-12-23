# SSH break-glass key for Flipper Zero

Version 1 of the offline break-glass SSH key described in [spec.md](spec.md).
The device generates an ed25519 key from its hardware RNG, types the public key
into a laptop as a USB keyboard, signs requests over USB serial after a button
press, and can export the key once to the SD card.

Status: the device app builds and links for the Flipper SDK 1.5.1 (`ufbt build`).
The portable core passes host tests against the real OpenSSH tools. The device
behaviour has **not** been run on hardware. The hardware checklist below is what
remains.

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
| `.github/workflows/ci.yml` | CI: whitespace, host and UI tests (strict and sanitized), probe tests, FAP build |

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

`.github/workflows/ci.yml` runs on every push to `master` and on pull requests:

| Job | What it checks |
|---|---|
| `hygiene` | No trailing whitespace in project-owned files (vendored code excluded) |
| `host` | Host tests, strict and with sanitizers, against OpenSSH |
| `ui` | UI harness, strict and with sanitizers, including the OpenSSH checks |
| `probe` | Probe unit tests and compilation |
| `device` | `ufbt build` of the FAP; the built `.fap` is uploaded as an artifact |

CI does not run on hardware. The hardware checklist below still applies.

## Hardware checklist (spec.md, Verification)

Run these on a device with the `.fap` installed. Each item maps to a
verification point in spec.md.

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
10. **Export timing.** Time how long the export takes at 16 rounds. The spec
    leaves this open (spec.md, Open questions).
11. **Memory.** Check that the app runs through an export and a signing session
    without a crash. Stack use is set at 8 KB for the app and 6 KB for the
    signing worker.
12. **USB restore.** After leaving signing or typing mode, the Flipper must
    return to its previous USB mode.

## Decisions made in the build

Where the spec was silent or unsettled, these are the choices taken. Each one
needs your confirmation.

- **Passphrase entry.** The spec says the passphrase is "set at provisioning"
  and "held separately from the device and the card". The device cannot both
  keep it and not keep it. The build asks for the passphrase on the device at
  export time, and does not store it. Minimum length is 20 characters; the spec
  gives no minimum.
- **Regeneration.** The spec says the key is generated once, and also that
  retirement generates a new key. The build allows "Generate key" only when no
  seed exists, and allows regeneration only through Retire after export.
- **Export parameters.** `bcrypt_pbkdf` with 16 rounds, `aes256-ctr`, and the
  OpenSSH format. The spec marks these as proposed for approval. They are
  implemented as written.
- **CRC.** The spec says CRC-16/CCITT. The build uses CRC-16/CCITT-FALSE
  (poly 0x1021, init 0xFFFF, no reflection, no final XOR). The check value for
  "123456789" is 0x29B1.
- **Internal signing failure.** The spec has no status code for it. The build
  reports DENIED and shows "Signing failed" on the device.
- **Retire.** Retire deletes the card's export files, then generates a new key,
  then clears the exported flag. If the card is not present, it refuses. The
  steps "remove the old key from authorized_keys" and "record the incident" are
  shown as text, not done by the app.
- **Incidents.** Each export shows a reminder to log the incident. The app does
  not record it.
- **Typing.** The line is followed by a newline. Host keyboard layout must be US.
- **USB mode.** Typing uses HID mode. Signing uses serial mode. The two are
  never active together, as the spec says. The app saves and restores the
  previous mode.

## Not done

- The host-side agent shim, which the spec defers.
- ECDSA P-384 (wishlist in the spec).
- Version 2 (readout protection).
- Anything on the device has only been compiled and linked, not run.

## Licence

The project code is licensed under the GNU General Public License v3.0 (see
[LICENSE](LICENSE)). The vendored code keeps its own licences, which are
compatible with GPL-3.0 (see [lib/README.md](lib/README.md)).
