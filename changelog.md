Unreleased:
- added status icons on the connect and signing screens, from the firmware's U2F app
- added a buzz and a blink when a signing request arrives, and a green or red LED for the result
- added the connection state to the signing and typing screens, updated as the host attaches
- signing results stay on screen for three seconds, then the waiting screen returns
- the type screen shows the fingerprint after typing, not before
- text on screen wraps at spaces where it can
- removed the temporary serial diagnostics that wrote to the SD card

v0.1:
- added key generation on the device, with the fingerprint shown for comparison
- added typing the public key into a host over USB (US keyboard layout)
- added signing requests over USB serial, with an approval screen and a 30 second window
- added a one-time encrypted export to the SD card, with a passphrase of at least 20 characters
- added retire, which removes the export and generates a new key
