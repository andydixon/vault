# Hardware tethering

A mount can depend on a USB device staying attached: remove it, and the
mount locks at once (emergency lock).

```sh
vault devices list                       # what is attached now
vault devices register mykey 3-2         # enrol by port (or by its id)
vault mount ~/Private --require-device mykey
vault devices remove mykey
```

## What it checks: presence only

A device is identified by vendor ID, product ID and serial number
(`usb:VVVV:PPPP:SERIAL`). Devices without a serial number cannot be
enrolled, because two of a kind cannot be told apart. Anyone can build a
device that reports the same numbers, so this is a convenience against
walking away, **not authentication**. Cryptographic proof from a security
key (FIDO2 hmac-secret, challenge-response, PIV) is not implemented and
`vault doctor` reports it as `unsupported`.

## How it watches (Linux)

The worker listens for kernel uevents (`NETLINK_KOBJECT_UEVENT`) and
re-reads `/sys/bus/usb/devices` on every relevant event and at least once
a second, so a missed event is caught within a second. A device that is
present but deauthorised (`authorized` = 0) counts as removed. If the
device is absent when mounting, the mount is refused.

## Tested

- Unit tests over a fake sysfs tree (`src/sentinel/usb.rs`).
- On a real kernel (QEMU USB tablet): deauthorising the device through
  `/sys/bus/usb/devices/1-1/authorized` locked the mount in 33 ms and
  logged `required device removed`. This simulates removal; a physical
  unplug has not been tested.

The registry is `$XDG_CONFIG_HOME/vault/devices.json` (0600 in a 0700
directory): device names and identifiers, never keys.
