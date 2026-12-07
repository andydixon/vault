#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for systemd-logind on a private D-Bus, for tests/mount.rs.

Run with DBUS_SYSTEM_BUS_ADDRESS pointing at a private bus. It owns
org.freedesktop.login1, answers what the mount worker asks (GetSessionByPID,
GetSession, Inhibit, properties) and, on `org.vault.Test.Emit(what)` at /test, sends:
sleep (PrepareForSleep true), lock (the session's Lock signal), lockedhint
(LockedHint true), unlock (LockedHint false), switch (Active false), logout
(SessionRemoved); tty and x11 set the session's Type.
`org.vault.Test.Inhibitors()` says how many inhibitor fds are still held open.
"""
import os
import sys

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

NAME = "org.freedesktop.login1"
MGR = "org.freedesktop.login1.Manager"
SES = "org.freedesktop.login1.Session"
PROPS = "org.freedesktop.DBus.Properties"
SPATH = "/org/freedesktop/login1/session/_31"

held = []


class Session(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, SPATH)
        self.props = {
            "Id": dbus.String("1"),
            "Type": dbus.String("x11"),
            "Active": dbus.Boolean(True),
            "LockedHint": dbus.Boolean(False),
            "IdleHint": dbus.Boolean(False),
            "State": dbus.String("active"),
        }

    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        return self.props[name]

    @dbus.service.method(PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, iface):
        return self.props

    @dbus.service.signal(PROPS, signature="sa{sv}as")
    def PropertiesChanged(self, iface, changed, invalidated):
        pass

    @dbus.service.signal(SES, signature="")
    def Lock(self):
        pass

    def set(self, k, v):
        self.props[k] = v
        self.PropertiesChanged(SES, {k: v}, [])


class Manager(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, "/org/freedesktop/login1")

    @dbus.service.method(MGR, in_signature="u", out_signature="o")
    def GetSessionByPID(self, pid):
        return dbus.ObjectPath(SPATH)

    @dbus.service.method(MGR, in_signature="s", out_signature="o")
    def GetSession(self, sid):
        return dbus.ObjectPath(SPATH)

    @dbus.service.method(MGR, in_signature="ssss", out_signature="h")
    def Inhibit(self, what, who, why, mode):
        r, w = os.pipe()
        held.append(r)
        fd = dbus.types.UnixFd(w)  # a duplicate: close ours
        os.close(w)
        return fd

    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        return dbus.UInt64(5_000_000)

    @dbus.service.signal(MGR, signature="b")
    def PrepareForSleep(self, start):
        pass

    @dbus.service.signal(MGR, signature="so")
    def SessionRemoved(self, sid, path):
        pass


class Test(dbus.service.Object):
    def __init__(self, bus, mgr, ses):
        super().__init__(bus, "/test")
        self.mgr, self.ses = mgr, ses

    @dbus.service.method("org.vault.Test", in_signature="s", out_signature="")
    def Emit(self, what):
        if what == "sleep":
            self.mgr.PrepareForSleep(True)
        elif what == "lock":
            self.ses.Lock()
        elif what == "lockedhint":
            self.ses.set("LockedHint", dbus.Boolean(True))
        elif what == "unlock":
            self.ses.set("LockedHint", dbus.Boolean(False))
        elif what in ("tty", "x11"):
            self.ses.set("Type", dbus.String(what))
        elif what == "switch":
            self.ses.set("Active", dbus.Boolean(False))
        elif what == "logout":
            self.mgr.SessionRemoved("1", dbus.ObjectPath(SPATH))

    @dbus.service.method("org.vault.Test", in_signature="", out_signature="u")
    def Inhibitors(self):
        # An inhibitor is released when its write end is closed everywhere:
        # then reading the pipe returns end of file at once.
        alive = 0
        for r in held:
            os.set_blocking(r, False)
            try:
                os.read(r, 1)
            except BlockingIOError:
                alive += 1
        return dbus.UInt32(alive)


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.bus.BusConnection(os.environ["DBUS_SYSTEM_BUS_ADDRESS"])
    name = dbus.service.BusName(NAME, bus)
    mgr, ses = Manager(bus), Session(bus)
    Test(bus, mgr, ses)
    print("ready", flush=True)
    GLib.MainLoop().run()
    del name


if __name__ == "__main__":
    sys.exit(main())
