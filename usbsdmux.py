"""
USB-SD-Mux Fast controller for Windows.

Sends vendor-specific SCSI commands (opcode 0xCF) through Windows SPTI
(SCSI Pass-Through Interface) to control the TCA6408 GPIO expander on
the USB2642 hub IC inside the USB-SD-Mux Fast.

Protocol reverse-engineered from linux-automation/usbsdmux.

Usage:
    python usbsdmux.py [--sg N] {dut|host|off|status|find}

Requires: Administrator privileges (raw disk access).
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import sys
import time

# ---------------------------------------------------------------------------
# Windows constants
# ---------------------------------------------------------------------------

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x01
FILE_SHARE_WRITE = 0x02
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = wt.HANDLE(-1).value

# Use buffered SCSI_PASS_THROUGH (not DIRECT) — data appended to struct,
# avoids pointer alignment issues on 64-bit Windows.
IOCTL_SCSI_PASS_THROUGH = 0x4D004

SCSI_IOCTL_DATA_OUT = 0  # host -> device
SCSI_IOCTL_DATA_IN = 1   # device -> host

# ---------------------------------------------------------------------------
# SCSI_PASS_THROUGH structure (buffered variant)
#
# Data lives right after the sense buffer in one contiguous allocation.
# This sidesteps the DataBuffer pointer-alignment headaches of the DIRECT
# variant on 64-bit Windows.
# ---------------------------------------------------------------------------

DATA_BUF_LEN = 512
SENSE_LEN = 32


class SCSI_PASS_THROUGH(ctypes.Structure):
    # DataBufferOffset is ULONG_PTR in the Windows SDK — 8 bytes on x64.
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("ScsiStatus", ctypes.c_ubyte),
        ("PathId", ctypes.c_ubyte),
        ("TargetId", ctypes.c_ubyte),
        ("Lun", ctypes.c_ubyte),
        ("CdbLength", ctypes.c_ubyte),
        ("SenseInfoLength", ctypes.c_ubyte),
        ("DataIn", ctypes.c_ubyte),
        ("DataTransferLength", ctypes.c_ulong),
        ("TimeOutValue", ctypes.c_ulong),
        ("DataBufferOffset", ctypes.c_size_t),  # ULONG_PTR: 8 bytes on x64
        ("SenseInfoOffset", ctypes.c_ulong),
        ("Cdb", ctypes.c_ubyte * 16),
    ]


class SPT_WITH_BUFFERS(ctypes.Structure):
    _fields_ = [
        ("spt", SCSI_PASS_THROUGH),
        ("sense", ctypes.c_ubyte * SENSE_LEN),
        ("data", ctypes.c_ubyte * DATA_BUF_LEN),
    ]

# ---------------------------------------------------------------------------
# Win32 API — use_last_error=True so ctypes captures GetLastError
# ---------------------------------------------------------------------------

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)

CreateFileW = _k32.CreateFileW
CreateFileW.argtypes = [
    wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
    wt.DWORD, wt.DWORD, wt.HANDLE,
]
CreateFileW.restype = wt.HANDLE

DeviceIoControl = _k32.DeviceIoControl
DeviceIoControl.argtypes = [
    wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
    ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p,
]
DeviceIoControl.restype = wt.BOOL

CloseHandle = _k32.CloseHandle
CloseHandle.argtypes = [wt.HANDLE]
CloseHandle.restype = wt.BOOL


def open_drive(sg_num):
    path = f"\\\\.\\PhysicalDrive{sg_num}"
    h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise OSError(f"Cannot open {path} (error {err}, run as Administrator?)")
    return h


def close_drive(handle):
    CloseHandle(handle)

# ---------------------------------------------------------------------------
# SPTI: send a SCSI command (buffered variant)
# ---------------------------------------------------------------------------

def scsi_command(handle, cdb_bytes, data_out=None, data_in_len=0):
    """
    Send a SCSI command via buffered SPTI.

    For writes: pass data_out as bytes/bytearray (up to 512).
    For reads:  pass data_in_len > 0, returns bytes of that length.
    """
    buf = SPT_WITH_BUFFERS()
    spt = buf.spt

    spt.Length = ctypes.sizeof(SCSI_PASS_THROUGH)
    spt.PathId = 0
    spt.TargetId = 0
    spt.Lun = 0
    spt.CdbLength = min(len(cdb_bytes), 16)
    spt.SenseInfoLength = SENSE_LEN
    spt.TimeOutValue = 5
    spt.DataBufferOffset = SPT_WITH_BUFFERS.data.offset
    spt.SenseInfoOffset = SPT_WITH_BUFFERS.sense.offset

    if data_out:
        spt.DataIn = SCSI_IOCTL_DATA_OUT
        spt.DataTransferLength = len(data_out)
        for i, b in enumerate(data_out[:DATA_BUF_LEN]):
            buf.data[i] = b
    elif data_in_len > 0:
        spt.DataIn = SCSI_IOCTL_DATA_IN
        spt.DataTransferLength = min(data_in_len, DATA_BUF_LEN)
    else:
        spt.DataIn = SCSI_IOCTL_DATA_IN
        spt.DataTransferLength = 0

    for i, b in enumerate(cdb_bytes[:16]):
        spt.Cdb[i] = b

    total = ctypes.sizeof(SPT_WITH_BUFFERS)
    bytes_returned = wt.DWORD(0)
    ok = DeviceIoControl(
        handle, IOCTL_SCSI_PASS_THROUGH,
        ctypes.byref(buf), total,
        ctypes.byref(buf), total,
        ctypes.byref(bytes_returned), None,
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(f"DeviceIoControl failed (Win32 error {err})")
    if spt.ScsiStatus != 0:
        sense_key = buf.sense[2] & 0x0F if SENSE_LEN > 2 else 0
        raise OSError(
            f"SCSI error (status 0x{spt.ScsiStatus:02X}, sense key 0x{sense_key:X})")

    if data_in_len > 0:
        return bytes(buf.data[:data_in_len])
    return None

# ---------------------------------------------------------------------------
# USB2642 I2C bridge
# ---------------------------------------------------------------------------

I2C_ADDR_FAST = 0x20  # TCA6408 on USB-SD-Mux Fast


def i2c_write(handle, addr, register, value):
    """Write a single byte to an I2C register via USB2642."""
    wire_addr = (addr * 2) & 0xFF
    data_len = 2  # register + value
    cdb = bytes([
        0xCF, 0x23,
        wire_addr, 0x00,
        (data_len >> 8) & 0xFF, data_len & 0xFF,
        0x00,
        0, 0, 0, 0, 0, 0, 0, 0, 0,
    ])
    payload = bytes([register, value]) + bytes(510)
    scsi_command(handle, cdb, data_out=payload)


def i2c_read(handle, addr, register, length):
    """Read bytes from an I2C register via USB2642."""
    wire_write = (addr * 2) & 0xFF
    wire_read = (addr * 2 + 1) & 0xFF
    cdb = bytes([
        0xCF, 0x22,
        wire_write, wire_read,
        (length >> 8) & 0xFF, length & 0xFF,
        1,
        register,
        0, 0, 0, 0, 0, 0, 0, 0,
    ])
    # USB2642 always transfers a full 512-byte block
    data = scsi_command(handle, cdb, data_in_len=DATA_BUF_LEN)
    return data[:length]

# ---------------------------------------------------------------------------
# TCA6408 GPIO registers
# ---------------------------------------------------------------------------

REG_INPUT = 0x00
REG_OUTPUT = 0x01
REG_CONFIG = 0x03

# USB-SD-Mux Fast pin mapping (TCA6408)
BIT_SELECT_DUT   = 0x01  # gpio_0
BIT_PWR_DISABLE  = 0x02  # gpio_1
BIT_DAT_DISABLE  = 0x04  # gpio_2
BIT_CARD_REMOVED = 0x08  # gpio_3

DISCONNECT = BIT_DAT_DISABLE | BIT_PWR_DISABLE | BIT_CARD_REMOVED  # 0x0E

# ---------------------------------------------------------------------------
# Mux switching
# ---------------------------------------------------------------------------

def _gpio_setup(handle):
    """Set lower 4 GPIO pins as outputs (0 = output on TCA6408)."""
    i2c_write(handle, I2C_ADDR_FAST, REG_CONFIG, 0xF0)


def _set_gpio(handle, value):
    i2c_write(handle, I2C_ADDR_FAST, REG_OUTPUT, value)


def mode_dut(handle):
    _gpio_setup(handle)
    _set_gpio(handle, DISCONNECT)
    time.sleep(0.1)
    _set_gpio(handle, DISCONNECT | BIT_SELECT_DUT)   # 0x0F
    time.sleep(0.1)
    _set_gpio(handle, BIT_SELECT_DUT | BIT_CARD_REMOVED)  # 0x09


def mode_host(handle):
    _gpio_setup(handle)
    _set_gpio(handle, DISCONNECT)
    time.sleep(0.1)
    _set_gpio(handle, 0x00)


def mode_off(handle):
    _gpio_setup(handle)
    _set_gpio(handle, DISCONNECT)


def get_mode(handle):
    data = i2c_read(handle, I2C_ADDR_FAST, REG_INPUT, 1)
    val = data[0]
    if val & BIT_PWR_DISABLE:
        return "off"
    if val & BIT_SELECT_DUT:
        return "dut"
    return "host"

# ---------------------------------------------------------------------------
# Device discovery
#
# Two strategies:
# 1. Try the vendor I2C read command — only USB2642 devices understand 0xCF.
# 2. Fall back to checking if the drive name contains "LinuxAut" / "sdFST"
#    via SCSI INQUIRY.
# ---------------------------------------------------------------------------

def _probe_vendor_cmd(handle):
    """Try a benign I2C read. Returns True if the device speaks USB2642."""
    try:
        i2c_read(handle, I2C_ADDR_FAST, REG_INPUT, 1)
        return True
    except OSError:
        return False


def _probe_inquiry(handle):
    """Standard SCSI INQUIRY, check vendor/product string for sdFST."""
    cdb = bytes([0x12, 0x00, 0x00, 0x00, 96, 0x00,
                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    try:
        data = scsi_command(handle, cdb, data_in_len=96)
        if data is None:
            return False
        vendor_product = data[8:32].decode("ascii", errors="replace").lower()
        return "linuxaut" in vendor_product or "sdfst" in vendor_product
    except OSError:
        return False


def find_mux_drives():
    found = []
    for i in range(16):
        try:
            h = open_drive(i)
        except OSError:
            continue
        try:
            if _probe_inquiry(h) or _probe_vendor_cmd(h):
                found.append(i)
        except Exception:
            pass
        finally:
            close_drive(h)
    return found

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="USB-SD-Mux Fast controller for Windows")
    parser.add_argument("--sg", type=int, default=None,
                        help="PhysicalDrive number (omit to auto-detect)")
    parser.add_argument("action", choices=["dut", "host", "off", "status", "find"],
                        help="dut/host/off to switch, status to read, find to scan")
    args = parser.parse_args()

    if args.action == "find":
        print("Scanning PhysicalDrive0..15 ...")
        drives = find_mux_drives()
        if drives:
            for d in drives:
                print(f"  Found: PhysicalDrive{d}")
        else:
            print("  No USB-SD-Mux devices found.")
        return

    if args.sg is None:
        drives = find_mux_drives()
        if not drives:
            print("No USB-SD-Mux found. Specify --sg N manually.", file=sys.stderr)
            sys.exit(1)
        if len(drives) > 1:
            print(f"Multiple devices found: {drives}. Specify --sg N.", file=sys.stderr)
            sys.exit(1)
        sg = drives[0]
        print(f"Auto-detected: PhysicalDrive{sg}")
    else:
        sg = args.sg

    handle = open_drive(sg)
    try:
        actions = {
            "dut": lambda: (mode_dut(handle), print("Switched to DUT")),
            "host": lambda: (mode_host(handle), print("Switched to Host")),
            "off": lambda: (mode_off(handle), print("Disconnected (off)")),
            "status": lambda: print(f"Current mode: {get_mode(handle)}"),
        }
        actions[args.action]()
    finally:
        close_drive(handle)


if __name__ == "__main__":
    main()
