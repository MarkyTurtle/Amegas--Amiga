"""Amiga hardware / OS symbol tables used to annotate 68000 disassembly."""
import os

# --- Custom chip registers (offset from $DFF000) -------------------------
CUSTOM = {
    0x000: "BLTDDAT", 0x002: "DMACONR", 0x004: "VPOSR", 0x006: "VHPOSR",
    0x008: "DSKDATR", 0x00A: "JOY0DAT", 0x00C: "JOY1DAT", 0x00E: "CLXDAT",
    0x010: "ADKCONR", 0x012: "POT0DAT", 0x014: "POT1DAT", 0x016: "POTGOR",
    0x018: "SERDATR", 0x01A: "DSKBYTR", 0x01C: "INTENAR", 0x01E: "INTREQR",
    0x020: "DSKPTH", 0x022: "DSKPTL", 0x024: "DSKLEN", 0x026: "DSKDAT",
    0x028: "REFPTR", 0x02A: "VPOSW", 0x02C: "VHPOSW", 0x02E: "COPCON",
    0x030: "SERDAT", 0x032: "SERPER", 0x034: "POTGO", 0x036: "JOYTEST",
    0x038: "STREQU", 0x03A: "STRVBL", 0x03C: "STRHOR", 0x03E: "STRLONG",
    0x040: "BLTCON0", 0x042: "BLTCON1", 0x044: "BLTAFWM", 0x046: "BLTALWM",
    0x048: "BLTCPTH", 0x04A: "BLTCPTL", 0x04C: "BLTBPTH", 0x04E: "BLTBPTL",
    0x050: "BLTAPTH", 0x052: "BLTAPTL", 0x054: "BLTDPTH", 0x056: "BLTDPTL",
    0x058: "BLTSIZE", 0x060: "BLTCMOD", 0x062: "BLTBMOD", 0x064: "BLTAMOD",
    0x066: "BLTDMOD", 0x070: "BLTCDAT", 0x072: "BLTBDAT", 0x074: "BLTADAT",
    0x07E: "DSKSYNC", 0x080: "COP1LCH", 0x082: "COP1LCL", 0x084: "COP2LCH",
    0x086: "COP2LCL", 0x088: "COPJMP1", 0x08A: "COPJMP2", 0x08C: "COPINS",
    0x08E: "DIWSTRT", 0x090: "DIWSTOP", 0x092: "DDFSTRT", 0x094: "DDFSTOP",
    0x096: "DMACON", 0x098: "CLXCON", 0x09A: "INTENA", 0x09C: "INTREQ",
    0x09E: "ADKCON",
    0x100: "BPLCON0", 0x102: "BPLCON1", 0x104: "BPLCON2",
    0x108: "BPL1MOD", 0x10A: "BPL2MOD",
}
for _ch in range(4):
    _b = 0x0A0 + _ch * 0x10
    CUSTOM.update({_b: f"AUD{_ch}LCH", _b + 2: f"AUD{_ch}LCL", _b + 4: f"AUD{_ch}LEN",
                   _b + 6: f"AUD{_ch}PER", _b + 8: f"AUD{_ch}VOL", _b + 10: f"AUD{_ch}DAT"})
for _i in range(6):
    CUSTOM[0x0E0 + _i * 4] = f"BPL{_i+1}PTH"
    CUSTOM[0x0E2 + _i * 4] = f"BPL{_i+1}PTL"
    CUSTOM[0x110 + _i * 2] = f"BPL{_i+1}DAT"
for _i in range(8):
    CUSTOM[0x120 + _i * 4] = f"SPR{_i}PTH"
    CUSTOM[0x122 + _i * 4] = f"SPR{_i}PTL"
    _s = 0x140 + _i * 8
    CUSTOM.update({_s: f"SPR{_i}POS", _s + 2: f"SPR{_i}CTL", _s + 4: f"SPR{_i}DATA", _s + 6: f"SPR{_i}DATB"})
for _i in range(32):
    CUSTOM[0x180 + _i * 2] = f"COLOR{_i:02d}"

CIA = {
    0xBFE001: "CIAA PRA", 0xBFE101: "CIAA PRB (parallel)", 0xBFE201: "CIAA DDRA", 0xBFE301: "CIAA DDRB",
    0xBFE401: "CIAA TALO", 0xBFE501: "CIAA TAHI", 0xBFE601: "CIAA TBLO", 0xBFE701: "CIAA TBHI",
    0xBFE801: "CIAA TODLO", 0xBFE901: "CIAA TODMID", 0xBFEA01: "CIAA TODHI",
    0xBFEC01: "CIAA SDR (keyboard)", 0xBFED01: "CIAA ICR", 0xBFEE01: "CIAA CRA", 0xBFEF01: "CIAA CRB",
    0xBFD000: "CIAB PRA", 0xBFD100: "CIAB PRB (disk)", 0xBFD200: "CIAB DDRA", 0xBFD300: "CIAB DDRB",
    0xBFD400: "CIAB TALO", 0xBFD500: "CIAB TAHI", 0xBFD600: "CIAB TBLO", 0xBFD700: "CIAB TBHI",
    0xBFD800: "CIAB TODLO", 0xBFD900: "CIAB TODMID", 0xBFDA00: "CIAB TODHI",
    0xBFDC00: "CIAB SDR", 0xBFDD00: "CIAB ICR", 0xBFDE00: "CIAB CRA", 0xBFDF00: "CIAB CRB",
}

# bit names for single-bit tests on registers (address -> {bit: name})
BITS = {
    0xBFE001: {7: "/FIR1 (joystick fire)", 6: "/FIR0 (left mouse button)", 5: "/RDY (disk ready)",
               4: "/TK0 (track 0)", 3: "/WPRO (write protect)", 2: "/CHNG (disk change)",
               1: "/LED (filter)", 0: "OVL"},
    0xBFD100: {7: "/MTR (motor)", 6: "/SEL3", 5: "/SEL2", 4: "/SEL1", 3: "/SEL0", 2: "/SIDE",
               1: "DIR", 0: "/STEP"},
}
_INTBITS = {0: "TBE", 1: "DSKBLK", 2: "SOFT", 3: "PORTS", 4: "COPER", 5: "VERTB", 6: "BLIT",
            7: "AUD0", 8: "AUD1", 9: "AUD2", 10: "AUD3", 11: "RBF", 12: "DSKSYNC", 13: "EXTER",
            14: "INTEN"}
_DMABITS = {14: "BBUSY", 13: "BZERO"}


def bit_name(addr, bit):
    """Name of bit 'bit' of a byte access at 'addr' (handles word registers)."""
    addr &= 0xFFFFFF
    if addr in BITS:
        return BITS[addr].get(bit)
    if 0xDFF000 <= addr < 0xDFF200:
        off = addr - 0xDFF000
        word = off & ~1
        b = bit + (8 if not (off & 1) else 0)
        if word in (0x01C, 0x01E, 0x09A, 0x09C):
            return _INTBITS.get(b)
        if word == 0x016:
            return {10: "DATLY (right mouse button)", 8: "DATLX", 14: "DATRY", 12: "DATRX"}.get(b)
        if word == 0x002:
            return _DMABITS.get(b)
    return None


VECTORS = {
    0x04: "ExecBase pointer", 0x08: "Bus error vector", 0x0C: "Address error vector",
    0x10: "Illegal instruction vector", 0x14: "Zero divide vector", 0x20: "Privilege violation vector",
    0x24: "Trace vector", 0x28: "Line-A vector", 0x2C: "Line-F vector",
    0x64: "Level 1 autovector (TBE/DSKBLK/SOFT)", 0x68: "Level 2 autovector (PORTS/CIA-A)",
    0x6C: "Level 3 autovector (COPER/VERTB/BLIT)", 0x70: "Level 4 autovector (AUD0-3)",
    0x74: "Level 5 autovector (RBF/DSKSYNC)", 0x78: "Level 6 autovector (EXTER/CIA-B)",
    0x7C: "Level 7 autovector (NMI)",
}
for _t in range(16):
    VECTORS[0x80 + _t * 4] = f"TRAP #{_t} vector"

# --- Library vector offsets ---------------------------------------------
_FD_DIR = None
try:
    import amitools
    _FD_DIR = os.path.join(os.path.dirname(amitools.__file__), "data", "fd")
except Exception:  # pragma: no cover
    pass


def _load_fd(name):
    tab = {}
    if not _FD_DIR:
        return tab
    path = os.path.join(_FD_DIR, name)
    if not os.path.exists(path):
        return tab
    bias = 0
    public = True
    for line in open(path, encoding="latin1"):
        line = line.strip()
        if line.startswith("##bias"):
            bias = int(line.split()[1])
        elif line.startswith("##private"):
            public = False
        elif line.startswith("##public"):
            public = True
        elif line.startswith("##") or line.startswith("*") or not line:
            continue
        else:
            fname = line.split("(")[0]
            tab[bias] = fname if public else fname + " (private)"
            bias += 6
    return tab


LIBS = {
    "exec.library": _load_fd("exec_lib.fd"),
    "dos.library": _load_fd("dos_lib.fd"),
    "graphics.library": _load_fd("graphics_lib.fd"),
    "intuition.library": _load_fd("intuition_lib.fd"),
    "icon.library": _load_fd("icon_lib.fd"),
    "mathffp.library": _load_fd("mathffp_lib.fd"),
    "mathtrans.library": _load_fd("mathtrans_lib.fd"),
}

# Short names used for library base variables
LIBBASE_NAME = {
    "exec.library": "ExecBase", "dos.library": "DOSBase", "graphics.library": "GfxBase",
    "intuition.library": "IntuitionBase", "icon.library": "IconBase",
    "mathffp.library": "MathBase", "mathtrans.library": "MathTransBase",
}


def lvo_name(lib, off):
    """off is the positive bias (e.g. 0x198 for -$198)."""
    if lib and lib in LIBS and off in LIBS[lib]:
        return f"{LIBBASE_NAME.get(lib, lib)}->{LIBS[lib][off]}"
    return None


def hw_name(addr):
    addr &= 0xFFFFFF
    if 0xDFF000 <= addr < 0xDFF200:
        off = addr - 0xDFF000
        if off in CUSTOM:
            return CUSTOM[off]
        if off - 1 in CUSTOM:
            return CUSTOM[off - 1] + "+1"
        return f"custom+${off:03X}"
    if addr in CIA:
        return CIA[addr]
    if addr in VECTORS:
        return VECTORS[addr]
    return None
