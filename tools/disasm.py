"""disasm.py <fw> <file-offset-or-address> <count> [--raw]
Static Thumb-2 disassembly with the correct flash base (read from the Realtek header, 0x00826000 for
RT09CR2_3.00.03). A value >= image base is treated as an address (low bit ignored), otherwise as a file
offset. Annotates PC-relative literal loads with the loaded word (and string if it points into the image),
and marks branch targets outside the image (ROM / RAM / peripheral calls).
Reads bytes only -- capstone decodes, nothing is executed."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fwlib import *
import capstone
from capstone import arm


def region(a):
    if a < 0x00100000: return "ROM?"
    if 0x00100000 <= a < 0x00300000: return "RAM?"
    if 0x00800000 <= a < 0x01000000: return "FLASH(this image)" if a >= 0x00826000 else "FLASH(other)"
    if 0x40000000 <= a < 0x60000000: return "PERIPH"
    if 0xE0000000 <= a: return "SCS"
    return "?"


def describe(d, val):
    s = f"0x{val:08x}"
    if in_image(d, val):
        o = addr2off(d, val & ~1)
        txt = d[o:o+48].split(b"\0", 1)[0]
        if len(txt) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in txt):
            s += f' "{txt.decode()}"'
        else:
            s += f" [file 0x{o:x}]"
    else:
        s += f" {region(val)}"
    return s


def make_cs():
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    return md


def disasm(d, start_addr, count, out=print):
    md = make_cs()
    a = start_addr & ~1
    done = 0
    while done < count:
        o = addr2off(d, a)
        if o >= len(d): break
        got = False
        for ins in md.disasm(d[o:o + 4 * (count - done) + 8], a):
            got = True
            note = ""
            if ins.id in (arm.ARM_INS_LDR,) and len(ins.operands) == 2 and ins.operands[1].type == arm.ARM_OP_MEM \
                    and ins.operands[1].mem.base == arm.ARM_REG_PC:
                la = ((ins.address + 4) & ~3) + ins.operands[1].mem.disp
                lo = addr2off(d, la)
                if 0 <= lo < len(d) - 3:
                    note = "; =" + describe(d, u32(d, lo))
            elif ins.mnemonic.startswith(("bl", "b")) and ins.operands and ins.operands[0].type == arm.ARM_OP_IMM:
                t = ins.operands[0].imm
                note = f"; -> {region(t)}" if not in_image(d, t) else ""
            elif ins.id == arm.ARM_INS_ADR:
                note = "; " + describe(d, ((ins.address + 4) & ~3) + ins.operands[1].imm)
            out(f"{ins.address:08x} [{addr2off(d, ins.address):05x}]  {ins.bytes.hex():<9} {ins.mnemonic:<8} {ins.op_str} {note}")
            a = ins.address + ins.size
            done += 1
            if done >= count: break
        if not got:
            out(f"{a:08x} [{addr2off(d, a):05x}]  {d[o:o+2].hex():<9} .short (undecodable)")
            a += 2; done += 1


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    d = load(sys.argv[1])
    v = int(sys.argv[2], 0)
    addr = v if v >= image_base(d) else off2addr(d, v)
    disasm(d, addr, int(sys.argv[3], 0))
