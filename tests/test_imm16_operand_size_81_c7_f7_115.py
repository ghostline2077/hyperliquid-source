"""66h selects a 16-bit immediate for 81 /r, C7 /0 and F7 /0 in #115 decoders.

Every vector is read from the captured #115 binary at the listed address. An
imm32 read there consumes two bytes of the next instruction, so the decoded
length runs two bytes past the real boundary.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import dex_kind_state_codec_115 as dex_kind  # noqa: E402
import evm_create_opcodes_115 as evm_create  # noqa: E402
import re015_chain_codec_115 as re015_chain  # noqa: E402
import re21_payer_schedule115 as payer_schedule  # noqa: E402
import re21_tx_admission115 as tx_admission  # noqa: E402

# (va, bytes, immediate at operand width)
GROUP1_MEM16 = (0x141c3c9, "66817f013a5c", 0x5c3a)  # cmp word ptr [rdi + 1], 0x5c3a
GROUP1_R16 = (0x167bc69, "664181e0ff07", 0x7ff)  # and r8w, 0x7ff
MOV_MEM16 = (0x141cad5, "6642c70433efbf", 0xbfef)  # mov word ptr [rbx + r14], 0xbfef
TEST_R16 = (0x62219f3, "66f7c1fdff", 0xfffd)  # test cx, 0xfffd
GROUP1_MEM32 = (0x15232eb, "81794800ca9a3b", 0x3b9aca00)  # cmp dword ptr [rcx + 0x48], 0x3b9aca00
TEST_R32 = (0x1435d3b, "f7c100000002", 0x2000000)  # test ecx, 0x2000000

FORM_TOOLS = (evm_create, payer_schedule, tx_admission)
FORM_VECTORS = (GROUP1_MEM16, GROUP1_R16, MOV_MEM16, TEST_R16, GROUP1_MEM32, TEST_R32)
IMAGE_TOOLS = (dex_kind, re015_chain)
IMAGE_VECTORS = (GROUP1_MEM16, GROUP1_R16, MOV_MEM16, GROUP1_MEM32)


def width_mask(raw):
    return 0xffff if raw.startswith("66") else 0xffffffff


class Imm16OperandSize115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = payer_schedule.BINARY.read_bytes()
        cls.image = payer_schedule.Image(cls.data)

    def test_vectors_are_the_captured_bytes(self):
        for va, raw, _ in FORM_VECTORS:
            with self.subTest(va=hex(va)):
                self.assertEqual(self.image.read(va, len(raw) // 2).hex(), raw)

    def test_form_decoders_take_imm16_under_66h(self):
        for mod in FORM_TOOLS:
            for va, raw, imm in FORM_VECTORS:
                with self.subTest(tool=mod.__name__, va=hex(va)):
                    form = mod.decode(self.image.read(va, 16), va)
                    self.assertEqual((form["len"], form["imm"] & width_mask(raw)), (len(raw) // 2, imm))
                    self.assertLessEqual(abs(form["imm"]), width_mask(raw))

    def test_image_decoders_take_imm16_under_66h(self):
        for mod in IMAGE_TOOLS:
            image = mod.Image(self.data)
            for va, raw, imm in IMAGE_VECTORS:
                with self.subTest(tool=mod.__name__, va=hex(va)):
                    ins = mod.decode(image, va)
                    self.assertEqual((ins.length, ins.imm & width_mask(raw)), (len(raw) // 2, imm))
                    self.assertLessEqual(abs(ins.imm), width_mask(raw))


if __name__ == "__main__":
    unittest.main()
