"""mutate_ringupdate.py -- mutation check of the one engine (M1): weakens one gate at a time in a temporary copy of
tools/ and build.py and runs the suites that must notice. No Bluetooth, no ring, no firmware file.

Each mutation names its file (ringupdate.py, ringlink.py, ringcheck.py or models.py) and its Appendix A code. The copy
is <tmp>/proj/tools/ and <tmp>/proj/build.py (so the tools' PROJECT is <tmp>/proj); the suites run there with -I -B,
their temp folder inside <tmp>. A mutation is killed when a suite prints a FAIL line (and exits non-zero); a run that
only crashes without a FAIL line, or passes, counts as surviving. Suites per file:
    ringupdate.py -> test_ringupdate.py --quick
    ringcheck.py  -> test_ringcheck.py --quick
    ringlink.py   -> test_ringlink.py, then test_ringupdate.py --quick, then test_ringcheck.py --quick
    models.py     -> test_models.py (the greeting rule)
(stopping at the first suite that kills it). Both models are covered: the suites run every case for the R09 and the
R12 where it applies.

    python -I -B tools/mutate_ringupdate.py --check            every pattern found exactly once; nothing is run
    python -I -B tools/mutate_ringupdate.py [--jobs N] [--only "TEXT|TEXT..."]  (names containing any TEXT)

Exit 0 = every mutation killed.
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TIME_LIMIT = 900
SUITES = {"ringupdate.py": (("test_ringupdate.py", "--quick"),),
          "ringcheck.py": (("test_ringcheck.py", "--quick"),),
          "ringlink.py": (("test_ringlink.py",), ("test_ringupdate.py", "--quick"), ("test_ringcheck.py", "--quick")),
          "models.py": (("test_models.py",),)}
F = "if False:"

U, L, C, M = "ringupdate.py", "ringlink.py", "ringcheck.py", "models.py"
MUTATIONS = [
    # ---- ringupdate.py: the image (U1-U12, E5)
    ("U1 fwbuild FAIL checks ignored", U, 'for lvl, m in img.checks() if lvl == "FAIL"]',
     'for lvl, m in img.checks() if lvl == "NONE"]'),
    ("U2 wrapper hardware not checked", U,
     "    if hw != model.wrapper_hw.encode().ljust(models.WRAP_STR_LEN, b\"\\0\"):",
     "    if False:"),
    ("U2 bytes after the hardware NUL ignored", U,
     "    if hw != model.wrapper_hw.encode().ljust(models.WRAP_STR_LEN, b\"\\0\"):",
     "    if hw.split(b\"\\0\")[0] != model.wrapper_hw.encode():"),
    ("U3/E5 wrapper firmware not checked", U,
     "    if fw != model.wrapper_fw.encode().ljust(models.WRAP_STR_LEN, b\"\\0\"):", "    if False:"),
    ("U3/E5 wrapper firmware prefix only", U,
     "    if fw != model.wrapper_fw.encode().ljust(models.WRAP_STR_LEN, b\"\\0\"):",
     "    if not fw.startswith(model.wrapper_fw.encode()[:16]):"),
    ("U4/E5 mirror string not refused", U, "    if model.mirror.encode() in data.upper():", "    if False:"),
    ("U4/E5 mirror string upper case only", U, "    if model.mirror.encode() in data.upper():",
     "    if model.mirror.encode() in data:"),
    ("U5 ic type not checked", U, "    if ic != models.IC_TYPE:", "    if False:"),
    ("U5 image id not checked", U, "    if iid != models.IMAGE_ID:", "    if False:"),
    ("U5 bases not checked", U, "    if image_base != models.IMAGE_BASE or exe_base != models.EXE_BASE:",
     "    if False:"),
    ("U6 UUID not checked", U, "    if body[models.UUID_OFF:models.UUID_OFF + 16] != models.IMAGE_UUID:",
     "    if False:"),
    ("U7 ctrl_flag not checked", U, "    if flag != models.CTRL_FLAG:", "    if False:"),
    ("U7 ctrl_flag bit 7 only", U, "    if flag != models.CTRL_FLAG:", "    if not flag & 0x80:"),
    ("U8 crc16 field not checked", U, "    if crc != 0:  ", "    if False:  "),
    ("U9 digest not checked", U,
     "    if fwbuild.image_digest(body[:hs], body[hs:hs + plen]) != body[models.DIGEST_OFF:models.DIGEST_OFF + 32]:",
     "    if False:"),
    ("U10 total not checked", U, "    if not models.TOTAL_MIN <= len(data) <= models.TOTAL_MAX:", "    if False:"),
    ("U10 slot fit not checked", U, "    if hs + plen > models.APP_SLOT or hs + plen != len(body):", "    if False:"),
    ("U10 payload_len vs body not checked", U, "    if hs + plen > models.APP_SLOT or hs + plen != len(body):",
     "    if hs + plen > models.APP_SLOT:"),
    ("U11 erase-ahead limit off by one", U, "    if len(body) > models.BODY_SAFE_MAX:",
     "    if len(body) > models.BODY_SAFE_MAX + 1:"),
    ("U12 branch check ignored", U, '    p += [("U12", f"BL at 0x{a:x} -> 0x{t:x}: {why} (branch check D)") for a, _k',
     '    p += [("U12", f"BL at 0x{a:x} -> 0x{t:x}: {why} (branch check D)") for a, _k in [] for _x'),
    ("U12 a checker crash accepted", U,
     '        bad = [(0, "?", 0, f"the branch checker could not decode the image ({type(ex).__name__})")]',
     "        bad = []"),
    # ---- ringupdate.py: the write site (I9: U17, U20-U24, U29, U30)
    ("U29 sha256 of the bytes not rechecked", U,
     "            if hashlib.sha256(self.data).hexdigest() != self.expect_sha256:", "            if False:"),
    ("U17 identity/layout flags not required", U,
     '        if getattr(self.t, "identity_ok", False) is not True or getattr(self.t, "layout_ok", False) is not True:',
     "        if False:"),
    ("U30 DE5B subscription not required", U, '        if self.t.subscribed != "de5b":', "        if False:"),
    ("U20 allow-list not checked", U, "        if len(f) < 6 or f[0] != 0xBC or f[1] not in models.OTA_ALLOWED:",
     "        if len(f) < 6:"),
    ("U20 CRC not checked", U,
     "        if n != len(payload) or n > models.OTA_MAX_PAYLOAD or crc != fwbuild.crc16_modbus(payload):",
     "        if n != len(payload) or n > models.OTA_MAX_PAYLOAD:"),
    ("U20 payload size not checked", U,
     "        if n != len(payload) or n > models.OTA_MAX_PAYLOAD or crc != fwbuild.crc16_modbus(payload):",
     "        if n != len(payload) or crc != fwbuild.crc16_modbus(payload):"),
    ("U24 writes after 05 allowed", U, '        if self.phase == "done":', "        if False:"),
    ("U24 a pending reply ignored", U, "        if self.pending is not None:", "        if False:"),
    ("U21 02 type not checked", U,
     "            if len(payload) != 9 or payload[0] != models.OTA_INIT_TYPE or \\",
     "            if len(payload) != 9 or \\"),
    ("U24 02 without an idle 07", U, '            if self.phase != "idle":', "            if False:"),
    ("U21 02 crc16/sum16 not checked", U, "            if payload != self.init_payload:", "            if False:"),
    ("U22 03 sequence not checked", U,
     "            if n < 3 or seq != self.seq + 1 or self.data_sent + n - 2 > self.total:",
     "            if n < 3 or self.data_sent + n - 2 > self.total:"),
    ("U22 03 past the declared size", U,
     "            if n < 3 or seq != self.seq + 1 or self.data_sent + n - 2 > self.total:",
     "            if n < 3 or seq != self.seq + 1:"),
    ("U24 03 before 02 status 0", U, '            if self.phase != "receiving":', "            if False:"),
    ("U22 03 bytes not the file's", U,
     "            if payload[2:] != self.data[self.data_sent:self.data_sent + n - 2]:", "            if False:"),
    ("U23 04/05/07 with a payload", U, '        elif n:\n            return "U23',
     '        elif False:\n            return "U23'),
    ("U24 07 at any time", U, '        elif cmd == 0x07 and self.phase not in ("new", "receiving"):',
     "        elif False:"),
    ("U24 04 before every byte", U, '        elif cmd == 0x04 and self.phase != "data_done":', "        elif False:"),
    ("U24 05 before 04 status 0", U, '        elif cmd == 0x05 and self.phase != "checked":', "        elif False:"),
    # ---- ringupdate.py: replies, states, journal (I11-I16)
    ("I12 queued frame before a write ignored", U,
     "        if item is not None:\n            self.other.append(item[1].hex())\n"
     "            raise Stopped(\"I12\", \"foreign\"",
     "        if False:\n            self.other.append(item[1].hex())\n"
     "            raise Stopped(\"I12\", \"foreign\""),
    ("I12 reply command not checked", U, "        if svc != \"de5b\" or len(r) < 6 or r[0] != 0xBC or r[1] != cmd:",
     "        if svc != \"de5b\" or len(r) < 6 or r[0] != 0xBC:"),
    ("I12 reply CRC not checked", U, "        if len(r) != 6 + n or fwbuild.crc16_modbus(r[6:]) != crc:",
     "        if len(r) != 6 + n:"),
    ("I12 status reply length not checked", U, "        if len(r) != 1:\n", "        if False:\n"),
    ("I12 02 status ignored", U, '            raise Stopped("I12", "status", f"02 init: status {st}")',
     "            pass"),
    ("I12 03 status ignored", U, '                raise Stopped("I12", "status", f"03 chunk {k + 1}/{n}: status {st}")',
     "                pass"),
    ("I11 a mid-update ring treated as idle", U, "            if state == 0 or self.restart and state in (2, 3, 4):",
     "            if True:"),
    ("I11 restart from state 1 or 5", U, "            if not (self.restart and state in (2, 3, 4)):",
     "            if not self.restart:"),
    ("I13 07 after the data not checked", U,
     "        elif (self.phase == \"receiving\" and state == 3 and written == self.total - models.WRAP",
     "        elif (self.phase == \"receiving\""),
    ("I13 04 status ignored", U, '            raise Stopped("I13", "status", f"04 check: status {st}")',
     "            pass"),
    ("I15 any frame after 05 is the refusal", U,
     "                if (item[0] == \"de5b\" and len(r) == 7 and r[:4] == models.OTA_REFUSED_05 and n == 1",
     "                if (True or item[0] == \"de5b\" and len(r) == 7 and r[:4] == models.OTA_REFUSED_05 and n == 1"),
    ("I15 a stay after 05 reported as a disconnect", U, '                return "no disconnect"',
     '                return "ring disconnected"'),
    ("I14 journal not written before 02/05", U,
     "        if cmd in (0x02, 0x05) and self.announce is not None:", "        if False:"),
    ("I14 a journal failure ignored", U, "            except OSError as ex:\n                raise Stopped(\"I14\"",
     "            except ZeroDivisionError as ex:\n                raise Stopped(\"I14\""),
    ("I14 sent_02 not recorded", U, "            self.sent_02 = True ", "            self.sent_02 = False "),
    ("I6 MTU range not enforced", U,
     "        ok = isinstance(mtu, int) and models.MTU_RANGE[0] <= mtu <= models.MTU_RANGE[1]", "        ok = True"),
    ("I4 identity not compared with the pre-read", U, '            await t.identity(expect, "I4")',
     "            await t.identity(None, \"I4\")"),
    ("I2 the session deadline not applied", U,
     "        await asyncio.wait_for(contact(t, up, m, rec, log, state, expect, events), budget)",
     "        await asyncio.wait_for(contact(t, up, m, rec, log, state, expect, events), budget * 1000)"),
    ("I15 a refused 05 exits 0", U, '"05 refused": EXIT["refused_05"],\n', '"05 refused": EXIT["ok"],\n'),
    ("I11 mid-update exits 11", U, "        return EXIT[\"mid_update\"]\n", "        return EXIT[\"stopped\"]\n"),
    ("I1 journal 'connecting' not written", U, "        journal.begin()  ", "        journal.rec['state'] = 1  "),
    ("I11 the I1 write over a holding state says connecting", U,
     '        self.set("stopped_after_02" if self.prior in HOLDING else "connecting")', '        self.set("connecting")'),
    ("I11 journal end after 02 says before", U, '            self.set("stopped_after_02" if holding else '
     '"stopped_before_02")', '            self.set("stopped_before_02")'),
    ("I11 journal end ignores this run's 02", U, "        holding = sent_02 or (self.prior in HOLDING and first != 0)",
     "        holding = self.prior in HOLDING and first != 0"),
    ("I11 journal end forgets an earlier holding state", U,
     "        holding = sent_02 or (self.prior in HOLDING and first != 0)", "        holding = sent_02"),
    ("I11 journal end keeps holding after an idle 07", U,
     "        holding = sent_02 or (self.prior in HOLDING and first != 0)",
     "        holding = sent_02 or self.prior in HOLDING"),
    ("I16 SIGINT not ignored in session mode", U, "            signal.signal(getattr(signal, sig), signal.SIG_IGN)",
     "            pass"),
    # ---- ringupdate.py: session checks (E5-E8, H4, A5, I11)
    ("E8 target.bin not compared", U,
     '    if sha != s["target"]["file_sha256"] or len(data) != s["target"]["length"]:', "    if False:"),
    ("E5 session preflight ignored", U, '        return [("E5", f"{code}: {text}") for code, text in problems]',
     "        pass"),
    ("E6 an unknown build offered", U, "    if match is None or not match.build.offered:", "    if False:"),
    ("E6 the old build offered as the target", U, '    if sha_in == s["old"]["inflash_sha256"]:', "    if False:"),
    ("A5 an unchecked update ignored", U, '    if state in ("05_pending", "unexpected"):', "    if False:"),
    ("I11 a journal of another ring accepted", U,
     '    if rec is not None and (rec.get("key") != s["key"] or rec.get("model") != s["model"]):', "    if False:"),
    ("I11 restart without restart_proven", U, "        if not model.restart_proven:  ", "        if False:  "),
    ("I11 restart without the journal saying so", U,
     "        if state not in HOLDING:", "        if False:"),
    ("H4 a stale pre-read accepted", U, "    if not -60 <= age <= models.PLAN_FRESH_SECONDS:", "    if False:"),
    ("H4 its age not checked after the search", L,
     '    if s["preread_at"] is not None and preread_age(s["preread_at"]) > models.PLAN_FRESH_SECONDS:',
     "    if False:"),
    ("S2 every search as short as the command line's", L, "scan(models.SCAN_SECONDS, scans=scans, ",
     "scan(models.SCAN_SECONDS, "),
    ("S2 the time limit of one scan for a whole search", L, " * max(models.SCANS.values()) + 1.0", " + 1.0"),
    ("S3 a session's custom names not given to the search", L, 'known_names=s["known_names"], ', ""),
    ("the records count only rings", L, "heard=len(cands)", "heard=sum(c.ring_like for c in cands)"),
    ("D3 Stop as the search ends does not count", C, "    if stop.is_set():\n        raise Interrupted()\n    events",
     "    events"),
    ("D3 Stop waits for the end of the search", C, "        if stop.is_set():\n            dog.arm(",
     "        if False:\n            dog.arm("),
    ("D3 Stop does not wait for the running scan", C,
     "            await asyncio.gather(task, return_exceptions=True)\n", ""),
    ("D3 a scan that hangs after Stop is not ended", C, "            dog.arm(models.SCAN_MARGIN)\n", ""),
    ("A5 the journal lock not taken", U, '        with ringlink.journal_lock(s["journal"]):',
     "        with contextlib.nullcontext():"),
    # ---- ringupdate.py: the command line (U13-U16, U26)
    ("U14 never-contact list not required (run)", U,
     "    if not banned:\n        return \"a real run needs the never-contact list",
     "    if False:\n        return \"x"),
    ("U14 never-contact list not required (parse)", U, "    if not args.not_address:\n", "    if False:\n"),
    ("U15 the target banned too (run)", U, "    if target in banned:\n        return", "    if False:\n        return"),
    ("U13 expect-sha prefix not compared", U, "    if not sha256.startswith(want.lower()):", "    if False:"),
    ("U14 confirm not required (run)", U, '    if not isinstance(go, str) or not go.strip() or len(go) > 2000:',
     "    if False:"),
    ("U16 expect-name not checked (run)", U, "    if not isinstance(name, str) or not model.name_re.fullmatch(name):",
     "    if False:"),
    ("I11 --restart-stale on an unproven model (run)", U,
     '    if getattr(args, "restart_stale", False) and not model.restart_proven:', "    if False:"),
    ("I11 --restart-stale on an unproven model (parse)", U,
     "    if args.restart_stale and not mdl.restart_proven:", "    if False:"),
    ("U26 an empty --emu accepted", U, "    if emu and not str(args.emu).strip():", "    if False:"),
    ("U26 --emu with real-run arguments", U, '    if (getattr(args, "dry_run", False) or emu) and real:',
     '    if getattr(args, "dry_run", False) and real:'),
    ("README rule 1 any image to the R09 fake", U,
     "    return sha in (models.R09.stock_file_sha256, H1_SHA256) or sha in v1emu_ring.readme_builds()",
     "    return True"),
    # ---- ringlink.py (C2, C3-C6, D2, I3, I5-I10, I12)
    ("C2/I3 pairing allowed", L, "pair=False, winrt=", "pair=True, winrt="),
    ("C2/I3 connect without a time limit", L,
     "            await asyncio.wait_for(self.client.connect(), models.CONNECT_TIMEOUT + models.CONNECT_MARGIN)",
     "            await self.client.connect()"),
    ("C2 a pairing error reported as a plain failure", L, "            if _pairing_error(ex):",
     "            if False:"),
    ("C3 another read allowed", L, "        if uuid not in models.READ_ALLOWED:", "        if False:"),
    ("C3 DIS read without a time limit", L,
     "            return bytes(await asyncio.wait_for(self.client.read_gatt_char(ch), models.GATT_TIMEOUT))",
     "            return bytes(await self.client.read_gatt_char(ch))"),
    ("C3 hardware string not compared to the caller's model", L,
     "        if model is None or (self.model is not None and model is not self.model) \\",
     "        if model is None or (False) \\"),
    ("C3 mirror in the firmware string allowed", L, "        if model.mirror.encode() in fw.upper():",
     "        if False:"),
    ("C4 firmware list not checked", L, "        if text not in model.firmware or fw != text.encode(\"ascii\"):",
     "        if False:"),
    ("D1/I4/V4 expect not compared", L,
     '        if expect is not None and (model.hardware != expect["hardware"] or text not in expect["firmware"]):',
     "        if False:"),
    ("C5/I5 layout not checked", L, "        ok = all(v is not None for v in found.values())", "        ok = True"),
    ("C6/I7 subscription before the gates", L, "        if not (self.identity_ok and self.layout_ok):  ",
     "        if False:  "),
    ("C6/I7 a second subscription", L,
     '        if service not in ("6e40", "de5b") or self.subscribed is not None:',
     '        if service not in ("6e40", "de5b"):'),
    ("C6 6E40 frame before the gates", L,
     '        if not (self.identity_ok and self.layout_ok and self.subscribed == "6e40"):', "        if False:"),
    ("C6 any 03 frame allowed", L, "        elif f != battery_request():", "        elif False:"),
    ("D2 c0 range not checked at the send", L, "            check_read(f, self.read_ranges)  ", "            pass  "),
    ("D2 the app-only range not enforced", L, "    if not any(lo <= addr and end <= hi for lo, hi in ranges):",
     "    if False:"),
    ("D2 forbidden ranges not refused", L, "    if any(addr < hi and end > lo for lo, hi in FORBIDDEN):",
     "    if False:"),
    ("D2 c0 length not bounded", L, "    if not 1 <= n <= models.READ_MAX_LEN:", "    if False:"),
    ("C8 battery frame not checked", L,
     "    if len(f) != 16 or f[0] != models.CMD_BATTERY or sum(f[:15]) & 0xFF != f[15] or f[1] > 100 or f[2] > 1:",
     "    if len(f) != 16:"),
    ("I7 DE5B frame before the gates", L,
     '        if not (self.identity_ok and self.layout_ok and self.subscribed == "de5b"):', "        if False:"),
    ("I9 the link's own allow-list off", L,
     "        if len(f) < 6 or f[0] != 0xBC or f[1] not in models.OTA_ALLOWED:", "        if len(f) < 6:"),
    ("I10 queued notification between pieces ignored", L,
     '            self._queued_stop("before a frame" if i == 0 else "between the pieces of a frame")',
     "            pass"),
    ("I10 a GATT write without a time limit", L,
     "            await asyncio.wait_for(self.client.write_gatt_char(ch, data, response=response), "
     "models.GATT_TIMEOUT)",
     "            await self.client.write_gatt_char(ch, data, response=response)"),
    ("I10 DE5B writes without response", L,
     '            await self._write(self.chars["ota_w"], f[i:i + models.OTA_WRITE_SIZE], True, "I10")',
     '            await self._write(self.chars["ota_w"], f[i:i + models.OTA_WRITE_SIZE], False, "I10")'),
    ("S5 an unlisted other-model device ignored", L, "        if other.like_re.search(name) and a not in banned:",
     "        if False:"),
    ("S5 a banned device of this model ignored", L,
     "            if m and name != SHARED_STOCK_NAME:\n                raise CliRefused(\"banned\"",
     "            if False:\n                raise CliRefused(\"banned\""),
    ("S5 name/address mismatch accepted", L,
     '        if m.group("key") is not None and m.group("key").lower() != a[8:12]:', "        if False:"),
    ("S5 a name the model may not have accepted", L,
     "    if expect_name is not None and not models.may_advertise(model.key, expect_name):", "    if False:"),
    ("S5 a custom name without --address accepted", L, "    if custom and not want:", "    if False:"),
    ("S5 a custom name at any address accepted", L,
     "            if custom and a == want and name == expect_name:", "            if custom and name == expect_name:"),
    ("S5 any custom name at the address accepted", L,
     "            if custom and a == want and name == expect_name:", "            if custom and a == want:"),
    ("S6 name twins ignored", L, "    if name_twins(found, target, expect_name, not_address):", "    if False:"),
    ("S6 two candidates: the first taken", L, "    if len(cands) > 1:", "    if False:"),
    ("I2/D1 another ring reported under its own code", L,
     "        raise Refused(other_code if ex.kind == \"other_ring\" else ex.code, ex.kind, ex.text) from None",
     "        raise Refused(ex.code, ex.kind, ex.text) from None"),
    ("I2 the watchdog never ends the process", L, "        _hard_exit(self.code)", "        pass"),
    ("privacy the address scrub off", L, "    return ADDR_GLUED.sub(", "    return text or ADDR_GLUED.sub("),
    ("privacy R2 an address glued to a letter kept", L,
     "    return ADDR_GLUED.sub(_mask_hit, ADDR_BARE.sub(_mask_hit, ADDR_SEP.sub(_mask_hit, str(text))))",
     "    return ADDR_BARE.sub(_mask_hit, ADDR_SEP.sub(_mask_hit, str(text)))"),
    # ---- ringcheck.py (Q1, Q10, D2-D5, D10, C1, C7, V6)
    ("Q1 mirror string in the file accepted", C, "    if model.mirror.encode() in d.upper():", "    if False:"),
    ("Q1 wrapper strings not checked", C,
     "        if d[off:off + models.WRAP_STR_LEN] != want.encode().ljust(models.WRAP_STR_LEN, b\"\\0\"):",
     "        if False:"),
    ("Q1 digest not checked", C, "    if not digest_ok(body):", "    if False:"),
    ("Q1 sum32 not checked", C, "    if sum32 != sum(d[models.WRAP:]) & 0xFFFFFFFF:", "    if False:"),
    ("Q1 version parts not checked", C, "    if not all(part in body for part in VERSION_PARTS[model.key]):",
     "    if False:"),
    ("Q1 an image past the app slot accepted", C,
     "    if models.IMAGE_BASE + len(d) - models.WRAP > models.APP_END_MAX:", "    if False:"),
    ("Q10 any ctrl_flag difference allowed", C,
     "            return got[i] in (body[i], body[i] & ~models.NOT_READY & 0xFF)", "            return True"),
    ("D4 ic type not checked", C, "    if h[0] != models.IC_TYPE:", "    if False:"),
    ("D4 image id not checked", C, "    if struct.unpack_from(\"<H\", h, 4)[0] != models.IMAGE_ID:", "    if False:"),
    ("D4 payload length not bounded", C, "    if plen == 0 or models.HDR + plen > models.APP_SLOT:", "    if False:"),
    ("D5 digest refusal off", C, '        raise Refused("D5", "digest", "the Realtek digest does not match the bytes '
     'read")', "        pass"),
    ("D4 header refusal off", C, '        raise Refused("D4", "header", "the image header is not an app image header: '
     '" + ", ".join(p))', "        pass"),
    ("D2 phase ranges: image end unchecked", C, "    if not models.IMAGE_BASE < app_end <= models.APP_END_MAX:",
     "    if False:"),
    ("D3 chunk bounds not checked", C, "        if not MIN_CHUNK <= chunk <= models.READ_MAX_LEN:",
     "        if False:"),
    ("D3 stray c0 frame accepted", C,
     "            if f[:1] == bytes([models.CMD_READ]):\n                self.stray = True\n"
     "                raise ReadDoubt("
     "\"stray\", f\"a c0 frame arrived {where}\"", "            if False:\n                self.stray = True\n"
     "                raise ReadDoubt(\"stray\", f\"a c0 frame arrived {where}\""),
    ("D3 frame checksum not checked", C, "            if sum(f[:15]) & 0xFF != f[15]:", "            if False:"),
    ("D3 frame length not checked", C, "            if len(f) != models.CMD_FRAME_LEN:", "            if False:"),
    ("D3 padding not checked", C, "        if any(data[n:]):", "        if False:"),
    ("D3 no quiet time after a reply", C,
     '        await self._quiet(gap, f"after the last reply frame for 0x{addr:x}")',
     "        pass"),
    ("D3 one read per block", C, "            second = await self.request(a, n)", "            second = first"),
    ("D3 two reads that differ accepted", C, "                if not self.keep_changed:", "                if False:"),
    ("D3 no end-of-range quiet check", C,
     '        self._queued(f"in the quiet time after the last block of {name}")', "        pass"),
    ("D3 the stop line ignored", C, "        if self.stop is not None and self.stop.is_set():", "        if False:"),
    ("C1 no record before contact", C, "        rec.save(m)                                                    "
     "           # C1", "        pass  # C1"),
    ("V6 the check verdict ignores the old build", C,
     '               "old" if sha == s["old"]["inflash_sha256"] else "unexpected")', '               "old")'),
    ("V6 any verdict exits 0", C, '    if verdict != "new":\n        return EXIT["different"]',
     '    if False:\n        return EXIT["different"]'),
    ("exit 24 for D4/D5 off", C, '    if ex.code in ("D4", "D5"):', "    if False:"),
    ("C-line never-contact list not required", C, "    if not banned:", "    if False:"),
    ("C-line parse() takes a name the model may not have", C,
     "    if not models.may_advertise(mdl.key, args.expect_name):", "    if False:"),
    ("C-line run() takes a name the model may not have", C,
     "    if not models.may_advertise(model.key, name):", "    if False:"),
    # ---- added by the M1 review: gates of the private originals that had no mutant here
    ("I15 refusal status not checked", U, " and n == 1 and r[6] == 3", " and n == 1"),
    ("I15 refusal CRC not checked", U, "                        and fwbuild.crc16_modbus(r[6:]) == crc):",
     "                        and True):"),
    ("I15 any 7-byte frame read as the refusal", U,
     'if (item[0] == "de5b" and len(r) == 7 and r[:4] == models.OTA_REFUSED_05 and n == 1',
     'if (item[0] == "de5b" and len(r) == 7 and n == 1'),
    ("I15 another frame after 05 read as a disconnect", U,
     '                raise Stopped("I15", "other_frame", "a frame other than the 05 refusal arrived after 05")',
     '                return "ring disconnected"'),
    ("I15 05 not marked sent before its write", U, "            self.sent_05 = True ",
     "            self.sent_05 = False "),
    ("U24 a sent frame does not mark its reply pending", U, "        self.pending = models.OTA_REPLY_CMD.get(cmd)",
     "        self.pending = None"),
    ("U24 05 does not end the session", U, '            self.phase = "done"', "            pass"),
    ("I12 reply wait ten times longer", U, "            svc, r = await self.t.next_frame(models.OTA_REPLY_TIMEOUT)",
     "            svc, r = await self.t.next_frame(models.OTA_REPLY_TIMEOUT * 10)"),
    ("I6 an MTU refusal exits as another code", U, '    if m.get("mtu_refused"):\n        return EXIT["mtu"]',
     '    if False:\n        return EXIT["mtu"]'),
    ("E7 frame count not compared", U, ' and up.frames == want else EXIT["stopped"]', ' else EXIT["stopped"]'),
    ("I1 session record not saved before the scan", U,
     "        rec.save(m)                                                                              # I1",
     "        pass  # I1"),
    ("I11 a failed scan leaves the journal at connecting", U, "    except ScanFailed as ex:\n        journal.end()",
     "    except ScanFailed as ex:\n        pass"),
    ("I11 a refused scan leaves the journal at connecting", U, "    except Refused as ex:\n        journal.end()",
     "    except Refused as ex:\n        pass"),
    ("I11 a hung scan leaves the journal at connecting", U,
     "        journal.end()                                    # I11: a hung scan", "        pass  # I11: a hung scan"),
    ("I16 SIGBREAK not ignored in session mode", U, 'for sig in ("SIGINT", "SIGBREAK", "SIGHUP"):',
     'for sig in ("SIGINT", "SIGHUP"):'),
    ("R1 the install child takes no keep-awake of its own", U, "    with keepawake.kept_awake() as awake:",
     '    for awake in [keepawake.Hold(False, "removed")]:'),
    ("R1 the keep-awake is released before the send", U, "    with keepawake.kept_awake() as awake:",
     "    with keepawake.kept_awake() as awake:\n        awake.release()"),
    ("C5 the first of several characteristics taken", L, "        return hits[0] if len(hits) == 1 else None",
     "        return hits[0] if hits else None"),
    ("C5 the service not compared", L,
     "        hits = [ch for svc in self.client.services if str(svc.uuid).lower() == service\n",
     "        hits = [ch for svc in self.client.services if True\n"),
    ("C3 bytes after the hardware NUL accepted", L, '(await self._read(models.CHAR_HW_REV, "C3")).rstrip(b"\\0")',
     '(await self._read(models.CHAR_HW_REV, "C3")).split(b"\\0")[0]'),
    ("C4 bytes after the firmware NUL accepted", L, '(await self._read(models.CHAR_FW_REV, "C4")).rstrip(b"\\0")',
     '(await self._read(models.CHAR_FW_REV, "C4")).split(b"\\0")[0]'),
    ("D2 c0 checksum not checked", L,
     "    if len(f) != 16 or f[0] != models.CMD_READ or sum(f[:15]) & 0xFF != f[15] or any(f[9:15]):",
     "    if len(f) != 16 or f[0] != models.CMD_READ or any(f[9:15]):"),
    ("D2 c0 tail not checked", L,
     "    if len(f) != 16 or f[0] != models.CMD_READ or sum(f[:15]) & 0xFF != f[15] or any(f[9:15]):",
     "    if len(f) != 16 or f[0] != models.CMD_READ or sum(f[:15]) & 0xFF != f[15]:"),
    ("C6/D2 6E40 written with response", L, '        await self._write(self.chars["cmd_w"], f, False, "D2")',
     '        await self._write(self.chars["cmd_w"], f, True, "D2")'),
    ("C6/I7 subscription without a time limit", L,
     "            await asyncio.wait_for(self.client.start_notify(ch, self._on(service)), models.GATT_TIMEOUT)",
     "            await self.client.start_notify(ch, self._on(service))"),
    ("I12 disconnect without a time limit", L,
     "            await asyncio.wait_for(self.client.disconnect(), models.DISCONNECT_TIMEOUT)",
     "            await self.client.disconnect()"),
    ("A5 a lock file that cannot be opened crashes", L,
     '        raise JournalError(f"the journal lock cannot be opened ({type(ex).__name__})") from None',
     "        raise"),
    ("S5 command line: the ring's scan response not compared", L,
     "    if c.problem is not None:                             # S5", "    if False:  # S5"),
    ("C3 identify: the name's model not applied", C, "    if model is None and cand.model is not None:          # C3",
     "    if False:  # C3"),
    ("C1 a work file that cannot be written crashes", C,
     '        raise RecordFailed(f"{name} could not be written ({type(ex).__name__})") from None', "        raise"),
    ("D3 frame count rounded down", C, "        need = math.ceil(n / models.READ_FRAME_DATA)",
     "        need = n // models.READ_FRAME_DATA"),
    ("D3 data not cut to the length asked", C, "        return bytes(data[:n])", "        return bytes(data)"),
    ("U28 a connect failure exits as an identity refusal", U,
     '        return EXIT["connect"]\n    if m.get("identity") != "ok":',
     '        return EXIT["identity"]\n    if m.get("identity") != "ok":'),
    ("U27 Ctrl+C does not exit 20", U, '        return EXIT["interrupted"]', '        return EXIT["stopped"]'),
    ("I2 the watchdog has no hard timer", L,
     "threading.Timer(seconds, self._bark), threading.Timer(seconds + models.HARD_GRACE, self._exit)]",
     "threading.Timer(seconds, self._bark)]"),
    # ---- models.py: the greeting rule (E4)
    ("E4 greeting length", M, "    if not 1 <= len(text) <= GREETING_MAX:", "    " + F),
    ("E4 greeting characters", M, "    if any(seg7_cell(c) is None for c in text):", "    " + F),
    ("E4 greeting of spaces only", M, '    if not text.strip(" "):', "    " + F),
]


# Mutants that only Windows can kill: SIGBREAK exists only there, so elsewhere the change is equivalent.
WINDOWS_ONLY = {"I16 SIGBREAK not ignored in session mode"}


def copy_tools(tmp, fname=None, old=None, new=None):
    folder = os.path.join(tmp, "proj", "tools")
    os.makedirs(folder)
    for n in os.listdir(HERE):
        if n.endswith(".py"):
            shutil.copy(os.path.join(HERE, n), folder)
    shutil.copy(os.path.join(os.path.dirname(HERE), "build.py"), os.path.dirname(folder))      # test_models imports it
    if fname:
        p = os.path.join(folder, fname)
        with open(p, encoding="utf-8") as f:
            text = f.read()
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(old, new))
    return folder


def run_suite(folder, suite):
    tests_tmp = os.path.join(os.path.dirname(os.path.dirname(folder)), "temp")
    os.makedirs(tests_tmp, exist_ok=True)
    shutil.rmtree(os.path.join(folder, "__pycache__"), ignore_errors=True)
    env = dict(os.environ, TMPDIR=tests_tmp, TEMP=tests_tmp, TMP=tests_tmp)
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, "-I", "-B", os.path.join(folder, suite[0])] + list(suite[1:]),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIME_LIMIT,
                           env=env, cwd=os.path.dirname(folder))
        out, rc = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as ex:
        out = ex.stdout.decode(errors="replace") if isinstance(ex.stdout, bytes) else (ex.stdout or "")
        rc = "timeout"
    failed = [ln.strip()[5:].strip() for ln in out.splitlines() if ln.lstrip().startswith("FAIL ")]
    return rc, failed, time.time() - t0


def one(name, fname, old, new):
    with tempfile.TemporaryDirectory(prefix="mut-engine-") as tmp:
        folder = copy_tools(tmp, fname, old, new)
        total = 0.0
        for suite in SUITES[fname]:
            rc, failed, dt = run_suite(folder, suite)
            total += dt
            if failed and rc != 0:
                return True, (f"killed       {name}  <- {suite[0]}: {failed[0][:90]}  ({len(failed)} FAIL, "
                              f"{total:.0f} s)")
    return False, f"SURVIVED     {name}  ({fname}; {total:.0f} s)"


def main():
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 4
    only = sys.argv[sys.argv.index("--only") + 1].split("|") if "--only" in sys.argv else None
    names = [m[0] for m in MUTATIONS]
    if len(set(names)) != len(names):
        print("SETUP ERROR: duplicate mutation names")
        return 2
    src = {}
    for fname in SUITES:
        with open(os.path.join(HERE, fname), encoding="utf-8") as f:
            src[fname] = f.read()
    bad, todo = 0, []
    for name, fname, old, new in MUTATIONS:
        n = src[fname].count(old)
        if n != 1 or old == new:
            print(f"SETUP ERROR  {name}: pattern found {n} times in {fname} (or no change)")
            bad += 1
        elif name in WINDOWS_ONLY and os.name != "nt":
            print(f"skipped      {name}: Windows only (no such signal here)")
        elif only is None or any(o in name for o in only):
            todo.append((name, fname, old, new))
    per = {f: sum(1 for m in MUTATIONS if m[1] == f) for f in SUITES}
    print(f"{len(MUTATIONS)} mutations: " + ", ".join(f"{f} {k}" for f, k in per.items()))
    if "--check" in sys.argv:
        print(f"{len(MUTATIONS) - bad} of {len(MUTATIONS)} patterns found exactly once")
        return 1 if bad else 0
    with tempfile.TemporaryDirectory(prefix="mut-engine-") as tmp:
        folder = copy_tools(tmp)
        for suite in sorted({s for f in {m[1] for m in todo} for s in SUITES[f]}):
            rc, failed, dt = run_suite(folder, suite)
            if rc != 0 or failed:
                print(f"the unmodified copy fails {suite[0]} (rc {rc}, {failed[:3]}); fix that first")
                return 2
            print(f"unmodified copy: {' '.join(suite)} passes ({dt:.0f} s)", flush=True)
    t0, survivors = time.time(), bad
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        for killed, line in pool.map(lambda m: one(*m), todo):
            survivors += not killed
            print(line, flush=True)
    print(f"\n{len(todo)} mutations run ({time.time() - t0:.0f} s), {survivors} survived"
          + ("" if survivors else ": every gate is covered by a test"))
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
