# Contributing

The goal is firmware for every Colmi ring: security fixes, and health data the ring really measured. Two boards
are covered so far: the R09 with hardware `RT09CR2_V3.0` and the R12 with hardware `RT11CR_V1.0`. Every other
board needs help. [rings/README.md](rings/README.md) tracks each board with the same 10 steps.

## The easiest way to help: your ring's strings

If you own a Colmi ring that is not done, read its hardware and firmware strings with a Bluetooth LE scanner app.
This only reads; nothing is installed. The steps are in [How to help](rings/README.md#how-to-help). Then open a
[New ring issue](https://github.com/danbiocchi/colmi-ring-firmware/issues/new?template=new-ring.yml).

## Findings, docs and code

- For a new board, open an issue first, so two people do not do the same work.
- One board or one topic per pull request.
- Back every claim with the code address, the doc section or the test that shows it. A step on the checklist is
  done only when a doc or the code in this repo proves it.
- Before a pull request that touches `tools/`, run the tests for that area. [AGENTS.md](AGENTS.md) section 9 lists
  them.
- Keep the [safety rules for the tools](README.md#safety-rules-for-the-tools). Do not add anything that writes to a
  ring outside the installers, and do not loosen an allow-list or a hardware-string check.

## Never

- Never post a ring's Bluetooth address. In names like `R09_1A2B`, write `R09_XXXX`.
- Never upload a vendor firmware file or a dump read from a ring. Give the file name and its sha256.
- Never install the R09 or R12 images on another ring. There is no wired recovery.
- Test images only on your own ring, at your own risk.

## License

Code you contribute is under MIT, and docs under CC BY 4.0, like the rest of the repo (see [License](README.md#license)).
