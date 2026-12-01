# Amegas (DigiTek, 1987) – disk extraction and commented disassembly

Source: `Amegas_1987DigiTekUS.ipf` (SPS/CAPS image), decoded with SPS capsimg + Keir Fraser's disk-utilities.

Contents of this package:

| Folder | What's in it |
|---|---|
| `disk/` | `amegas.adf` (track 0 side 1, the protection track, is zeroed – use the IPF in an emulator) |
| `files/` | every file of the disk, the two hidden ones renamed `NBSP2_display` and `NBSP6_loader2` |
| `disasm/` | fully commented, re-assemblable listings of all five programs, plus their annotation sources (`disasm/ann/`) |
| `music/` | `amegas.mod`, the in-game Soundtracker tune |
| `tools/` | extractor, disassembler, round-trip checker and the annotation helpers |

## The disk

* Standard AmigaDOS **OFS** disk, volume name `DigiTek, Inc.`, files dated 24-Apr-1987.
* Tracks 1–79 and track 0 side 0 are normal AmigaDOS. **Track 0 side 1 is deliberately unformatted.** It contains no sync marks, only a uniform MFM pattern. This is the copy protection (see below). The filesystem doesn't use blocks 11–21, so nothing is lost. In `disk/amegas.adf` they're zeroed.
* **Root-directory trap:** hash slot 0 of the root block holds `$67455070`, which points far outside the disk. The root checksum is still valid. AmigaDOS never follows slot 0 for any real filename, but tools that walk the whole hash table fall over (amitools `xdftool` crashes). `tools/extract_ofs.py` walks the chains itself and checks every data block's header, sequence number and checksum. All pass.
* **Hidden files:** two executables have names made entirely of non-breaking spaces (`$A0`), so they are invisible in a directory listing.
* **Hiscore track:** cylinder 79 / head 0 (blocks 1738–1748) is marked free in the AmigaDOS bitmap. The game overwrites it with its own single-sector MFM track the first time it saves the hiscores.

## Boot chain

```
s/startup-sequence:   <A0><A0> amegas 4             ; NBSP2_display: show the 'amegas' ILBM for 4 s
                      <A0><A0><A0><A0><A0><A0>      ; NBSP6_loader2
```

1. **NBSP2_display** is Commodore's stock *Display v1* ILBM viewer (C. Scheppner, 03/87, Lattice C, EA IFF '85 reader). It shows the title picture `amegas`. The time argument is turned into frames by multiplying by 60, so on a PAL machine the picture stays 4.8 s.
2. **NBSP6_loader2** is 184 bytes of hand-written code: `AllocAbs($22400, $5D900)`, `Open`/`Read` of `df0:ntscamegas` to `$5D900`, then `JMP $5D900`.
3. **ntscamegas** is the game: a raw, absolute-addressed binary with no hunk header (program and graphics Guido Bartels, music Karsten Obarski, "DEMO VERSION AUGUST 1987"). It opens dos.library, `AllocMem`s one buffer per data file and `Read()`s each file raw into it:

| File | Size | Buffer | Contents |
|---|---|---|---|
| `pr.sounds` | 50000 | chip | 8-bit sound effects (the offsets are listed in the sound routines) |
| `prv.alis` | 27648 | public | alien graphics: 8 sets × `$D80` (27 frames of 16×16 in 15 colours) |
| `prv.md` | 8000 | public | alien flight paths (Y,X word pairs) |
| `xymox` | 40380 | chip | the bat: animation frames of `$3C0` bytes (5 planes + mask) and the blitter save buffer |
| `prv.bgv2` | 9408 | public | 11 background tiles (`$310`: 32×36, 5 planes + 24-colour palette) |
| `prvlevel` | 29704 | public | level data in a fake one-hunk executable; the game skips the `$24`-byte header |
| `prv.char` | 344 | public | 8×7 font |

Other files: `matrix-am` (ILBM 320×256 tile sheet), `present` (a developer's tile-map scroller the startup-sequence never runs), `preferences` (stock Workbench 1.2 Preferences), `Disk.info`, `devs/system-configuration`.

## How the game works (summary of `ntscamegas.s`)

* **Start-up** takes over the machine: own copper list (sprite pointers, 5 bitplanes of 336×264, colour bands for the text lines), a level 3 interrupt for the music, then the attract loop: the IFF title picture (embedded in the binary and unpacked by the game's own ByteRun1 code), the hiscore table, a "stone guide" explaining the special bricks, and a self-playing demo.
* **Playfield:** bricks are 16×9 cells in a 30×40-byte map per player (low nibble strength, bit 3 indestructible, high nibble colour; the second 20 bytes of each row hold the special type). Specials: capsule, EXIT stone (+500 + 30 × bricks left, ends the level), POWER stone (only breaks while the left button is held), multi-hit, SPREADER (spreads strength to its diagonal neighbours), JUMPER (moves up a row), KILLER (loses the ball).
* **Ball:** 16.16 fixed-point position; the speed grows by `$311/65536` per destroyed brick and is turned into extra sub-steps per frame; the bat sets the X direction and speed from where the ball hits it.
* **Bonuses** come in capsules (hardware sprite 0 with a shadow on sprite 6). Odds out of 32: expand 8, laser 7, multiball 7, catch 7, slow 2, extra life 1, warp 1. A caught bonus is activated with the right mouse button.
* **Aliens:** up to six, made of attached sprites 4+5 (15 colours) plus sprite 7 as a shadow, re-used down the screen; collisions use the hardware (`CLXDAT`) and are confirmed with a box test.
* **Bat** is a blitter BOB (cookie-cut with background save/restore) with animations for normal, expanded and laser.
* **Two players** alternate with their own brick maps, scores and lives; game over offers "PRESS RIGHT BUTTON TO CONTINUE".
* **Hiscores** (10 entries, 3-letter names chosen with the mouse) are saved with a custom MFM track writer (sync `$4489`, odd/even long encoding, XOR checksum) – there is no write-protect check.
* **Music:** a cut-down Ultimate Soundtracker replay (`mt_init`/`mt_music`) and the module "amegas" (15 samples, 13 patterns, song length 53), extracted to `music/amegas.mod`.

### Copy protection (`ProtectionCheck` at `$63108`)

1. Step the head to track 0 (poll `/TK0`) and select the upper head (side 1).
2. DMA-read `$2000` words with **WORDSYNC off** (`ADKCON=$9100`, `DSKLEN=$A000`).
3. Count bytes that are not `$88/$44/$22/$11` (the bit-rotations of an encoded `$AA` stream) into d0, and the number of byte-value changes into d6.
4. Accept `d0=0,d6=1` or `d0=1,d6=2`. Otherwise **retry forever**, so a copy hangs instead of showing an error.
5. Step back and `Permit()` (the motor is left running).

### Original bugs found in the game

* `Start`: the AllocMem failure branches don't match the order of the `Shutdown` free chain, so in low memory several paths `FreeMem()` NULL pointers and leak buffers; a failed file open frees everything and then goes on reading into the freed memory. dos.library is never closed.
* `SetCopperBitplanes` copies 6 pointers instead of 5 (the 6th is the first long of its own code, written to the unused BPL6PT).
* The HUD tint cycle runs 7 words past its mask table into the code of `AttachBall1`.
* `ResetBat` loads the first frame address instead of the frame table's address (fixed up on the next even frame).
* Multiball: the flags meant for the new ball are cleared in the wrong structure (for ball 3 they hit the laser shot positions).
* The continue option wraps the level number with 40/39 where `NextLevel` uses 38/37.
* The IFF title picture is read with hard-coded CMAP/BODY offsets.
* loader2's `Read` overruns its `AllocAbs` block by 768 bytes (`ntscamegas` is `$22700` bytes).

## The other programs

* **display.s** – CBM *Display* v1: CBM startup code, `main` (CLI/Workbench argument handling, timed mode), `OpenPicScreen` (screen of the page size, HIRES/LACE/HAM from CAMG), `DisplayPic`, colour cycling done by a separate task (`CycleTask`, CRNG and CCRT ranges, 16384 = one step per frame), the EA IFF reader (`ReadIFF`, `GetChunkHdr`, `OpenRGroup`…), `GetCMAP`, `GetBODY`, `UnPackRow`, and the Lattice/amiga.lib run-time. Bugs: `DisplayPic` always returns 0, so a failed screen is reported as "Not an IFF ILBM"; `Fatal` calls `_exit` without an argument; the main task busy-waits for the cycler to stop.
* **preferences.s** – Workbench 1.2 *Preferences* (Barry Walsh and Jon Prince, Green Hills C – no stack frames, switch statements as 16-bit offset tables). Five pages (main, printer, printer graphics, pointer editor on its own screen, serial) built from one array of 112 gadgets; a clock task ("PreferencesTimeTask") keeps the time display running; two semaphores guard drawing and the clock fields. It contains **ten hidden credit lines**, stored bit-inverted and shown in the window title: clicks on four main-page gadgets (38–41) whose only job is this build a code, and choosing a particular option afterwards shows a line (e.g. code `$1985` + *Reset Colors* → "Carl EXEC Sassenrath reminds: All things are in Flux!"). Bugs: an unmatched `Permit()` behind the clock "up" button, `ReadSysConfig` tests an uninitialised register and calls `GetDefPrefs` without its size, the clock task hangs for ever if timer.device can't be opened, and failed window/font re-opens carry on after cleaning up.
* **present.s** – a vertically scrolling tile-map viewer that loads `Matrix-am` and a map file `amegaspal` that is not on the disk.
* **loader2.s** – see the boot chain.

## Disassemblies (`disasm/`)

| File | Binary | Instructions | Notes |
|---|---|---|---|
| `ntscamegas.s` | ntscamegas | 3,355 | `org $5D900`; then tables, copper lists, sprites, the module, samples and graphics as data |
| `preferences.s` | preferences | 9,155 | hunk executable, 45 hunks |
| `display.s` | NBSP2_display | 2,739 | hunk executable, 48 hunks |
| `present.s` | present | 401 | hunk executable |
| `loader2.s` | NBSP6_loader2 | 29 | hunk executable |

Every routine has a name and a header block describing what it does, its inputs and outputs, and any bugs; practically every instruction has a comment. In the compiled programs each instruction also gets a pseudo-C comment (`push`, `call F(args)`, `result`, `x = y`, `if … goto`), with stack variables named where they are known.

**Every listing rebuilds the original exactly:**

```
vasmm68k_mot -m68000 -no-opt -Fbin -o ntscamegas ntscamegas.s          # byte-identical file
vasmm68k_mot -m68000 -no-opt -Fhunkexe -nosym -o display display.s     # identical hunks + relocations
```

For hunk executables, "identical" means the same section contents and the same relocation targets once loaded. vasm writes hunk headers slightly differently and drops empty hunks, so the files themselves aren't byte-for-byte the same. A handful of instructions stay as `dc.w` with the disassembly in a comment: the original uses non-canonical encodings that no assembler produces (for example `move.b #$ff` with a `$FFFF` immediate word).

### Annotation sources (`disasm/ann/`)

The listings are generated; the knowledge lives in plain-text `.ann` files, one folder per program (the game is split by subsystem: boot, music, flow, HUD, ball, bricks, bonuses, aliens, sound, disk, picture/protection, variables). Syntax, one item per line (`#` starts a comment):

```
ADDR = Name                 label (forces a label there)
ADDR : text                 end-of-line comment (repeated lines are joined with " | ")
ADDR {                      block comment printed above ADDR,
  ...any lines...           up to a line holding only "}"
}
entry ADDR / data ADDR      extra code entry point / force data
noref ADDR                  immediates at ADDR are plain numbers, not addresses
format START END kind       emit data as copper | w | l
raw START END               opaque data (no pointer/code detection)
lib ADDR name               the long at ADDR holds the base of library 'name'
cstyle                      compiled C: name the library glue stubs, add pseudo-C comments
var FUNC OFF name           name the frame slot OFF(a6) of function FUNC (-X locals, +8.. arguments)
```

`ADDR` is a hex address for raw binaries, or `HUNK:OFFSET` for hunk executables (hunk number in decimal as shown in the listing, offset in hex).

Rebuild a listing (assembles with vasm and repeats until byte-identical):

```
A=$(ls disasm/ann/ntscamegas/*.ann | tr '\n' ',' | sed 's/,$//')
python3 tools/roundtrip.py files/ntscamegas disasm/ntscamegas.s "ntscamegas" 5D900 $A
A=$(ls disasm/ann/preferences/*.ann | tr '\n' ',' | sed 's/,$//')
python3 tools/roundtrip.py files/preferences disasm/preferences.s "preferences" - $A
```

`roundtrip.py` leaves its report (`OUT.json`) and the rebuilt binary (`OUT.bin`) next to the listing. `checkann.py OUT.json BINARY BASE|- FILES.ann…` then checks that no comment or name points into the middle of an instruction.

## Tools (`tools/`)

* `extract_ofs.py <adf> <outdir>` – OFS extractor with integrity checks; handles the root trap and NBSP names.
* `dis68k.py` – the disassembler (Capstone). Raw mode `--base 5D900`, hunk mode by default; `--ann file.ann` (repeatable), `--addrs` adds the address to every comment (a work view). Code discovery is recursive descent from the entry point, plus trial decoding of callback pointers, `link`-frame prologues and gaps; Lattice (`jmp d(pc,Dn.l)` + value/`bra.w` pairs) and Green Hills (`move.w T(pc,Dn.w)` / `jmp T(pc,Dn.w)` offset tables) switch statements are decoded. Automatic notes cover custom-chip and CIA registers (including base-register forms), bit names, exception vectors and library calls (exec/dos/graphics/intuition LVOs with library-base tracking).
* `cstyle.py` – the pseudo-C commenter and glue-stub namer used by `cstyle`.
* `amigahw.py` – hardware register, bit and LVO tables.
* `roundtrip.py <bin> <out.s> <title> <base|-> [file.ann,…]` – disassemble, assemble with vasm, compare, repeat until identical.
* `checkann.py` – annotation sanity check (see above).
* `gaps.py` – lists regions not yet decoded as code.

Requirements: Python 3, `capstone`, `amitools`, `machine68k`, and vasm (`make CPU=m68k SYNTAX=mot`).
