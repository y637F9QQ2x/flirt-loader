# FLIRT Loader

FLIRT Loader applies IDA FLIRT signature files to the functions of a Binary
Ninja view: it matches each function against the file and names the functions
that match as library functions. It reads the binary `.sig` format and the
text `.pat` format, and detects the format from the file contents, not from
the extension.

## Installation

Install FLIRT Loader from the Extension Manager (**Plugins > Manage
Extensions**), or clone this repository into the Binary Ninja user plugins
folder and restart Binary Ninja.

## Commands

All commands are under **Plugins > FLIRT Loader**.

| Command | What it does |
|---|---|
| Apply signature file... | Asks for a `.sig` or `.pat` file, matches every function of the view and applies the names. Runs as a cancellable background task; cancelling applies nothing. |
| Apply all signature files in a folder... | Asks for a folder and uses every `.sig` and `.pat` file directly inside it in one combined run (for example a compiler runtime plus a few libraries, or IDA's `sig/pc` folder). Files that cannot be read, and files whose processor or bitness clearly differs from the view, are skipped; the report lists every file with its result. |
| Apply signature file to current function... | Matches only the selected function and names only that function. Other functions are never changed, not even through the other names of the matched module. |
| Preview signature file matches... | Does everything "Apply" does except changing the view: the report shows the names that would be applied with the current settings. |
| Show signature file information... | Shows the header fields (version, library name, processor, file/OS/application types, features), the module count and the names the file defines (name, offset, module length, CRC length, local/collision flags), without applying anything. |
| Remove applied names and comments | Reverts the names, comments and tags FLIRT Loader applied to this view and deletes the functions it created (see "Undo" below). Asks for confirmation first, then runs as a cancellable background task; cancelling changes nothing. Only available when FLIRT Loader has applied something to the view. |

The file prompt starts in the folder of the last signature file or folder you
chose (setting `flirt_loader.signatureDirectory`).

Subfolders of the chosen folder are not searched. When the folder itself holds
no signature files but its subfolders do, as IDA's `sig` folder does with one
subfolder per processor (`pc`, `arm`, ...), the message lists those subfolders
and suggests the one for the view's processor.

Before matching, "Apply", "Apply all signature files in a folder" and
"Preview" wait for Binary Ninja's initial analysis to finish, so that every
function it finds is matched. "Apply signature file to current function"
does not wait: it matches only the selected function, which already exists.

When the signature file's processor or bitness clearly differs from the view
(for example ARM signatures on an x86 binary, or 32-bit x86 signatures on an
x86-64 binary), "Apply" and "Apply signature file to current function" ask
before matching; if you go ahead, the report starts with a bold warning.
"Preview" does not ask, because it changes nothing: its report starts with
the same bold warning. "Apply all signature files in a folder" skips such
files and lists them as skipped in its report. A file type (PE, ELF, COFF) or
operating system that differs is only listed as a warning.

## Reports

With Binary Ninja's UI, "Apply", "Preview" and "Show information" open a
Markdown report; the summary is also written to the log (logger
"FLIRT Loader"). Addresses in the report are links: clicking one navigates
to it. The report has:

- counts (functions scanned, matched, names applied, collisions, names kept,
  matches below the threshold, module names without a function);
- warnings and notes (for example that the analysis was waited for, or that a
  startup signature file was only matched against entry functions);
- **Why nothing was applied** when no name was applied: the likely reasons
  from the counts, such as matches below the threshold (lower
  `flirt_loader.minimumConfidence`), functions that already have a name
  (enable `flirt_loader.renameNamedFunctions`), a selected function that is
  an import stub, or module names that got no function (with
  `flirt_loader.createFunctions` on, because their address is not executable
  code, lies inside an instruction of an existing function or holds an import;
  with it off, the hint names the setting);
- tables: applied names (with the function whose match produced each name),
  collisions and conflicts, matches below the confidence threshold, kept
  existing names, and module names without a function. Each table shows at
  most 2000 rows.

Cancelling a run shows a message that nothing was changed. If a command fails,
a message box shows the command and the error; the full traceback is in the
log.

Renamed functions get a function comment such as
`[FLIRT] _strlen (signature match, 100%, vc32.sig)` or
`[FLIRT] _helper (from module matched at 0x401000, 100%, vc32.sig)`, and a
`FLIRT` tag. Collisions that were not renamed get a comment listing the
candidates and a `FLIRT collision` tag, so you can find them in the Tags
sidebar to review them.

## Settings

| Key | Title | Default | Meaning |
|---|---|---|---|
| `flirt_loader.minimumConfidence` | Minimum confidence (%) | 50 | Matches below this confidence (in percent) are not applied; the report lists them. |
| `flirt_loader.renameNamedFunctions` | Rename named functions | false | Also rename functions whose current name is not an auto-generated one such as `sub_401000`. When off, the report lists the names that were kept. |
| `flirt_loader.verifyReferences` | Verify referenced names | true | Reject a module when a name it references differs from the symbol the code actually refers to, and use referenced names that match to tell colliding modules apart. |
| `flirt_loader.applyModuleNames` | Apply other names of a matched module | true | Apply the other public names of a matched module to the functions that start at their offsets. |
| `flirt_loader.createFunctions` | Create functions for module names | true | Where a matched module defines a name at an offset that has no function, create a function there (only inside the module, in executable code and not inside an instruction of an existing function). |
| `flirt_loader.demangleNames` | Demangle C++ names | true | Show MSVC (`?name@@...`) and Itanium (`_Z...`) mangled names demangled; the mangled name stays the symbol's raw name. |
| `flirt_loader.applyPrototypes` | Apply prototypes from mangled names | false | Set the function type an MSVC or Itanium mangled name encodes, for functions without a user-defined type. "Remove applied names and comments" does not revert prototypes; use Edit > Undo for that. |
| `flirt_loader.addComments` | Add comments | true | Add a function comment for each applied name and for each collision that was not renamed. |
| `flirt_loader.addTags` | Add tags | true | Tag renamed functions (`FLIRT`) and collisions that need a review (`FLIRT collision`). |
| `flirt_loader.signatureDirectory` | Signature folder | empty | Folder the file and folder prompts start in; updated to the folder of the last signature file or folder you chose. |

Version 1.0.0 used the keys `flirtloader.<name>` (for example
`flirtloader.minimumConfidence`). Each setting lists its old key as an alias,
so Binary Ninja carries values saved under the old keys over to the new keys
(it rewrites them in its settings file) and nothing has to be set again after
an upgrade.

## How matching works

A module from the signature file matches a function when:

1. every fixed byte of its leading pattern (32 bytes, `..` = wildcard) equals
   the byte at the same offset from the function start; wildcards also match
   past the end of the readable data;
2. the CRC-16 of the `crc_len` bytes after the pattern equals the stored value
   (all of those bytes must be readable);
3. every tail byte matches. For `.sig` files these are the bytes `sigmake`
   stored; for `.pat` files every fixed tail byte is checked as long as it
   lies within the first 64 KiB of the function;
4. with `flirt_loader.verifyReferences` on, no referenced name contradicts what
   the code refers to. For a reference at offset N the plugin takes the
   instruction covering `function start + N` (also when that address lies in
   another function), follows its code and data references and compares the
   target's symbol name, ignoring common decorations (`__imp_`, `j_`, leading
   underscores or dots, `@IAT`/`@PLT`, ELF symbol versions such as
   `@GLIBC_2.2.5`, Mach-O `$stub`, a trailing `@<digits>`). When the analysis
   knows no reference there, the stored field itself is decoded (an absolute
   pointer, or an x86 32-bit relative displacement). Targets without a name,
   or with an auto-generated one, cannot be checked and do not reject the
   module. Data names that Binary Ninja defined on its own, and targets found
   only by decoding the field (unless a relocation covers it), can confirm a
   reference but never reject a module; names of functions and imports, and
   every name a user defined, can reject it.

References to functions that the same run names are handled in further
passes: after planning, the planned names are offered to the reference check
and the functions whose result depended on references are matched again,
until the plan stops changing (at most 4 passes). A wrapper that calls
`sub_401000` can therefore be identified once `sub_401000` is recognized as
`_strlen` by the same file.

The tree in a `.sig` file is searched along every matching branch, so
wildcard branches are not missed. Each function is first read with 512
bytes; it is read again with the length the signature file needs (at most
64 KiB) only when a module could not be checked with those bytes.

### Confidence

Confidence is the number of verified bytes divided by 32, capped at 100%:
fixed pattern bytes + CRC bytes + tail bytes + 8 for every reference that was
verified. A name that `sigmake` flagged as an unresolved collision gets half.
Short modules therefore score low: a 6-byte function with no CRC block scores
19% and is not applied with the default threshold.

### Several matching modules

When several modules with different names match one function, they are told
apart in this order:

1. A module that verified only a subset of what another module verified (the
   compared byte offsets and the verified references) loses: for example a
   pattern-only module against a module that also matched a CRC block or a
   referenced name.
2. A module whose length runs past the start of another function (one that is
   not at one of the module's own names) loses against modules that fit.
3. A module whose length equals the size of the function wins.

Names that are still indistinguishable are a **collision**: each confidence
is divided by the number of names, the function is not renamed, it gets a
comment and a `FLIRT collision` tag, and the report lists it with the best
candidate's confidence before that division. At most 64 candidate names are
kept per function (the strongest; the division still counts every name), and
a report cell shows the first 12 of them. If a matched module elsewhere
names the same address with one of the candidates (see "module names" below),
that name is used.

### Several signature files

The files of "Apply all signature files in a folder", or a list of files
passed through the scripting API, are matched separately and combined before
names are planned. When files name a function differently, the file whose
match verified the most bytes wins; files that are equally strong make a
collision.

### Startup signature files

Startup signature files (feature flag "startup") are matched only against
the program's entry functions (entry point, TLS callbacks and similar).

### Which names are applied

The name at offset 0 of the matched module names the function. With
`flirt_loader.applyModuleNames` on, the module's other public names name the
functions at those offsets (only offsets inside the module length). Where no function starts at such an offset, one is created
when `flirt_loader.createFunctions` is on and the address is executable code
of the view that does not hold an import or external symbol and does not lie
inside an instruction of an existing function (the report marks it "new
function"); otherwise the report lists the name under "Module names without a
function", with the reason.
A function's own match wins over a name coming from another module; two
modules proposing different names for one address cancel each other and are
reported as a conflict. Functions that already carry a non-default name are
kept unless `flirt_loader.renameNamedFunctions` is on. Import and external
stubs are never renamed.

Names are defined as user `LibraryFunctionSymbol`s, even where they replace
an existing symbol, so Binary Ninja treats the functions as library code.
Mangled C++ names are demangled (`flirt_loader.demangleNames`): the symbol's
short and full names are the demangled ones and its raw name is the mangled
one. All changes of one run form a single undo step.

## Undo

Every applied name is recorded in the view's metadata (keys starting with
`flirt_loader.state`, saved with the `.bndb`; large sets are split over
several keys). Records that version 1.0.0 saved under `flirt_loader.applied`
are read as well, and the next Apply or Remove moves them to the new key in
the same undo step. "Remove applied names and comments" restores the previous
names (re-defining earlier user names, dropping the plugin's symbol where the
name was auto-generated), deletes the functions FLIRT Loader created, and
removes the comment lines starting with `[FLIRT]` and the `FLIRT` /
`FLIRT collision` tags. A name is only reverted while it is still the one
FLIRT Loader set, so later manual renames are kept (the result message says
how many). When names from several signature files were applied, you can
remove the names of one file only; a collision between several files (its
comment and tag name all of them) is removed together with any one of them,
because it no longer holds without that file. Prototypes applied with
`flirt_loader.applyPrototypes` are not reverted by this command; Edit > Undo
reverts a whole run, prototypes included.

Up to 2,000,000 undo records are kept; if a view ever exceeds that, the
report warns that the oldest names can no longer be removed with this
command.

## Scripting

`flirt_loader.plugin.apply_signatures` runs signatures synchronously, without
prompts or report windows, for scripts and headless use:

```python
import sys

# Binary Ninja imports the extension under a name of its own; find its plugin module.
# (With a checkout of this repository on sys.path, `import flirt_loader.plugin as plugin` works too.)
plugin = next(module for name, module in sys.modules.items() if name.endswith(".flirt_loader.plugin"))
result = plugin.apply_signatures(bv, "/path/to/vc32rtf.sig")             # one file
result = plugin.apply_signatures(bv, ["/sigs/a.sig", "/sigs/b.pat"])     # several files, combined
result = plugin.apply_signatures(bv, "/sigs", preview=True)              # a folder, changing nothing
print(len(result.applied), result.plan.collisions, result.warnings)
```

`options` defaults to the current settings (`plugin.read_options()`); pass
`plugin.Options(min_confidence=0.8, ...)` to override them, and `functions=`
to match only some functions. With a folder, files whose processor or
bitness clearly differs are skipped; files given by name are used with a
warning in `result.problems`. A folder without signature files directly
inside it adds a warning to `result.warnings` that names its subfolders with
signature files (subfolders are not searched). `flirt_loader.core.report.apply_report` turns a
result into the same Markdown report the commands show.

## Supported files

- `.sig` versions 5 to 10, compressed or not. Compressed trees are inflated as
  zlib or raw deflate (the stream type is detected and both are tried).
  Bytes left over after the tree are reported as a warning, because they
  usually mean the file uses a layout this reader does not know.
- `.pat` text files: the 32-byte pattern, CRC length, CRC-16, module length,
  `:offset name` public names (`:offset@ name` for local names), `^offset name`
  and `^-offset name` references, optional tail bytes, and the `---`
  terminator. Malformed lines are skipped and reported; a file in which
  every pattern line is malformed is rejected, while a file without any
  pattern line (empty, or only the `---` terminator) loads with the warning
  "the pattern file contains no patterns" and matches nothing.
- Processor ids up to `PLFM_WASM` (75), including RISC-V (`rv32gc`/`rv64gc`)
  and Xtensa.

The CRC is the one FLIRT uses: CRC-16/X-25 (polynomial 0x1021 reflected,
initial value 0xFFFF, final XOR 0xFFFF) with the two result bytes swapped, the
same value radare2, NAMPA and idb2pat compute. `CRC("123456789") = 0x6E90`.

Hard limits protect against hostile files: 128 MiB per file and per
decompressed tree, 2,000,000 tree nodes and modules, 4,000,000 public names,
4,000,000 referenced names and 4,000,000 tail bytes per `.sig` file, names up
to 16 KiB, tree depth up to 128 bytes; for `.pat` files 2,000,000 patterns,
4,000,000 names per file and lines of at most 16,777,216 characters (longer
lines are skipped as malformed). Violations are reported as errors;
nothing is applied from a file that fails to parse, and a file too large to
hold in memory is rejected the same way.

## Limitations

- FLIRT Loader does not resize functions; it only creates functions at the
  other names of a matched module.
- Signature files in `.sig` format version 11 ("FLIRT 2.0", written by the
  FLAIR tools of IDA 9.5 and later) are not supported: they are rejected with
  an error. Hex-Rays' documentation notes that FLAIR's `zipsig` upgrades an
  older file to version 11 in place, so keep a copy of the original to use it
  here.
- The `.sig` reader follows the publicly described layout (see "Prior art").
  The automated tests use hand-assembled files and files written by this
  package's own writer; no signature files produced by IDA are bundled with
  the tests.
- The ctype fields and the header CRC are read but not used.
- The file type and operating system checks only cover PE, COFF and ELF views
  and Windows/Unix-like platforms; for other views no check is done. For
  unmapped architectures the processor check is skipped.
- FLIRT Loader does not include or download any signature files. Signature
  files shipped with IDA are part of IDA and covered by its license; use only
  signature files you are entitled to use.
- FLIRT Loader does not create signatures. The core package contains a `.pat`
  writer and a `.sig` writer, but they are used only by the tests (round
  trips); there is no command for them, and their output has not been checked
  with IDA's tools.

## Prior art

FLIRT is the work of Hex-Rays, and FLIRT Loader builds on what they and the
projects below have published. With sincere thanks to:

- **Hex-Rays**, who created FLIRT (Fast Library Identification and
  Recognition Technology), its `.sig` and `.pat` formats and the FLAIR tools
  that write them (proprietary, part of IDA). Their article
  [IDA F.L.I.R.T. Technology: In-Depth](https://docs.hex-rays.com/core/flirt/concepts/ida-f.l.i.r.t.-technology-in-depth)
  explains the method this tool applies: 32-byte patterns with variant bytes,
  a tree of patterns, a CRC-16 up to the first variant byte, tail bytes and
  referenced names. The processor ids come from the public
  [IDA SDK](https://github.com/HexRaysSA/ida-sdk) (Hex-Rays SA, MIT).
- **radare2** ([radareorg/radare2](https://github.com/radareorg/radare2),
  LGPL-3.0), whose FLIRT support (`libr/anal/flirt.c`, by jfrankowski and
  pancake, building on earlier work by Rheax and LemonBoy) includes the public
  description of the `.sig` layout that this reader follows.
  [rizin](https://github.com/rizinorg/rizin) (rizinorg, LGPL-3.0) carries
  this FLIRT support as well.
- **NAMPA** ([thebabush/nampa](https://github.com/thebabush/nampa),
  LGPL-3.0) by thebabush, a Python FLIRT `.sig` parser and matcher that
  brought FLIRT signatures to Binary Ninja as a plugin long before this one.
- **idb2pat** from Mandiant's [flare-ida](https://github.com/mandiant/flare-ida)
  (Apache-2.0, now archived), which writes `.pat` files from an IDA database.
- Binary Ninja's own signature systems, [WARP](https://github.com/Vector35/warp)
  (Vector35, Apache-2.0) and the earlier
  [sigkit](https://github.com/Vector35/sigkit) (Vector35, MIT), are the
  native way to recognize library functions in Binary Ninja.

FLIRT Loader is a modest, partial and independent helper for the case where
FLIRT signature files are what you have at hand: it reads `.sig` files of
versions 5 to 10 and `.pat` files and applies their names inside Binary
Ninja, with a preview, a report, tags and a revert command (see the sections
above). It does not create signatures.

No code from these projects is used; this implementation follows the public
documentation: Hex-Rays' description of the FLIRT technique and the `.sig`
layout described in radare2's FLIRT implementation. FLIRT Loader is not
affiliated with or endorsed by Hex-Rays, Vector 35, Mandiant or the authors
of these projects.

## Development

The `flirt_loader/core` package is pure Python (standard library only) and
holds the parsers, the CRC, the matcher, the naming decisions, the
compatibility checks and the reports. `flirt_loader/bn_adapter.py` and
`flirt_loader/plugin.py` are the only modules that import `binaryninja`;
`flirt_loader/runner.py` runs a whole signature run through the adapter.

Run the tests as CI does. They need Python 3.10 or later but not Binary
Ninja: a fake `binaryninja` package under `tests/fake_binaryninja` stands in
for it.

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report   # fails below 90% line+branch coverage of flirt_loader/core
```

The tests include known-answer vectors (CRC catalogue check values,
hand-assembled `.sig` files, `.pat` lines of hand-assembled x86 functions),
round trips through both writers, comparisons of the tree matcher with a
naive matcher, and seeded fuzzing (`random.Random(42)`, at least 2000
iterations per parser).

Optional environment variables:

| Variable | Effect |
|---|---|
| `BN_INSTALL_DIR` | Binary Ninja install folder for `tests/test_api_conformance.py`, which checks the API the plugin uses against the installed Python API sources (skipped when no installation is found). |
| `FLIRT_LOADER_PERF` | Set to any non-empty value to also run the elapsed-time assertions (CPU and wall-clock budgets), which are skipped by default because shared CI runners are slower than a development machine. The functional bounds always run. |

## License

The processor ids and names in `flirt_loader/core/arch.py` are those of the
`PLFM_*` constants of the public IDA SDK (Copyright (c) 2025 Hex-Rays SA, MIT
License; the full notice is reproduced in that file). The stand-in for the
Binary Ninja API under `tests/fake_binaryninja` follows the names, signatures
and enum values of the public Binary Ninja Python API (Copyright (c) 2015-2026
Vector 35 Inc., MIT License). The test fixture `tests/fixtures/known_functions.pat`
is synthetic; see `tests/fixtures/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
