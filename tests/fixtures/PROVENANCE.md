# Test fixture provenance

## known_functions.pat

- Origin: written for this project. It is the output of
  `tests/_flirt_helpers.py:known_pat_text()`, which builds the `.pat` lines from
  three tiny x86 functions assembled by hand for the tests (a string-length
  loop, a wrapper that calls a helper, and a byte-copy loop that updates a
  counter); `tests/test_core_pat_parser.py` checks that the file and the
  generator output are identical.
- Names (`_my_strlen`, `_wrapper`, `_helper`, `_copy_bytes`, `_total_copied`)
  are made up. No bytes, names or signatures come from IDA, from a compiler's
  libraries or from any other signature collection.
- Size: 357 bytes.
- License: the project's MIT license (see `LICENSE`).
- Regenerate (from the repository root):

  ```
  python -c "import pathlib, sys; sys.path.insert(0, 'tests'); from _flirt_helpers import known_pat_text; pathlib.Path('tests/fixtures/known_functions.pat').write_bytes(known_pat_text().encode('ascii'))"
  ```

All other test data (`.sig` files, random functions, fuzzing inputs) is built
by the tests themselves from synthetic values.
