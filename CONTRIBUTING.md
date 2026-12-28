# Contributing to bintriage

Thanks for helping! Ground rules that keep bintriage bintriage:

1. **Zero runtime dependencies.** Standard library only. If a feature needs a
   package, it belongs in a plugin/fork, not core.
2. **Graceful degradation.** Malformed/truncated binaries must never crash
   the tool — return partial info with an `error` note.
3. **Tests for parsers use synthetic binaries.** Build them in-test or via
   `examples/make_samples.py`; never commit real malware or copyrighted game
   binaries.
4. **JSON first.** New output should be structured data; terminal rendering
   is a view over it.

## Dev setup

```bash
git clone https://github.com/lunizura/bintriage
cd bintriage
pip install -e . pytest
python -m pytest -q
python examples/make_samples.py /tmp/samples
bintriage info /tmp/samples/sample.exe
```

## Good first issues

- PE resource directory listing
- ELF relocation summary
- More built-in signatures (format/crypto markers)
- Mach-O symbol table
