try:
    from .flirt_loader.plugin import register as _r
except ImportError as _exc:
    # Tolerated: Binary Ninja itself is not installed (a tool such as pytest or a linter imports this file), or
    # this file is imported outside any package.  Everything else - a symbol or submodule missing from an older
    # Binary Ninja, or a defect inside the plugin package - must reach Binary Ninja's log instead of silently
    # hiding the plugin.
    if __package__ and not (isinstance(_exc, ModuleNotFoundError) and _exc.name == "binaryninja"):
        raise
else:
    _r()
