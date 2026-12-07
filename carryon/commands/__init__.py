"""The commands that move a Setup and a History, one module each, each with `run(args, home)`.

`common` holds what they share; `sync` is `pull.sync`, a pull and then a push. Import the module
a caller needs: this package imports none of them itself, so they can import each other.
"""
