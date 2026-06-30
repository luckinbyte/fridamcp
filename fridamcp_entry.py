"""PyInstaller entry-point wrapper.

When PyInstaller bundles a package into a single exe, it extracts
__main__.py as a standalone script — relative imports (from . import ...)
break. This wrapper does an absolute import of the package and calls its
main() function, which works correctly in the frozen environment.
"""
import fridamcp.__main__

if __name__ == "__main__":
    fridamcp.__main__.main()
