"""Entry point: python -m localrun"""

import sys


def _main() -> int:
    if sys.platform != "win32":
        # Refuse before importing anything Windows- or GUI-specific.
        sys.stderr.write(
            "LocalRun runs only on Windows inside a FLARE-VM virtual machine.\n"
            f"Detected platform: {sys.platform}. Exiting.\n"
        )
        return 2
    from localrun.gui.app import main

    return main()


if __name__ == "__main__":
    sys.exit(_main())
