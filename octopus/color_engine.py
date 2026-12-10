from __future__ import annotations

class C:
    """ANSI color codes with runtime enable/disable support."""
    _enabled: bool = True

    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    PINK    = "\033[38;5;213m"
    TEAL    = "\033[38;5;51m"
    GREY    = "\033[38;5;240m"
    LIME    = "\033[38;5;154m"
    UNDER   = "\033[4m"
    BLINK   = "\033[5m"
    REVERSE = "\033[7m"

    @classmethod
    def disable(cls) -> None:
        cls._enabled = False
        for attr in vars(cls):
            if not attr.startswith('_') and isinstance(getattr(cls, attr), str):
                setattr(cls, attr, "")

    @classmethod
    def c(cls, text: str, *codes: str) -> str:
        if not cls._enabled:
            return str(text)
        return "".join(codes) + str(text) + cls.RESET


def clr(text: str, *codes: str) -> str:
    return C.c(text, *codes)
