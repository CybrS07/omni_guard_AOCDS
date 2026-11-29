"""Test helpers: the antivirus test string is assembled at run time so that no file in the project contains it
(a file that does would be quarantined by Windows Defender and by browsers as a virus)."""


def eicar() -> bytes:
    return __import__("base64").b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
