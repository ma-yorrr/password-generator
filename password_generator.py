#!/usr/bin/env python3
"""
Secure Password Generator
- Uses Python's `secrets` for cryptographically secure random generation.
- Ensures at least one character from each selected category.
- Defaults to a strong length (24) and includes upper/lower/digits/symbols.
- Optional copy-to-clipboard using `pyperclip` (install with `pip install pyperclip`).
"""

from __future__ import annotations
import secrets
import string
import argparse
import sys

AMBIGUOUS = {'O', '0', 'I', 'l'}

def build_charset(allow_upper: bool, allow_lower: bool, allow_digits: bool, allow_symbols: bool, exclude_ambiguous: bool):
    sets = []
    if allow_upper:
        sets.append(set(string.ascii_uppercase))
    if allow_lower:
        sets.append(set(string.ascii_lowercase))
    if allow_digits:
        sets.append(set(string.digits))
    if allow_symbols:
        # a reasonably safe set of symbols; users can customize
        sets.append(set("!@#$%^&*()-_=+[]{};:,.<>/?"))
    if exclude_ambiguous:
        sets = [s - AMBIGUOUS for s in sets]
    # Flatten to single sorted list
    charset = sorted(set().union(*sets)) if sets else []
    return charset, sets

def generate_password(length:int, allow_upper:bool=True, allow_lower:bool=True, allow_digits:bool=True, allow_symbols:bool=True, exclude_ambiguous:bool=True) -> str:
    if length < 4:
        raise ValueError("Length must be >= 4 for meaningful security")
    charset, sets = build_charset(allow_upper, allow_lower, allow_digits, allow_symbols, exclude_ambiguous)
    if not charset:
        raise ValueError("No character sets selected; enable at least one category")
    # Ensure at least one from each chosen category
    password_chars = []
    for s in sets:
        if not s:
            continue
        password_chars.append(secrets.choice(list(s)))
    # Fill remaining characters
    while len(password_chars) < length:
        password_chars.append(secrets.choice(charset))
    # Shuffle securely
    secrets.SystemRandom().shuffle(password_chars)
    return ''.join(password_chars)

def estimate_entropy(length:int, categories:int) -> float:
    # Simple entropy estimate: log2(charset_size^length) = length * log2(charset_size)
    # categories param is number of character categories used to make an approximate charset size
    sizes = {1:26, 2:52, 3:62, 4:94}  # approximate sizes: lower, lower+upper, +digits, +symbols
    charset_size = sizes.get(categories, 62)
    import math
    return round(length * math.log2(charset_size), 1)

def parse_args():
    p = argparse.ArgumentParser(description="Generate a cryptographically strong password")
    p.add_argument("-n", "--length", type=int, default=24, help="Desired password length (default: 24)")
    p.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    p.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    p.add_argument("--no-digits", action="store_true", help="Exclude digits")
    p.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    p.add_argument("--allow-ambiguous", action="store_true", help="Allow ambiguous characters like 'O' and '0'")
    p.add_argument("--copy", action="store_true", help="Copy password to clipboard (requires pyperclip)")
    return p.parse_args()

def main():
    args = parse_args()
    allow_upper = not args.no_upper
    allow_lower = not args.no_lower
    allow_digits = not args.no_digits
    allow_symbols = not args.no_symbols
    exclude_ambiguous = not args.allow_ambiguous
    categories = sum([allow_upper, allow_lower, allow_digits, allow_symbols])

    try:
        pwd = generate_password(args.length, allow_upper, allow_lower, allow_digits, allow_symbols, exclude_ambiguous)
    except ValueError as e:
        print("Error:", e, file=sys.stderr)
        sys.exit(1)

    entropy = estimate_entropy(args.length, categories)
    print(pwd)
    print(f"Length: {len(pwd)}  Estimated entropy: {entropy} bits", file=sys.stderr)

    if args.copy:
        try:
            import pyperclip
            pyperclip.copy(pwd)
            print("Password copied to clipboard.", file=sys.stderr)
        except Exception as e:
            print("Could not copy to clipboard:", e, file=sys.stderr)


if __name__ == "__main__":
    main()
