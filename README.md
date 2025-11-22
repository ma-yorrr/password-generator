# Secure Password Generator (Python)

A small, dependency-light password generator that uses Python's `secrets` module to create cryptographically secure passwords.

Features
- Secure random generation (secrets.SystemRandom)
- Ensures at least one character from each selected category
- Defaults to 24-character passwords (strong by default)
- Option to exclude ambiguous characters like `O`/`0`/`I`/`l`
- Optional clipboard copy (requires `pyperclip`)

Usage
```bash
python3 password_generator.py -n 24        # generate a 24-char password (default)
python3 password_generator.py --no-symbols # generate without symbols
python3 password_generator.py -n 32 --copy # generate 32-char password and copy to clipboard
```

Notes
- To publish on GitHub: create a new repo, add these files, commit, and push. See the included `push-instructions.txt` for step-by-step commands.
