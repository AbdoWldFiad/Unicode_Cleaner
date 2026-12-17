
#!/usr/bin/env python3
"""
Clean Code - Simple Unicode Cleaner

Removes selected invisible Unicode characters from UTF-8
text files while preserving BOMs, line endings and permissions.
"""

import os
import stat
import argparse
import tempfile

from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

DANGEROUS_CHARS = {
    # Zero-width characters
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u2060",  # Word Joiner

    # Bidirectional formatting controls
    "\u202a",  # Left-to-Right Embedding
    "\u202b",  # Right-to-Left Embedding
    "\u202c",  # Pop Directional Formatting
    "\u202d",  # Left-to-Right Override
    "\u202e",  # Right-to-Left Override
    "\u2066",  # Left-to-Right Isolate
    "\u2067",  # Right-to-Left Isolate
    "\u2068",  # First Strong Isolate
    "\u2069",  # Pop Directional Isolate

    "\ufeff",  # BOM / Zero Width No-Break Space
}

# Directories that must never be traversed.
EXCLUDED_DIRS = {
    ".git",
    ".svn",
    ".hg",
    ".bzr",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
}

# Common binary and non-text extensions.
EXCLUDED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".7z", ".rar", ".exe", ".dll", ".so",
    ".pyc", ".class", ".db", ".sqlite",
    ".mp3", ".mp4", ".wav", ".avi",
    ".docx", ".xlsx", ".pptx",
}

MAX_FILE_SIZE = 10 * 1024 * 1024


# ============================================================
# FILE READING
# ============================================================

def read_file(filepath):
    """
    Read UTF-8 without newline conversion.

    A leading UTF-8 BOM is separated and preserved.
    Returns (content, has_bom).
    """

    try:
        if filepath.is_symlink():
            print(f"[SKIP] Symbolic link: {filepath}")
            return None, None

        info = filepath.stat()

        if not stat.S_ISREG(info.st_mode):
            print(f"[SKIP] Not a regular file: {filepath}")
            return None, None

        if info.st_size > MAX_FILE_SIZE:
            print(f"[SKIP] File too large: {filepath}")
            return None, None

        raw = filepath.read_bytes()

        if b"\0" in raw:
            print(f"[SKIP] Binary file: {filepath}")
            return None, None

        has_bom = raw.startswith(b"\xef\xbb\xbf")

        # Remove only the leading BOM while decoding.
        if has_bom:
            raw = raw[3:]

        # bytes.decode() preserves original newline characters.
        content = raw.decode("utf-8")

        return content, has_bom

    except (OSError, UnicodeDecodeError) as error:
        print(f"[SKIP] Cannot read {filepath}: {error}")
        return None, None


# ============================================================
# SANITIZATION
# ============================================================

def sanitize_file(filepath, content, has_bom, dry_run=False):

    cleaned = "".join(
        char for char in content
        if char not in DANGEROUS_CHARS
    )

    removed = len(content) - len(cleaned)

    if removed == 0:
        print(f"[OK] No suspicious characters: {filepath}")
        return

    if dry_run:
        print(
            f"[DRY RUN] Would remove {removed} characters: "
            f"{filepath}"
        )
        return

    temp_path = None

    try:
        original_stat = filepath.stat()

        fd, temp_path = tempfile.mkstemp(
            prefix=".clean_code_",
            dir=filepath.parent
        )

        with os.fdopen(fd, "wb") as file:

            # Restore the original UTF-8 BOM if present.
            if has_bom:
                file.write(b"\xef\xbb\xbf")

            # Preserve all original newline characters.
            file.write(cleaned.encode("utf-8"))

            file.flush()
            os.fsync(file.fileno())

        # Preserve original permission bits.
        os.chmod(
            temp_path,
            stat.S_IMODE(original_stat.st_mode)
        )

        # Avoid replacing a target that became a symlink.
        if filepath.is_symlink():
            raise OSError("Target became a symbolic link")

        # Replace only after successful writing.
        os.replace(temp_path, filepath)
        temp_path = None

        print(
            f"[CLEANED] Removed {removed} characters: "
            f"{filepath}"
        )

    except OSError as error:
        print(f"[ERROR] Cannot clean {filepath}: {error}")

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# ============================================================
# FILE PROCESSING
# ============================================================

def process_file(filepath, dry_run=False):

    filepath = Path(filepath)

    if filepath.is_symlink():
        print(f"[SKIP] Symbolic link: {filepath}")
        return

    if filepath.suffix.lower() in EXCLUDED_EXTENSIONS:
        print(f"[SKIP] Excluded file type: {filepath}")
        return

    content, has_bom = read_file(filepath)

    if content is None:
        return

    sanitize_file(
        filepath,
        content,
        has_bom,
        dry_run
    )


# ============================================================
# DIRECTORY SCANNING
# ============================================================

def scan_directory(directory, dry_run=False):

    for root, dirs, files in os.walk(
        directory,
        topdown=True,
        followlinks=False
    ):

        # Exclude protected directories and symlink directories.
        dirs[:] = [
            name for name in dirs
            if name not in EXCLUDED_DIRS
            and not (Path(root) / name).is_symlink()
        ]

        for filename in files:

            filepath = Path(root) / filename

            process_file(filepath, dry_run)


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Clean selected invisible Unicode characters "
            "from UTF-8 files."
        )
    )

    parser.add_argument(
        "path",
        help="File or directory to clean"
    )

    parser.add_argument(
        "-d", "--directory",
        action="store_true",
        help="Recursively process a directory"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without modifying files"
    )

    args = parser.parse_args()

    target = Path(args.path)

    print("\n================================")
    print("       CLEAN CODE")
    print("================================")
    print(f"Target: {target}")
    print(f"Dry run: {args.dry_run}")
    print("================================\n")

    if target.is_symlink():
        print("[ERROR] Symbolic links are not supported.")
        return 2

    if args.directory:

        if not target.is_dir():
            print("[ERROR] Invalid directory.")
            return 2

        scan_directory(target, args.dry_run)

    else:

        if not target.is_file():
            print("[ERROR] Invalid file.")
            return 2

        process_file(target, args.dry_run)

    print("\n[COMPLETE] Processing finished.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
