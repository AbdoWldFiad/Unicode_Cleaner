#!/usr/bin/env python3

import os
import sys
import stat
import argparse
import tempfile
import unicodedata

from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

DANGEROUS_CHARS = {
    # Zero-width and invisible characters
    "\u200b",  # Zero Width Space
    "\u2060",  # Word Joiner
    "\u034f",  # Combining Grapheme Joiner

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

    # Additional formatting controls
    "\u00ad",  # Soft Hyphen
    "\u061c",  # Arabic Letter Mark
}

# Never traverse these directories.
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

# Never modify these file extensions.
EXCLUDED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".7z", ".rar", ".exe", ".dll", ".so",
    ".pyc", ".class", ".db", ".sqlite",
    ".mp3", ".mp4", ".wav", ".avi",
    ".docx", ".xlsx", ".pptx",
}

# Maximum file size: 10 MB.
MAX_FILE_SIZE = 10 * 1024 * 1024


# ============================================================
# DETECTION
# ============================================================

def inspect_content(content):
    """
    Detect suspicious Unicode characters.

    Returns a list containing:
    character, Unicode code point, name, line and column.
    """

    findings = []

    line = 1
    column = 1

    for char in content:

        if char in DANGEROUS_CHARS:

            findings.append({
                "char": char,
                "code": f"U+{ord(char):04X}",
                "name": unicodedata.name(
                    char, "UNKNOWN CHARACTER"
                ),
                "line": line,
                "column": column,
            })

        if char == "\n":
            line += 1
            column = 1
        else:
            column += 1

    return findings


# ============================================================
# FILE READING
# ============================================================

def read_file(filepath):

    try:
        info = filepath.stat()

        if info.st_size > MAX_FILE_SIZE:
            print(f"[SKIP] File too large: {filepath}")
            return None, None

        with open(filepath, "rb") as file:
            raw = file.read()

        if b"\0" in raw:
            print(f"[SKIP] Binary file: {filepath}")
            return None, None

        # Preserve a UTF-8 BOM if present.
        has_bom = raw.startswith(b"\xef\xbb\xbf")

        content = raw.decode("utf-8-sig" if has_bom else "utf-8")

        return content, has_bom

    except (OSError, UnicodeDecodeError) as error:
        print(f"[SKIP] {filepath}: {error}")
        return None, None


# ============================================================
# REPORTING
# ============================================================

def report_findings(filepath, findings):

    if not findings:
        print(f"[OK] {filepath}")
        return

    print(f"\n[WARNING] {filepath}")

    for finding in findings:

        print(
            f"  Line {finding['line']}, "
            f"Column {finding['column']}: "
            f"{finding['code']} "
            f"{finding['name']}"
        )

    print(f"  Total suspicious characters: {len(findings)}")


# ============================================================
# SANITIZATION
# ============================================================

def sanitize_file(filepath, content, findings, dry_run=False):

    if not findings:
        return

    cleaned = "".join(
        char for char in content
        if char not in DANGEROUS_CHARS
    )

    if dry_run:
        print(
            f"[DRY RUN] Would remove "
            f"{len(findings)} characters: {filepath}"
        )
        return

    temp_path = None

    try:

        original_stat = filepath.stat()

        fd, temp_path = tempfile.mkstemp(
            prefix=".unicode_clean_",
            dir=filepath.parent
        )

        with os.fdopen(fd, "wb") as file:

            # UTF-8 output without introducing a BOM.
            file.write(cleaned.encode("utf-8"))

            file.flush()
            os.fsync(file.fileno())

        os.chmod(temp_path, stat.S_IMODE(original_stat.st_mode))

        # Replace the original only after successful writing.
        os.replace(temp_path, filepath)
        temp_path = None

        print(
            f"[CLEANED] Removed {len(findings)} characters: "
            f"{filepath}"
        )

    except OSError as error:
        print(f"[ERROR] Could not sanitize {filepath}: {error}")

    finally:

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# ============================================================
# PROCESSING
# ============================================================

def process_file(filepath, mode, dry_run=False):

    filepath = Path(filepath)

    if filepath.is_symlink():
        print(f"[SKIP] Symbolic link: {filepath}")
        return 0

    if filepath.suffix.lower() in EXCLUDED_EXTENSIONS:
        print(f"[SKIP] Excluded extension: {filepath}")
        return 0

    content, has_bom = read_file(filepath)

    if content is None:
        return 0

    findings = inspect_content(content)

    if not findings:
        if mode == "SCAN":
            print(f"[OK] {filepath}")
        return 0

    report_findings(filepath, findings)

    if mode == "SANITIZE":

        sanitize_file(
            filepath,
            content,
            findings,
            dry_run
        )

    # STRICT and SCAN never modify files.
    return len(findings)


# ============================================================
# DIRECTORY SCANNING
# ============================================================

def scan_directory(directory, mode, dry_run=False):

    total_files = 0
    total_findings = 0

    for root, dirs, files in os.walk(directory):

        # Prevent traversal into protected directories.
        dirs[:] = [
            d for d in dirs
            if d not in EXCLUDED_DIRS
            and not (Path(root) / d).is_symlink()
        ]

        for filename in files:

            filepath = Path(root) / filename

            total_files += 1

            total_findings += process_file(
                filepath,
                mode,
                dry_run
            )

    return total_files, total_findings


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="AI Unicode Security Scanner"
    )

    parser.add_argument(
        "path",
        help="File or directory to inspect"
    )

    parser.add_argument(
        "--mode",
        choices=["SCAN", "SANITIZE", "STRICT"],
        default="SCAN",
        help="Operation mode (default: SCAN)"
    )

    parser.add_argument(
        "-d", "--directory",
        action="store_true",
        help="Recursively scan a directory"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sanitization without modifying files"
    )

    args = parser.parse_args()

    if args.dry_run and args.mode != "SANITIZE":
        parser.error("--dry-run requires --mode SANITIZE")

    target = Path(args.path)

    print("\n================================")
    print("     AI UNICODE SECURITY")
    print("================================")
    print(f"Mode: {args.mode}")
    print(f"Target: {target}")
    print("================================\n")

    if args.directory:

        if not target.is_dir() or target.is_symlink():
            print("[ERROR] Invalid directory")
            return 2

        files, findings = scan_directory(
            target,
            args.mode,
            args.dry_run
        )

    else:

        if not target.is_file() or target.is_symlink():
            print("[ERROR] Invalid file")
            return 2

        files = 1

        findings = process_file(
            target,
            args.mode,
            args.dry_run
        )

    print("\n================================")
    print("             SUMMARY")
    print("================================")
    print(f"Files processed: {files}")
    print(f"Suspicious characters: {findings}")
    print("================================")

    if args.mode == "STRICT" and findings:
        print("[BLOCKED] Suspicious Unicode detected.")
        return 1

    if findings:
        print("[WARNING] Suspicious Unicode detected.")
    else:
        print("[SAFE] No configured suspicious Unicode found.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
