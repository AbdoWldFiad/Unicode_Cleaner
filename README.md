# Unicode Cleaner

**A Python-based Unicode security scanner and sanitizer designed to detect suspicious invisible characters in source code, documents, and AI-agent workspaces.**

This tool helps developers identify and remove selected Unicode characters that can be abused to conceal text, manipulate text presentation, or obscure instructions processed by AI systems.

It provides three operating modes: SCAN, SANITIZE, and STRICT, allowing users to inspect files, clean suspicious characters, or validate content before it reaches an AI system.

## Features

- **Unicode Detection:** Identifies selected invisible and suspicious Unicode characters.
- **Bidirectional Text Detection:** Detects formatting controls that can manipulate the visual ordering of text.
- **Line and Column Reporting:** Displays the exact location of each detected character.
- **Three Operating Modes:** SCAN, SANITIZE, and STRICT.
- **Protected Directories:** Automatically excludes `.git`, `.svn`, `.hg`, and other important directories.
- **Binary File Protection:** Skips files containing null bytes and files that cannot be decoded as UTF-8.
- **File Size Protection:** Skips files larger than 10 MB.
- **Symbolic Link Protection:** Avoids processing symbolic links.
- **Atomic File Replacement:** Uses temporary files before replacing modified files.
- **Permission Preservation:** Preserves the original file's permission bits during sanitization.
- **Dry Run:** Preview changes without modifying files.
- **International Text Support:** Does not indiscriminately remove non-ASCII characters.
- **No External Dependencies:** Uses Python's standard library.

## Why This Tool?

Unicode supports many legitimate languages and formatting features. However, certain invisible characters and bidirectional formatting controls can be abused to make text difficult to inspect.

This can create security concerns when processing:

- External source code.
- User-submitted documents.
- Downloaded files.
- Third-party repositories.
- AI-agent workspaces.
- Text used in automated AI pipelines.

An AI system may process text differently from how a human visually interprets it.

This tool provides a way to inspect selected Unicode characters before processing potentially untrusted content.

## Detected Unicode Characters

The scanner currently checks for the following characters.

### Zero-width and invisible characters

|Unicode|Character name|
|---|---|
|U+200B|ZERO WIDTH SPACE|
|U+2060|WORD JOINER|
|U+034F|COMBINING GRAPHEME JOINER|

### Bidirectional formatting controls

|Unicode|Character name|
|---|---|
|U+202A|LEFT-TO-RIGHT EMBEDDING|
|U+202B|RIGHT-TO-LEFT EMBEDDING|
|U+202C|POP DIRECTIONAL FORMATTING|
|U+202D|LEFT-TO-RIGHT OVERRIDE|
|U+202E|RIGHT-TO-LEFT OVERRIDE|
|U+2066|LEFT-TO-RIGHT ISOLATE|
|U+2067|RIGHT-TO-LEFT ISOLATE|
|U+2068|FIRST STRONG ISOLATE|
|U+2069|POP DIRECTIONAL ISOLATE|

### Additional formatting controls

|Unicode|Character name|
|---|---|
|U+00AD|SOFT HYPHEN|
|U+061C|ARABIC LETTER MARK|

The detection list is configurable directly in the Python source code through `DANGEROUS_CHARS`.

## Operating Modes

### 1. SCAN

The default mode.

Scans files for configured suspicious Unicode characters without modifying anything.

bash

```
python unicode_cleaner.py ./project
```

Scan an entire directory:

bash

```
python unicode_cleaner.py ./project -d --mode SCAN
```

The scanner reports:

- File path.
- Line number.
- Column number.
- Unicode code point.
- Unicode character name.
- Total suspicious characters.

### 2. SANITIZE

Removes characters listed in `DANGEROUS_CHARS`.

bash

```
python unicode_cleaner.py ./project -d --mode SANITIZE
```

The sanitization process:

1. Reads the original file.
2. Identifies configured suspicious characters.
3. Removes matching characters.
4. Writes the cleaned content to a temporary file.
5. Replaces the original file after successful writing.

#### Dry Run

Preview the changes without modifying files:

bash

```
python unicode_cleaner.py ./project -d --mode SANITIZE --dry-run
```

This is recommended before performing bulk sanitization.

### 3. STRICT

Checks for configured suspicious Unicode characters without modifying files.

bash

```
python unicode_cleaner.py ./project -d --mode STRICT
```

STRICT mode can be used as a validation step before allowing AI systems to process untrusted files.

#### Exit Codes

|Exit code|Meaning|
|---|---|
|0|No configured suspicious characters detected|
|1|Suspicious Unicode detected|
|2|Invalid file or directory target|

## Installation

### Requirements

- Python 3.9 or newer.
- No external Python packages.

### Clone the Repository

bash

```
git clone https://github.com/AbdoWldFiad/Unicode_Cleaner.git

cd Unicode_Cleaner
```

## Command-Line Reference

|Argument|Description|
|---|---|
|`path`|File or directory to inspect|
|`--mode SCAN`|Detect suspicious Unicode|
|`--mode SANITIZE`|Remove configured characters|
|`--mode STRICT`|Validate without modifying files|
|`-d`|Recursively scan a directory|
|`--directory`|Same as `-d`|
|`--dry-run`|Preview sanitization without writing changes|

SCAN is the default mode when no mode is specified.

## Protected Directories

To avoid damaging important project metadata, the scanner does not traverse these directories:

- `.git`
- `.svn`
- `.hg`
- `.bzr`
- `__pycache__`
- `node_modules`
- `.venv`
- `venv`

## Excluded File Types

The following extensions are skipped:

- Images: PNG, JPG, JPEG, GIF, WEBP, ICO.
- Documents: PDF, DOCX, XLSX, PPTX.
- Archives: ZIP, GZ, TAR, 7Z, RAR.
- Executables and libraries: EXE, DLL, SO.
- Databases: DB, SQLITE.
- Media: MP3, MP4, WAV, AVI.
- Compiled files: PYC, CLASS.

Files containing null bytes are also skipped.

The scanner processes UTF-8 text files only.

## Example Output

```
================================
     AI UNICODE CLEANER
================================
Mode: SCAN
Target: ./project
================================

[WARNING] project/main.py
  Line 15, Column 8: U+202E RIGHT-TO-LEFT OVERRIDE
  Line 28, Column 4: U+200B ZERO WIDTH SPACE
  Total suspicious characters: 2

[OK] project/config.py

================================
             SUMMARY
================================
Files processed: 2
Suspicious characters: 2
================================
[WARNING] Suspicious Unicode detected.
```

## AI-Agent Integration

This tool can be used as an additional validation layer before an AI agent processes files from untrusted sources.

Example Python integration:

```
import subprocess

def validate_workspace(path):

    result = subprocess.run(
        [
            "python",
            "unicode_security.py",
            path,
            "-d",
            "--mode",
            "STRICT"
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            "Unicode security validation failed."
        )

    return True


validate_workspace("./agent_workspace")

print("Unicode validation passed.")
```

This approach can be useful in:

- AI coding agents.
- RAG document ingestion pipelines.
- Automated code review systems.
- Repository inspection tools.
- Document processing workflows.
- CI/CD validation pipelines.

## Important Limitations

This tool is a targeted Unicode security utility, not a complete prompt-injection defense system.

It currently does not detect:

- Every possible invisible Unicode character.
- Unicode homoglyph and confusable-character attacks.
- Malicious instructions written using ordinary visible text.
- Semantic prompt injection.
- Hidden content inside images or binary documents.
- Encoded or transformed malicious instructions.

A successful scan does not guarantee that a file is safe for AI processing.

Additionally, some Unicode formatting characters have legitimate uses. Removing selected characters can affect the meaning or rendering of certain text.

Always review findings and keep backups before sanitizing important files.

## Future Development

Potential improvements include:

- More comprehensive Unicode property detection.
- Unicode confusable-character detection.
- Severity-based threat classification.
- JSON security reports.
- Configurable detection policies.
- Improved AI-agent integration.
- Automated security testing.


## Disclaimer

This project is intended for educational and defensive security purposes.

It helps identify and remove a predefined set of suspicious Unicode characters but does not guarantee protection against all Unicode-based attacks or prompt-injection techniques.

Use it as one layer of a broader security strategy.

## Acknowledgment

This project was developed as a learning exercise in Rust systems programming.  
AI assistance (ChatGPT) was used to explore architectural improvements, optimization strategies, and design refinements. All implementation decisions and final structure were reviewed and integrated manually.
