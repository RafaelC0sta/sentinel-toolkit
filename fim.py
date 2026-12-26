"""T4 - File integrity monitor and evidence hashing."""

import hashlib
import json
import os
from datetime import datetime, timezone

CHUNK_SIZE = 65536


def hash_file(path):
    """Return the SHA-256 of a file as 64 lowercase hex characters.

    The file is read in blocks of CHUNK_SIZE bytes, so large files do not
    need to fit in memory. Raise OSError if the file cannot be read.
    """
    raise NotImplementedError("TODO: hash_file")


def list_files(paths):
    """Return the sorted list of absolute paths of all files in paths.

    paths may mix files and folders; folders are walked recursively.
    Paths that do not exist are ignored.
    """
    raise NotImplementedError("TODO: list_files")


def create_baseline(paths):
    """Return {absolute path: sha256} for every readable file in paths.

    Files that cannot be read (for example, no permission) are skipped
    without stopping the program.
    """
    raise NotImplementedError("TODO: create_baseline")


def save_baseline(baseline, path):
    """Write the baseline to a JSON file."""
    raise NotImplementedError("TODO: save_baseline")


def load_baseline(path):
    """Read a baseline JSON file. Raise ValueError if it is not a dictionary."""
    raise NotImplementedError("TODO: load_baseline")


def compare(baseline, current):
    """Compare two baselines.

    Return {'new': [...], 'removed': [...], 'modified': [...]} with sorted
    paths: new = only in current; removed = only in baseline; modified = in
    both with a different hash.
    """
    raise NotImplementedError("TODO: compare")


def write_detections(changes, log_path, now=None):
    """Append one JSON line per change to log_path and return how many were written.

    Each line is {'timestamp', 'event': 'fim', 'change', 'path'}, where change
    is 'new', 'removed' or 'modified' and timestamp is UTC ISO 8601. This file
    is the one collected by the SIEM agent.
    """
    raise NotImplementedError("TODO: write_detections")


def evidence_manifest(paths, analyst):
    """Hash every file in paths for chain of custody.

    Return a list sorted by file of {'file', 'size', 'sha256', 'timestamp',
    'analyst'}, where timestamp is the UTC ISO 8601 time when the file was
    hashed. Raise ValueError if analyst is empty. Unreadable files are listed
    with size and sha256 set to None.
    """
    raise NotImplementedError("TODO: evidence_manifest")
