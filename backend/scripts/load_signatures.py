#!/usr/bin/env python3
"""
Signature loader script.

Loads signatures from JSON files into the database.
Can be used for initial setup or to reload signatures.

Usage:
    python scripts/load_signatures.py [--clear]

Options:
    --clear     Clear existing signatures before loading
"""

import sys
import argparse
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.database.init_db import init_database
from app.database.session import get_session
from app.models.signature import Signature
from app.services.signature_files import (
    SIGNATURE_FILE_NAMES,
    create_signature_from_dict,
    load_signatures_from_file,
)
from app.core.config import settings
from app.core.logging import ids_logger


def clear_signatures(db) -> int:
    """
    Clear all existing signatures from database.

    Args:
        db: Database session

    Returns:
        int: Number of signatures deleted
    """
    count = db.query(Signature).delete()
    db.commit()
    return count


def load_signatures(clear_existing: bool = False) -> dict:
    """
    Load signatures from JSON files into database.

    Args:
        clear_existing: Whether to clear existing signatures first

    Returns:
        dict: Statistics about the operation
    """
    # Initialize database
    init_database()

    db = get_session()
    stats = {
        "loaded": 0,
        "skipped": 0,
        "errors": 0,
        "cleared": 0,
    }

    try:
        # Clear existing if requested
        if clear_existing:
            stats["cleared"] = clear_signatures(db)
            ids_logger.info(f"Cleared {stats['cleared']} existing signatures")

        # Find signature files
        sig_dir = settings.SIGNATURES_DIR
        if not sig_dir.is_absolute():
            sig_dir = Path(__file__).parent.parent / sig_dir

        signature_files = [sig_dir / name for name in SIGNATURE_FILE_NAMES]

        # Load from each file
        for filepath in signature_files:
            signatures_data = load_signatures_from_file(filepath)

            for sig_data in signatures_data:
                try:
                    # Check if signature already exists
                    existing = (
                        db.query(Signature)
                        .filter(Signature.name == sig_data["name"])
                        .first()
                    )

                    if existing:
                        ids_logger.debug(f"Skipping existing: {sig_data['name']}")
                        stats["skipped"] += 1
                        continue

                    # Create new signature
                    signature = create_signature_from_dict(sig_data)
                    db.add(signature)
                    stats["loaded"] += 1
                    ids_logger.debug(f"Added: {sig_data['name']}")

                except Exception as e:
                    ids_logger.error(
                        f"Error loading signature '{sig_data.get('name', 'unknown')}': {e}"
                    )
                    stats["errors"] += 1

        db.commit()

    except Exception as e:
        ids_logger.error(f"Error during signature loading: {e}")
        db.rollback()
        raise
    finally:
        db.close()

    return stats


def main():
    """Main entry point for the script."""
    parser = argparse.ArgumentParser(
        description="Load IDS signatures from JSON files into database"
    )
    parser.add_argument(
        "--clear", action="store_true", help="Clear existing signatures before loading"
    )

    args = parser.parse_args()

    print("=" * 50)
    print("IDS Signature Loader")
    print("=" * 50)

    try:
        stats = load_signatures(clear_existing=args.clear)

        print("\nResults:")
        print(f"  Loaded:  {stats['loaded']}")
        print(f"  Skipped: {stats['skipped']} (already exist)")
        print(f"  Errors:  {stats['errors']}")
        if args.clear:
            print(f"  Cleared: {stats['cleared']}")

        print("\nSignature loading complete!")

    except Exception as e:
        print(f"\nError: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
