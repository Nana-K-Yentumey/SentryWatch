"""Loading detection rules from the rule files, without a database."""

from pathlib import Path

from app.models.signature import Signature
from app.services.signature_files import (
    SIGNATURE_FILE_NAMES,
    create_signature_from_dict,
    load_signatures_from_file,
)


def load_enabled_signatures(directory: Path, skip_replaced: bool = False) -> list[Signature]:
    """
    Read the enabled rules from the rule files in a directory.

    Files are read in SIGNATURE_FILE_NAMES order and, as with the database
    loader, the first rule with a given name wins. The returned Signature
    objects are not attached to any database session.

    Args:
        directory: Directory containing the rule files
        skip_replaced: Leave out rules marked "replaced_by" a behaviour
            detector

    Returns:
        list: Enabled signatures, in file order
    """
    signatures: list[Signature] = []
    seen_names: set[str] = set()
    for file_name in SIGNATURE_FILE_NAMES:
        for rule in load_signatures_from_file(directory / file_name):
            if rule["name"] in seen_names:
                continue
            seen_names.add(rule["name"])
            if skip_replaced and rule.get("replaced_by"):
                continue
            signature = create_signature_from_dict(rule)
            if signature.enabled:
                signatures.append(signature)
    return signatures
