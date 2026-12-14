"""The measured detection results, for the dashboard's evaluation page."""

from typing import Any

from fastapi import APIRouter, HTTPException, status

from app.core.logging import ids_logger
from app.evaluation.summary import read_summary

router = APIRouter()


@router.get(
    "",
    summary="Detection results",
    description=(
        "How the original rules and the current engine score on the committed lab "
        "recordings: attacks detected, alerts and false positives, by recording, by "
        "ATT&CK technique and by rule. Written by 'python -m app.cli evaluation-summary'."
    ),
)
def get_evaluation() -> dict[str, Any]:
    try:
        summary = read_summary()
    except ValueError as e:
        ids_logger.error(f"The evaluation results file is not valid JSON: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The evaluation results file can't be read",
        ) from e
    if summary is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No evaluation results yet: run python -m app.cli evaluation-summary",
        )
    return summary
