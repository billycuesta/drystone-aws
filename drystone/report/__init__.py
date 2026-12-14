"""On-demand report: a closed block set rendered to one self-contained HTML file."""

from .blocks import ReportBlock, ReportError, parse_blocks
from .comments import missing_comment_warnings, validate_comments
from .data import item_data_blocks
from .findings import findings_block
from .render import ReportHeader, render_report
from .store import store_report

__all__ = [
    "ReportBlock",
    "ReportError",
    "ReportHeader",
    "findings_block",
    "item_data_blocks",
    "missing_comment_warnings",
    "parse_blocks",
    "render_report",
    "store_report",
    "validate_comments",
]
