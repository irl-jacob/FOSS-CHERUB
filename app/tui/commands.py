"""Workspace commands shared by navigation, palette, and slash completion."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Command:
    key: str
    title: str
    description: str
    page: str | None = None
    workflow: str | None = None
    action: str | None = None
    sidebar: bool = False
    aliases: tuple[str, ...] = ()


COMMANDS = (
    Command("review", "New review", "Open the review workspace", page="review", sidebar=True),
    Command("findings", "Findings", "Inspect scanner findings", page="findings", sidebar=True),
    Command("correction", "Code correction", "Preview a source change", page="correction", sidebar=True),
    Command("history", "History", "Reopen saved reviews", page="history", sidebar=True),
    Command("intelligence", "Intelligence", "Inspect repository retrieval", page="intelligence", sidebar=True),
    Command("settings", "Settings", "Configure model preferences", page="settings", sidebar=True, aliases=("config",)),
    Command("scan", "Scan repository", "Start a repository scan immediately", workflow="scan"),
    Command("index", "Index repository", "Start repository indexing immediately", workflow="index"),
    Command("range", "Review commit range", "Enter base and head commits", action="prompt_range"),
    Command("refresh", "Refresh data", "Reload stored workspace data", action="refresh_data", sidebar=True),
    Command("navigation", "Navigation", "Toggle the navigation sidebar", action="action_toggle_nav"),
    Command("evidence", "Evidence", "Toggle the evidence inspector", action="action_evidence"),
    Command("help", "Help", "Show workspace help", action="action_help"),
    Command("cancel", "Cancel task", "Stop at the next safe boundary", action="action_cancel_task"),
)
COMMAND_LOOKUP = {key: command for command in COMMANDS for key in (command.key, *command.aliases)}
SLASH_COMMANDS = tuple("/" + key for key in COMMAND_LOOKUP)
