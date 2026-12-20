"""Rich terminal UI helpers, escaped logger factory, and progress sink adapter.

Avoids import-time side effects (no ``os.system`` calls, no console clearing on import)
and escapes untrusted strings via :func:`rich.markup.escape` to prevent markup injection.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from rich.align import Align
from rich.console import Console, ConsoleRenderable
from rich.logging import RichHandler
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)
from rich.text import Text
from rich.theme import Theme

from peerhost.shared.logging_utils import redact_log_text
from peerhost.shared.paths import sanitize_terminal_text

PEERHOST_THEME = Theme(
    {
        "info": "bold #FFFFFF on #61AD00",
        "warning": "bold #FFFFFF on #DB6900",
        "error": "bold #FFFFFF on #d70000",
        "critical": "bold #FFFFFF on red",
        "logging.level.debug": "cyan",
        "logging.level.info": "bold #FFFFFF on #61AD00",
        "logging.level.warning": "bold #FFFFFF on #DB6900",
        "logging.level.error": "bold #FFFFFF on #d70000",
        "logging.level.critical": "bold #FFFFFF on red",
        "log.time": "#A3A3A3",
    }
)


def escape_markup(value: object, *, allow_newlines: bool = True) -> str:
    """Sanitize terminal escapes and escape Rich markup in untrusted values."""
    sanitized = sanitize_terminal_text(str(value), allow_newlines=allow_newlines)
    return rich_escape(sanitized)


class PeerHostRichHandler(RichHandler):
    """Rich logging handler applying readable tinted styles to warnings and errors."""

    def render_message(self, record: logging.LogRecord, message: str) -> ConsoleRenderable:
        safe_message = redact_log_text(
            sanitize_terminal_text(message, allow_newlines=False),
            allow_newlines=False,
            max_chars=0,
        )
        rendered = super().render_message(record, safe_message)
        if isinstance(rendered, Text):
            if record.levelno >= logging.ERROR:
                rendered.style = "#FF7878"
            elif record.levelno >= logging.WARNING:
                rendered.style = "#FFD078"
        return rendered


def create_console(*, force_terminal: bool | None = None, no_color: bool = False) -> Console:
    """Construct a themed Rich :class:`Console` instance."""
    return Console(theme=PEERHOST_THEME, force_terminal=force_terminal, no_color=no_color)


class RichProgressSink:
    """``ProgressSink`` adapter rendering streaming transfer progress with Rich."""

    def __init__(self, console: Console, *, transient: bool = True) -> None:
        self._console = console
        self._transient = transient
        self._progress: Progress | None = None
        self._tasks: dict[str, TaskID] = {}

    def on_phase(self, name: str, total: int) -> None:
        """Start or replace a named transfer progress bar."""
        safe_name = escape_markup(name, allow_newlines=False)
        if self._progress is None:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("[bold cyan]{task.description}"),
                BarColumn(
                    bar_width=40,
                    complete_style="bold #85FF52",
                    finished_style="bold #85FF52",
                ),
                TaskProgressColumn(),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                TextColumn("[bold yellow]{task.fields[filename]}"),
                console=self._console,
                transient=self._transient,
            )
            self._progress.start()

        existing = self._tasks.pop(name, None)
        if existing is not None:
            self._progress.remove_task(existing)

        task_total: float | None = float(total) if total > 0 else None
        task_id = self._progress.add_task(
            f"[bold cyan]{safe_name}[/bold cyan]",
            total=task_total,
            filename="",
        )
        self._tasks[name] = task_id

    def on_advance(self, path: str, bytes_delta: int) -> None:
        """Advance the active progress bar and show the escaped active filename."""
        if self._progress is None or not self._tasks:
            return
        task_id = next(reversed(self._tasks.values()))
        clean_path = sanitize_terminal_text(path, allow_newlines=False)
        safe_filename = escape_markup(Path(clean_path).name, allow_newlines=False)
        self._progress.update(task_id, filename=safe_filename)
        if bytes_delta > 0:
            self._progress.advance(task_id, advance=bytes_delta)

    def on_complete(self, name: str) -> None:
        """Finish and tear down the named progress task (stopping Rich if empty)."""
        if self._progress is None:
            return
        task_id = self._tasks.pop(name, None)
        if task_id is not None:
            self._progress.remove_task(task_id)
        if not self._tasks:
            self._progress.stop()
            self._progress = None


class ClientUI:
    """Instance-scoped Rich UI, themed console, and logger registry for a client run."""

    def __init__(self, *, console: Console | None = None, debug: bool = False) -> None:
        self.console: Console = console if console is not None else create_console()
        self._debug = debug
        self._loggers: dict[str, logging.Logger] = {}
        self._rich_handlers: dict[str, logging.Handler] = {}
        self._extra_handlers: list[logging.Handler] = []

    def _effective_logger_level(self) -> int:
        return logging.DEBUG if (self._debug or self._extra_handlers) else logging.INFO

    def _terminal_handler_level(self) -> int:
        return logging.DEBUG if self._debug else logging.INFO

    def get_logger(self, name: str) -> logging.Logger:
        """Return an instance-configured logger wired to this UI's themed console.

        Rich markup parsing is disabled on the handler by default so untrusted text
        (host IDs, server errors, Minecraft/cloudflared output) cannot inject markup.
        """
        existing = self._loggers.get(name)
        if existing is not None:
            return existing

        logger = logging.getLogger(name)
        logger.setLevel(self._effective_logger_level())
        logger.propagate = False

        # Remove stale handlers created by prior ClientUI instances on the same logger name.
        for handler in list(logger.handlers):
            logger.removeHandler(handler)

        handler = PeerHostRichHandler(
            console=self.console,
            rich_tracebacks=True,
            show_time=True,
            omit_repeated_times=False,
            show_path=False,
            markup=False,
            enable_link_path=False,
        )
        handler.setLevel(self._terminal_handler_level())
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        for extra in self._extra_handlers:
            logger.addHandler(extra)
        self._loggers[name] = logger
        self._rich_handlers[name] = handler
        return logger

    def attach_handler(self, handler: logging.Handler) -> None:
        """Attach an extra logging handler (e.g. ``ClientDiagnostics``) to all UI loggers."""
        if handler not in self._extra_handlers:
            self._extra_handlers.append(handler)
        eff_level = self._effective_logger_level()
        for logger in self._loggers.values():
            logger.setLevel(eff_level)
            if handler not in logger.handlers:
                logger.addHandler(handler)

    def detach_handler(self, handler: logging.Handler) -> None:
        """Detach an extra logging handler from all UI loggers."""
        if handler in self._extra_handlers:
            self._extra_handlers.remove(handler)
        eff_level = self._effective_logger_level()
        for logger in self._loggers.values():
            if handler in logger.handlers:
                logger.removeHandler(handler)
            logger.setLevel(eff_level)

    def set_debug_mode(self, enabled: bool) -> None:
        """Update DEBUG/INFO log level across all loggers managed by this UI."""
        self._debug = enabled
        term_level = self._terminal_handler_level()
        eff_level = self._effective_logger_level()
        for rich_handler in self._rich_handlers.values():
            rich_handler.setLevel(term_level)
        for logger in self._loggers.values():
            logger.setLevel(eff_level)

    def create_progress_sink(self, *, transient: bool = True) -> RichProgressSink:
        """Return a :class:`RichProgressSink` bound to this UI's console."""
        return RichProgressSink(self.console, transient=transient)

    def clear(self) -> None:
        """Clear the terminal cross-platform without invoking ``os.system``."""
        self.console.clear()

    def render_banner(self, host_id: str, *, server_url: str = "") -> None:
        """Render the PeerHost startup banner with all dynamic values markup-escaped."""
        ascii_art = _format_ascii_title("PeerHost")
        safe_art = escape_markup(ascii_art, allow_newlines=True)
        safe_host = escape_markup(host_id, allow_newlines=False)
        lines = [
            f"[bold cyan]{safe_art}[/bold cyan]",
            "[bold green]Hybrid P2P • Distributed Cloud Infrastructure[/bold green]",
            "[italic white]Decentralized peer-hosted Minecraft connectivity[/italic white]",
            "",
            f"[bold yellow]Host Identity:[/bold yellow] [bold white]{safe_host}[/bold white]",
        ]
        if server_url:
            safe_url = escape_markup(server_url, allow_newlines=False)
            lines.append(
                f"[bold yellow]Coordinator:[/bold yellow] [bold white]{safe_url}[/bold white]"
            )
        banner_text = "\n".join(lines)
        self.console.print(
            Panel(
                Align.center(banner_text),
                border_style="bright_cyan",
                subtitle="[bold white]PeerHost Client[/bold white]",
                padding=(1, 2),
            )
        )

    @contextmanager
    def status(self, message: str, *, spinner: str = "dots") -> Iterator[Any]:
        """Display a transient status spinner with an escaped message."""
        label = f"[bold cyan]{escape_markup(message, allow_newlines=False)}[/bold cyan]"
        with self.console.status(label, spinner=spinner) as st:
            yield st


def _format_ascii_title(title: str) -> str:
    try:
        import pyfiglet

        rendered = str(pyfiglet.figlet_format(title, font="slant"))
        return rendered.rstrip("\n")
    except Exception:
        return title


__all__ = [
    "PEERHOST_THEME",
    "ClientUI",
    "PeerHostRichHandler",
    "RichProgressSink",
    "create_console",
    "escape_markup",
]
