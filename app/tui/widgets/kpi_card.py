"""Accessible KPI counter card widget for the Security Health Dashboard."""

from __future__ import annotations

from textual.widgets import Static


class KpiCard(Static):
    """Summary metric card pairing a symbol, plain label, and count (WCAG SC 1.4.1)."""

    def __init__(
        self,
        title: str,
        value: str = "0",
        subtitle: str = "",
        *,
        symbol: str = "",
        card_id: str | None = None,
        classes: str = "",
    ) -> None:
        super().__init__("", id=card_id, classes=f"kpi-card {classes}".strip(), markup=False)
        self._title = title
        self._symbol = symbol
        self.border_title = f"{symbol} {title}".strip() if symbol else title
        self.update_value(value, subtitle)

    def update_value(self, value: str | int, subtitle: str = "") -> None:
        text = str(value)
        if subtitle:
            text = f"{text}\n{subtitle}"
        self.update(text)


__all__ = ["KpiCard"]
