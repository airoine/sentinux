"""Reusable native GTK 4 widgets (clean Cairo score gauge, KPI cards, symbolic nav buttons)."""

from __future__ import annotations

import math

import gi

from sentinux.i18n import t

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, Pango  # noqa: E402

# Official GNOME Adwaita semantic grade colors (sober, high-contrast)
GRADE_COLORS: dict[str, tuple[float, float, float]] = {
    "A": (0.149, 0.635, 0.412),  # Adwaita green (#26a269)
    "B": (0.180, 0.761, 0.494),  # Adwaita emerald (#2ec27e)
    "C": (0.898, 0.647, 0.039),  # Adwaita amber (#e5a50a)
    "D": (0.902, 0.380, 0.000),  # Adwaita orange (#e66100)
    "F": (0.878, 0.106, 0.141),  # Adwaita red (#e01b24)
    "-": (0.478, 0.478, 0.498),  # Neutral gray
}


class ScoreGauge(Gtk.DrawingArea):
    """Clean, flat Cairo radial security score gauge (0..100 + letter grade)."""

    def __init__(self, size: int = 144) -> None:
        super().__init__()
        self._score: int | None = None
        self._grade: str = "-"
        self._light_mode: bool = False
        self.set_content_width(size)
        self.set_content_height(size)
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.CENTER)
        self.set_draw_func(self._on_draw)

    def set_score(self, score: int | None, grade: str = "-") -> None:
        self._score = score
        self._grade = grade
        self.queue_draw()

    def set_light_mode(self, light: bool) -> None:
        self._light_mode = light
        self.queue_draw()

    def _on_draw(self, _area: Gtk.DrawingArea, cr, width: int, height: int) -> None:
        cx = width / 2.0
        cy = height / 2.0
        radius = min(width, height) / 2.0 - 11.0
        line_w = 9.0

        # Flat neutral track ring
        cr.set_line_width(line_w)
        cr.set_line_cap(1)  # CAIRO_LINE_CAP_ROUND
        if self._light_mode:
            cr.set_source_rgba(0.86, 0.85, 0.84, 1.0)
        else:
            cr.set_source_rgba(0.24, 0.24, 0.24, 1.0)
        cr.arc(cx, cy, radius, 0, 2.0 * math.pi)
        cr.stroke()

        # Crisp flat progress arc (no neon glow)
        r, g, b = GRADE_COLORS.get(self._grade, GRADE_COLORS["-"])
        if self._score is not None:
            pct = max(0.0, min(1.0, self._score / 100.0))
            start_angle = -math.pi / 2.0
            end_angle = start_angle + pct * 2.0 * math.pi
            cr.set_line_width(line_w)
            cr.set_source_rgba(r, g, b, 1.0)
            cr.arc(cx, cy, radius, start_angle, end_angle)
            cr.stroke()

        # Center score number
        cr.select_font_face("Sans", 0, 1)
        score_text = "--" if self._score is None else str(self._score)
        cr.set_font_size(31.0)
        ext = cr.text_extents(score_text)
        if self._light_mode:
            cr.set_source_rgba(0.12, 0.12, 0.12, 1.0)
        else:
            cr.set_source_rgba(0.95, 0.95, 0.95, 1.0)
        cr.move_to(cx - ext.width / 2.0 - ext.x_bearing, cy - 2.0)
        cr.show_text(score_text)

        # Sub-label (/100 · Grade X)
        cr.select_font_face("Sans", 0, 0)
        sub_text = t("gauge_ready") if self._score is None else t("gauge_grade", grade=self._grade)
        cr.set_font_size(11.5)
        sub_ext = cr.text_extents(sub_text)
        cr.set_source_rgba(r, g, b, 1.0)
        cr.move_to(cx - sub_ext.width / 2.0 - sub_ext.x_bearing, cy + 20.0)
        cr.show_text(sub_text)


def clear_box(box: Gtk.Box) -> None:
    child = box.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        box.remove(child)
        child = nxt


def make_label(
    text: str,
    *,
    wrap: bool = True,
    css_classes: list[str] | None = None,
    selectable: bool = False,
    xalign: float = 0.0,
    ellipsize: bool = False,
) -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.set_xalign(xalign)
    if ellipsize:
        lbl.set_ellipsize(Pango.EllipsizeMode.END)
        lbl.set_wrap(False)
    else:
        lbl.set_wrap(wrap)
        if wrap:
            lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.set_selectable(selectable)
    for cls in css_classes or []:
        lbl.add_css_class(cls)
    return lbl


def make_check_button(label_text: str, *, active: bool = False) -> Gtk.CheckButton:
    """Create a Gtk.CheckButton whose label wraps cleanly so it never inflates window min-width."""
    chk = Gtk.CheckButton()
    lbl = Gtk.Label(label=label_text)
    lbl.set_xalign(0.0)
    lbl.set_wrap(True)
    lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.set_hexpand(True)
    chk.set_child(lbl)
    chk.set_active(active)
    return chk


def make_ellipsized_dropdown(
    items: list[str],
    *,
    enable_search: bool = False,
) -> tuple[Gtk.DropDown, Gtk.StringList]:
    """Create a Gtk.DropDown whose closed button ellipsizes long labels while popup rows show full text."""
    str_list = Gtk.StringList.new(items)
    expr = Gtk.PropertyExpression.new(Gtk.StringObject, None, "string") if enable_search else None
    dd = Gtk.DropDown.new(str_list, expr)
    if enable_search:
        dd.set_enable_search(True)

    # Compact factory for the closed button (ellipsized so it never forces huge min width)
    btn_factory = Gtk.SignalListItemFactory()

    def _btn_setup(_f, item: Gtk.ListItem) -> None:
        lbl = Gtk.Label()
        lbl.set_xalign(0.0)
        lbl.set_ellipsize(Pango.EllipsizeMode.END)
        lbl.set_max_width_chars(24)
        item.set_child(lbl)

    def _btn_bind(_f, item: Gtk.ListItem) -> None:
        obj = item.get_item()
        child = item.get_child()
        if isinstance(child, Gtk.Label) and obj is not None:
            child.set_text(obj.get_string())

    btn_factory.connect("setup", _btn_setup)
    btn_factory.connect("bind", _btn_bind)
    dd.set_factory(btn_factory)

    # Full-text factory for popup list rows
    list_factory = Gtk.SignalListItemFactory()

    def _list_setup(_f, item: Gtk.ListItem) -> None:
        lbl = Gtk.Label()
        lbl.set_xalign(0.0)
        lbl.set_wrap(False)
        item.set_child(lbl)

    def _list_bind(_f, item: Gtk.ListItem) -> None:
        obj = item.get_item()
        child = item.get_child()
        if isinstance(child, Gtk.Label) and obj is not None:
            child.set_text(obj.get_string())

    list_factory.connect("setup", _list_setup)
    list_factory.connect("bind", _list_bind)
    dd.set_list_factory(list_factory)
    return dd, str_list


def make_pill(text: str, variant: str = "") -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.add_css_class("pill")
    if variant:
        lbl.add_css_class(f"pill-{variant}")
    lbl.set_halign(Gtk.Align.START)
    lbl.set_valign(Gtk.Align.CENTER)
    return lbl


def make_page_header(title: str, subtitle: str) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
    box.append(make_label(title, css_classes=["page-title"]))
    box.append(make_label(subtitle, css_classes=["page-subtitle"]))
    return box


def make_kpi_card(label_text: str, initial_value: str = "--", accent_class: str = "") -> tuple[Gtk.Box, Gtk.Label]:
    card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
    card.add_css_class("kpi-card")
    card.set_hexpand(True)
    val_classes = ["kpi-value"] + ([accent_class] if accent_class else [])
    val_lbl = make_label(initial_value, wrap=False, css_classes=val_classes)
    lbl = make_label(label_text, wrap=False, css_classes=["kpi-label"])
    card.append(val_lbl)
    card.append(lbl)
    return card, val_lbl


def make_empty_state(icon_name: str, title: str, description: str) -> Gtk.Box:
    card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    card.add_css_class("card")
    card.set_halign(Gtk.Align.FILL)
    img = Gtk.Image.new_from_icon_name(icon_name)
    img.set_pixel_size(36)
    img.set_halign(Gtk.Align.CENTER)
    t_lbl = make_label(title, css_classes=["card-title"], xalign=0.5)
    t_lbl.set_halign(Gtk.Align.CENTER)
    d_lbl = make_label(description, css_classes=["dim-text"], xalign=0.5)
    d_lbl.set_halign(Gtk.Align.CENTER)
    card.append(img)
    card.append(t_lbl)
    card.append(d_lbl)
    return card


def make_nav_button(
    icon_name: str,
    label_text: str,
    *,
    show_badge: bool = False,
) -> tuple[Gtk.Button, Gtk.Label | None]:
    btn = Gtk.Button()
    btn.add_css_class("nav-item")
    btn.set_hexpand(True)

    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
    icon_img = Gtk.Image.new_from_icon_name(icon_name)
    icon_img.set_pixel_size(16)
    txt_lbl = make_label(label_text, wrap=False)
    txt_lbl.set_hexpand(True)
    row.append(icon_img)
    row.append(txt_lbl)

    badge_lbl: Gtk.Label | None = None
    if show_badge:
        badge_lbl = Gtk.Label(label="0")
        badge_lbl.add_css_class("nav-badge")
        badge_lbl.set_visible(False)
        row.append(badge_lbl)

    btn.set_child(row)
    return btn, badge_lbl


def make_code_expander(title: str, content: str, *, expanded: bool = False) -> Gtk.Expander:
    exp = Gtk.Expander(label=title)
    exp.set_expanded(expanded)
    exp.set_child(make_label(content, css_classes=["code-block"], selectable=True))
    return exp
