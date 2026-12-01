"""Quoted literal argument words for :mod:`tools.approval_detection` (detection-only, no approval state).

The shell removes the quotes around ``'-rf'`` before ``rm`` sees its argv, but the dangerous,
hardline and ``approvals.deny`` patterns anchor flags and paths on whitespace, so a quoted
argument reached them with a leading quote and matched nothing (#131539). This module yields one
extra detection variant with those quotes removed; main's variants are untouched.
"""

import re

from tools.approval_grep_spans import _grep_safe_detection_variant
from tools.approval_parser_budget import _scan_shell
from tools.approval_quoted_newlines import _mask_quoted_newlines
from tools.approval_wrappers import literal_heredoc_bodies

# Unquoted characters that end a shell word.
_WORD_BREAKS = frozenset(" \t\r\n;&|()<>")
# Characters a quote around them never changes (`_SIMPLE_SHELL_LITERAL_RE`'s class): no whitespace,
# glob, `~`, `$`, backslash, brace or separator.
_LITERAL_CHAR = re.compile(r"[A-Za-z0-9_./:@%+=,-]")


def _unquote_literal_spans(command: str, start: int = 0, end: int | None = None) -> str:
    """Drop the quotes around each quoted span that holds only plain literal characters.

    Only spans made of ``_LITERAL_CHAR`` are unquoted, so the result has the words and meaning of the
    original and quoted prose stays quoted. Only a span that opens its word or sits in a flag word
    (``-r'f'``, ``--'hard'``) is lifted: a splice inside an ordinary argument (``kick"start"``)
    keeps main's verdict. Substitutions inside double quotes are executable and recursed into.
    """
    out: list[str] = []
    opened, literal, head = 0, False, ""  # head: the current word's first char, "" between words
    for kind, i, j, quote in _scan_shell(command, start, end, subst="q", comments=True):
        if kind == "quote":
            if quote is None:
                opened, literal = len(out), head in ("", "-")
                out.append(command[i])
            elif literal and len(out) > opened + 1:
                out[opened] = ""
            else:
                out.append(command[i])
            continue
        if kind == "subst" and j is not None:
            body_start = i + (2 if command.startswith("$(", i) else 1)
            out += [command[i:body_start], _unquote_literal_spans(command, body_start, j - 1), command[j - 1:j]]
        else:
            out.append(command[i:j])
        if quote and (kind != "char" or not _LITERAL_CHAR.fullmatch(command[i])):
            literal = False
        if quote is None and kind == "char" and command[i] in _WORD_BREAKS:
            head = ""
        elif not head and not (kind == "esc" and command[i + 1] == "\n"):  # a continuation is removed, not a char
            head = command[i]
    return "".join(out)


def unquoted_literal_variant(command: str, normalize, mark_starts) -> str:
    """Quoted literal arguments (``rm '-rf' /``, ``kill -9 '-1'``, ``git reset "--hard"``) as the
    command receives them, or ``""`` when nothing unquotes. Unquoted on the RAW quote state after
    grep PCRE operands are masked, so the quoted-data guards keep holding; command words already
    have their own deobfuscation pass, this covers the argument words that pass leaves alone.
    *normalize* / *mark_starts* are the detector's own normalizer and command-start marker."""
    if "'" not in command and '"' not in command:
        return ""
    grep_raw, _ = _grep_safe_detection_variant(_mask_quoted_newlines(command))
    # A quoted-delimiter heredoc fed to a non-shell is literal data: its quotes stay, and no command
    # starts are marked inside it.
    pieces, cursor = [], 0
    for body_start, body_end in literal_heredoc_bodies(grep_raw):
        pieces += [_unquote_literal_spans(grep_raw, cursor, body_start), grep_raw[body_start:body_end]]
        cursor = body_end
    unquoted = "".join(pieces) + _unquote_literal_spans(grep_raw, cursor)
    if unquoted == grep_raw:
        return ""
    return normalize(mark_starts(unquoted, marker=" \n", skip=literal_heredoc_bodies(unquoted)))
