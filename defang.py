"""Indicatori «defangati»: 10[.]1[.]2[.]3, srv01[.]corp[.]local, a[at]b[.]com, hxxps://...

Nei ticket SOC gli indirizzi si scrivono cosi' perche' non siano cliccabili. Qui
c'e' solo la forma: riconoscere il token, riportarlo alla forma normale
(refang) e rimettere lo stesso stile sul valore sostituito (restyle). Che cosa
mascherare lo decide logmask.py, con le stesse regole della forma normale.
"""
from __future__ import annotations

import re

DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})"
AT = r"(?:\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\})"
COLON = r"\[:\]"
_SCHEME = r"h(?:tt|xx)ps?"
_SCHEME_SEP = r"(?:\[:\]//|\[://\]|:\[//\]|://)"

# Controllo economico: senza questi segni il testo segue la strada di sempre.
HINT_RX = re.compile(
    DOT + "|" + AT + "|" + COLON + r"|\[://\]|:\[//\]", re.IGNORECASE)

_LABEL = r"[A-Za-z0-9_\-]{1,63}"
_LOCAL = r"(?:[A-Za-z0-9._%+\-]|" + DOT + r"){1,64}"
_MARK_AHEAD = r"[A-Za-z0-9._%+@\-]{1,150}(?:" + DOT + "|" + AT + ")"

# DOMINIO\\utente[.]cognome e' un valore solo, come nella forma normale; mai dopo
# un separatore di percorso (C:\\Users\\x).
_WIN_DOMAIN = r"(?:(?<![:\\/\w.])[A-Za-z][A-Za-z0-9\-]{1,20}\\{1,2}(?!S-1-\d))?"

HOST = (r"(?<![A-Za-z0-9])" + _WIN_DOMAIN + r"(?=" + _MARK_AHEAD + r")"
        r"(?:" + _LOCAL + r"(?:@|" + AT + r"))?"
        + _LABEL + r"(?:(?:\.|" + DOT + r")" + _LABEL + r"){0,20}")
IPV6 = (r"(?<![A-Za-z0-9])(?=[0-9A-Fa-f:]{0,40}" + COLON + r")"
        r"[0-9A-Fa-f]{0,4}(?:(?:" + COLON + r"|:)[0-9A-Fa-f]{0,4}){2,7}(?![A-Za-z0-9])")
# Negli elenchi di IOC (a,b;c) l'URL finisce dove comincia la voce dopo.
_NEXT_ITEM = r"[,;](?:" + _SCHEME + r"(?::|\[:)|" + _MARK_AHEAD + ")"
# L'autorita' puo' contenere i segni; dal primo / ? # in poi il testo e' quello
# di un URL normale, con eventuali segni lasciati dove sono.
URL = (r"\b" + _SCHEME + _SCHEME_SEP
       + r"(?:(?!" + _NEXT_ITEM + ")(?:" + DOT + "|" + AT + "|" + COLON + r"|\[/\]|\[[0-9A-Fa-f:]{2,45}\]"
       + r"|[^\s\"'<>\\^`{}|\[\]?#]))+"
       # nella query niente divisioni: tutto quello che segue viene eliso insieme
       + r"(?:[?#](?:" + DOT + "|" + AT + "|" + COLON + r"|[^\s\"'<>\\^`{}|\[\]])*)?")

TOKEN_RX = re.compile(f"(?P<defhost>{HOST})|(?P<defipv6>{IPV6})", re.IGNORECASE)
_URL_PARTS_RX = re.compile(
    rf"(?P<scheme>{_SCHEME})(?P<sep>{_SCHEME_SEP})(?P<auth>(?:{DOT}|{AT}|{COLON}"
    rf"|\[[0-9A-Fa-f:]{{2,45}}\]|[^/?#\[])*)(?P<tail>.*)", re.IGNORECASE | re.DOTALL)

_DOT_RX = re.compile(DOT, re.IGNORECASE)
_AT_RX = re.compile(AT, re.IGNORECASE)
_SEP_RX = re.compile(DOT + r"|\.", re.IGNORECASE)
_AT_ANY_RX = re.compile(AT + "|@", re.IGNORECASE)


def refang(token: str) -> str:
    """Forma normale del token: 10[.]1[.]2[.]3 -> 10.1.2.3."""
    token = _AT_RX.sub("@", _DOT_RX.sub(".", token))
    return token.replace("[:]", ":")


def _split_at(token: str) -> tuple[str, str, str]:
    last = None
    for last in _AT_ANY_RX.finditer(token):
        pass
    if last is None:
        return "", "", token
    return token[:last.start()], last.group(0), token[last.end():]


def restyle(original: str, value: str) -> str:
    """Scrive value con i segni di original.

    Un indirizzo sostituito puo' avere un numero diverso di punti: con lo stesso
    numero i segni vanno nelle stesse posizioni; se erano tutti segnati lo
    restano tutti; altrimenti (evil.example[.]com) si segna solo l'ultimo.
    """
    _, at_mark, domain = _split_at(original.rpartition("\\")[2])
    head, at, tail = value.rpartition("@")
    if not at:
        prefix, slash, tail = value.rpartition("\\")
        head = prefix + slash
    marks = _SEP_RX.findall(domain)
    marked = [m for m in marks if m != "."]
    pieces = tail.split(".")
    count = len(pieces) - 1
    if not marked or not count:
        seps = ["."] * count
    elif len(marks) == count:
        seps = marks
    elif len(marked) == len(marks):
        seps = [marked[0]] * count
    else:
        seps = ["."] * (count - 1) + [marked[-1]]
    styled = pieces[0] + "".join(s + p for s, p in zip(seps, pieces[1:]))
    if "[:]" in original and ":" in styled:
        styled = styled.replace(":", "[:]")
    return head + ((at_mark or at) if at else "") + styled


def split_url(url: str) -> tuple[str, str, str, str] | None:
    """(schema, separatore, autorita', resto), ciascuno come scritto."""
    m = _URL_PARTS_RX.fullmatch(url)
    return (m["scheme"], m["sep"], m["auth"], m["tail"]) if m else None
