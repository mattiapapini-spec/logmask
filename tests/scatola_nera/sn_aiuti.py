"""Funzioni comuni ai test a scatola nera (solo libreria standard, dati sintetici)."""
import hashlib
import re

# Forme dei token, Doc tecnica §9.
FORME = {
    "user": r"usr-[a-z0-9]+",
    "email": r"usr-[a-z0-9]+@[a-z0-9]+\.masked",
    "host": r"host-[a-z0-9]+\.masked\.local",
    "ipv4": r"198\.1[89]\.\d{1,3}\.\d{1,3}",
    "windomain": r"DOM-[a-z0-9]+",
    "cf": r"cf-[a-z0-9]+",
    "iban": r"iban-[a-z0-9]+",
    "tel": r"tel-[a-z0-9]+",
    "vat": r"vat-[a-z0-9]+",
    "addr": r"addr-[a-z0-9]+",
    "person": r"person-[a-z0-9]+",
    "cloud": r"cloud-[a-z0-9]+",
    "secret": r"secret-[a-z0-9]+",
    "client": r"CLIENT-[A-Za-z0-9]+",
}


def tn(nome: str) -> str:
    """Nome di tenant proprio di un test, cosi' i vault non si influenzano."""
    return "t-" + hashlib.sha1(nome.encode()).hexdigest()[:10]


def primo(forma: str, testo: str) -> str:
    """Primo token della forma data; fallisce se non c'e'."""
    m = re.search(FORME[forma], testo)
    assert m, f"nessun token {forma} in: {testo!r}"
    return m.group(0)


def codice_fiscale(primi15: str) -> str:
    """Aggiunge il carattere di controllo (DM 12/3/1974): posizioni dispari con tabella,
    pari con valore ordinale, somma modulo 26."""
    dispari = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]
    totale = 0
    for i, c in enumerate(primi15):
        v = int(c) if c.isdigit() else ord(c) - ord("A")
        totale += dispari[v] if i % 2 == 0 else v
    return primi15 + chr(ord("A") + totale % 26)


def iban_it(bban: str) -> str:
    """IBAN italiano: cifre di controllo = 98 - (BBAN + 'IT00' in numeri) mod 97."""
    numero = "".join(str(int(c, 36)) for c in bban + "IT00")
    return f"IT{98 - int(numero) % 97:02d}{bban}"


def partita_iva(prime10: str) -> str:
    """Undicesima cifra con la formula di Luhn."""
    totale = 0
    for i, c in enumerate(prime10):
        d = int(c) * (2 if i % 2 else 1)
        totale += d - 9 if d > 9 else d
    return prime10 + str((10 - totale % 10) % 10)


CF = codice_fiscale("RSSMRA85T10A562")
IBAN = iban_it("X0542811101000000123456")
PIVA = partita_iva("1234567890")
UUID = "6f0c9a7e-" + "1b2d-4c3e-9f8a-0a1b2c3d4e5f"
SID = "S-1-5-21-1111111111-2222222222-3333333333-1104"
TELEFONO = "+39 333 123 4567"
INDIRIZZO = "Via Roma 12"
SEGRETO = "Finta-" + "Password-2024!"
TOKEN_URL = "finto" + "token0000123456"
CORPO_PEM = "FINTACHIAVE" * 5
PEM = ("-----BEGIN " + "PRIVATE KEY-----\n" + CORPO_PEM + "\n" + CORPO_PEM + "\n-----END " + "PRIVATE KEY-----")
