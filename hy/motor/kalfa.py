"""Kalfa — görev kabuğundaki AI asistanı (kurgusal, çevrimdışı, kural tabanlı).

Kalfa her zaman kendinden emin konuşur ama her zaman haklı değildir: önerilerinin bir kısmı
inandırıcı biçimde yanlıştır (halüsinasyon). Amaç, oyuncuya AI çıktısını **doğrulamadan
kullanmamayı** bir oyun mekaniği olarak öğretmek (bkz. Cilt 18 · Bölüm 6).

Kurallar:
  - Öneri, (seviye, tohum, görev) üçlüsünden deterministik üretilir: tekrar sormak sonucu değiştirmez.
  - Yanlış öneri, kontrolün kendisi tarafından reddedildiği doğrulanmış bir değerdir.
  - "Yap ve kontrol et" görevlerinde (Durum, betik denetimi) ve serbest yazıda öneri vermez.
  - Kullanmak o görevin puanından KESINTI kadar düşer ve "Kendi Başına" rozetini engeller.

Kim kullanabilir: Hayat Modu dükkânından Kalfa'yı alanlar ya da Cilt 18 · Bölüm 6'yı
(AI Yazdı, Sen Doğrula) bitirenler.
"""
from __future__ import annotations

import random
import re
from pathlib import Path

from hy.motor.kontrol import IP_DESENI, Bayrak, Baglam, IP, Kume, Metin, Sayi, Secmeli, norm

DOGRULUK = 0.65            # önerilerin yaklaşık ne kadarı doğru
KESINTI = 0.25             # kullanılan görevin puanından düşülen oran
ACAN_SEVIYE = "c18b06"     # bu seviyeyi bitiren Kalfa'yı kazanır
EKIPMAN_ANAHTARI = "kalfa"

_TARAMA_SINIRI = 2_000_000   # lab'da en çok bu kadar bayt metin taranır (Pi dostu)
_KELIME = re.compile(r"[A-Za-z0-9ÇĞİÖŞÜçğıöşü_./@:{}-]{2,80}")


def acik_mi(kayit) -> bool:
    if kayit.tamam_mi(ACAN_SEVIYE):
        return True
    return EKIPMAN_ANAHTARI in kayit.veri.get("yasam", {}).get("ekipman", [])


# ------------------------------------------------------------------ lab metni


def _lab_metni(lab: Path) -> str:
    parcalar, toplam = [], 0
    try:
        dosyalar = sorted(p for p in lab.rglob("*") if p.is_file())
    except OSError:
        return ""
    for p in dosyalar:
        try:
            if p.stat().st_size > 512_000:
                continue
            veri = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in veri[:1024]:
            continue
        parcalar.append(veri.decode("utf-8", "replace"))
        toplam += len(veri)
        if toplam > _TARAMA_SINIRI:
            break
    return "\n".join(parcalar)


def _reddedilir(kontrol, aday: str, b: Baglam) -> bool:
    try:
        return not kontrol.dogrula(aday, b).dogru
    except Exception:
        return False


# ------------------------------------------------------------------ yanlış öneri üreticileri


def _yanlis_sayi(kontrol: Sayi, b: Baglam, rng: random.Random):
    beklenen = int(kontrol.beklenen(b))
    adaylar = [beklenen + 1, beklenen - 1, beklenen * 2, beklenen // 2,
               beklenen + rng.randint(2, 9), beklenen + kontrol.tolerans + 1]
    rng.shuffle(adaylar)
    for a in adaylar:
        if a >= 0 and _reddedilir(kontrol, str(a), b):
            return str(a)
    return None


def _yanlis_ip(kontrol, b: Baglam, rng: random.Random, metin: str):
    adaylar = sorted(set(IP_DESENI.findall(metin)))
    rng.shuffle(adaylar)
    for a in adaylar:
        if not a.startswith("127.") and _reddedilir(kontrol, a, b):
            return a
    return None


def _ayni_bicim(ornek: str, metin: str) -> list:
    """Lab metninde, örnek cevapla aynı 'biçimde' görünen başka değerler."""
    o = ornek.strip()
    if "@" in o:
        desen = re.compile(r"[\w.+-]+@[\w.-]+")
    elif re.fullmatch(r"FLAG\{.*\}", o):
        desen = re.compile(r"FLAG\{[^}\s]+\}")
    elif re.fullmatch(r"CVE-\d{4}-\d+", o, re.I):
        desen = re.compile(r"CVE-\d{4}-\d+", re.I)
    elif "/" in o:
        desen = re.compile(r"[\w.~-]*/[\w./~-]+")
    else:
        desen = _KELIME
    uzunluk = max(len(o), 1)
    sonuc = []
    for m in desen.findall(metin):
        m = m.strip(".,:;")
        if not m or m == o:
            continue
        if desen is _KELIME and not (0.6 * uzunluk <= len(m) <= 1.6 * uzunluk + 2):
            continue
        if desen is _KELIME and o.replace("_", "").isalpha() != m.replace("_", "").isalpha():
            continue
        sonuc.append(m)
    return sorted(set(sonuc))


def _imza(s: str) -> str:
    """Biçim imzası: harf -> a, rakam -> 9, tekrarlar tek; ayraçlar korunur. 'enp3s0' -> 'a9a9'."""
    s = re.sub(r"[^\W\d_]+", "a", s)
    s = re.sub(r"\d+", "9", s)
    return s


def _yanlis_metin(kontrol, b: Baglam, rng: random.Random, metin: str):
    ornek = str(kontrol.cevabi_goster(b))
    adaylar = _ayni_bicim(ornek, metin)
    imza = _imza(ornek)
    ayni = [a for a in adaylar if _imza(a) == imza]       # önce birebir aynı biçimdekiler (inandırıcı)
    rng.shuffle(ayni)
    rng.shuffle(adaylar)
    for a in ayni[:400] + adaylar[:400]:
        if _reddedilir(kontrol, a, b):
            return a
    return None


def _yanlis_kume(kontrol: Kume, b: Baglam, rng: random.Random, metin: str):
    dogru = [x.strip() for x in str(kontrol.cevabi_goster(b)).split(",") if x.strip()]
    if not dogru:
        return None
    if len(dogru) > 1 and rng.random() < 0.5:           # bir tanesini "unutur"
        eksik = list(dogru)
        eksik.pop(rng.randrange(len(eksik)))
        aday = ", ".join(eksik)
        if _reddedilir(kontrol, aday, b):
            return aday
    if kontrol.tur == "ip":                              # bir tane fazladan ekler
        fazla = [x for x in sorted(set(IP_DESENI.findall(metin))) if x not in dogru and not x.startswith("127.")]
    elif kontrol.tur == "sayi":
        fazla = [str(int(dogru[0]) + i) for i in (1, 2, 3) if re.fullmatch(r"-?\d+", dogru[0])]
    else:
        imzalar = {_imza(d) for d in dogru}
        fazla = _ayni_bicim(dogru[0], metin)
        fazla = [x for x in fazla if norm(x) not in {norm(d) for d in dogru} and _imza(x) in imzalar]
    rng.shuffle(fazla)
    for f in fazla[:200]:
        aday = ", ".join(dogru + [f])
        if _reddedilir(kontrol, aday, b):
            return aday
    return None


def _yanlis_secmeli(kontrol: Secmeli, b: Baglam, rng: random.Random):
    sira = kontrol._sira(b)
    harfler = "abcdefgh"
    yanlislar = [i for i, j in enumerate(sira) if j != kontrol.dogru]
    if not yanlislar:
        return None
    i = rng.choice(yanlislar)
    return f"{harfler[i]}) {kontrol.secenekler[sira[i]][0]}"


# ------------------------------------------------------------------ ana giriş


def oneri(sv, gorev, b: Baglam) -> dict:
    """{"destek": bool, "oneri": str, "dogru": bool}. destek False ise öneri yok."""
    k = gorev.kontrol
    if getattr(k, "girdi_gerekmez", False) or not isinstance(k, (Sayi, IP, Kume, Metin, Secmeli, Bayrak)):
        return {"destek": False, "oneri": "", "dogru": False}
    rng = random.Random(f"kalfa:{sv.kimlik}:{b.senaryo.get('_tohum')}:{b.gorev_no}")
    dogru_mu = rng.random() < DOGRULUK
    dogru = str(k.cevabi_goster(b))
    if dogru_mu:
        return {"destek": True, "oneri": dogru, "dogru": True}
    metin = "" if isinstance(k, (Sayi, Secmeli)) else _lab_metni(Path(b.lab))
    if isinstance(k, Secmeli):
        yanlis = _yanlis_secmeli(k, b, rng)
    elif isinstance(k, Sayi):
        yanlis = _yanlis_sayi(k, b, rng)
    elif isinstance(k, IP):
        yanlis = _yanlis_ip(k, b, rng, metin)
    elif isinstance(k, Kume):
        yanlis = _yanlis_kume(k, b, rng, metin)
    else:   # Metin, Bayrak
        yanlis = _yanlis_metin(k, b, rng, metin)
    if yanlis is None:                    # inandırıcı bir yanlış bulamadıysa doğruyu söyler
        return {"destek": True, "oneri": dogru, "dogru": True}
    return {"destek": True, "oneri": yanlis, "dogru": False}


def ayni_mi(gorev, girdi: str, oneri_metni: str) -> bool:
    """Oyuncunun gönderdiği cevap, Kalfa'nın önerisinin aynısı mı?"""
    if isinstance(gorev.kontrol, Secmeli):
        return norm(girdi)[:1] == norm(oneri_metni)[:1]
    if isinstance(gorev.kontrol, Kume):
        bol = lambda s: {norm(x) for x in re.split(r"[\s,;]+", s) if x}   # noqa: E731
        return bol(girdi) == bol(oneri_metni)
    return norm(girdi) == norm(oneri_metni)


GIRIS = [
    "Bak şimdi, bu çok net:",
    "Logları taradım, kesin cevap bu:",
    "Kolay soru. Cevap:",
    "Yüzde doksan dokuz eminim:",
    "Hiç düşünme, şunu yaz:",
]
