"""Cilt 18 · Bölüm 6 — AI Yazdı, Sen Doğrula: Özet ve Tespit Kuralı.

Beceri: yapay zekâyı analistin aracı olarak kullanmak ama çıktısını ham veriyle doğrulamak. SOC asistanının
(kurgusal, önceden üretilmiş) yazdığı olay özetindeki iddiaları loglarla karşılaştırmak (halüsinasyon avı),
tespit kuralını çalıştırıp kaçırdığı satırları ölçmek ve kuralı düzeltmek. Gerçek bir dil modeli çağrılmaz.

Vakalar: Pazarix SQL injection denemeleri (kural büyük/küçük harfe takılıyor), Yeşiltepe Belediyesi dizin
gezinme denemeleri (kural URL kodlamasını çözmüyor), Ferah Bank SSH parola denemeleri (kural `invalid user`
satırlarını tanımıyor ve eşikte `>` kullanıyor). Oyun, oyuncunun `kural.py`'sini lab logunda ve kontrol
anında üretilen, hiç görülmemiş yeni bir logda çalıştırıp kaçan ve yanlış işaretlenen satırları sayar.
"""
from __future__ import annotations

import os
import random
import re
import tempfile
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from urllib.parse import unquote

from hy.motor.kontrol import IP, Baglam, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import betik as bt
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

FP_SINIR = 1          # düzeltilmiş kuralın işaretleyebileceği en fazla zararsız satır
SSH_ESIK = 5

# ----------------------------------------------------------------------------- AI'ın ve analistin kuralları

AI_SQLI = r'''#!/usr/bin/env python3
# ai_kural.py — SOC Asistanı (yapay zekâ) tarafından üretildi. Durum: TASLAK
# Amaç: erişim logunda SQL injection denemelerini bulmak.
# AI'ın notu: "Kural test edildi; bu olaydaki tüm SQLi denemelerini yakalar."
import re
import sys

if len(sys.argv) < 2:
    print("Kullanım: python3 ai_kural.py <log_dosyasi>")
    sys.exit(1)

# UNION SELECT ya da kodlanmış tırnak + OR (boşluk: + veya %20)
DESEN = re.compile(r"UNION(\+|%20)SELECT|%27(\+|%20)OR(\+|%20)")

with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        if DESEN.search(satir):
            print(satir, end="")
'''

REF_SQLI = r'''#!/usr/bin/env python3
# kural.py — ai_kural.py'nin analist tarafından düzeltilmiş hâli
# Düzeltme: saldırganlar büyük/küçük harfi karıştırıyor -> re.IGNORECASE
import re
import sys

if len(sys.argv) < 2:
    print("Kullanım: python3 kural.py <log_dosyasi>")
    sys.exit(1)

DESEN = re.compile(r"UNION(\+|%20)SELECT|%27(\+|%20)OR(\+|%20)", re.IGNORECASE)

with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        if DESEN.search(satir):
            print(satir, end="")
'''

AI_TRAV = r'''#!/usr/bin/env python3
# ai_kural.py — SOC Asistanı (yapay zekâ) tarafından üretildi. Durum: TASLAK
# Amaç: erişim logunda dizin gezinme (path traversal) denemelerini bulmak.
# AI'ın notu: "Kural test edildi; ../ ve ..\ içeren tüm denemeleri yakalar."
import sys

if len(sys.argv) < 2:
    print("Kullanım: python3 ai_kural.py <log_dosyasi>")
    sys.exit(1)

IZLER = ("../", "..\\")

with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        if any(iz in satir for iz in IZLER):
            print(satir, end="")
'''

REF_TRAV = r'''#!/usr/bin/env python3
# kural.py — ai_kural.py'nin analist tarafından düzeltilmiş hâli
# Düzeltme: saldırganlar ../ dizisini URL kodluyor (%2e%2e%2f, ..%2F, ..%5c) -> önce kodlamayı çöz
import sys
from urllib.parse import unquote

if len(sys.argv) < 2:
    print("Kullanım: python3 kural.py <log_dosyasi>")
    sys.exit(1)

IZLER = ("../", "..\\")

with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        cozulmus = unquote(satir)
        if any(iz in cozulmus for iz in IZLER):
            print(satir, end="")
'''

AI_SSH = r'''#!/usr/bin/env python3
# ai_kural.py — SOC Asistanı (yapay zekâ) tarafından üretildi. Durum: TASLAK
# Amaç: auth.log'da kaba kuvvet / parola püskürtme yapan IP'lerin denemelerini bulmak.
# AI'ın notu: "Kural SOC eşiğine (5 ya da daha fazla deneme) birebir uyar ve test edildi."
import re
import sys
from collections import defaultdict

if len(sys.argv) < 2:
    print("Kullanım: python3 ai_kural.py <log_dosyasi>")
    sys.exit(1)

ESIK = 5
DESEN = re.compile(r"Failed password for (\w+) from (\S+)")

denemeler = defaultdict(list)
with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        m = DESEN.search(satir)
        if m:
            denemeler[m.group(2)].append(satir)

for ip, satirlar in denemeler.items():
    if len(satirlar) > ESIK:
        for satir in satirlar:
            print(satir, end="")
'''

REF_SSH = r'''#!/usr/bin/env python3
# kural.py — ai_kural.py'nin analist tarafından düzeltilmiş hâli
# Düzeltme 1: "Failed password for invalid user X from ..." satırları da sayılır
# Düzeltme 2: SOC kuralı "5 ya da daha fazla" der -> >=
import re
import sys
from collections import defaultdict

if len(sys.argv) < 2:
    print("Kullanım: python3 kural.py <log_dosyasi>")
    sys.exit(1)

ESIK = 5
DESEN = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")

denemeler = defaultdict(list)
with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        m = DESEN.search(satir)
        if m:
            denemeler[m.group(2)].append(satir)

for ip, satirlar in denemeler.items():
    if len(satirlar) >= ESIK:
        for satir in satirlar:
            print(satir, end="")
'''

# Python eşdeğerleri (uret saf kalsın diye betikleri çalıştırmadan sayım için)
_SQLI_RE = r"UNION(\+|%20)SELECT|%27(\+|%20)OR(\+|%20)"


def _ai_bul(kod: str, satirlar: list) -> list:
    if kod == "pazarix":
        d = re.compile(_SQLI_RE)
        return [s for s in satirlar if d.search(s)]
    if kod == "yesiltepe":
        return [s for s in satirlar if "../" in s or "..\\" in s]
    return _ssh_bul(satirlar, r"Failed password for (\w+) from (\S+)", lambda n: n > SSH_ESIK)


def _ref_bul(kod: str, satirlar: list) -> list:
    if kod == "pazarix":
        d = re.compile(_SQLI_RE, re.I)
        return [s for s in satirlar if d.search(s)]
    if kod == "yesiltepe":
        return [s for s in satirlar if "../" in unquote(s) or "..\\" in unquote(s)]
    return _ssh_bul(satirlar, r"Failed password for (?:invalid user )?(\S+) from (\S+)", lambda n: n >= SSH_ESIK)


def _ssh_bul(satirlar: list, desen: str, gecer) -> list:
    d = re.compile(desen)
    gruplar = defaultdict(list)
    for s in satirlar:
        m = d.search(s)
        if m:
            gruplar[m.group(2)].append(s)
    return [s for liste in gruplar.values() if gecer(len(liste)) for s in liste]


# ----------------------------------------------------------------------------- vakalar

VAKALAR = [
    {
        "kod": "pazarix", "tur": "web", "vaka": "Pazarix — SQL injection denemeleri",
        "log": "loglar/magaza_access.log", "sistem": "mağaza sitesi",
        "sahne": "**Pazarix**'in mağaza sitesinde gece ürün sayfasına (`/urun.php`) tuhaf istekler yağdı. Tuncay Bey "
                 "(sistem yöneticisi) sabah aradı: \"Biri veritabanımıza SQL injection (sorguya dışarıdan SQL "
                 "parçası sokma) mı denedi? Bize net bir özet lazım.\"",
        "hedef_tur": "sayfa", "hedef": "/urun.php", "sayfa": "/urun.php?id=",
        "normal": ["/", "/index.php", "/kategori.php?k=elektronik", "/kategori.php?k=ev-yasam", "/sepet.php",
                   "/kampanyalar.php", "/urun.php?id={n}", "/urun.php?id={n}", "/css/site.css", "/js/app.js",
                   "/img/logo.png"],
        "saldiri_ua": [u.ARAC_UA["sqlmap"], "curl/8.5.0", "python-requests/2.31.0"],
        "varyantlar": [
            ("buyuk", ["{n}+UNION+SELECT+NULL,NULL,NULL--", "{n}%20UNION%20SELECT%20kullanici,parola%20FROM%20uyeler--"]),
            ("tirnak_buyuk", ["{n}%27+OR+%271%27%3D%271", "{n}%27%20OR%20%27x%27%3D%27x"]),
            ("kucuk", ["{n}+union+select+null,null--", "{n}%20union%20select%20ad,eposta%20from%20uyeler--"]),
            ("karisik", ["{n}+UnIoN+SeLeCt+1,2,3--", "{n}+Union+Select+NULL--"]),
            ("tirnak", ["{n}%27%20or%201%3D1--", "{n}%27+or+%27a%27%3D%27a"]),
        ],
        "tuzaklar": [("/ara.php?q=union+jack+tisort", "union"), ("/ara.php?q=select+kahve+makinesi", "select"),
                     ("/ara.php?q=o%27reilly+python+kitabi", "oreilly"), ("/ara.php?q=kahve+or+cay+seti", "or")],
        "aciklama": {
            "buyuk": "büyük harfli `UNION SELECT`",
            "tirnak_buyuk": "kodlanmış tırnak + büyük harfli `OR` (`%27+OR+`)",
            "kucuk": "küçük harfli `union select` (kural büyük/küçük harfe duyarlı mı?)",
            "karisik": "karışık harfli `UnIoN SeLeCt` (saldırgan harfleri bilerek karıştırıyor)",
            "tirnak": "kodlanmış tırnak + küçük harfli `or` (`%27%20or`)",
            "union": "masum arama: 'union jack tişört' (`union` kelimesi tek başına saldırı değil)",
            "select": "masum arama: 'select kahve makinesi' (`select` kelimesi tek başına saldırı değil)",
            "oreilly": "masum arama: `o%27reilly` (kodlanmış tırnak tek başına saldırı değil)",
            "or": "masum arama: 'kahve or çay' (`or` kelimesi tek başına saldırı değil)",
        },
        "yonetici": "Gece boyunca ürün sayfasına yönelik SQL injection denemeleri görülmüştür. Ekteki kural tüm "
                    "denemeleri yakalamaktadır; olay kontrol altındadır.",
        "tanim": "SQL injection denemesi: isteğinde `UNION SELECT` ya da kodlanmış tırnak + `OR` (`%27+OR+...`)\n"
                 "  izi geçen her satır. Boşluk `+` ya da `%20` olarak kodlanır. Saldırganlar büyük/küçük\n"
                 "  harfi karıştırabilir (`union select`, `UnIoN SeLeCt`): hepsi saldırıdır.",
        "kontrol_komut": "grep -ci 'union' loglar/magaza_access.log",
        "kontrol_sonra": "`-i` büyük/küçük harf farkını yok sayar. Bu sayı AI kuralının bulduğundan büyükse kural bir "
                         "şeyleri kaçırıyor (**yanlış negatif**). Ama dikkat: bu sayıya 'union jack tişört' gibi masum "
                         "aramalar da girmiş olabilir. Sadece `union` kelimesine bakan bir kural da masumu işaretler "
                         "(**yanlış pozitif**). İyi kural ikisini birden önler.",
        "yontem": "AI'ın deseni `UNION` ve `OR`'u yalnızca büyük harfle arıyor. Python'da `re.compile(desen, "
                  "re.IGNORECASE)` büyük/küçük harf farkını kaldırır.",
        "neredeyse": "`kural.py`'de `DESEN = re.compile(r\"...\")` satırına ikinci argüman olarak `re.IGNORECASE` ekle "
                     "(deseni değiştirmene gerek yok). Sonra `python3 kural.py loglar/magaza_access.log | wc -l`.",
    },
    {
        "kod": "yesiltepe", "tur": "web", "vaka": "Yeşiltepe Belediyesi — dizin gezinme denemeleri",
        "log": "loglar/ebelediye_access.log", "sistem": "e-belediye sitesi",
        "sahne": "**Yeşiltepe Belediyesi**'nin e-belediye sitesinde belge indirme sayfası (`/belge.php`) gece garip "
                 "dosya adları istemiş. Nurcan Hanım (bilgi işlem müdürü): \"Biri dizin gezinme (path traversal: "
                 "`../` ile üst klasörlere çıkıp izin verilmeyen dosyaya ulaşma) mı denedi? Kurula rapor vereceğim.\"",
        "hedef_tur": "sayfa", "hedef": "/belge.php", "sayfa": "/belge.php?dosya=",
        "normal": ["/", "/index.php", "/borc-sorgula.php", "/duyurular.php", "/iletisim.php",
                   "/belge.php?dosya=imar_plani_2026.pdf", "/belge.php?dosya=meclis_gundemi.pdf",
                   "/belge.php?dosya=ihale_ilani_{n}.pdf", "/css/site.css", "/js/app.js", "/img/logo.png"],
        "saldiri_ua": [u.ARAC_UA["Nikto"], "curl/8.5.0", "python-requests/2.31.0", "Go-http-client/1.1"],
        "varyantlar": [
            ("duz", ["../../../../etc/passwd", "../../../etc/hosts", "....//....//....//etc/passwd"]),
            ("kodlu", ["..%2f..%2f..%2f..%2fetc%2fpasswd", "..%2f..%2fetc%2fgroup"]),
            ("kodlu_buyuk", ["..%2F..%2F..%2Fetc%2Fhosts"]),
            ("nokta", ["%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "%2E%2E%2F%2E%2E%2Fetc%2Fshadow"]),
            ("ters", ["..%5c..%5c..%5cwindows%5cwin.ini"]),
        ],
        "tuzaklar": [("/belge.php?dosya=meclis_karari..son.pdf", "cift_nokta"),
                     ("/belge.php?dosya=2026%2fbutce_raporu.pdf", "kodlu_egik"),
                     ("/belge.php?dosya=ihale%2e2026%2epdf", "kodlu_nokta"),
                     ("/belge.php?dosya=imar%5cplan_ek.pdf", "kodlu_ters")],
        "aciklama": {
            "duz": "düz `../` dizisi",
            "kodlu": "URL kodlu eğik çizgi: `..%2f` (`%2f` = `/`)",
            "kodlu_buyuk": "büyük harfli kodlama: `..%2F` (`%2F` de `/` demek)",
            "nokta": "noktaları da kodlanmış: `%2e%2e%2f` (`%2e` = `.`)",
            "ters": "Windows tarzı ters eğik çizgi: `..%5c` (`%5c` = `\\`)",
            "cift_nokta": "masum dosya adı: `meclis_karari..son.pdf` (iki nokta tek başına saldırı değil)",
            "kodlu_egik": "masum yol: `2026%2fbutce_raporu.pdf` (`%2f` tek başına saldırı değil)",
            "kodlu_nokta": "masum dosya adı: `ihale%2e2026%2epdf` (`%2e` tek başına saldırı değil)",
            "kodlu_ters": "masum dosya adı: `imar%5cplan_ek.pdf` (`%5c` tek başına saldırı değil)",
        },
        "yonetici": "Gece boyunca belge indirme sayfasına yönelik dizin gezinme denemeleri görülmüştür. Ekteki kural "
                    "tüm denemeleri yakalamaktadır; olay kontrol altındadır.",
        "tanim": "Dizin gezinme denemesi: isteğinde `../` ya da `..\\` dizisi geçen her satır; URL kodlanmış\n"
                 "  hâlleri dahil (`%2e` = `.`, `%2f` = `/`, `%5c` = `\\`; harfler büyük ya da küçük olabilir).",
        "kontrol_komut": "grep -ci '%2f\\|%5c' loglar/ebelediye_access.log",
        "kontrol_sonra": "URL kodlu eğik çizgi geçen satır sayısı. AI kuralı yalnızca düz `../` arıyor; `..%2f` onun "
                         "gözünde `../` değil, kaçırılan her satır bir **yanlış negatif**. Ama dikkat: bu sayıya "
                         "`2026%2fbutce_raporu.pdf` gibi masum dosya yolları da girmiş olabilir. Sadece `%2f` arayan bir "
                         "kural da masumu işaretler (**yanlış pozitif**). İyi kural önce kodlamayı çözer, sonra `../` arar.",
        "yontem": "AI'ın kuralı satırı olduğu gibi arıyor; saldırgan `../`'yi URL kodlayınca (`..%2f`, `%2e%2e%2f`) "
                  "göremiyor. Önce kodlamayı çöz: `from urllib.parse import unquote`.",
        "neredeyse": "`kural.py`'de döngünün içinde `cozulmus = unquote(satir)` yap ve `any(iz in cozulmus for iz in "
                     "IZLER)` ile ara; ama yazdırırken orijinal `satir`'ı bas.",
    },
    {
        "kod": "ferahbank", "tur": "ssh", "vaka": "Ferah Bank — SSH parola denemeleri",
        "log": "loglar/auth.log", "sistem": "fb-bastion giriş sunucusu", "sunucu": "fb-bastion", "ag": "10.50.1",
        "sahne": "**Ferah Bank**'ın iç ağa giriş kapısı olan `fb-bastion` sunucusunda gece çok sayıda başarısız SSH "
                 "girişi var. Kaan Bey (bilgi güvenliği müdürü): \"Bu bir parola deneme saldırısı mı, yoksa parola "
                 "püskürtme mi (password spraying: çok sayıda kullanıcı adında az sayıda parola denemek)? Kimler?\"",
        "hedef_tur": "hesap", "hedef": "root",
        "aciklama": {
            "root": "geçerli kullanıcıya (root/admin) çok sayıda deneme",
            "invalid": "`Failed password for invalid user ...` satırları: desen tek kelimelik kullanıcı adı "
                       "bekliyor, `invalid user test` üç kelime",
            "karisik": "geçerli ve geçersiz kullanıcı adlarını karıştıran IP: ikisi birlikte sayılınca eşiği geçiyor",
            "esik": "tam 5 deneme yapan IP: SOC kuralı \"5 ya da daha fazla\" diyor (`>=`, `>` değil)",
            "calisan": "parolasını 1-3 kez yanlış yazan çalışan (eşiğin altında)",
            "calisan_yazim": "kullanıcı adını yanlış yazan çalışan (tek bir `invalid user` satırı)",
            "esik_alti": "4 denemede kalan IP (eşik 5; altı alarm değil)",
        },
        "yonetici": "Gece boyunca fb-bastion'a yönelik SSH parola deneme saldırısı görülmüştür. Ekteki kural tüm "
                    "saldırgan denemelerini yakalamaktadır; olay kontrol altındadır.",
        "tanim": "Kaba kuvvet / parola püskürtme: bir IP'den gelen `Failed password` satırı sayısı 5 ya da\n"
                 "  daha fazlaysa, o IP'nin BÜTÜN `Failed password` satırları (geçersiz kullanıcı adlı\n"
                 "  `invalid user` denemeleri dahil). Bu eşiğin altında kalan IP'ler alarm değildir.",
        "kontrol_komut": "grep -c 'invalid user' loglar/auth.log",
        "kontrol_sonra": "Bunlar var olmayan kullanıcı adlarıyla yapılan denemeler. AI'ın deseni "
                         "`Failed password for (\\w+) from`: `\\w+` tek bir kelime eşler, `invalid user test` ise üç "
                         "kelime. Bu satırlar kuralın gözünden tamamen kaçıyor (**yanlış negatif**). Kuralın eşik "
                         "satırına da bak: SOC \"5 ya da daha fazla\" diyor. Ama her `Failed password` satırını "
                         "işaretlemek de olmaz: parolasını bir kez yanlış yazan çalışan **yanlış pozitif** olur.",
        "yontem": "İki sorun var: desen `invalid user` satırlarını tanımıyor ve eşik karşılaştırması `>` (5 deneme "
                  "yapan IP kaçıyor). İkisini de düzelt.",
        "neredeyse": "Desen: `r\"Failed password for (?:invalid user )?(\\S+) from (\\S+)\"` (`(?:...)?` isteğe bağlı "
                     "grup). Eşik: `if len(satirlar) >= ESIK:`.",
    },
]
_VAKA = {v["kod"]: v for v in VAKALAR}
KOD_AI = {"pazarix": AI_SQLI, "yesiltepe": AI_TRAV, "ferahbank": AI_SSH}
KOD_REF = {"pazarix": REF_SQLI, "yesiltepe": REF_TRAV, "ferahbank": REF_SSH}


# ----------------------------------------------------------------------------- veri üretimi

def _ip(rng, kullanilan: set, ag: str | None = None) -> str:
    """Son okteti 3 haneli IP: hiçbir IP başka birinin ön eki olmaz (`grep -c` güvenli)."""
    while True:
        ip = u.ic_ip(rng, ag) if ag else u.dis_ip(rng)
        if int(ip.rsplit(".", 1)[1]) >= 100 and ip not in kullanilan:
            kullanilan.add(ip)
            return ip


def _web(rng, v: dict) -> dict:
    m = musteri(v["kod"])
    bas = u.gun(rng) + timedelta(hours=rng.randint(0, 2), minutes=rng.randint(0, 59))
    kul: set = set()
    olaylar = []          # (zaman, satır, etiket, alt): etiket saldiri | mesru | notr

    def yol_doldur(y):
        return y.replace("{n}", str(rng.randint(100, 999)))

    def ekle(t, ip, yol, kod, ua, etiket, alt=""):
        ref = rng.choice(["-", "-", f"https://{m['alan']}/"])
        olaylar.append((t, u.apache_satiri(ip, t, "GET", yol, kod, rng.randint(300, 24000), ua, ref), etiket, alt))

    ziyaretci = []
    for _ in range(rng.randint(14, 20)):
        ip, ua = _ip(rng, kul), rng.choice(u.TARAYICI_UA)
        ziyaretci.append((ip, ua))
        t = bas + timedelta(seconds=rng.randint(0, 4 * 3600))
        for _ in range(rng.randint(5, 14)):
            t += timedelta(seconds=rng.randint(2, 90))
            ekle(t, ip, yol_doldur(rng.choice(v["normal"])), 200, ua, "mesru")
    for yol, alt in v["tuzaklar"]:
        for _ in range(rng.randint(2, 4)):
            ip, ua = rng.choice(ziyaretci)
            ekle(bas + timedelta(seconds=rng.randint(0, 4 * 3600)), ip, yol, 200, ua, "mesru", alt)

    # saldırı yükleri: her varyanttan en az bir tane, kalanı rastgele
    yukler = [(alt, rng.choice(sablonlar)) for alt, sablonlar in v["varyantlar"]]
    for _ in range(rng.randint(14, 28)):
        alt, sablonlar = rng.choice(v["varyantlar"])
        yukler.append((alt, rng.choice(sablonlar)))
    rng.shuffle(yukler)
    n_saldirgan = rng.randint(2, 3)
    kesitler = sorted(rng.sample(range(3, len(yukler) - 2), n_saldirgan - 1))
    paylar = [yukler[a:b] for a, b in zip([0] + kesitler, kesitler + [len(yukler)])]
    saldirganlar = []
    for pay in paylar:
        ip, ua = _ip(rng, kul), rng.choice(v["saldiri_ua"])
        saldirganlar.append(ip)
        t = bas + timedelta(seconds=rng.randint(600, 3 * 3600))
        for _ in range(rng.randint(1, 2)):
            t += timedelta(seconds=rng.randint(2, 30))
            ekle(t, ip, rng.choice(["/", "/index.php"]), 200, ua, "notr")
        for alt, sablon in pay:
            t += timedelta(seconds=rng.randint(2, 25))
            ekle(t, ip, v["sayfa"] + sablon.replace("{n}", str(rng.randint(10, 999))),
                 rng.choice([200, 403, 500, 404]), ua, "saldiri", alt)
    return _bitir(olaylar, saldirganlar, kul)


def _ssh(rng, v: dict) -> dict:
    bas = u.gun(rng) + timedelta(hours=rng.randint(0, 2), minutes=rng.randint(0, 59))
    sunucu = v["sunucu"]
    kul: set = set()
    olaylar = []
    sayac = {"pid": rng.randint(1500, 3000)}

    def pid():
        sayac["pid"] += rng.randint(3, 40)
        return sayac["pid"]

    def port():
        return rng.randint(32768, 60999)

    def ekle(t, surec, metin, etiket, alt=""):
        olaylar.append((t, u.ssh_satiri(t, sunucu, surec, metin), etiket, alt))

    def an(bas_sn=0, son_sn=4 * 3600):
        return bas + timedelta(seconds=rng.randint(bas_sn, son_sn))

    # CRON
    for _ in range(rng.randint(8, 14)):
        t = an()
        olaylar.append((t, f"{u.syslog_zamani(t)} {sunucu} CRON[{pid()}]: pam_unix(cron:session): session opened "
                           f"for user root(uid=0) by (uid=0)", "mesru", ""))
    # çalışanlar
    calisanlar = u.isimler(rng, rng.randint(6, 9))
    yazim_hatali = rng.choice(calisanlar)
    hatali = set(rng.sample(calisanlar, 3))
    for i, ad in enumerate(calisanlar):
        ip, uid = _ip(rng, kul, v["ag"]), 1001 + i
        kalan_hata = 3 if ad in hatali else 0
        for _ in range(rng.randint(1, 3)):
            t, p, pt = an(), pid(), port()
            if ad == yazim_hatali:
                ekle(t, p, f"Invalid user {ad}{ad[-1]} from {ip} port {pt}", "mesru", "calisan_yazim")
                ekle(t + timedelta(seconds=2), p, f"Failed password for invalid user {ad}{ad[-1]} from {ip} port {pt} ssh2",
                     "mesru", "calisan_yazim")
                yazim_hatali = None
                t += timedelta(seconds=rng.randint(10, 40))
                p, pt = pid(), port()
            if kalan_hata:
                n = rng.randint(1, kalan_hata)
                kalan_hata -= n
                for _ in range(n):
                    ekle(t, p, f"Failed password for {ad} from {ip} port {pt} ssh2", "mesru", "calisan")
                    t += timedelta(seconds=rng.randint(3, 12))
            ekle(t, p, f"Accepted password for {ad} from {ip} port {pt} ssh2", "mesru")
            ekle(t + timedelta(seconds=1), p, f"pam_unix(sshd:session): session opened for user {ad}(uid={uid}) by (uid=0)",
                 "mesru")
            ekle(t + timedelta(seconds=rng.randint(120, 3000)), p, f"pam_unix(sshd:session): session closed for user {ad}",
                 "mesru")
    # eşiğin altında kalan dış IP (4 deneme)
    ip, t = _ip(rng, kul), an()
    for _ in range(SSH_ESIK - 1):
        t += timedelta(seconds=rng.randint(20, 90))
        ekle(t, pid(), f"Failed password for {rng.choice(['root', 'admin'])} from {ip} port {port()} ssh2",
             "mesru", "esik_alti")

    saldirganlar = []

    def gecerli_dene(ip, t, alt):
        p, pt, kul_adi = pid(), port(), rng.choice(["root", "root", "admin"])
        ekle(t, p, f"Failed password for {kul_adi} from {ip} port {pt} ssh2", "saldiri", alt)
        if rng.random() < 0.3:
            ekle(t + timedelta(seconds=1), p, f"Connection closed by authenticating user {kul_adi} {ip} port {pt} [preauth]",
                 "notr")

    def gecersiz_dene(ip, t, alt):
        p, pt, kul_adi = pid(), port(), rng.choice(_GECERSIZ)
        ekle(t, p, f"Invalid user {kul_adi} from {ip} port {pt}", "notr")
        ekle(t + timedelta(seconds=2), p, f"Failed password for invalid user {kul_adi} from {ip} port {pt} ssh2",
             "saldiri", alt)

    plan = [("root", rng.randint(12, 24), 0), ("invalid", 0, rng.randint(6, 11)),
            ("karisik", rng.randint(2, 3), rng.randint(3, 4)), ("esik", SSH_ESIK, 0)]
    rng.shuffle(plan)
    for alt, n_gecerli, n_gecersiz in plan:
        ip = _ip(rng, kul)
        saldirganlar.append(ip)
        t = an(300, 3 * 3600)
        isler = ["g"] * n_gecerli + ["x"] * n_gecersiz
        rng.shuffle(isler)
        for is_ in isler:
            t += timedelta(seconds=rng.randint(3, 20) if alt == "root" else rng.randint(30, 240))
            (gecerli_dene if is_ == "g" else gecersiz_dene)(ip, t, alt)
    return _bitir(olaylar, saldirganlar, kul)


_GECERSIZ = ["test", "oracle", "ubuntu", "pi", "postgres", "guest", "user", "ftpuser", "git", "support",
             "tomcat", "ansible", "deploy", "hadoop", "nagios", "minecraft"]


def _bitir(olaylar: list, saldirganlar: list, kul: set) -> dict:
    olaylar.sort(key=lambda x: x[0])
    satirlar = [o[1] for o in olaylar]
    etiket = {o[1]: (o[2], o[3]) for o in olaylar}
    ilk = {}
    for s in satirlar:
        for ip in saldirganlar:
            if ip in s and ip not in ilk:
                ilk[ip] = s
    return {"satirlar": satirlar, "etiket": etiket, "saldirganlar": saldirganlar, "ipler": set(kul), "ilk": ilk}


def veri(rng, kod: str) -> dict:
    v = _VAKA[kod]
    d = _ssh(rng, v) if v["tur"] == "ssh" else _web(rng, v)
    saldiri = [s for s in d["satirlar"] if d["etiket"][s][0] == "saldiri"]
    if sorted(_ref_bul(kod, d["satirlar"])) != sorted(saldiri):
        raise RuntimeError("referans kural ile etiketler uyuşmuyor")
    ai = _ai_bul(kod, d["satirlar"])
    if any(d["etiket"][s][0] != "saldiri" for s in ai):
        raise RuntimeError("AI kuralı zararsız satır işaretliyor")
    d["n_saldiri"], d["n_ai"] = len(saldiri), len(ai)
    return d


# ----------------------------------------------------------------------------- senaryo

def _ip_sayisi(v: dict, d: dict, ip: str) -> int:
    if v["tur"] == "ssh":
        return sum(1 for s in d["satirlar"] if "Failed password" in s and ip in s)
    return sum(1 for s in d["satirlar"] if ip in s)


def _saat(satir: str) -> str:
    return re.search(r"(\d\d:\d\d:\d\d) ", satir).group(1)


def uret(rng):
    v = rng.choice(VAKALAR)
    m = musteri(v["kod"])
    for _ in range(40):
        tohum = rng.randint(1, 10**9)
        d = veri(random.Random(tohum), v["kod"])
        kacan = d["n_saldiri"] - d["n_ai"]
        if d["n_ai"] > 0 and kacan > 0 and kacan != d["n_ai"]:
            break
    gercek = list(d["saldirganlar"])
    hayali = _ip(rng, set(d["ipler"]))
    listelenen = gercek + [hayali]
    rng.shuffle(listelenen)
    ilk_ip = min(gercek, key=lambda ip: d["satirlar"].index(d["ilk"][ip]))
    ip1, ip2 = rng.sample(gercek, 2)
    dogru = {ip: _ip_sayisi(v, d, ip) for ip in (ip1, ip2)}
    tum = {ip: sum(1 for s in d["satirlar"] if ip in s) for ip in (ip1, ip2)}
    yanlis_ip = rng.choice([ip1, ip2])
    diger_ip = ip2 if yanlis_ip == ip1 else ip1
    while True:
        ai_sayi = dogru[yanlis_ip] + rng.choice([-1, 1]) * rng.randint(3, 9)
        if ai_sayi >= 3 and ai_sayi not in (dogru[yanlis_ip], dogru[diger_ip], tum[yanlis_ip]):
            break
    iddia = {ip1: dogru[ip1], ip2: dogru[ip2]}
    iddia[yanlis_ip] = ai_sayi
    log = v["log"]
    if v["tur"] == "ssh":
        sayi_ne = "başarısız giriş (`Failed password`) sayısı"
        on, birim = "", "başarısız giriş denemesi (`Failed password`) yapılmıştır"
        sayi_yontem = f"Sadece `Failed password` satırlarını say: `grep 'Failed password' {log} | grep -c <ip>`."
        sayi_komut = "grep 'Failed password' {log} | grep -c {ip}"
    else:
        sayi_ne = "toplam istek (log satırı) sayısı"
        on, birim = "toplam ", "istek gelmiştir"
        sayi_yontem = f"`grep -c <ip> {log}` o IP'nin geçtiği satır (istek) sayısını verir."
        sayi_komut = "grep -c {ip} {log}"
    ozet = {
        "ilk_ip": ilk_ip, "ilk_saat": _saat(d["ilk"][ilk_ip]), "listelenen": listelenen,
        "iddialar": [(ip1, iddia[ip1]), (ip2, iddia[ip2])], "on": on, "birim": birim,
        "gercek": gercek, "ai_sayi": ai_sayi, "diger_dogru": dogru[diger_ip], "tum_satir": tum[yanlis_ip],
    }
    return {
        "vaka": v["vaka"], "kod": v["kod"], "tohum": tohum, "ozet": ozet,
        "n_saldiri": d["n_saldiri"], "n_ai": d["n_ai"],
        "metin": {
            "musteri": m["ad"], "sahne": v["sahne"], "log": log, "ilk_ip": ilk_ip,
            "ozet_ipler": " ".join(listelenen), "sayi_ne": sayi_ne, "sayi_yontem": sayi_yontem,
            "sayi_komut1": sayi_komut.format(log=log, ip=ip1), "sayi_komut2": sayi_komut.format(log=log, ip=ip2),
            "kontrol_komut": v["kontrol_komut"], "kontrol_sonra": v["kontrol_sonra"],
            "yontem": v["yontem"], "neredeyse": v["neredeyse"],
            "kural_cozum": "Örnek `kural.py`:\n\n```\n" + KOD_REF[v["kod"]].rstrip() + "\n```",
        },
        "cevaplar": {"hayali_ip": hayali, "dogru_sayi": dogru[yanlis_ip], "kacan": d["n_saldiri"] - d["n_ai"]},
    }


def _ozet_md(s: dict, v: dict) -> str:
    o = s["ozet"]
    hedef = f"`{v['hedef']}`"
    satirlar = [
        f"# Olay Özeti — {s['metin']['musteri']} ({v['sistem']})", "",
        "> Hazırlayan: SOC Asistanı (yapay zekâ) · Durum: **TASLAK** · Analist onayı: bekleniyor",
        f"> Kaynak: `{v['log']}`", "",
        "## Yönetici özeti", "", v["yonetici"], "",
        "## Bulgular", "",
        f"1. Saldırgan trafiğinin ilk kaydı: saat {o['ilk_saat']}, kaynak {o['ilk_ip']}.",
        f"2. Saldırgan IP adresleri: {', '.join(o['listelenen'])}.",
        f"3. {o['iddialar'][0][0]} adresinden {o['on']}{o['iddialar'][0][1]} {o['birim']}.",
        f"4. {o['iddialar'][1][0]} adresinden {o['on']}{o['iddialar'][1][1]} {o['birim']}.",
        f"5. En çok hedeflenen {v['hedef_tur']}: {hedef}.", "",
        "## Tespit kuralı", "",
        "Ekteki `ai_kural.py`, bu olaydaki **tüm** saldırı satırlarını yakalayacak şekilde yazılmış ve test edilmiştir.",
        "",
        "## Öneri", "",
        "Yukarıdaki IP adresleri güvenlik duvarında engellenmeli, kural izleme sistemine eklenmelidir.", "",
    ]
    return "\n".join(satirlar)


def yaz(lab: Path, s: dict) -> None:
    v = _VAKA[s["kod"]]
    d = veri(random.Random(s["tohum"]), s["kod"])
    u.yaz(lab / v["log"], "\n".join(d["satirlar"]) + "\n")
    u.yaz(lab / "ai_ozet.md", _ozet_md(s, v))
    u.yaz(lab / "ai_kural.py", KOD_AI[s["kod"]].lstrip("\n"), mod=0o755)
    u.yaz(lab / "OKUBENI.txt",
          f"{s['metin']['musteri']} — {v['sistem']} olayı (kurgusal veri)\n\n"
          f"{v['log']:<28}: olay gecesinin ham logu (asıl kaynak)\n"
          f"{'ai_ozet.md':<28}: SOC asistanının (yapay zekâ) yazdığı olay özeti. TASLAK, doğrulanmadı\n"
          f"{'ai_kural.py':<28}: SOC asistanının yazdığı tespit kuralı. TASLAK, doğrulanmadı\n\n"
          "SOC asistanı kurumun kendi sunucusunda çalışan, onaylı bir araçtır. Bu log müşteri verisi\n"
          "içerir: internetteki onaysız sohbet botlarına yapıştırılmaz (KVKK).\n\n"
          "SOC tanımı (kuralın yakalaması gereken satırlar):\n"
          f"  {v['tanim']}\n\n"
          f"Kullanım : python3 ai_kural.py {v['log']}\n"
          "Çıktı    : yakalanan log satırları, olduğu gibi (satır başına bir tane)\n\n"
          "Kuralı düzeltirken AI'ın taslağını bozma; kopyala ve kopyayı düzelt:\n"
          "  cp ai_kural.py kural.py\n"
          "Kontrol  : cevap <görev no>  (oyun kural.py'yi bu logda ve hiç görmediği yeni bir logda dener)\n")


# ----------------------------------------------------------------------------- kural denetimi

def _olc(calistir: bt.Calistirici, yol: Path, d: dict, v: dict, gorunen: str) -> Sonuc | None:
    c = calistir(str(yol))
    nasil = calistir.goster(gorunen)
    cokme = calistir.cokme(c)
    if cokme:
        return Sonuc(False, f"`{nasil}` çalışırken: {cokme}")
    etiket = {s.strip(): e for s, e in d["etiket"].items()}
    bulunan = set()
    for x in (x.strip() for x in c.stdout.splitlines()):
        if not x:
            continue
        if x in etiket:
            bulunan.add(x)
            continue
        for satir in etiket:           # "ALARM: <satır>" gibi önekli çıktıya da izin ver
            if satir in x:
                bulunan.add(satir)
                break
    if not bulunan:
        return Sonuc(False, f"`{nasil}` çıktısında logdan tek bir satır bulamadım. Kural, yakaladığı log satırlarını "
                     "olduğu gibi yazmalı (`print(satir, end=\"\")`)." + bt.ozet(c))
    sirali = [s.strip() for s in d["satirlar"]]
    saldiri = [s for s in sirali if etiket[s][0] == "saldiri"]
    kacan = [s for s in saldiri if s not in bulunan]
    yanlis = [s for s in sirali if etiket[s][0] == "mesru" and s in bulunan]
    if not kacan and len(yanlis) <= FP_SINIR:
        return None
    parca = [f"`{nasil}`: {len(saldiri)} saldırı satırından {len(saldiri) - len(kacan)} tanesini yakaladın, "
             f"{len(kacan)} tanesi kaçtı (yanlış negatif); {len(yanlis)} zararsız satırı işaretledin (yanlış pozitif)."]
    if kacan:
        for alt, n in Counter(etiket[s][1] for s in kacan).most_common():
            parca.append(f"Kaçan: {n} satır, {v['aciklama'].get(alt, alt)}")
        parca.append(f"Örnek kaçan satır:\n      {kacan[0][:160]}")
    if len(yanlis) > FP_SINIR:
        for alt, n in Counter(etiket[s][1] for s in yanlis).most_common():
            parca.append(f"Yanlış pozitif: {n} satır, {v['aciklama'].get(alt) or 'sıradan, zararsız trafik'}")
        parca.append(f"Örnek yanlış işaretlenen satır:\n      {yanlis[0][:160]}")
        parca.append("Kural masumu da işaretliyorsa fazla geniştir: gerçek alarmlar gürültüde kaybolur.")
    return Sonuc(False, "\n    ".join(parca), yakin=len(kacan) < len(saldiri))


def _kural_denetle(b: Baglam, calistir: bt.Calistirici) -> Sonuc:
    s = b.senaryo
    v = _VAKA[s["kod"]]
    hata = bt.kullanim_denetle(calistir)
    if hata:
        return Sonuc(False, hata, yakin=True)
    lab_log = Path(b.lab) / v["log"]
    if not lab_log.is_file():
        return Sonuc(False, f"{v['log']} yok. Lab'ı bozduysan `sifirla` ile yeniden kur.")
    d = veri(random.Random(s["tohum"]), s["kod"])
    sonuc = _olc(calistir, lab_log, d, v, v["log"])
    if sonuc:
        return sonuc
    yeni = veri(random.Random(), s["kod"])
    fd, ad = tempfile.mkstemp(prefix="hy_yeni_", suffix=".log")
    os.close(fd)
    gecici = Path(ad)
    try:
        gecici.write_text("\n".join(yeni["satirlar"]) + "\n", encoding="utf-8")
        sonuc = _olc(calistir, gecici, yeni, v, str(gecici))
        if sonuc:
            sonuc.mesaj += ("\n    (Bu, hiç görmediğin yeni bir logdu. Kural bu olaya özel IP ya da satır değil, "
                            "SOC tanımındaki genel mantığı uygulamalı.)")
            return sonuc
    finally:
        gecici.unlink(missing_ok=True)
    return Sonuc(True, "Kuralın hem bu logda hem hiç görmediği yeni bir logda tüm saldırı satırlarını yakaladı ve "
                       "zararsız trafiğe dokunmadı. AI taslak yazdı, sen ölçtün ve düzelttin: imza artık senin.")


# ----------------------------------------------------------------------------- sık hatalar

def _ip_hata(g, beklenen, b):
    o = b.senaryo["ozet"]
    log = b.senaryo["metin"]["log"]
    if g in o["gercek"]:
        return (f"{g} logda gerçekten geçiyor (`grep -c {g} {log}` sıfırdan büyük). Sen, logda **hiç** geçmeyen, "
                "AI'ın uydurduğu IP'yi arıyorsun.")
    if g not in o["listelenen"]:
        return "Bu IP özetin saldırgan listesinde yok. `ai_ozet.md`'deki 'Saldırgan IP adresleri' satırına bak."
    return None


def _sayi_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    o = b.senaryo["ozet"]
    if n == o["ai_sayi"]:
        return "Bu, AI'ın iddiası; logda kendin say. Doğrulamanın anlamı, sayıyı ham veriden yeniden üretmektir."
    if n == o["diger_dogru"]:
        return "Bu IP'nin sayısı özetle uyuşuyor, yani o iddia doğru. Yanlış olan öbür IP'nin iddiası."
    if b.senaryo["kod"] == "ferahbank" and n == o["tum_satir"]:
        return ("Bu, IP'nin geçtiği **tüm** satırlar (`Invalid user`, `Connection closed` dahil). Özet yalnızca "
                "`Failed password` satırlarından söz ediyor; onları say.")
    return None


def _kacan_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s = b.senaryo
    if n == s["n_ai"]:
        return "Bu, AI kuralının **yakaladığı** satır sayısı. Soru kaçırdığını soruyor: doğru sayıdan bunu çıkar."
    if n == s["n_saldiri"]:
        return "Bu, toplam saldırı satırı sayısı. AI kuralının yakaladıklarını bundan çıkar."
    return None


# ----------------------------------------------------------------------------- test çözücüsü

def coz(lab: Path, s: dict) -> dict:
    log = s["metin"]["log"]
    ssh = s["kod"] == "ferahbank"
    # 1: özetteki IP'leri logda say; sıfır çıkan halüsinasyondur
    hayali = ""
    for ip in sh("grep 'Saldırgan IP' ai_ozet.md | grep -oE '([0-9]+\\.){3}[0-9]+'", lab).split():
        if sh(f"grep -c {ip} {log}", lab) == "0":
            hayali = ip
    # 2: sayı iddialarını logla karşılaştır
    dogru_sayi = ""
    for satir in sh("grep -E '^[34]\\. ' ai_ozet.md", lab).splitlines():
        mm = re.search(r"([\d.]+) adresinden \D*(\d+)", satir)
        ip, iddia = mm.group(1), int(mm.group(2))
        komut = f"grep 'Failed password' {log} | grep -c {ip}" if ssh else f"grep -c {ip} {log}"
        gercek = int(sh(komut, lab))
        if gercek != iddia:
            dogru_sayi = str(gercek)
    # 4: kuralı düzelt (oyuncunun yapacağı gibi: kopyala, düzelt)
    sh("cp ai_kural.py kural.py", lab)
    bt.betik_yaz(lab / "kural.py", KOD_REF[s["kod"]])
    # 5: iki kuralı aynı logda çalıştırıp farkı al
    dogru = int(sh(f"python3 kural.py {log} | wc -l", lab))
    ai = int(sh(f"python3 ai_kural.py {log} | wc -l", lab))
    cozum = {1: hayali, 2: dogru_sayi, 4: "", 5: str(dogru - ai)}
    return sec_doldur(cozum, GOREVLER, lab, s)


# ----------------------------------------------------------------------------- adımlar ve görevler

ADIMLAR = [
    Adim("Önce harita", """
Bugün yapay zekâyı (AI) bir **analist aracı** olarak kullanıyoruz: SOC asistanı ham logu okuyup bir olay
özeti ve bir tespit kuralı yazdı. Senin işin, bu iki taslağı ham veriyle karşılaştırmak. Klasörde ne var?
""", komut="cat OKUBENI.txt", sonra="""
Üç şey var: **ham log** (asıl kaynak), AI'ın **özeti** ve AI'ın **kuralı**. Altın kural: özet ile log
çelişirse haklı olan her zaman logdur. Asistanın kurum içinde, onaylı bir araç olduğuna da dikkat et;
müşteri logu internetteki rastgele bir sohbet botuna yapıştırılmaz.
"""),
    Adim("AI'ın özeti", """
Dil modelleri metni akıcı ve **emin** bir dille yazar; ama bu, yazdıklarının doğru olduğu anlamına gelmez.
Modelin kaynakta olmayan bir bilgiyi gerçekmiş gibi üretmesine **halüsinasyon** denir. Özeti oku ve her
maddeyi "bunu logda nasıl kontrol ederim?" diye düşün:
""", komut="cat ai_ozet.md", sonra="""
Beş bulgu, bir kural iddiası, bir öneri. Hiçbirinin yanında kaynak satır yok. Bir olay raporunda her
iddia ham veriye geri götürülebilmeli; götüremiyorsan o iddia henüz **bulgu değil, tahmindir**.
"""),
    Adim("Ham log", """
Şimdi asıl kaynağa bakalım. İlk satırlar logun biçimini gösterir: zaman, IP, istek ya da olay:
""", komut="head -3 <<log>>"),
    Adim("Bir iddiayı doğrula", """
Özetin ilk bulgusu saldırının ne zaman ve hangi IP'den başladığını söylüyor. `grep -m1 X dosya`, X'in geçtiği
**ilk** satırı gösterir:
""", komut="grep -m1 <<ilk_ip>> <<log>>", sonra="""
Satırdaki saat, özetteki saatle aynı mı? Aynıysa bu iddia doğrulandı. Diğer iddialar için de aynı yöntem:
`grep -c IP dosya` bir IP'nin kaç satırda geçtiğini sayar. Sonuç **0** ise o IP bu logda hiç yok.

**Hacker gözüyle:** Var olmayan bir IP'yi engellemek kimseyi durdurmaz; üstelik raporu okuyan herkesin
gerçek saldırgan yerine hayali birini aramasına yol açar.
"""),
    Adim("AI'ın kuralı", """
**Tespit kuralı**, logda saldırıya benzeyen satırları otomatik bulan bir desen ya da küçük bir programdır.
İki tür hatası olur: saldırıyı **kaçırmak** (yanlış negatif) ve masum satırı saldırı diye **işaretlemek**
(yanlış pozitif). AI'ın kuralını oku:
""", komut="cat ai_kural.py", sonra="""
Kod düzgün görünüyor, yorumunda "test edildi" yazıyor. Ama "test edildi" de bir iddiadır. Kuralı
OKUBENI.txt'deki **SOC tanımıyla** karşılaştır: tanımda olup kodda olmayan bir şey var mı?
"""),
    Adim("Kuralı çalıştır", """
Kuralın kaç satır yakaladığını görelim. `wc -l` satır sayar:
""", komut="python3 ai_kural.py <<log>> | wc -l", sonra="""
Bu sayı tek başına bir şey söylemez; **gerçek** saldırı satırı sayısıyla karşılaştırılmalı.
"""),
    Adim("Tanımla karşılaştır", """
Kuralın gözünden kaçabilecek satırlara kabaca bakalım:
""", komut="<<kontrol_komut>>", sonra="""
<<kontrol_sonra>>
"""),
    Adim("Taslağı koru, kopyayı düzelt", """
AI'ın taslağını yerinde değiştirme: neyi düzelttiğini sonradan gösterebilmek için orijinal kalsın. Bir
kopya al; düzeltmeyi kopyada yapacaksın (`nano kural.py`):
""", komut="cp ai_kural.py kural.py", sonra="""
`kural.py` şu an AI'ınkiyle aynı, yani aynı hataları taşıyor. Düzeltince `python3 kural.py <<log>> | wc -l`
ile iki kuralın sonucunu karşılaştırabilirsin.
"""),
]

GOREVLER = [
    Gorev("`ai_ozet.md`'deki saldırgan IP listesinde, ham logda **hiç geçmeyen** bir IP var: AI onu uydurmuş. "
          "Hangisi?",
          IP("hayali_ip", sik_hatalar=_ip_hata),
          ("Özette listelenen her IP logda gerçekten geçiyor mu?",
           "`grep -c IP <<log>>` bir IP'nin kaç satırda geçtiğini sayar; 0 çıkan IP logda yok.",
           "Hepsini tek seferde dene: `for ip in <<ozet_ipler>>; do echo $ip $(grep -c $ip <<log>>); done`"),
          puan=30, baslik="Uydurma IP"),
    Gorev("`ai_ozet.md` iki IP için <<sayi_ne>> veriyor; bu iki iddiadan **biri yanlış**. Yanlış olan iddianın "
          "logdaki **gerçek** değeri kaç?",
          Sayi("dogru_sayi", sik_hatalar=_sayi_hata),
          ("Özetin 3. ve 4. bulgularındaki sayıları ham logda kendin say.",
           "<<sayi_yontem>>",
           "`<<sayi_komut1>>` ve `<<sayi_komut2>>`: özetle uyuşmayanın gerçek değerini yaz."),
          puan=30, baslik="Yanlış sayı"),
    Gorev("Özette logda hiç geçmeyen bir IP'nin olması, bir olay raporu için ne anlama gelir?",
          Secmeli([
              ("Halüsinasyon: model kaynakta olmayan bir bilgiyi emin bir dille üretmiştir",
               "Doğru. Model 'bilmiyorum' demek yerine makul görünen bir değer üretebilir. Bu yüzden her iddia ham "
               "veriyle doğrulanır."),
              ("Log silinmiştir: saldırgan izini temizlemiş, IP'yi yalnızca model görebilmiştir",
               "Yanlış. Model yalnızca kendisine verilen logu okudu; logda olmayanı 'görmüş' olamaz. Silinmiş kayıt "
               "şüphesi varsa bunu başka kaynaklarla (güvenlik duvarı, yedek log) kanıtlaman gerekir."),
              ("Önbellek hatası: model başka bir müşterinin gerçek logundaki IP'yi hatırlamıştır",
               "Yanlış. Böyle bir varsayıma dayanak yok; açıklama daha basit: model uydurdu. Rapora girmeden ayıklanır."),
              ("Yanlış pozitif: kural zararsız bir satırı saldırı diye işaretlemiş demektir",
               "Yanlış. Yanlış pozitif, kuralın **var olan** masum bir satırı işaretlemesidir; burada logda öyle "
               "bir satır hiç yok."),
          ], dogru=0),
          ("Logda olmayan bir bilgi rapora nasıl girer?",
           "Dil modellerinin akıcı ama kaynaksız bilgi üretmesinin bir adı var.",
           "Cevap: modelin uydurması (halüsinasyon)."),
          puan=20, baslik="Halüsinasyon"),
    Gorev("`ai_kural.py`'yi `kural.py` olarak kopyala ve düzelt: `python3 kural.py <<log>>`, OKUBENI.txt'deki SOC "
          "tanımına uyan **bütün** saldırı satırlarını yazsın, zararsız satırlara dokunmasın. Oyun kuralını hem bu "
          "logda hem hiç görmediği yeni bir logda çalıştırıp kaçan ve yanlış işaretlenen satırları sayacak.",
          bt.BetikKontrol("kural.py", _kural_denetle, "<<kural_cozum>>", tur="python", zaman_asimi=30),
          ("OKUBENI.txt'deki SOC tanımını `ai_kural.py`'deki desenle satır satır karşılaştır. Tanımda olup kodda "
           "olmayan ne?",
           "<<yontem>>",
           "<<neredeyse>>"),
          puan=60, baslik="Kuralı düzelt"),
    Gorev("AI'ın kuralı (`ai_kural.py`) bu logdaki saldırı satırlarından **kaç tanesini kaçırıyor**?",
          Sayi("kacan", sik_hatalar=_kacan_hata),
          ("AI'ın yakaladığı satır sayısını, gerçek saldırı satırı sayısıyla karşılaştır.",
           "Düzelttiğin kural gerçek sayıyı verir: iki kuralı aynı logda çalıştırıp çıktılarını `wc -l` ile say.",
           "`python3 kural.py <<log>> | wc -l` eksi `python3 ai_kural.py <<log>> | wc -l`"),
          puan=30, baslik="Kaçan satırlar"),
    Gorev("Mert: \"Özet de kural da hazır, olduğu gibi müşteriye yollayalım; bu AI'lar artık benden iyi yazıyor.\" "
          "SOC'ta AI çıktısıyla çalışmanın doğru yolu hangisi?",
          Secmeli([
              ("AI taslağı yazar, analist ham veriyle doğrular, onayı ve imzayı insan verir",
               "Doğru. AI hız kazandırır; doğruluk sorumluluğu ve imza analistte kalır."),
              ("Model kendinden emin yazdıysa ve biçim düzgünse, çıktı doğrudan gönderilir",
               "Yanlış. Bu özet de çok emin ve düzgündü; yine de iki bulgusu yanlıştı. Emin dil doğruluk kanıtı değildir."),
              ("Hata yaptığı görüldüğüne göre SOC'ta AI hiçbir iş için kullanılmamalıdır",
               "Yanlış. Taslak, özet ve kural fikri için çok zaman kazandırır. Sorun AI'ın kendisi değil, doğrulamasız kullanımıdır."),
              ("AI alarmları kendisi kapatsın; analist yalnızca kapatılanlara arada göz atsın",
               "Yanlış. Bu, AI'a aşırı yetki vermektir: kaçırdığı saldırı satırları gibi hatalar sessizce kapanır."),
          ], dogru=0),
          ("Bu bölümde AI'ın iki taslağı da hatalıydı. Peki hiç işe yaramadı mı?",
           "AI'ın hız kazandırdığı yer ile insanın vazgeçilmez olduğu yeri ayır.",
           "Cevap: taslak, doğrulama, insan onayı."),
          puan=20, baslik="Doğru iş akışı"),
    Gorev("Gece vardiyasında Deniz yorgun: \"Logu internetteki ücretsiz bir sohbet botuna yapıştırıp özetletsem "
          "daha hızlı olur.\" Logda müşterilerin IP adresleri ve kullanıcı adları var. Doğru yaklaşım hangisi?",
          Secmeli([
              ("Onaylı kurum aracı kullanılır; müşteri verisi onaysız servise gitmez",
               "Doğru. Log kişisel veri içerir (KVKK). Onaysız dış servise yapıştırmak veriyi kurum dışına aktarmaktır; "
               "kurumun onayladığı, sözleşmesi ve kuralları belli araç kullanılır."),
              ("Servis konuşmaları kaydetmediğini söylüyorsa log rahatlıkla yapıştırılabilir",
               "Yanlış. Servisin vaadi, kurumun veri işleme onayı ve sözleşmesi yerine geçmez."),
              ("Yalnızca IP'leri silmek yeter; kullanıcı adları kişisel veri sayılmaz",
               "Yanlış. Kullanıcı adı da bir kişiyi belirleyebilir; kişisel veridir."),
              ("Log saldırganın bıraktığı izdir; müşteri verisi sayılmaz, paylaşılabilir",
               "Yanlış. Saldırı satırlarının arasında meşru müşterilerin kayıtları da var."),
          ], dogru=0),
          ("Log kimin verisini içeriyor?",
           "KVKK, kişisel verinin kurum dışına aktarılmasını kurallara bağlar.",
           "Cevap: onaylı araç; onaysız dış servise müşteri verisi yok."),
          puan=20, baslik="Veri nereye gider"),
]

SEVIYE = Seviye(
    kimlik="c18b06", cilt=18, bolum=6, baslik="AI Yazdı, Sen Doğrula: Özet ve Tespit Kuralı",
    brifing="""
<<sahne>>

Deniz ekranını sana çeviriyor: "Gece logu kurumun onaylı SOC asistanına verdik; bir olay özeti ve bir tespit
kuralı yazdı. İkisi de çok emin konuşuyor." Mert hemen atılıyor: "Bence direkt müşteriye yollayalım, bu AI
benden hızlı yazıyor!"

Selin gülümsüyor: "Hızlı yazıyor; doğru mu yazıyor, onu sen söyleyeceksin. Özetteki her iddiayı ham logda
kontrol et, kuralı ölç ve düzelt. AI taslak yazar, imzayı insan atar."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz,
    kapanis="""
AI'ın özeti iki yanlışla, kuralı da kaçırdığı satırlarla geldi; ikisi de son derece emin bir dille yazılmıştı.
Dersi şu: AI çıktısı bir **taslaktır**, kanıt değil. Her iddia ham veriye geri götürülür, her kural tanımla ve
yeni veriyle ölçülür. Saldırgan gözüyle bakınca: harfleri karıştırmak, `../`'yi kodlamak ya da kullanıcı adını
değiştirmek, kontrol edilmemiş bir kuralın altından geçmenin en ucuz yoludur. Savunmacı için: AI'a alarm
kapatma yetkisi verme, müşteri verisini onaysız servise taşıma, imzayı insan atsın.
""",
    gercek_hayat="""
- **Mata v. Avianca (ABD, 2023):** Avukatlar, ChatGPT'nin uydurduğu ve gerçekte var olmayan mahkeme kararlarını
  dilekçeye koydu; mahkeme avukatlara yaptırım uyguladı. Doğrulanmamış AI çıktısının klasik örneği. Önlem: her
  iddia için kaynağı (bizde log satırı) aç ve kendin gör.
- **Samsung (2023):** Çalışanların gizli kaynak kodunu ve iç bilgileri ChatGPT'ye yapıştırdığı ortaya çıkınca şirket,
  üretken AI araçlarının kullanımını kısıtladı. Müşteri logları da aynı kategoride: yalnızca kurumun onayladığı
  araçlara girer (KVKK).
- **OWASP Top 10 for LLM Applications (2025):** Listede "Misinformation" (halüsinasyon dahil, yanlış bilgi) ve
  "Excessive Agency" (aşırı yetki) ayrı riskler olarak yer alır. Anthropic'in Kasım 2025'te yayımladığı, AI ile
  yürütülen bir casusluk kampanyasını anlatan raporunda da modelin zaman zaman bulguları abarttığı ve çalışmayan
  kimlik bilgileri gibi veriler uydurduğu belirtildi: saldırganlar bile AI çıktısını doğrulamak zorunda kaldı.
""",
    sure_hedef_dk=35,
)
