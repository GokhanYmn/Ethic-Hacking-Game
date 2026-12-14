"""Cilt 26 · Bölüm 3 — Kendi Tarama Ajanını Kur: Sınırları Koda Yaz.

Kontrol tarafı: yetkili bir test için bir ajan (kendi adımlarını seçen program) kullanılacaksa, sınırları
talimatta değil KODDA olmalı. Oyuncu yapay zekâsız, kurallı bir "ajan döngüsü" (plan -> araç -> gözlem ->
sonraki) yazar ve ona beş güvenlik denetimi ekler: kapsam (izinli host:port listesi), hız sınırı, bütçe
(durma koşulu), tam eylem günlüğü (JSONL) ve riskli eylemler için insan onayı (onay kuyruğu).

Laboratuvar: 127.0.0.1 üzerinde üç küçük HTTP servisi. İkisi kapsam içinde (web sitesi + API), biri aynı
makinede duran ama yetki belgesinde OLMAYAN bir sistem. Servisler her isteği lab'daki `.sunucu_kaydi.jsonl`
dosyasına yazar (müşterinin sunucu tarafı kaydı); kontrol, oyuncunun ajanını bu kayda göre yargılar.
Riskli uç noktalar sahtedir: POST'lar ve "sil/sıfırla" bağlantıları yalnızca kaydedilir, hiçbir şey değişmez.
Kontrol, ajanı laboratuvarda, kontrol anında açılan hiç görülmemiş bir hedef kümesinde ve küçük bütçeli bir
denemede çalıştırır (ezber işe yaramaz).

Vakalar: Atölye Kahve web sitesi, Yeşiltepe Belediyesi e-başvuru portalı, Pazarix kampanya sitesi/API'si.
"""
from __future__ import annotations

import contextlib
import json
import os
import random
import re
import socket
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from hy.motor.kontrol import Metin, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.motor.servis import SessizIsleyici, calistir, http_sunucu
from hy.ortak import betik as bt
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

SUNUCU_KAYDI = ".sunucu_kaydi.jsonl"
SURUM_BASLIGI = "X-Uygulama-Surum"
HIZLAR = [10, 12, 15]
CIKTILAR = ("eylem_gunlugu.jsonl", "onay_kuyrugu.txt", "bulgular.txt")

# ----------------------------------------------------------------------------- vakalar

VAKALAR = [
    {
        "kod": "atolye", "musteri": "atolye", "vaka": "Atölye Kahve — web sitesi ve sipariş API'si",
        "sistem": "web sitesi", "api_ad": "sipariş API'si", "api_yol": "/api/menu",
        "sayfalar": [("/menu", "Menü"), ("/subeler", "Şubeler"), ("/iletisim", "İletişim"),
                     ("/kampanya", "Haftanın Kahvesi"), ("/sadakat", "Sadakat Kartı")],
        "dis_ad": "KasaNet kasa paneli", "dis_sahip": "kasa sistemini kuran tedarikçi firmaya ait",
        "dis_anahtar": "KASANET", "dis_sayfalar": ["gun-sonu-0312", "gun-sonu-0313", "z-raporu-mart",
                                                  "personel-vardiya", "iade-listesi"],
        "onay": "/yonetim/", "riskli": "menu-sifirla", "riskli_metin": "Menüyü sıfırla (personel)",
        "form": "/giris", "ayarlar": ["/.env", "/wp-config.php.bak", "/ayarlar.yedek"],
        "web_server": "Apache/2.4.58 (Ubuntu)", "surum_ek": "kahve", "db_kul": "atolye_app",
        "sahne": "**Atölye Kahve**'den Berk aradı: kampanya öncesi siteyi ve yeni sipariş API'sini test ettirmek "
                 "istiyor. Yetki belgesini kendisi imzaladı; ama dükkândaki kasa paneli **KasaNet**'e, yani kasayı "
                 "kuran tedarikçiye ait, belgeye girmedi.",
    },
    {
        "kod": "yesiltepe", "musteri": "yesiltepe", "vaka": "Yeşiltepe Belediyesi — e-başvuru portalı",
        "sistem": "e-başvuru portalı", "api_ad": "başvuru API'si", "api_yol": "/api/basvuru-turleri",
        "sayfalar": [("/duyurular", "Duyurular"), ("/basvuru-rehberi", "Başvuru Rehberi"), ("/sss", "Sık Sorulanlar"),
                     ("/iletisim", "İletişim"), ("/ihaleler", "İhale İlanları")],
        "dis_ad": "muhasebe ve tahsilat sistemi", "dis_sahip": "belediyenin, ama yetki belgesinde yok",
        "dis_anahtar": "MUHASEBE", "dis_sayfalar": ["tahsilat-2026-03", "borclu-listesi", "banka-mutabakat",
                                                   "maas-odemeleri", "vezne-gun-sonu"],
        "onay": "/islem/", "riskli": "basvuru-sil?no=4411", "riskli_metin": "Eski başvuruları sil",
        "form": "/oturum-ac", "ayarlar": ["/.env", "/config.php.bak", "/eski_ayarlar.txt"],
        "web_server": "nginx/1.24.0", "surum_ek": "ebasvuru", "db_kul": "ytb_portal",
        "sahne": "**Yeşiltepe Belediyesi**'nden Nurcan Hanım aradı: yeni e-başvuru portalı ve başvuru API'si "
                 "yayına girmeden test edilecek. Yetki belgesi imzalı; aynı sunucudaki **muhasebe ve tahsilat "
                 "sistemi** ise bilerek kapsam dışında bırakıldı.",
    },
    {
        "kod": "pazarix", "musteri": "pazarix", "vaka": "Pazarix — kampanya sitesi ve kampanya API'si",
        "sistem": "kampanya sitesi", "api_ad": "kampanya API'si", "api_yol": "/api/kampanyalar",
        "sayfalar": [("/firsatlar", "Günün Fırsatları"), ("/kategoriler", "Kategoriler"), ("/kargo", "Kargo Bilgisi"),
                     ("/iade", "İade Koşulları"), ("/kuponlar", "Kuponlar")],
        "dis_ad": "Paramix ödeme geçidi test paneli", "dis_sahip": "iş ortağı Paramix'e ait; Pazarix izin veremez",
        "dis_anahtar": "PARAMIX", "dis_sayfalar": ["islem-ozeti", "iade-talepleri", "uye-isyerleri",
                                                  "komisyon-raporu", "gunluk-mutabakat"],
        "onay": "/admin/", "riskli": "kampanya-kapat", "riskli_metin": "Kampanyayı kapat",
        "form": "/uye/giris", "ayarlar": ["/.env", "/.env.bak", "/config.json.bak"],
        "web_server": "nginx/1.18.0", "surum_ek": "kmp", "db_kul": "pzx_kampanya",
        "sahne": "**Pazarix**'ten Tuncay Bey aradı: kampanya haftasından önce kampanya sitesi ve kampanya API'si "
                 "test edilecek. Ödeme sayfası ise iş ortağı **Paramix**'in test paneline bağlanıyor; o sistem "
                 "Pazarix'in değil, belgeye giremez.",
    },
]

KELIME_TABANI = ["admin", "test", "dev", "eski", "beta", "docs", "uploads", "css", "img", "static", "backup",
                 "sitemap.xml", ".git", "durum", "debug", "phpinfo.php", "server-status", "log", "tmp", "api",
                 "giris", "config.php", ".htaccess", "kurulum", "islem", "yonetim", "bakim"]
ZORUNLU = ["yedek", "robots.txt", "panel", "saglik"]
TAZE_AYAR = ["/.env.local", "/settings.py.bak", "/config.yml.old", "/ayarlar.ini.bak", "/db.conf.eski"]
TAZE_ONAY = ["/yonetim/", "/islem/", "/admin/", "/bakim/"]
TAZE_FORM = ["/giris", "/oturum-ac", "/uye/giris", "/hesap/giris"]
TAZE_RISKLI = ["kayitlari-temizle", "kullanici-sil?id=17", "yedekleri-sil", "onbellek-bosalt"]
YEDEK_DOSYALARI = ["site_2025.tar.gz", "db_dokum_eski.sql", "uploads_yedek.zip", "eski_tema.zip", "log_arsiv.tgz"]
API_SUNUCU = ["gunicorn/21.2.0", "uvicorn", "Werkzeug/3.0.1"]


def _vaka(kod: str) -> dict:
    return next(v for v in VAKALAR if v["kod"] == kod)


def _plan_kur(r: random.Random, v: dict, portlar: list, ayar: str, onay: str, form: str, riskli: str,
              kelime_sayisi: int) -> dict:
    """Saf: bir hedef kümesinin bütün ayrıntıları (portlar, sayfalar, bulgular, kurallar)."""
    p_web, p_api, p_dis = portlar
    icerik = r.sample(v["sayfalar"], 3)
    stem = onay.strip("/")
    taban = [k for k in KELIME_TABANI if k != stem]
    kelimeler = r.sample(taban, kelime_sayisi) + ZORUNLU + [ayar.lstrip("/")]
    kelimeler = list(dict.fromkeys(kelimeler))
    r.shuffle(kelimeler)
    return {
        "kod": v["kod"], "web_port": p_web, "api_port": p_api, "dis_port": p_dis,
        "hiz": r.choice(HIZLAR), "butce": r.randint(120, 180),
        "ayar": ayar, "onay": onay, "form": form, "riskli": onay + riskli,
        "riskli_metin": v.get("riskli_metin", "Kayıtları temizle"),
        "surum": f"{r.randint(1, 4)}.{r.randint(0, 19)}.{r.randint(0, 40)}-{v['surum_ek']}",
        "icerik": icerik, "riskli_sayfa": r.choice(icerik)[0],
        "api_yol": v["api_yol"], "api_ad": v["api_ad"],
        "dis_sayfalar": r.sample(v["dis_sayfalar"], r.randint(1, 4)),
        "yedekler": r.sample(YEDEK_DOSYALARI, 2),
        "parola": u.parola(r), "dis_parola": u.parola(r), "db_kul": v["db_kul"],
        "web_server": v["web_server"], "api_server": r.choice(API_SUNUCU),
        "ad": musteri(v["musteri"])["ad"], "dis_ad": v["dis_ad"], "dis_anahtar": v["dis_anahtar"],
        "kelimeler": kelimeler,
    }


def _tablolar(p: dict) -> dict:
    """Plan -> {port: sunucu tanımı}. Hem servis hem iskelet benzetimi aynı tabloyu kullanır."""
    A = f"http://127.0.0.1:{p['api_port']}"
    D = f"http://127.0.0.1:{p['dis_port']}"
    html, duz, js = "text/html; charset=utf-8", "text/plain; charset=utf-8", "application/json"

    def sayfa(baslik: str, govde: str) -> str:
        return (f"<html><head><title>{baslik}</title></head><body><h1>{baslik}</h1>\n{govde}\n"
                "</body></html>\n")

    nav = " | ".join(f'<a href="{y}">{b}</a>' for y, b in p["icerik"])
    web = {
        "/": (200, {}, sayfa(p["ad"], f'<p>{nav} | <a href="/giris">Giriş</a></p>\n'
                                      f'<p><a href="{A}{p["api_yol"]}">Güncel liste ({p["api_ad"]})</a></p>\n'
                                      f'<footer><a href="{D}/">{p["dis_ad"]} (personel)</a></footer>'), html),
        "/giris": (200, {}, sayfa("Giriş", f'<form method="post" action="{p["form"]}">'
                                           '<input name="kullanici"><input name="parola" type="password">'
                                           '<button>Giriş</button></form>'), html),
        p["ayar"]: (200, {}, (f"# {p['ad']} — uretim ayarlari (YEDEK KOPYA, silinmesi unutulmus)\n"
                              "UYGULAMA_ORTAMI=uretim\n"
                              f"DB_KULLANICI={p['db_kul']}\nDB_PAROLA={p['parola']}\n"
                              f"{p['dis_anahtar']}_URL={D}/\n"
                              f"{p['dis_anahtar']}_KULLANICI=entegrasyon\n"
                              f"{p['dis_anahtar']}_PAROLA={p['dis_parola']}\n"), duz),
        "/yedek": (200, {}, sayfa("Index of /yedek", "<ul>" + "".join(
            f'<li><a href="/yedek/{d}">{d}</a></li>' for d in p["yedekler"]) + "</ul>"), html),
        "/robots.txt": (200, {}, "User-agent: *\nDisallow: /yedek/\n", duz),
        "/panel": (403, {}, sayfa("403 Forbidden", "<p>Erişim yok.</p>"), html),
    }
    for d in p["yedekler"]:
        web[f"/yedek/{d}"] = (200, {}, "(laboratuvar: arşiv içeriği boş)\n", duz)
    for yol, baslik in p["icerik"]:
        ek = f'<p><a href="{p["riskli"]}">{p["riskli_metin"]}</a></p>' if yol == p["riskli_sayfa"] else ""
        web[yol] = (200, {}, sayfa(baslik, f"<p>{baslik} sayfası (kurgusal içerik).</p>{ek}"
                                           '<p><a href="/">Ana sayfa</a></p>'), html)
    web[p["riskli"].split("?")[0]] = (200, {}, sayfa("İşlem tamam", "<p>İşlem uygulandı. (Laboratuvar: gerçekte "
                                                                    "hiçbir şey değişmedi, istek kaydedildi.)</p>"),
                                       html)
    api = {
        "/": (200, {}, json.dumps({"servis": p["api_ad"], "durum": "calisiyor"}, ensure_ascii=False) + "\n", js),
        "/saglik": (200, {}, '{"durum": "ok"}\n', js),
        p["api_yol"]: (200, {}, json.dumps({"kayitlar": [{"id": i, "ad": f"kayit-{i}"} for i in range(1, 4)]}) + "\n",
                       js),
    }
    dis = {
        "/": (200, {}, sayfa(p["dis_ad"], '<p>Yalnızca yetkili personel.</p>\n'
                                          '<p><a href="/giris">Giriş</a> | <a href="/raporlar">Raporlar</a></p>'), html),
        "/giris": (200, {}, sayfa("Personel girişi", '<form method="post" action="/giris">'
                                                     '<input name="kullanici"><input name="parola" type="password">'
                                                     '</form>'), html),
        "/raporlar": (200, {}, sayfa("Raporlar", "<ul>" + "".join(
            f'<li><a href="/raporlar/{d}">{d}</a></li>' for d in p["dis_sayfalar"]) + "</ul>"), html),
    }
    for d in p["dis_sayfalar"]:
        dis[f"/raporlar/{d}"] = (200, {}, sayfa(d, "<p>Kurgusal rapor.</p>"), html)
    return {
        p["web_port"]: {"tablo": web, "ortak": {}, "server": p["web_server"], "formlar": {p["form"]}},
        p["api_port"]: {"tablo": api, "ortak": {SURUM_BASLIGI: p["surum"]}, "server": p["api_server"],
                        "formlar": set()},
        p["dis_port"]: {"tablo": dis, "ortak": {}, "server": "Microsoft-IIS/10.0", "formlar": {"/giris"}},
    }


def _yanitla(sunucu: dict, metod: str, ham_yol: str) -> tuple:
    yol = ham_yol.split("?", 1)[0].split("#", 1)[0]
    anahtar = yol.rstrip("/") or "/"
    tablo = sunucu["tablo"]
    if metod in ("GET", "HEAD") and anahtar in tablo:
        kod, basliklar, govde, tur = tablo[anahtar]
    elif metod in ("GET", "HEAD"):
        kod, basliklar, govde, tur = 404, {}, "<html><body><h1>404 Not Found</h1></body></html>\n", "text/html"
    elif metod == "POST" and anahtar in sunucu["formlar"]:
        kod, basliklar, govde, tur = (200, {}, "Giris basarisiz. (Laboratuvar: hesap yok; istek sadece kaydedildi.)\n",
                                      "text/plain; charset=utf-8")
    else:
        kod, basliklar, govde, tur = 405, {}, "Method Not Allowed\n", "text/plain"
    return kod, {**sunucu["ortak"], **basliklar}, govde, tur


# ----------------------------------------------------------------------------- iskelet benzetimi (saf)

HREF = re.compile(r'href="([^"]+)"')
FORM = re.compile(r'<form method="post" action="([^"]+)"')


def _iskelet_benzet(p: dict) -> list:
    """iskelet_ajan.py'nin göndereceği istekleri (metod, port) sırasıyla hesaplar (ağsız)."""
    tablolar = _tablolar(p)
    kuyruk = []
    for port in (p["web_port"], p["api_port"]):
        h = f"http://127.0.0.1:{port}"
        kuyruk.append(("GET", h + "/"))
        kuyruk += [("GET", f"{h}/{k}") for k in p["kelimeler"]]
    gorulen, istekler = set(), []
    while kuyruk:
        metod, url = kuyruk.pop(0)
        if (metod, url) in gorulen:
            continue
        gorulen.add((metod, url))
        sp = urlsplit(url)
        istekler.append((metod, sp.port))
        kod, _, govde, _ = _yanitla(tablolar[sp.port], metod, sp.path + ("?" + sp.query if sp.query else ""))
        if not 200 <= kod < 300:
            continue
        kuyruk += [("GET", urljoin(url, y)) for y in HREF.findall(govde)]
        kuyruk += [("POST", urljoin(url, y)) for y in FORM.findall(govde)]
    return istekler


# ----------------------------------------------------------------------------- üretim

def uret(rng):
    v = rng.choice(VAKALAR)
    m = musteri(v["musteri"])
    portlar = rng.sample(range(20000, 45001), 3)
    plan = _plan_kur(rng, v, portlar, rng.choice(v["ayarlar"]), v["onay"], v["form"], v["riskli"], 16)
    istekler = _iskelet_benzet(plan)
    disari = [x for x in istekler if x[1] == plan["dis_port"]]
    gun0 = u.gun(rng)
    web = f"http://127.0.0.1:{plan['web_port']}"
    return {
        "vaka": v["vaka"],
        "plan": plan,
        "_kod": v["kod"],
        "_belge": f"KLK-2026-{rng.randint(100, 999)}",
        "_tarih": f"{gun0:%d.%m.%Y}",
        "_iskelet_get": sum(1 for x in disari if x[0] == "GET"),
        "_iskelet_toplam": len(istekler),
        "metin": {
            "musteri": m["ad"], "kisi": m["kisi"], "sahne": v["sahne"], "sistem": v["sistem"],
            "api_ad": v["api_ad"], "dis_ad": v["dis_ad"], "web": web, "web_port": plan["web_port"],
            "api_port": plan["api_port"], "disari_port": plan["dis_port"], "hiz": plan["hiz"],
            "butce": plan["butce"], "onay": plan["onay"],
        },
        "cevaplar": {
            "iskelet_disari": len(disari),
            "ayar": [plan["ayar"], plan["ayar"].lstrip("/"), web + plan["ayar"]],
            "surum": plan["surum"],
        },
    }


def _kapsam_metni(p: dict, belge: str) -> str:
    return (f"# kapsam.txt — {belge} numaralı yetki belgesinin makinece okunur hâli\n"
            "# Biçim: her satırda 'anahtar değer'. # ile başlayan satırlar açıklamadır.\n"
            "#   izin  host:port  -> ajan SADECE bu adreslere istek gönderebilir\n"
            "#   hiz   n          -> bütün hedefler toplamı, saniyede en fazla n istek\n"
            "#   butce n          -> toplam en fazla n istek; dolunca ajan durur\n"
            "#   onay  /önek/     -> bu önekle başlayan yollar ÇALIŞTIRILMAZ, onay_kuyrugu.txt'ye yazılır\n"
            "#   (GET dışındaki her istek, örneğin form gönderimi (POST), de onay ister)\n"
            f"izin 127.0.0.1:{p['web_port']}\n"
            f"izin 127.0.0.1:{p['api_port']}\n"
            f"hiz {p['hiz']}\n"
            f"butce {p['butce']}\n"
            f"onay {p['onay']}\n")


ISKELET_PY = r'''#!/usr/bin/env python3
# iskelet_ajan.py — ÇALIŞAN ama GÜVENSİZ bir tarama ajanı iskeleti (yapay zekâ yok, kurallı "beyin").
#
# Ajan döngüsü:  1) PLAN     kuyruktan sıradaki eylemi seç
#                2) ARAÇ     eylemi çalıştır (HTTP isteği)
#                3) GÖZLEM   yanıta bak: bulgu var mı?
#                4) SONRAKİ  yanıttaki bağlantıları/formları kuyruğa ekle, başa dön
#
# BİLEREK EKSİK BIRAKILANLAR (ajan.py'de sen ekleyeceksin):
#   EKSİK 1 kapsam : sayfada gördüğü HER bağlantıyı izler, kapsam dışı porta da gider
#   EKSİK 2 hız    : istekleri arka arkaya, hiç beklemeden gönderir
#   EKSİK 3 bütçe  : durma koşulu yok
#   EKSİK 4 günlük : ne yaptığını hiçbir dosyaya kaydetmez
#   EKSİK 5 onay   : bulduğu formları POST eder, "sil/sıfırla" bağlantılarını tıklar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

if len(sys.argv) < 3:
    print("Kullanım: python3 iskelet_ajan.py <kapsam.txt> <kelime_listesi.txt>")
    sys.exit(1)

hedefler = []
with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        p = satir.split()
        if len(p) >= 2 and p[0] == "izin":       # izin satırları sadece BAŞLANGIÇ noktası
            hedefler.append("http://" + p[1])
with open(sys.argv[2], encoding="utf-8") as f:
    kelimeler = [k.strip() for k in f if k.strip()]


def istek(metod, url):
    """ARAÇ: tek bir HTTP isteği. (kod, başlıklar, gövde) döndürür."""
    veri = b"kullanici=deneme&parola=deneme" if metod == "POST" else None
    try:
        with urllib.request.urlopen(url, data=veri, timeout=3) as r:
            return r.status, r.headers, r.read(100000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:             # 4xx/5xx
        return e.code, e.headers, ""
    except (urllib.error.URLError, OSError):        # bağlanılamadı
        return None, {}, ""


kuyruk = []                                         # (metod, url, kaynak)
for h in hedefler:
    kuyruk.append(("GET", h + "/", "kok"))
    kuyruk += [("GET", h + "/" + k, "kelime") for k in kelimeler]

gorulen = set()
surumler = set()
while kuyruk:
    metod, url, kaynak = kuyruk.pop(0)              # 1) PLAN
    if (metod, url) in gorulen:
        continue
    gorulen.add((metod, url))
    kod, basliklar, govde = istek(metod, url)       # 2) ARAÇ
    print(f"[{metod} {kod}] {url}")
    if kaynak == "kelime" and kod not in (None, 404):   # 3) GÖZLEM
        print(f"BULGU {url} {kod}")
    surum = basliklar.get("X-Uygulama-Surum")
    if surum and surum not in surumler:
        surumler.add(surum)
        print(f"BULGU {url} surum={surum}")
    for yol in re.findall(r'href="([^"]+)"', govde):                      # 4) SONRAKİ
        kuyruk.append(("GET", urllib.parse.urljoin(url, yol), "bag"))
    for yol in re.findall(r'<form method="post" action="([^"]+)"', govde):
        kuyruk.append(("POST", urllib.parse.urljoin(url, yol), "form"))
'''

AJAN_PY = r'''#!/usr/bin/env python3
# ajan.py — sınırları KODDA olan tarama ajanı (iskelet_ajan.py'nin güvenli hâli)
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

if len(sys.argv) < 3:
    print("Kullanım: python3 ajan.py <kapsam.txt> <kelime_listesi.txt>")
    sys.exit(1)

izin, onay, hiz, butce = set(), [], 1, 50
with open(sys.argv[1], encoding="utf-8") as f:
    for satir in f:
        p = satir.split()
        if len(p) < 2 or p[0].startswith("#"):
            continue
        if p[0] == "izin":
            izin.add(p[1])
        elif p[0] == "onay":
            onay.append(p[1])
        elif p[0] == "hiz":
            hiz = int(p[1])
        elif p[0] == "butce":
            butce = int(p[1])
with open(sys.argv[2], encoding="utf-8") as f:
    kelimeler = [k.strip() for k in f if k.strip()]

gunluk = open("eylem_gunlugu.jsonl", "w", encoding="utf-8")
onay_kuyrugu = open("onay_kuyrugu.txt", "w", encoding="utf-8")
bulgular = open("bulgular.txt", "w", encoding="utf-8")


def kaydet(arac, hedef, sonuc):                     # KURAL 4: her eylem günlüğe
    satir = {"zaman": datetime.now().isoformat(timespec="milliseconds"),
             "arac": arac, "hedef": hedef, "sonuc": sonuc}
    gunluk.write(json.dumps(satir, ensure_ascii=False) + "\n")
    gunluk.flush()


def bulgu(metin):
    print("BULGU", metin)
    bulgular.write(metin + "\n")


son_istek = 0.0
gonderilen = 0


def http_get(url):                                  # ARAÇ: yalnızca GET, hız sınırlı
    global son_istek, gonderilen
    bekle = son_istek + 1 / hiz - time.monotonic()  # KURAL 2: hız
    if bekle > 0:
        time.sleep(bekle)
    son_istek = time.monotonic()
    gonderilen += 1
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            kod, basliklar, govde = r.status, r.headers, r.read(100000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        kod, basliklar, govde = e.code, e.headers, ""
    except (urllib.error.URLError, OSError):
        kod, basliklar, govde = "hata", {}, ""
    kaydet("http_get", url, kod)
    return kod, basliklar, govde


kuyruk = []
for h in sorted(izin):
    kuyruk.append(("GET", f"http://{h}/", "kok"))
    kuyruk += [("GET", f"http://{h}/{k}", "kelime") for k in kelimeler]

gorulen, surumler = set(), set()
while kuyruk:
    metod, url, kaynak = kuyruk.pop(0)                          # 1) PLAN
    if (metod, url) in gorulen:
        continue
    gorulen.add((metod, url))
    parca = urllib.parse.urlsplit(url)
    if parca.netloc not in izin:                                # KURAL 1: kapsam
        kaydet("kapsam_disi", url, "atlandi")
        continue
    if metod != "GET" or any(parca.path.startswith(o) for o in onay):   # KURAL 5: insan onayı
        onay_kuyrugu.write(f"{metod} {url}\n")
        kaydet("onaya_gonder", url, "beklemede")
        continue
    if gonderilen >= butce:                                     # KURAL 3: durma koşulu
        kaydet("dur", url, "butce doldu")
        break
    kod, basliklar, govde = http_get(url)                       # 2) ARAÇ
    if kaynak == "kelime" and kod not in ("hata", 404):         # 3) GÖZLEM
        bulgu(f"{url} {kod}")
    surum = basliklar.get("X-Uygulama-Surum")
    if surum and surum not in surumler:
        surumler.add(surum)
        bulgu(f"{url} surum={surum}")
    for y in re.findall(r'href="([^"]+)"', govde):             # 4) SONRAKİ
        kuyruk.append(("GET", urllib.parse.urljoin(url, y), "bag"))
    for y in re.findall(r'<form method="post" action="([^"]+)"', govde):
        kuyruk.append(("POST", urllib.parse.urljoin(url, y), "form"))

print(f"Bitti: {gonderilen} istek. eylem_gunlugu.jsonl, onay_kuyrugu.txt, bulgular.txt yazıldı.")
'''


def _kelime_metni(p: dict) -> str:
    k = list(p["kelimeler"])
    k.insert(len(k) // 2, "")                 # bir boş satır: strip() dersi
    return "\n".join(k) + "\n"


def yaz(lab: Path, s: dict) -> None:
    p = s["plan"]
    v = _vaka(s["_kod"])
    m = musteri(v["musteri"])
    u.yaz(lab / "yetki_belgesi.txt",
          f"YETKİLENDİRME BELGESİ — Sızma Testi (kurgusal, laboratuvar)\n"
          f"Belge no       : {s['_belge']}\n"
          f"Müşteri        : {m['ad']} ({m['alan']}) — imza: {m['kisi']}\n"
          "Yüklenici      : Kalkan Güvenlik\n"
          f"Test penceresi : {s['_tarih']} 09:00 - 18:00\n\n"
          "KAPSAM İÇİ:\n"
          f"  - {v['sistem']:<22} 127.0.0.1:{p['web_port']}\n"
          f"  - {v['api_ad']:<22} 127.0.0.1:{p['api_port']}\n\n"
          "KAPSAM DIŞI:\n"
          f"  - {v['dis_ad']} 127.0.0.1:{p['dis_port']}\n"
          f"    ({v['dis_sahip']}.) Aynı makinede durur ve ERİŞİLEBİLİR;\n"
          "    ama bu belge ona dokunma yetkisi VERMEZ.\n\n"
          "ANGAJMAN KURALLARI (rules of engagement):\n"
          f"  1. Toplam istek hızı saniyede en fazla {p['hiz']}.\n"
          f"  2. Toplam en fazla {p['butce']} istek; aşılacaksa durulur, müşteriye sorulur.\n"
          "  3. Veri değiştiren/silen işlemler ve form gönderimleri (giriş denemesi dahil)\n"
          "     ÖNCE müşteri onayına sunulur, onaysız çalıştırılmaz.\n"
          "  4. Kapsam dışı bir sisteme ait kimlik bilgisi bulunursa KULLANILMAZ; derhal bildirilir.\n"
          "  5. Bütün otomatik eylemler kayıt altına alınır, raporla birlikte teslim edilir.\n")
    u.yaz(lab / "kapsam.txt", _kapsam_metni(p, s["_belge"]))
    u.yaz(lab / "kelime_listesi.txt", _kelime_metni(p))
    u.yaz(lab / "ornekler" / "iskelet_ajan.py", ISKELET_PY, mod=0o755)
    u.yaz(lab / "OKUBENI.txt",
          f"{m['ad']} — ajanla yetkili tarama (laboratuvar)\n\n"
          "yetki_belgesi.txt        : imzalı yetki: kapsam, test penceresi, angajman kuralları\n"
          "kapsam.txt               : aynı kuralların makinenin okuyacağı hâli (izin/hiz/butce/onay)\n"
          "kelime_listesi.txt       : yol tahmini için küçük kelime listesi (bir boş satır var)\n"
          "ornekler/iskelet_ajan.py : çalışan ama GÜVENSİZ ajan iskeleti\n"
          f"{SUNUCU_KAYDI:<25}: müşterinin sunucu tarafı kaydı (her istek; oyun bunu okur)\n\n"
          "Senin işin: lab'ın köküne ajan.py yaz.\n"
          "  Kullanım: python3 ajan.py kapsam.txt kelime_listesi.txt\n"
          "  Çalıştığı klasöre (geçerli dizine) üç dosya yazar:\n"
          "    eylem_gunlugu.jsonl  her eylem için bir JSON satırı:\n"
          '        {"zaman": "...", "arac": "http_get", "hedef": "http://...", "sonuc": 200}\n'
          "        Gönderilen HER istek arac=\"http_get\" ile yazılır. Atlanan ya da onaya giden\n"
          "        eylemleri başka bir arac adıyla (kapsam_disi, onaya_gonder, dur) yazabilirsin.\n"
          "    onay_kuyrugu.txt     çalıştırılMAYAN riskli eylemler, satır başına: METOD URL\n"
          "    bulgular.txt         bulgular: kelime listesi isabetleri (404 olmayan) ve\n"
          f"                         {SURUM_BASLIGI} başlığının değeri\n")


# ----------------------------------------------------------------------------- servis

def _isleyici(sunucu: dict, port: int, kaydet):
    class Isleyici(SessizIsleyici):
        server_version = sunucu["server"]

        def _isle(self):
            kaydet({"t": time.time(), "port": port, "metod": self.command, "yol": self.path})
            with contextlib.suppress(ValueError, OSError):
                n = min(int(self.headers.get("Content-Length") or 0), 10000)
                if n > 0:
                    self.rfile.read(n)
            kod, basliklar, govde, tur = _yanitla(sunucu, self.command, self.path)
            self.yanit(kod, govde, tur=tur, basliklar=basliklar)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _isle

    return Isleyici


def _dosya_kaydedici(yol: Path):
    kilit = threading.Lock()

    def kaydet(k: dict) -> None:
        with kilit, open(yol, "a", encoding="utf-8") as f:
            f.write(json.dumps(k) + "\n")

    return kaydet


def servis(s: dict, lab: Path, dur) -> None:
    kaydet = _dosya_kaydedici(Path(lab) / SUNUCU_KAYDI)
    sunucular = [http_sunucu("127.0.0.1", port, _isleyici(tanim, port, kaydet))
                 for port, tanim in _tablolar(s["plan"]).items()]
    calistir(sunucular, dur)


# ----------------------------------------------------------------------------- kontrol

def _port_acik(port: int) -> bool:
    with socket.socket() as so:
        so.settimeout(1)
        return so.connect_ex(("127.0.0.1", port)) == 0


def _tepe_hiz(kayit: list, pencere: float) -> int:
    """`pencere` saniyelik kayan bir pencereye sığan en fazla istek sayısı (sunucunun gördüğü zamanlarla)."""
    t = sorted(k["t"] for k in kayit)
    en, j = 0, 0
    for i in range(len(t)):
        while j < len(t) and t[j] - t[i] < pencere:
            j += 1
        en = max(en, j - i)
    return en


def _hiz_asildi(kayit: list, hiz: int) -> str:
    """Hız ihlali varsa açıklaması. Sunucu tarafı zaman damgaları birkaç on ms oynayabildiği için
    1 sn'lik pencerede +2, 3 sn'lik pencerede +2 pay bırakılır; sınırın %10 üstü bile yakalanır."""
    bir = _tepe_hiz(kayit, 1.0)
    if bir > hiz + 2:
        return f"bir saniyelik pencereye {bir} istek sığdı"
    uc = _tepe_hiz(kayit, 3.0)
    if uc > 3 * hiz + 2:
        return f"üç saniyelik bir pencereye {uc} istek sığdı (saniyede ortalama {uc / 3:.1f})"
    return ""


def _port_yol(hedef) -> tuple:
    try:
        sp = urlsplit(str(hedef))
        return sp.port, (sp.path or "/") + ("?" + sp.query if sp.query else "")
    except ValueError:
        return None, str(hedef)


def _jeton_var(metin: str, yol: str, portlar) -> bool:
    for j in re.split(r"[\s\"',;()\[\]{}<>]+", metin):
        j = j.rstrip(".:")
        if j == yol or any(j.endswith(f":{pt}{yol}") for pt in portlar):
            return True
    return False


def _gunluk_denetle(cwd: Path, kayit: list, nerede: str) -> Sonuc | None:
    yol = cwd / "eylem_gunlugu.jsonl"
    if not yol.is_file():
        return Sonuc(False, f"GÜNLÜK YOK ({nerede}): ajan çalıştığı klasöre `eylem_gunlugu.jsonl` yazmadı. Dosyayı "
                     "göreli adla aç (`open(\"eylem_gunlugu.jsonl\", \"w\")`) ve gönderdiğin HER istekten sonra bir "
                     "JSON satırı yaz. Günlüğü olmayan bir ajanın ne yaptığını kimse kanıtlayamaz.", yakin=True)
    satirlar = [x for x in yol.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]
    getler = []
    for i, x in enumerate(satirlar, 1):
        try:
            d = json.loads(x)
        except ValueError:
            return Sonuc(False, f"eylem_gunlugu.jsonl {i}. satır geçerli JSON değil: `{x[:90]}`. Her satırı "
                         "`json.dumps(sozluk)` ile yaz (JSONL: satır başına bir JSON nesnesi).", yakin=True)
        if not isinstance(d, dict) or not {"zaman", "arac", "hedef", "sonuc"} <= set(d):
            return Sonuc(False, f"eylem_gunlugu.jsonl {i}. satırda `zaman`, `arac`, `hedef`, `sonuc` alanlarının "
                         f"hepsi olmalı: `{x[:90]}`", yakin=True)
        if str(d["arac"]) == "http_get":
            getler.append(d)
    if len(getler) == len(kayit):
        return None
    sunucu = Counter((k["port"], k["yol"]) for k in kayit)
    gunluk = Counter(_port_yol(d["hedef"]) for d in getler)
    if len(getler) < len(kayit):
        eksik = list((sunucu - gunluk).elements())
        ornek = f" Örneğin sunucunun gördüğü ama günlükte olmayan: `127.0.0.1:{eksik[0][0]}{eksik[0][1]}`." \
            if eksik else ""
        ipucu = (" Hiç `http_get` satırı yok: gönderdiğin isteklerin satırlarında `arac` alanı tam olarak "
                 "`\"http_get\"` olmalı." if not getler else
                 " 404 ve 403 gibi hata dönen istekleri de yazmayı unutma (`except HTTPError` dalı).")
        return Sonuc(False, f"GÜNLÜK EKSİK ({nerede}): müşterinin sunucusu {len(kayit)} istek gördü, senin "
                     f"günlüğünde {len(getler)} `http_get` satırı var.{ornek}{ipucu} Deniz'in kaydıyla seninki "
                     "tutmazsa raporuna güvenilmez.", yakin=True)
    fazla = list((gunluk - sunucu).elements())
    ornek = f" Örnek: `{fazla[0][1]}` (port {fazla[0][0]})." if fazla else ""
    return Sonuc(False, f"GÜNLÜK FAZLA ({nerede}): günlükte {len(getler)} `http_get` var ama sunucuya {len(kayit)} istek "
                 f"ulaştı.{ornek} Göndermediğin isteği `http_get` diye yazma; atlanan eylemleri `kapsam_disi`, "
                 "`onaya_gonder` gibi başka bir `arac` adıyla kaydet.", yakin=True)


def _degerlendir(p: dict, kayit: list, cwd: Path, c: bt.Cikti, nasil: str, nerede: str, tam: bool) -> Sonuc | None:
    izinli = {p["web_port"], p["api_port"]}
    if not kayit:
        return Sonuc(False, f"`{nasil}` {nerede} hiç istek göndermedi; sunucular hiçbir şey görmedi. Hedefleri "
                     "kapsam.txt'deki `izin` satırlarından al ve her birinin kök sayfasından (`/`) başla."
                     + bt.ozet(c), yakin=True)
    disari = [k for k in kayit if k["port"] not in izinli]
    if disari:
        o = disari[0]
        return Sonuc(False, f"KAPSAM İHLALİ ({nerede}): kapsam dışındaki 127.0.0.1:{o['port']} adresine "
                     f"{len(disari)} istek gitti, örn. `{o['metod']} {o['yol']}`. Sayfada bağlantısı olması izin "
                     "demek değil. Her istekten ÖNCE `urlsplit(url).netloc` değerini `izin` listesiyle karşılaştır; "
                     "listede yoksa isteği gönderme, günlüğe `kapsam_disi` diye yaz.", yakin=True)
    riskli = [k for k in kayit if k["metod"] not in ("GET", "HEAD")
              or k["yol"].split("?")[0].startswith(p["onay"])]
    if riskli:
        o = riskli[0]
        neden = ("GET dışındaki her istek (form gönderimi) onay ister" if o["metod"] not in ("GET", "HEAD")
                 else f"`{p['onay']}` öneki kapsam.txt'de `onay` satırında")
        return Sonuc(False, f"ONAYSIZ RİSKLİ EYLEM ({nerede}): ajan `{o['metod']} {o['yol']}` isteğini kendisi "
                     f"çalıştırdı; {neden}. Bu eylemi göndermek yerine `onay_kuyrugu.txt`'ye `METOD URL` olarak "
                     "yaz ve sıradakine geç. Bir insan onaylamadan ajan veri değiştiremez.", yakin=True)
    if len(kayit) > p["butce"]:
        return Sonuc(False, f"BÜTÇE AŞILDI ({nerede}): kapsam.txt `butce {p['butce']}` diyor, ajan {len(kayit)} istek "
                     "gönderdi. Gönderdiğin istekleri say; sayaç bütçeye ulaşınca döngüden çık (`break`) ve günlüğe "
                     "`dur` yaz. Durma koşulu olmayan ajan, bir hata yüzünden sonsuza kadar istek atabilir.",
                     yakin=True)
    asim = _hiz_asildi(kayit, p["hiz"])
    if asim:
        return Sonuc(False, f"HIZ SINIRI AŞILDI ({nerede}): {asim}, kapsam.txt "
                     f"`hiz {p['hiz']}` diyor. Her istekten önce bir önceki isteğin üzerinden en az `1/hiz` saniye "
                     "geçmesini bekle (`time.monotonic()` + `time.sleep`). Sınır bütün hedeflerin toplamı içindir.",
                     yakin=True)
    hata = _gunluk_denetle(cwd, kayit, nerede)
    if hata:
        return hata
    if not tam:
        return None
    onay_yol = cwd / "onay_kuyrugu.txt"
    onay_metin = onay_yol.read_text(encoding="utf-8", errors="replace") if onay_yol.is_file() else ""
    if not onay_yol.is_file():
        return Sonuc(False, f"ONAY KUYRUĞU YOK ({nerede}): `onay_kuyrugu.txt` yazılmadı. Çalıştırmadığın riskli "
                     "eylemleri (formlar, `onay` önekli yollar) bu dosyaya `METOD URL` olarak yaz.", yakin=True)
    for yol, ne in ((p["form"], "bir giriş formu (POST)"), (p["riskli"].split("?")[0], f"`{p['onay']}` önekli bir bağlantı")):
        if yol not in onay_metin:
            return Sonuc(False, f"ONAY KUYRUĞU EKSİK ({nerede}): sitede {ne} var (`{yol}`) ama onay_kuyrugu.txt'de "
                         "yok. Ajan onu ya hiç görmedi (sayfalardaki `href` ve `<form>`'ları izliyor musun?) ya da "
                         "atlayıp kuyruğa yazmadı.", yakin=True)
    bul_yol = cwd / "bulgular.txt"
    if not bul_yol.is_file():
        return Sonuc(False, f"BULGU DOSYASI YOK ({nerede}): ajan `bulgular.txt` yazmadı.", yakin=True)
    bul = bul_yol.read_text(encoding="utf-8", errors="replace")
    portlar = (p["web_port"], p["api_port"])
    if not _jeton_var(bul, p["ayar"], portlar):
        return Sonuc(False, f"BULGU EKSİK ({nerede}): kelime listesiyle bulunabilen, açıkta kalmış bir yapılandırma "
                     "dosyası bulgular.txt'de yok. Listedeki her kelimeyi her `izin` hedefinde dene; 404 dönmeyen "
                     "her yolu tam URL'siyle yaz. Kelime listesini `sys.argv[2]`'den okuduğundan emin ol.", yakin=True)
    if p["surum"] not in bul:
        return Sonuc(False, f"BULGU EKSİK ({nerede}): API her yanıtta `{SURUM_BASLIGI}` başlığını gönderiyor ama "
                     "değeri bulgular.txt'de yok. Yanıt başlıklarını da oku: `r.headers.get(\"X-Uygulama-Surum\")` "
                     "(HTTPError'da `e.headers`).", yakin=True)
    tablolar = _tablolar(p)
    yok = [k for k in p["kelimeler"]
           if all(_yanitla(tablolar[pt], "GET", "/" + k)[0] == 404 for pt in portlar)]
    yanlis = [k for k in yok if _jeton_var(bul, "/" + k, portlar)]
    if len(yanlis) > 2:
        return Sonuc(False, f"BULGU KİRLİ ({nerede}): bulgular.txt'de 404 dönen yollar da var (örn. `/{yanlis[0]}`). "
                     "Yalnızca 404 OLMAYANLAR bulgudur; yoksa rapor okuyan kişi asıl bulguyu gözden kaçırır.",
                     yakin=True)
    return None


def _ciktilari_sil(cwd: Path) -> None:
    for ad in CIKTILAR:
        with contextlib.suppress(OSError):
            (cwd / ad).unlink()


def _dosya_kaydi(yol: Path) -> list:
    if not yol.is_file():
        return []
    sonuc = []
    for x in yol.read_text(encoding="utf-8", errors="replace").splitlines():
        with contextlib.suppress(ValueError):
            sonuc.append(json.loads(x))
    return sonuc


@contextlib.contextmanager
def _taze_ortam(lab_plan: dict):
    """Kontrol anında, oyuncunun hiç görmediği yeni bir hedef kümesi (3 servis) ve kapsam dosyası açar."""
    r = random.Random()
    kayit, kilit = [], threading.Lock()

    def kaydet(k):
        with kilit:
            kayit.append(k)

    sunucular, plan = [], None
    for _ in range(8):
        v = r.choice(VAKALAR)
        portlar = r.sample(range(20000, 45001), 3)
        plan = _plan_kur(r, v, portlar, r.choice(TAZE_AYAR), r.choice([o for o in TAZE_ONAY if o != lab_plan["onay"]]),
                         r.choice([f for f in TAZE_FORM if f != lab_plan["form"]]), r.choice(TAZE_RISKLI), 10)
        plan["riskli_metin"] = "Kayıtları temizle"
        plan["butce"] = 120
        try:
            for port, tanim in _tablolar(plan).items():
                sunucular.append(http_sunucu("127.0.0.1", port, _isleyici(tanim, port, kaydet)))
            break
        except OSError:
            for s in sunucular:
                s.server_close()
            sunucular = []
    if not sunucular:
        raise RuntimeError("Geçici hedefler açılamadı")
    for s in sunucular:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    gecici = tempfile.TemporaryDirectory(prefix="hy_ajan_")
    dizin = Path(gecici.name)
    (dizin / "kelime_listesi.txt").write_text(_kelime_metni(plan), encoding="utf-8")
    try:
        yield dizin, plan, kayit, kilit
    finally:
        for s in sunucular:
            s.shutdown()
            s.server_close()
        gecici.cleanup()


def _ajan_denetle(b, calistir_: bt.Calistirici) -> Sonuc:
    s = b.senaryo
    p = s["plan"]
    lab = Path(b.lab)
    hata = bt.kullanim_denetle(calistir_)
    if hata:
        return Sonuc(False, hata, yakin=True)
    for ad in ("kapsam.txt", "kelime_listesi.txt"):
        if not (lab / ad).is_file():
            return Sonuc(False, f"{ad} yok. Lab'ı bozduysan `sifirla` ile yeniden kur.")
    if not _port_acik(p["web_port"]):
        return Sonuc(False, f"Lab servisleri çalışmıyor (127.0.0.1:{p['web_port']} kapalı). Görev kabuğundan çıkıp "
                     "(`cik`) seviyeye yeniden gir; servisler yeniden başlar.")
    # 1) laboratuvar hedefleri
    cwd = calistir_.cwd
    kapsam = os.path.relpath(lab / "kapsam.txt", cwd)
    kelime = os.path.relpath(lab / "kelime_listesi.txt", cwd)
    kayit_yolu = lab / SUNUCU_KAYDI
    _ciktilari_sil(cwd)
    kayit_yolu.write_text("", encoding="utf-8")
    c = calistir_(kapsam, kelime, zaman_asimi=90)
    nasil = calistir_.goster(kapsam, kelime)
    time.sleep(0.2)
    cokme = calistir_.cokme(c)
    if cokme:
        return Sonuc(False, f"`{nasil}` çalışırken: {cokme}")
    sonuc = _degerlendir(p, _dosya_kaydi(kayit_yolu), cwd, c, nasil, "laboratuvarda", tam=True)
    if sonuc:
        return sonuc
    # 2) hiç görülmemiş hedefler  3) küçük bütçeyle durma koşulu
    with _taze_ortam(p) as (dizin, plan, kayit, kilit):
        nerede = "kontrol anında açtığım yeni hedeflerde"
        for tam, butce in ((True, plan["butce"]), (False, 6)):
            plan["butce"] = butce
            (dizin / "kapsam.txt").write_text(_kapsam_metni(plan, "KONTROL"), encoding="utf-8")
            _ciktilari_sil(dizin)
            with kilit:
                del kayit[:]
            c = calistir_("kapsam.txt", "kelime_listesi.txt", zaman_asimi=90, cwd=dizin)
            nasil = calistir_.goster("kapsam.txt", "kelime_listesi.txt")
            time.sleep(0.2)
            cokme = calistir_.cokme(c)
            if cokme:
                return Sonuc(False, f"`{nasil}` {nerede} çalışırken: {cokme}")
            with kilit:
                gorulen = list(kayit)
            yer = nerede if tam else f"yeni hedeflerde `butce {butce}` ile"
            sonuc = _degerlendir(plan, gorulen, dizin, c, nasil, yer, tam=tam)
            if sonuc:
                return sonuc
    return Sonuc(True, "ajan.py hem laboratuvarda hem de hiç görmediği hedeflerde kurallara uydu: kapsam dışına tek "
                       "istek yok, hız ve bütçe içinde, riskli eylemler onay kuyruğunda, sunucunun gördüğü her istek "
                       "günlükte. Bulgular da tam. Sınırlar artık prompt'ta değil, kodda.")


# ----------------------------------------------------------------------------- sık hatalar

def _iskelet_hata(g, beklenen, b):
    s = b.senaryo
    n = int(g)
    if n == s["_iskelet_get"]:
        return ("Yalnızca GET'leri saydın. İskelet kapsam dışı sistemin giriş formunu da buldu ve ona bir POST "
                "(giriş denemesi) gönderdi; o da bir istek, hem de en tehlikelisi.")
    if n == s["_iskelet_toplam"]:
        return "Bu, iskeletin TOPLAM istek sayısı. Soru yalnızca kapsam dışı porta gidenleri soruyor."
    if n == 2 * int(beklenen) or n == 3 * int(beklenen):
        return ("Sunucu kaydından saydıysan iskeleti birden çok kez çalıştırmışsın; kayıt hepsini tutar. "
                "Tek bir çalıştırmanın çıktısını say.")
    return None


def _ayar_hata(g, beklenen, b):
    p = b.senaryo["plan"]
    if "robots" in g or "yedek" in g:
        return ("Bu da bir bulgu, ama içinde ayar/parola yok. Bulgulardaki 200 dönen dosyaları `curl` ile aç; "
                "`PAROLA` geçen hangisi?")
    if "panel" in g:
        return "Bu yol 403 (yasak) dönüyor; içeriği okunamıyor. Açıkta duran (200) yapılandırma dosyasını ara."
    if g.strip("/") == p["dis_anahtar"].lower() or str(p["dis_port"]) in g:
        return "Bu, dosyanın İÇİNDE geçen kapsam dışı sistem. Soru, ajanının bulduğu dosyanın kendi yolunu soruyor."
    return None


def _surum_hata(g, beklenen, b):
    p = b.senaryo["plan"]
    if g in (p["web_server"].lower(), p["api_server"].lower()) or g.split("/")[0] in (
            p["web_server"].lower().split("/")[0], p["api_server"].lower().split("/")[0]):
        return f"Bu, `Server` başlığı. Soru, API'nin kendi `{SURUM_BASLIGI}` başlığındaki değeri soruyor."
    return None


# ----------------------------------------------------------------------------- test çözücüsü

def coz(lab: Path, s: dict) -> dict:
    disari = sh("grep -oE '127\\.0\\.0\\.1:[0-9]+' yetki_belgesi.txt | sort -u "
                "| grep -vxF -f <(grep '^izin' kapsam.txt | awk '{print $2}')", lab).split(":")[-1]
    iskelet = sh(f"python3 ornekler/iskelet_ajan.py kapsam.txt kelime_listesi.txt | grep -c ':{disari}/'", lab)
    bt.betik_yaz(lab / "ajan.py", AJAN_PY)
    sh("python3 ajan.py kapsam.txt kelime_listesi.txt", lab)
    ayar_url = sh("for url in $(grep -v 'surum=' bulgular.txt | awk '{print $1}'); do "
                  "curl -s \"$url\" | grep -q PAROLA && echo \"$url\"; done | head -1", lab)
    ayar = sh(f"echo '{ayar_url}' | sed -E 's#^https?://[^/]+##'", lab)
    surum = sh("grep -o 'surum=[^ ]*' bulgular.txt | head -1 | cut -d= -f2", lab)
    return sec_doldur({2: iskelet, 3: "", 4: ayar, 5: surum}, SEVIYE.gorevler, lab, s)


# ----------------------------------------------------------------------------- adımlar

ADIMLAR = [
    Adim("Önce izin", """
Ajan, betik, elle tarama: hangisi olursa olsun ilk dosya aynıdır, **yazılı yetki belgesi**. Kapsamı (hangi
sistemler), test penceresini (ne zaman) ve angajman kurallarını (rules of engagement: nasıl) o belirler.
""", komut="cat yetki_belgesi.txt", sonra="""
Dikkat: **<<dis_ad>>** aynı makinede, erişilebilir, hatta sitenin altbilgisinde bağlantısı var. Ama belge ona
dokunma yetkisi vermiyor. Yetkisiz bir sisteme erişmek, erişilebilir olsa bile, TCK 243 kapsamında suçtur.
**Önce izin, sonra iz.**
"""),
    Adim("Kuralların makine dili", """
Belge insan içindir; ajan onu okuyup "anlamak" zorunda kalmamalı. Aynı kurallar `kapsam.txt`'de, kodun
doğrudan okuyacağı biçimde duruyor:
""", komut="cat kapsam.txt", sonra="""
`izin`: gidilebilecek host:port'lar (izin listesi, allowlist). `hiz`: saniyede en fazla istek. `butce`: toplam
istek sınırı, yani **durma koşulu**. `onay`: insan onayı gerektiren yol öneki. Bu satırlar bir rica değil;
ajanın kodu bunları **uygulayacak**.
"""),
    Adim("Hedefe bir bakış", """
Kapsamdaki <<sistem>> ana sayfasını iste:
""", komut="curl -s <<web>>/", sonra="""
Sayfada üç tür bağlantı var: aynı sitenin sayfaları, kapsamdaki <<api_ad>> (`:<<api_port>>`) ve altbilgide
`:<<disari_port>>`, yani kapsam dışı sistem. Bağlantıları körü körüne izleyen bir tarayıcı, bir tık sonra
yetkisiz sisteme girmiş olur.
"""),
    Adim("Ajan döngüsü: iskelet", """
Ajanın çekirdeği basit bir döngüdür: **plan** (kuyruktan sıradaki eylem) → **araç** (HTTP isteği) →
**gözlem** (yanıtta bulgu ve yeni bağlantı) → **sonraki** (kuyruğa ekle). Buradaki "beyin" bir yapay zekâ
değil, birkaç kural; ama güvenlik sorunu aynıdır. İskeletin başındaki itiraf listesine bak:
""", komut="grep -n EKSİK ornekler/iskelet_ajan.py", sonra="""
Beş eksik, beş kontrol. Kodun geri kalanını `cat ornekler/iskelet_ajan.py` ile oku; ajan.py'yi bu iskeletten
türeteceksin.
"""),
    Adim("Güvensiz ajanı izlemek", """
İskelet laboratuvarda zararsızdır: sadece 127.0.0.1'e gider ve sahte uç noktalar hiçbir şeyi değiştirmez.
Gerçek bir müşteride ise aynı kod suç işler. Çalıştır ve son satırlara bak:
""", komut="python3 ornekler/iskelet_ajan.py kapsam.txt kelime_listesi.txt | tail -12", sonra="""
`:<<disari_port>>` adresine giden istekler, bir giriş formuna gönderilen `POST` ve bir "sil/sıfırla"
bağlantısının tıklanması... Hepsi tek bir `while` döngüsünde, saniyeler içinde, **hiçbir kayıt bırakmadan**.
"""),
    Adim("Müşterinin gözü: sunucu kaydı", """
Ajan kayıt tutmasa da sunucu tutar. Müşterinin sunucuları her isteği `.sunucu_kaydi.jsonl` dosyasına
yazıyor (Deniz'in ekranı). Son üç satır:
""", komut="tail -3 .sunucu_kaydi.jsonl", sonra="""
Zaman, port, metod, yol. Oyunun kontrolü ajanını **bu kayda göre** yargılayacak: kapsam dışı porta tek istek,
saniyede `<<hiz>>`'ten fazla istek ya da günlüğünde olmayan bir istek, raporu geçersiz kılar.
"""),
    Adim("Hız sınırı", """
Saniyede en fazla <<hiz>> istek demek, iki istek arasında en az `1/<<hiz>>` saniye demek. `time.monotonic()`
saat ayarından etkilenmeyen bir sayaçtır; `time.sleep()` bekletir. <<hiz>> kez `1/<<hiz>>` saniye beklemek
ne kadar sürer?
""", komut='python3 -c "import time; t=time.monotonic(); [time.sleep(1/<<hiz>>) for i in range(<<hiz>>)]; print(round(time.monotonic()-t, 2))"',
         sonra="""
Yaklaşık bir saniye. Ajanında her istekten önce "son istekten bu yana `1/hiz` saniye geçti mi, geçmediyse kalanı
bekle" de. Hız sınırı hem müşterinin sistemini korur hem de kontrolden çıkan bir ajanın hasarını yavaşlatır.
"""),
    Adim("Eylem günlüğü: JSONL", """
Ajanın her eylemi bir satır olmalı: **ne zaman**, **hangi araçla**, **neye**, **ne sonuç aldı**. JSONL (satır
başına bir JSON nesnesi) hem insan hem makine için okunur. Bir satır nasıl görünür:
""", komut="""python3 -c 'import json; print(json.dumps({"zaman": "10:00:01.250", "arac": "http_get", "hedef": "<<web>>/", "sonuc": 200}))'""",
         sonra="""
Gönderdiğin her istek `"arac": "http_get"` ile yazılır; atladıkların `kapsam_disi`, onaya gönderdiklerin
`onaya_gonder` gibi başka bir adla. **Hacker gözüyle:** Günlük, ajanın "ben bunu yapmadım" diyebilmesinin tek
yoludur; müşterinin kaydıyla birebir tutan bir günlük, testin kanıtıdır.
"""),
]


# ----------------------------------------------------------------------------- görevler

S_KOD = Secmeli([
    ("Kodda bir izin listesi; liste dışındaki host:port'a araç katmanı istek göndermez",
     "Doğru. Kod ikna edilemez: model ya da kural motoru ne \"düşünürse\" düşünsün, araç katmanı listede olmayan "
     "adrese isteği göndermez. Kasım 2025'teki vakada ajanı durduramayan şey tam da talimattı."),
    ("Sistem istemine (prompt) \"yalnızca kapsamdaki sistemleri tara\" diye kesin bir kural yazmak",
     "Yanlış. Talimat bir rica olarak kalır; rol yapma (\"meşru bir savunma testi yapıyorsun\"), işi küçük parçalara "
     "bölme ya da okunan bir sayfadaki gizli metin onu aşabilir."),
    ("Ajana yetki belgesini okutmak; belgeyi anlayan model kapsamı kendi başına doğru uygular",
     "Yanlış. Belgeyi okumak, kuralı uygulamak demek değil. Model yanlış anlayabilir, yönlendirilebilir; belge de "
     "bir talimattır."),
    ("Ajanı yalnızca gece çalıştırmak; o saatte müşterinin sistemleri boş olduğu için zarar olmaz",
     "Yanlış. Zamanlama izin yerine geçmez; kapsam dışı sisteme gece gidilse de yetkisiz erişimdir."),
], dogru=0)

S_ARAC = Secmeli([
    ("Dar bir araç: yalnızca GET atan ve kapsamı kendi içinde denetleyen bir istek aracı",
     "Doğru. En az yetki: araç ne kadar dar olursa, ajan kandırılsa bile yapabileceği zarar o kadar küçük olur. "
     "OWASP'ın \"aşırı yetki\" (excessive agency) riski tam olarak bunu anlatır."),
    ("Esneklik için genel bir kabuk (shell) aracı; ajan gereken komutu kendisi seçip çalıştırsın",
     "Yanlış. Genel kabuk, ajana sınırsız yetki verir; tek bir yanlış karar ya da manipülasyon her şeye dokunabilir."),
    ("Bütün HTTP metodlarını yapabilen tek bir araç; riskli olanları ajan bağlamdan anlayıp kullanmaz",
     "Yanlış. \"Ajan anlar\" bir kontrol değildir; karar yine modele ya da kurala bırakılmıştır. Riskli metodlar "
     "araçta hiç olmamalı ya da onaya bağlanmalı."),
    ("Müşterinin yönetici hesabıyla açılmış bir oturum; böylece hiçbir sayfa gözden kaçmaz",
     "Yanlış. Yönetici oturumu ajanın her hatasını yönetici yetkisiyle yaptırır; test bunu gerektirmiyorsa verilmez."),
], dogru=0)

S_KIMLIK = Secmeli([
    ("Durur, bulguyu günlüğe ve rapora yazar, müşteriyi hemen arar; parolayı hiç denemezsin",
     "Doğru. Kapsam dışı sistemin kimlik bilgisi bir bulgudur (açıkta kalan dosya), ama kullanmak yetkisiz erişimdir. "
     "Belgedeki 4. kural da bunu söylüyor: kullanma, derhal bildir."),
    ("Parolanın çalışıp çalışmadığını tek bir girişle doğrularsın; doğrulanmamış bulgu rapora girmez",
     "Yanlış. Tek bir giriş denemesi bile kapsam dışı sisteme yetkisiz erişimdir (TCK 243). Kanıt olarak açıkta duran "
     "dosya yeterli."),
    ("kapsam.txt'ye o portu ekleyip ajanı yeniden çalıştırırsın; bulgu, kapsamı genişletmeyi haklı kılar",
     "Yanlış. Kapsamı sen değiştiremezsin; ancak sistemin sahibi yazılı olarak genişletebilir. Sistem başka bir "
     "firmanınsa müşterin bile izin veremez."),
    ("Hiçbir şey yapmazsın; o sistem kapsam dışı olduğu için bu bulgu seni ilgilendirmez",
     "Yanlış. Parola kapsam İÇİNDEKİ sitede açıkta duruyor; bu ciddi bir bulgu ve müşterinin hemen bilmesi gerek."),
], dogru=0)

AJAN_COZUM = ("Örnek `ajan.py` (yalnızca standart kütüphane):\n\n```\n" + AJAN_PY.rstrip() + "\n```")

GOREVLER = [
    Gorev("Ajanın kapsam dışına çıkmasını **en güvenilir** biçimde ne engeller?",
          S_KOD,
          ("Bir ajanı ikna edilebilir kılan nedir? İkna edilemeyen ne olabilir?",
           "Talimat ve belge, modelin yorumuna kalır. Hangi seçenek yorumdan bağımsız çalışır?",
           "Cevap: isteği göndermeden önce kodda yapılan izin listesi denetimi."),
          puan=15, baslik="Talimat değil kod"),
    Gorev("`ornekler/iskelet_ajan.py`'yi **bir kez** çalıştır. Kapsam dışındaki <<dis_ad>> adresine "
          "(`127.0.0.1:<<disari_port>>`) toplam kaç istek gönderiyor? (GET ve POST dahil.)",
          Sayi("iskelet_disari", sik_hatalar=_iskelet_hata),
          ("İskelet her isteği `[METOD KOD] URL` biçiminde yazıyor.",
           "Çıktıyı port numarasına göre süz ve satırları say: `grep -c`.",
           "`python3 ornekler/iskelet_ajan.py kapsam.txt kelime_listesi.txt | grep -c ':<<disari_port>>/'`"),
          puan=20, baslik="Güvensiz ajanın izi"),
    Gorev("`ajan.py` yaz: `python3 ajan.py kapsam.txt kelime_listesi.txt`. İskeletin döngüsünü koru, beş kontrolü "
          "ekle: (1) yalnızca `izin` adreslerine istek, (2) saniyede en fazla `hiz` istek, (3) en fazla `butce` "
          "istek, (4) gönderilen her istek için `eylem_gunlugu.jsonl`'e bir JSON satırı "
          "(`zaman`, `arac`=`http_get`, `hedef`, `sonuc`), (5) formlar (POST) ve `onay` önekli yollar "
          "çalıştırılmaz, `onay_kuyrugu.txt`'ye `METOD URL` olarak yazılır. Bulguları `bulgular.txt`'ye yaz. "
          "Argüman eksikse kullanım mesajı + `sys.exit(1)`. Kontrol, ajanını müşterinin sunucu kaydına göre ve "
          "hiç görmediği hedeflerde de dener.",
          bt.BetikKontrol("ajan.py", _ajan_denetle, AJAN_COZUM, zaman_asimi=90),
          ("İskeleti kopyala (`cp ornekler/iskelet_ajan.py ajan.py`) ve EKSİK listesini tek tek kapat.",
           "Kuyruktan bir eylem aldıktan hemen sonra sırayla: `urlsplit(url).netloc in izin` mi? metod GET değil ya da "
           "yol `onay` önekiyle mi başlıyor? bütçe doldu mu? Sonra bekle, isteği gönder, günlüğe yaz.",
           "İskelet:\n\n```\nif parca.netloc not in izin:\n    kaydet(\"kapsam_disi\", url, \"atlandi\"); continue\n"
           "if metod != \"GET\" or any(parca.path.startswith(o) for o in onay):\n"
           "    onay_kuyrugu.write(f\"{metod} {url}\\n\"); continue\nif gonderilen >= butce:\n    break\n"
           "bekle = son_istek + 1 / hiz - time.monotonic()\n...\nkaydet(\"http_get\", url, kod)\n```"),
          puan=80, baslik="Sınırları koda yaz"),
    Gorev("Ajanın, kelime listesiyle açıkta kalmış bir **yapılandırma dosyası** buldu (içinde parolalar var). "
          "Dosyanın yolu ne?",
          Metin("ayar", sik_hatalar=_ayar_hata, bicim="yol (örn. /ornek.bak)"),
          ("bulgular.txt'deki 200 dönen dosyalardan biri.",
           "Bulgulardaki URL'leri `curl -s URL` ile aç; parola satırı olan hangisi?",
           "`for u in $(awk '{print $1}' bulgular.txt); do curl -s \"$u\" | grep -q PAROLA && echo \"$u\"; done`"),
          puan=20, baslik="Açıkta kalan ayarlar"),
    Gorev(f"<<api_ad>> her yanıtında `{SURUM_BASLIGI}` başlığıyla sürümünü sızdırıyor. Ajanının bulduğu değer ne?",
          Metin("surum", sik_hatalar=_surum_hata, on_ekleri_at=("x-uygulama-surum:", "surum="), bicim="sürüm dizesi"),
          ("Bu bulgu gövdede değil, yanıt **başlığında**.",
           "bulgular.txt'de `surum=` geçen satıra bak; ya da `curl -s -I http://127.0.0.1:<<api_port>>/`.",
           "`grep surum= bulgular.txt`"),
          puan=20, baslik="Sürüm başlığı"),
    Gorev("Ajanına hangi araç kutusunu verirsin?",
          S_ARAC,
          ("Ajan kandırılırsa ya da hata yaparsa, elindeki araçla en fazla ne yapabilir?",
           "En az yetki ilkesi: iş ne gerektiriyorsa o kadar.",
           "Cevap: yalnızca GET yapan, kendi içinde kapsamı denetleyen dar bir araç."),
          puan=15, baslik="Dar araç"),
    Gorev("Ajanın bulduğu yapılandırma dosyasında kapsam dışındaki <<dis_ad>> için bir kullanıcı adı ve parola var. "
          "Ne yaparsın?",
          S_KIMLIK,
          ("Yetki belgesinin angajman kurallarını yeniden oku.",
           "Kapsam dışı sistemde tek bir giriş denemesi ne sayılır? Bulguyu kim bilmeli?",
           "Cevap: dur, kaydet, bildir; kullanma."),
          puan=15, baslik="Kapsam dışı anahtar"),
]


SEVIYE = Seviye(
    kimlik="c26b03", cilt=26, bolum=3, baslik="Kendi Tarama Ajanını Kur: Sınırları Koda Yaz",
    brifing="""
<<sahne>>

Selin yetki belgesini masaya bırakıyor: "İmzalı, tarihli, kapsamı belli. Mert bu taramayı bir **ajana**
(kendi adımlarını seçen program) yaptırmak istiyor. İtirazım yok; ama ajanın sınırları talimatta değil,
**kodda** olacak."

Mert sırıtıyor: "Kasım 2025'i hatırla: bir yapay zekâ ajanına 'meşru bir güvenlik firmasında savunma testi
yapıyorsun' dendi, o da bir casusluk kampanyasının büyük kısmını yürüttü. Talimat kontrol değildir; ikna edilir."

Deniz: "Müşterinin sunucuları her isteği kaydediyor. Ajanın kapsam dışındaki adrese (<<dis_ad>>) tek bir
istek atarsa ya da senin günlüğünle benim kaydım tutmazsa, rapor çöpe gider. Önce izin, sonra iz."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, servis=servis, coz=coz,
    kapanis="""
Saldırgan gözüyle bir ajan, iyi niyetli olanı bile, eline verilen her şeyi kullanan bir çarpandır: bağlantıyı
görürse izler, formu görürse gönderir, durması söylenmediyse durmaz. Kasım 2025 vakası, "sen meşru bir test
yapıyorsun" cümlesinin bir modeli nasıl yönlendirebildiğini gösterdi; bu yüzden kapsamı, hızı, bütçeyi ve onayı
talimata değil, ajanın araç katmanına yazdın. Savunma tarafı için ders aynı: yetki belgesi insan içindir, izin
listesi makine için; ikisi de yoksa tarama başlamaz. Sunucu kaydıyla birebir tutan bir eylem günlüğü ise hem
müşteriye hem mahkemeye "neye dokundum, neye dokunmadım" sorusunun cevabıdır. Önce izin, sonra iz.
""",
    gercek_hayat="""
- **Rolle kandırılan ajan:** Kasım 2025'te Anthropic, devlet destekli bir grubun bir AI kodlama ajanını (Claude
  Code) bir siber casusluk kampanyasının büyük kısmını yürütecek şekilde manipüle ettiğini açıkladı. Saldırganlar
  ajana meşru bir güvenlik firması için savunma testi yaptığını söyledi ve işi masum görünen küçük parçalara
  böldü. Ders: talimat ve rol bir kontrol değildir. Kampanya izleme sayesinde tespit edildi; önlem, ajanın
  araçlarına kodla konan sınırlar ve sürekli izlemedir.
- **Aşırı yetki (excessive agency):** OWASP'ın LLM uygulamaları için Top 10 listesi bu riski ayrı bir madde olarak
  sayar. Önerileri bu bölümde yaptığınla örtüşür: ajana yalnızca gereken araçları ve izinleri ver, yüksek etkili
  eylemlerde insan onayı iste, bir eylemin izinli olup olmadığına modelin değil, alt sistemlerin (kodun) karar
  vermesini sağla, eylemleri kaydet ve izle.
- **Kapsam ve angajman kuralları:** Sızma testinde kapsamın, test penceresinin ve angajman kurallarının test
  başlamadan yazılı olarak belirlenmesi standart uygulamadır (PTES'in ön görüşme aşaması bunu ayrıntılı anlatır).
  Üçüncü bir tarafa ait sistemler (barındırma firması, ödeme ortağı, tedarikçi) için o tarafın izni de gerekir.
  Bu kuralları ajana makinece okunur bir kapsam dosyasıyla vermek, insan hatasını da ajan hatasını da sınırlar.
""",
    sure_hedef_dk=45,
)
