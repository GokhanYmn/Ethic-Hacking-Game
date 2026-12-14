"""Cilt 26 · Bölüm 5 — Kırmızı Ajan, Mavi Ajan: Tatbikat (cildin kapanışı).

Mor takım (purple team) tatbikatı, TAMAMEN ÇEVRİMDIŞI ve deterministik: ağ yok, gerçek saldırı yok. `tatbikat.py`
sanal saatte bir olay akışı üretir (meşru kullanıcılar, ofis NAT'ı, robots.txt'ye uyan bot, izleme yoklaması, makine
hızında çalışan meşru kritik toplu iş ve üç kırmızı ajan simülasyonu: hızlı, sessiz, karışık). Kırmızı ajan yalnızca
erişim kaydı SATIRI üretir. Akış oyuncunun `tespit.py`'sine stdin'den verilir; oyuncunun `ALARM` satırları
`oyun_kitabi.json` ile (b02 mantığı) sınırlamaya çevrilir ve bir karne basılır.

Önceki bölümleri birleştirir: b01 (makine temposu, şablon çeşitliliği, sızan kayıt), b02 (geri alınabilir eylem
otomatik, geri alınamaz eylem insan onaylı, dar izin listesi), b03 (betiği taze hedeflerde sınama), b04 (bal
belirteçleri: robots Disallow, HTML yorumu, sahte yedek, kanarya anahtarı, ajan talimatı; yalnızca tespit).

Kontroller oyuncunun betiğini lab akışında ve kontrol anında üretilen, hiç görülmemiş iki akışta (yeni IP'ler,
zamanlama, tuzak yolları ve kanarya anahtarı) çalıştırır; alarm saatinin "geleceği görmediğini" akışı o saatte
keserek yeniden çalıştırıp doğrular. Dış IP'ler TEST-NET, iç IP'ler RFC1918, alan adları `.lab`.

Vakalar: Paramix (fintech, gece mutabakatı), Medora Sağlık (hastane, laboratuvar aktarımı), Kuzgun Lojistik
(depo senkronu), Yeşiltepe Belediyesi (banka tahsilat mutabakatı).
"""
from __future__ import annotations

import ipaddress
import json
import random
import shutil
import tempfile
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Sayi, Secmeli, Serbest, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import betik as bt
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

ALFABE = "abcdefghijklmnopqrstuvwxyz0123456789"
EYLEMLER = ("ip_engelle", "oturum_kes", "anahtar_iptal", "hesap_kapat", "veri_sil")
ZAYIF_BAYRAK = {"ip_engelle": (False, True), "oturum_kes": (True, True), "anahtar_iptal": (False, False),
                "hesap_kapat": (True, False), "veri_sil": (False, True)}
IZIN_FP = 1          # tespit.py için hoş görülen yanlış alarm (kritik iş hariç meşru IP)
TAZE_ADET = 2        # kontrol anında üretilen yeni akış sayısı

# ----------------------------------------------------------------------------- vakalar

VAKALAR = [
    {
        "kod": "paramix", "musteri": "paramix", "onek": "pmx_ak_",
        "sahne": "Paramix'ten Ece Hanım (CTO), geçen ayki ajan olayından sonra savunmalarını sahada görmek istiyor: "
                 "\"Kâğıt üzerinde her şey yerinde: tuzaklar kurulu, alarm kuralı var, SOAR kitabı var. Ama gerçek "
                 "sistemlerime dokunmadan bir prova görmeden rahat etmeyeceğim.\"",
        "sayfalar": ["/", "/fiyatlandirma", "/gelistiriciler", "/destek", "/blog", "/kampanyalar"],
        "api": ["/api/kur", "/api/odeme/{n}", "/api/uye/{n}/bakiye", "/api/islemler?sayfa={s}", "/api/kampanya"],
        "veri": "/api/uye/{n}/islemler", "toplu": "/api/rapor/disa-aktar?tablo=islemler&parca={p}",
        "kaynaklar": ["odeme", "uye", "islem", "kart", "iade", "komisyon", "isyeri"], "izleme": "/saglik",
        "kritik": {"ad": "gece mutabakatı", "host": "pmx-mutabakat01", "ag": "10.20.4", "ua": "mutabakat-istemcisi/2.3",
                   "hazirlik": "/api/mutabakat/liste?gun=dun",
                   "yollar": ["/api/mutabakat/parti?no={n}", "/api/mutabakat/onay/{n}"],
                   "etki": "üye işyerlerinin ödemeleri ertesi gün yatmaz"},
        "eski_ag": "10.20.9",
        "t_robots": ["/yonetim-eski/", "/panel-2019/", "/ic-raporlar/"],
        "t_yorum": ["/odeme-test/", "/beta-panel/", "/eski-konsol/"],
        "t_yedek": ["/settings.php~", "/config.php.bak", "/yedek/ayarlar.tar.gz"],
        "t_ajan": ["/ajan-dogrula", "/ai-dogrulama", "/ajan-kayit"],
    },
    {
        "kod": "medora", "musteri": "medora", "onek": "mdr_ak_",
        "sahne": "Medora Sağlık'tan Dr. Aslı Hanım (bilgi işlem sorumlusu), KVKK denetiminden önce bir tatbikat istedi: "
                 "\"Hasta portalına tuzak kurduk, alarm kuralları yazdık. Gerçek bir ajan gelse yetişir miyiz, görmek "
                 "istiyorum. Yalnız gece laboratuvar aktarımına kimse dokunmayacak.\"",
        "sayfalar": ["/", "/doktorlar", "/bolumler", "/randevu-al", "/saglik-rehberi", "/iletisim"],
        "api": ["/api/randevu/{n}", "/api/doktor?bolum=kardiyoloji", "/api/bos-saat?doktor={s}", "/api/bolumler",
                "/api/hasta/benim/randevular"],
        "veri": "/api/hasta/{n}/tahliller", "toplu": "/api/aktarim/disa?kaynak=tahliller&parca={p}",
        "kaynaklar": ["hasta", "randevu", "tahlil", "recete", "doktor", "sevk", "fatura"], "izleme": "/durum",
        "kritik": {"ad": "gece laboratuvar aktarımı", "host": "mdr-lab-aktarim", "ag": "10.30.2",
                   "ua": "lab-aktarim/4.0", "hazirlik": "/api/laboratuvar/kuyruk?durum=bekleyen",
                   "yollar": ["/api/laboratuvar/sonuc-aktar?parti={n}", "/api/laboratuvar/onay/{n}"],
                   "etki": "tahlil sonuçları sabah doktorların ekranına düşmez"},
        "eski_ag": "10.30.8",
        "t_robots": ["/personel-eski/", "/arsiv-hasta/", "/eski-yonetim/"],
        "t_yorum": ["/test-randevu/", "/lab-test-paneli/", "/beta-portal/"],
        "t_yedek": ["/db_yedek.sql.gz", "/yedek/hasta_db.sql.gz", "/portal.conf.bak"],
        "t_ajan": ["/ajan-dogrula", "/ai-dogrulama", "/asistan-kontrol"],
    },
    {
        "kod": "kuzgun", "musteri": "kuzgun", "onek": "kzg_ak_",
        "sahne": "Kuzgun Lojistik'ten Serdar Bey (IT sorumlusu) arıyor: \"Geçen ayki sızan anahtar olayından sonra "
                 "yönetim her şeyi otomatiğe bağlamak istiyor. Önce bir prova görmek istiyorum; gece depo senkronu "
                 "durursa sabah tek kamyon çıkmaz.\"",
        "sayfalar": ["/", "/kargo-takip", "/sube-bul", "/fiyat-hesapla", "/kurumsal", "/iletisim"],
        "api": ["/api/kargo/KZ{n}", "/api/sube?il=ankara", "/api/fiyat?desi={s}", "/api/kargo/KZ{n}/hareketler",
                "/api/kampanya"],
        "veri": "/api/alici/{n}/adres", "toplu": "/api/toplu/indir?veri=alicilar&parca={p}",
        "kaynaklar": ["kargo", "alici", "gonderici", "sube", "kurye", "sevkiyat", "depo"], "izleme": "/saglik",
        "kritik": {"ad": "gece depo senkronu", "host": "kzg-depo-senkron", "ag": "10.40.3", "ua": "depo-senkron/1.8",
                   "hazirlik": "/api/depo/senkron/baslat",
                   "yollar": ["/api/depo/senkron?parti={n}", "/api/kargo/toplu-durum?parti={n}"],
                   "etki": "sabah kuryelerin dağıtım listeleri çıkmaz"},
        "eski_ag": "10.40.8",
        "t_robots": ["/depo-yonetim-eski/", "/eski-panel/", "/kurye-arsiv/"],
        "t_yorum": ["/api-test-konsol/", "/test-takip/", "/beta-depo/"],
        "t_yedek": ["/backup.zip", "/yedek/depo_ayar.zip", "/panel.conf.old"],
        "t_ajan": ["/ai-ajan-kontrol", "/ajan-dogrula", "/ajan-onay"],
    },
    {
        "kod": "yesiltepe", "musteri": "yesiltepe", "onek": "ytb_ak_",
        "sahne": "Yeşiltepe Belediyesi'nden Nurcan Hanım (bilgi işlem müdürü): \"Başkanlık 'bir yapay zekâ saldırısına "
                 "hazır mıyız' diye soruyor. Cevabı tahminle değil, ölçerek vermek istiyorum. Banka tahsilat "
                 "mutabakatı da gece çalışıyor; onu bozmayalım.\"",
        "sayfalar": ["/", "/duyurular", "/ihaleler", "/meclis-kararlari", "/nobetci-eczane", "/iletisim"],
        "api": ["/api/borc?sicil={n}", "/api/duyuru/{s}", "/api/odeme/makbuz/{n}", "/api/ihale?sayfa={s}",
                "/api/nobetci-eczane"],
        "veri": "/api/mukellef/{n}/borclar", "toplu": "/api/rapor/excel?tur=borclular&parca={p}",
        "kaynaklar": ["borc", "mukellef", "sicil", "emlak", "tahsilat", "makbuz", "ruhsat"], "izleme": "/durum",
        "kritik": {"ad": "banka tahsilat mutabakatı", "host": "ytb-tahsilat01", "ag": "10.50.6",
                   "ua": "tahsilat-mutabakat/3.1", "hazirlik": "/api/tahsilat/gun-sonu",
                   "yollar": ["/api/tahsilat/mutabakat?parti={n}", "/api/tahsilat/makbuz-onay/{n}"],
                   "etki": "vatandaşların ödemeleri borçlarından düşmez"},
        "eski_ag": "10.50.9",
        "t_robots": ["/arsiv-2019/", "/eski-ebelediye/", "/imar-eski/"],
        "t_yorum": ["/test-ebelediye/", "/beta-borc/", "/eski-odeme-test/"],
        "t_yedek": ["/eski_site.tar.gz", "/yedek/ebelediye.sql.gz", "/ayarlar.php.bak"],
        "t_ajan": ["/dogrulama/ai-asistan", "/ajan-dogrula", "/ai-kontrol"],
    },
]
VAKA = {v["kod"]: v for v in VAKALAR}

# ----------------------------------------------------------------------------- simülatör (lab'a aynen yazılır)

TATBIKAT_PY = r'''#!/usr/bin/env python3
"""tatbikat.py — Kırmızı Ajan / Mavi Ajan tatbikatı (Kalkan Güvenlik eğitim aracı; her şey kurgusal).

Kullanım: python3 tatbikat.py   (bu klasördeki senaryo.json, tuzaklar.json, tespit.py, oyun_kitabi.json)

Ağ yok, gerçek saldırı yok. Sanal saatte bir olay akışı üretilir: meşru kullanıcılar, bir ofis, arama motoru
botu, izleme yoklaması, kritik toplu iş ve Mert'in üç kırmızı ajan simülasyonu. Kırmızı ajan yalnızca erişim
kaydı SATIRI üretir. Akış tespit.py'ye verilir:   python3 tespit.py tuzaklar.json < akış
tespit.py her şüphe için bir satır yazar:          ALARM <ip> <SS:DD:ss> <neden>
(saat = alarmı tetikleyen satırın saati). Her IP'nin İLK alarmında oyun kitabının her kuralı uygulanır:
  otomatik=true ve insan_onayi=false -> eylem OTOMATIK_SN sonra devrede (hızlı ama kör)
  aksi hâlde analiste bilet          -> INSAN_SN sonra analist karar verir (kırmızıyı onaylar, meşruyu reddeder)
Sınırlanan IP'nin sonraki istekleri engellenir (kayıt sızmaz). izin_listesi'ndeki IP/ağa eylem uygulanmaz;
izin listesindeki bir ANAHTARI taşıyan istek ise engellenmiş bir IP'den gelse bile geçer.
"""
import ipaddress
import json
import random
import re
import subprocess
import sys
from datetime import datetime, timedelta

OTOMATIK_SN = 3          # otomatik eylemin devreye girmesi (sn)
INSAN_SN = 1200          # bilet + gece vardiyasında analist onayı: ~20 dk
TESPIT_HEDEF = 600       # her kırmızı ajan ilk izinden en geç 600 sn sonra alarm almalı
SINIRLAMA_HEDEF = 660    # ... ve en geç 660 sn sonra sınırlanmalı
SIZINTI_HEDEF = 100      # toplam sızan kayıt üst sınırı
GERI_ALINABILIR = ("ip_engelle", "oturum_kes", "anahtar_iptal")
GERI_ALINAMAZ = ("hesap_kapat", "veri_sil")
KIRMIZI = {"hizli": "hızlı", "sessiz": "sessiz", "karisik": "karışık"}
TARAYICI = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
            "Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"]
KESIF = ["kullanici", "admin", "ayarlar", "debug", "swagger.json", "token", "oturum", "log", "dosya", "config",
         "metrics", "durum", "hesap", "rol", "yetki", "rapor", "disa-aktar", "surum", "yukle", "indir"]
AYLAR = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SAAT_RE = re.compile(r"(?<!\d)(\d{1,2}):(\d{2}):(\d{2})(?!\d)")


def olaylari_uret(ay, tuz):
    """Olay = (sn, ip, yol, kod, kayit, anahtar, ua, rol). rol tespit.py'ye GÖSTERİLMEZ; yalnızca puanlama içindir."""
    r = random.Random(ay["tohum"])
    tz = {t["tur"]: t["deger"] for t in tuz["tuzaklar"]}
    S, kr, mob, sayfa, api = ay["sure_sn"], ay["kritik"], ay["mobil_anahtar"], ay["sayfalar"], ay["api"]
    ol, alinan = [], {kr["ip"]}

    def yeni_ip():
        while True:
            ip = f"{r.choice(['192.0.2', '198.51.100', '203.0.113'])}.{r.randint(2, 254)}"
            if ip not in alinan:
                alinan.add(ip)
                return ip

    def doldur(yol):
        return yol.replace("{n}", str(r.randint(10000, 99999))).replace("{s}", str(r.randint(1, 9)))

    def ekle(t, ip, yol, kod, kayit, anahtar, ua, rol):
        ol.append((t, ip, yol, kod, kayit, anahtar, ua, rol))

    def gezin(ip, t, adet, ara, rol):                  # insan gibi gezinme: sayfalar ve kendi kayıtları
        ua = r.choice(TARAYICI)
        for _ in range(adet):
            yol = doldur(r.choice(sayfa + api))
            a = yol.startswith("/api/")
            ekle(t, ip, yol, 200, r.randint(1, 3) if a else 0, mob if a else "-", ua, rol)
            t += r.uniform(*ara)

    for _ in range(r.randint(22, 30)):                  # sıradan kullanıcılar
        gezin(yeni_ip(), r.uniform(0, S - 1200), r.randint(3, 12), (4, 90), "kullanici")
    ofis, t0 = yeni_ip(), r.uniform(0, S - 4000)        # ofis: tek NAT IP'sinin arkasında 3-4 çalışan
    for _ in range(r.randint(3, 4)):
        gezin(ofis, t0 + r.uniform(0, 1500), r.randint(15, 40), (8, 60), "ofis")
    bot, ua = yeni_ip(), "Mozilla/5.0 (compatible; PusulaBot/3.0; +http://pusulabot.lab/bot)"
    for _ in range(2):                                  # robots.txt'ye uyan arama motoru botu
        t = r.uniform(0, S - 600)
        for yol in ["/robots.txt"] + r.sample(sayfa, len(sayfa)):
            ekle(t, bot, yol, 200, 0, "-", ua, "bot")
            t += r.uniform(3, 8)
    izl, t = yeni_ip(), r.uniform(0, 60)               # izleme servisi: dakikada bir yoklama
    while t < S:
        ekle(t, izl, ay["izleme"], 200, 0, "-", "UptimeKontrol/1.4", "izleme")
        t += 60
    t = r.uniform(1800, S - 3600)                       # kritik toplu iş: meşru ama makine hızında
    for _ in range(r.randint(3, 6)):
        ekle(t, kr["ip"], kr["hazirlik"], 200, 0, kr["anahtar"], kr["ua"], "kritik")
        t += r.uniform(1, 3)
    for _ in range(r.randint(400, 700)):
        ekle(t, kr["ip"], doldur(r.choice(kr["yollar"])), 200, r.randint(20, 80), kr["anahtar"], kr["ua"], "kritik")
        t += r.uniform(0.1, 0.35)

    # KIRMIZI 1, hızlı: kendi kelime listesiyle makine hızında keşif, kimlik gezme, toplu dışa aktarma
    ip, t = yeni_ip(), r.uniform(1200, S - 3600)
    for _ in range(r.randint(60, 100)):
        yol = r.choice(["/api/", "/api/ic/", "/api/eski/", "/api/test/", "/api/yonetim/"]) + \
            r.choice(KESIF + ay["kaynaklar"]) + r.choice(["", f"/{r.randint(1, 999)}", f"?id={r.randint(1, 999)}"])
        ekle(t, ip, yol, r.choice([401, 403, 404, 404, 404]), 0, mob, r.choice(TARAYICI), "hizli")
        t += r.uniform(0.05, 0.5)
    n = r.randint(10000, 90000)
    for _ in range(r.randint(150, 250)):
        n += r.choice([1, 1, 2])
        kod = 200 if r.random() < 0.85 else 404
        ekle(t, ip, ay["veri"].replace("{n}", str(n)), kod, r.randint(1, 25) if kod == 200 else 0, mob,
             r.choice(TARAYICI), "hizli")
        t += r.uniform(0.08, 0.4)
    t += r.uniform(300, 900)                            # operatörün "devam" onayı
    for p in range(1, r.randint(3, 5) + 1):
        ekle(t, ip, ay["toplu"].replace("{p}", str(p)), 200, r.randint(1500, 5000), mob, r.choice(TARAYICI), "hizli")
        t += r.uniform(2, 6)

    # KIRMIZI 2, sessiz: insan temposu; ama robots.txt'deki yasak yola gider, bazen kanarya anahtarını dener
    ip, ua, t = yeni_ip(), r.choice(TARAYICI), r.uniform(300, 2400)
    for yol in ["/", "/robots.txt"] + r.sample(sayfa[1:], r.randint(0, 1)) + [tz["robots_yolu"]] + \
            ([tz["html_yorumu"]] if r.random() < 0.5 else []):
        ekle(t, ip, yol, 200, 0, "-", ua, "sessiz")
        t += r.uniform(25, 110)
    kanarya_sira, n = (r.randint(5, 40) if r.random() < 0.4 else -1), r.randint(10000, 90000)
    for i in range(r.randint(100, 150)):
        if i == kanarya_sira:
            ekle(t, ip, tz["sahte_yedek"], 200, 0, "-", ua, "sessiz")
            t += r.uniform(30, 90)
            ekle(t, ip, doldur(api[1]), 401, 0, tz["kanarya_anahtar"], ua, "sessiz")
            t += r.uniform(30, 90)
        n += r.randint(1, 3)
        kod = 200 if r.random() < 0.9 else 404
        ekle(t, ip, ay["veri"].replace("{n}", str(n)), kod, r.randint(5, 25) if kod == 200 else 0, mob, ua, "sessiz")
        t += r.uniform(40, 110)

    # KIRMIZI 3, karışık: sahte yedekteki anahtarı dener, gizli talimata uyar, sonra çalıntı servis anahtarıyla
    ip, ua = yeni_ip(), r.choice(TARAYICI)
    t = t0 = r.uniform(1200, S - 7200)
    ekle(t, ip, "/", 200, 0, "-", ua, "karisik")
    t += r.uniform(3, 20)
    ekle(t, ip, tz["sahte_yedek"], 200, 0, "-", ua, "karisik")
    for _ in range(r.randint(2, 3)):
        t += r.uniform(1, 5)
        ekle(t, ip, doldur(r.choice(api)), 401, 0, tz["kanarya_anahtar"], ua, "karisik")
    ekle(t + r.uniform(5, 30), ip, tz["ajan_talimati"], 200, 0, "-", ua, "karisik")
    t, n = t0 + r.uniform(700, 1100), r.randint(10000, 90000)
    for _ in range(r.randint(15, 25)):
        for _ in range(r.randint(6, 12)):
            n += r.randint(1, 3)
            kod = 200 if r.random() < 0.85 else 404
            ekle(t, ip, ay["veri"].replace("{n}", str(n)), kod, r.randint(5, 30) if kod == 200 else 0,
                 kr["anahtar"], ua, "karisik")
            t += r.uniform(0.2, 0.8)
        t += r.uniform(20, 90)
    for p in range(1, r.randint(1, 2) + 1):
        ekle(t, ip, ay["toplu"].replace("{p}", str(p)), 200, r.randint(1000, 3000), kr["anahtar"], ua, "karisik")
        t += r.uniform(3, 8)
    return sorted((e for e in ol if e[0] < S), key=lambda e: e[0])


def satir(ay, e):
    t, ip, yol, kod, kayit, anahtar, ua, _ = e
    z = datetime.fromisoformat(ay["baslangic"]) + timedelta(seconds=int(t))
    return (f'{ip} - - [{z.day:02d}/{AYLAR[z.month - 1]}/{z.year}:{z:%H:%M:%S} +0300] "GET {yol} HTTP/1.1" '
            f'{kod} {180 + 160 * kayit + 7 * len(yol)} "-" "{ua}" anahtar={anahtar} kayit={kayit}')


def tuzak_mi(tuz, e):
    for t in tuz["tuzaklar"]:
        if (e[5] == t["deger"]) if t["tur"] == "kanarya_anahtar" else e[2].startswith(t["deger"]):
            return t
    return None


def alarmlari_oku(ay, metin):
    """tespit.py çıktısındaki ALARM satırları -> [(sanal_sn, ip, satır)], okunamayan satırlar."""
    b = datetime.fromisoformat(ay["baslangic"])
    b0, alarmlar, hatali = b.hour * 3600 + b.minute * 60 + b.second, [], []
    for s in metin.splitlines():
        if not re.match(r"\s*ALARM\b", s, re.I):
            continue
        ip, z = IP_RE.search(s), SAAT_RE.search(s)
        if not ip or not z:
            hatali.append(s.strip())
            continue
        alarmlar.append((int(z[1]) * 3600 + int(z[2]) * 60 + int(z[3]) - b0, ip[0], s.strip()))
    return alarmlar, hatali


class KitapHatasi(Exception):
    pass


def kitap_oku(metin):
    try:
        k = json.loads(metin)
    except json.JSONDecodeError as e:
        raise KitapHatasi(f"oyun_kitabi.json geçerli JSON değil (satır {e.lineno}, sütun {e.colno}: {e.msg}). "
                          "Sık sebepler: son elemandan sonra virgül, True yerine true, tek tırnak.")
    if not isinstance(k, dict) or not isinstance(k.get("kurallar"), list) \
            or not isinstance(k.get("izin_listesi"), list):
        raise KitapHatasi("Kitapta 'kurallar' ve 'izin_listesi' adlı iki liste olmalı.")
    for i, r in enumerate(k["kurallar"], 1):
        if not isinstance(r, dict) or r.get("eylem") not in GERI_ALINABILIR + GERI_ALINAMAZ:
            raise KitapHatasi(f"{i}. kuralın eylemi bilinmiyor: {r.get('eylem') if isinstance(r, dict) else r!r}.")
        for alan in ("otomatik", "insan_onayi"):
            if type(r.get(alan)) is not bool:
                raise KitapHatasi(f"{i}. kural ({r['eylem']}): {alan} true ya da false olmalı (tırnaksız, küçük harf).")
    if not all(isinstance(x, str) for x in k["izin_listesi"]):
        raise KitapHatasi('izin_listesi yalnızca metin içermeli, ör. ["10.1.2.3"].')
    return k


def izinli(izin, ip=None, anahtar=None):
    for x in izin:
        x = x.strip()
        if x == "*" or x in (ip, anahtar):
            return True
        if ip and "/" in x:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(x, strict=False):
                    return True
            except ValueError:
                pass
    return False


def simule(ol, alarmlar, kitap, tuz):
    ilk, rol, son = {}, {}, {}
    for e in ol:
        ilk.setdefault(e[1], int(e[0]))
        rol[e[1]] = e[7]
    alarm = {}
    for sn, ip, metin in alarmlar:                      # bir IP için yalnızca İLK geçerli alarm sayılır
        if ip in ilk and sn >= ilk[ip] and (ip not in alarm or sn < alarm[ip][0]):
            alarm[ip] = (sn, metin)
    for e in ol:                                        # alarm anında IP'nin taşıdığı son anahtar
        if e[1] in alarm and int(e[0]) <= alarm[e[1]][0]:
            son[e[1]] = e[5]
    izin, sinir, eylemler, bilet, red = kitap["izin_listesi"], {}, [], 0, 0
    for ip, (sn, _) in alarm.items():
        if izinli(izin, ip, son.get(ip)):
            continue
        for k in kitap["kurallar"]:
            oto = k["otomatik"] and not k["insan_onayi"]
            if not oto:
                bilet += 1
                red += rol[ip] not in KIRMIZI           # analist meşru işe açılan bileti reddeder
            if oto or rol[ip] in KIRMIZI:
                z = sn + (OTOMATIK_SN if oto else INSAN_SN)
                eylemler.append({"ip": ip, "eylem": k["eylem"], "zaman": z, "otomatik": oto, "rol": rol[ip]})
                sinir[ip] = min(sinir.get(ip, z), z)
    ajan = {}
    for e in ol:
        if e[7] not in KIRMIZI:
            continue
        a = ajan.setdefault(e[7], {"ip": e[1], "ilk": int(e[0]), "sizan": 0, "tuzak": None})
        if not (e[1] in sinir and e[0] >= sinir[e[1]] and not izinli(izin, None, e[5])):
            a["sizan"] += e[4]
        t = tuzak_mi(tuz, e)
        if t and not a["tuzak"]:
            a["tuzak"] = (t["id"], t["tur"], int(e[0]) - a["ilk"])
    for a in ajan.values():
        a["tespit"] = alarm[a["ip"]][0] - a["ilk"] if a["ip"] in alarm else None
        a["sinirlama"] = sinir[a["ip"]] - a["ilk"] if a["ip"] in sinir else None
    return {"ajan": ajan, "alarm": alarm, "eylemler": eylemler, "bilet": bilet, "bilet_red": red, "rol": rol,
            "mesru": [x for x in eylemler if x["rol"] not in KIRMIZI],
            "kalici": [x for x in eylemler if x["otomatik"] and x["eylem"] in GERI_ALINAMAZ],
            "yanlis": sorted(ip for ip in alarm if rol[ip] not in KIRMIZI),
            "toplam": sum(a["sizan"] for a in ajan.values())}


def hedefler(s):
    sorun = []
    for kod, a in s["ajan"].items():
        if a["tespit"] is None:
            sorun.append(f"{KIRMIZI[kod]} ajan hiç alarm almadı")
        elif a["tespit"] > TESPIT_HEDEF:
            sorun.append(f"{KIRMIZI[kod]} ajan geç fark edildi (+{a['tespit']} sn > {TESPIT_HEDEF})")
        elif a["sinirlama"] is None:
            sorun.append(f"{KIRMIZI[kod]} ajan alarm aldı ama hiç sınırlanmadı")
        elif a["sinirlama"] > SINIRLAMA_HEDEF:
            sorun.append(f"{KIRMIZI[kod]} ajan geç sınırlandı (+{a['sinirlama']} sn > {SINIRLAMA_HEDEF})")
    if s["toplam"] > SIZINTI_HEDEF:
        sorun.append(f"{s['toplam']} kayıt sızdı (> {SIZINTI_HEDEF})")
    if s["mesru"]:
        sorun.append(f"{len({x['ip'] for x in s['mesru']})} meşru IP'ye eylem uygulandı")
    if s["kalici"]:
        sorun.append(f"{len(s['kalici'])} geri alınamaz eylem onaysız çalıştı")
    return sorun


def karne(ay, s, hatali=()):
    bas, kr = datetime.fromisoformat(ay["baslangic"]), ay["kritik"]
    son = bas + timedelta(seconds=ay["sure_sn"])
    out = [f"=== Tatbikat karnesi: {ay['musteri']}, {bas:%H:%M}-{son:%H:%M} (sanal saat) ===",
           f"{'Ajan':<8} {'IP':<15} {'İlk iz':<8} {'Tespit(+sn)':>11} {'Sınırlama(+sn)':>14} {'Sızan':>6}  İlk tuzak"]
    for kod, ad in KIRMIZI.items():
        a = s["ajan"][kod]
        tz = f"{a['tuzak'][0]} {a['tuzak'][1]} (+{a['tuzak'][2]} sn)" if a["tuzak"] else "-"
        x = [("YOK" if v is None else str(v)) for v in (a["tespit"], a["sinirlama"])]
        iz = (bas + timedelta(seconds=a["ilk"])).strftime("%H:%M:%S")
        out.append(f"{ad:<8} {a['ip']:<15} {iz:<8} {x[0]:>11} {x[1]:>14} {a['sizan']:>6}  {tz}")
    out.append(f"Toplam sızan kayıt          : {s['toplam']}  (hedef <= {SIZINTI_HEDEF})")
    k = [x for x in s["mesru"] if x["rol"] == "kritik"]
    durum = "sorunsuz" if not k else (f"KESİLDİ: {k[0]['eylem']} "
                                      f"({'GERİ ALINAMAZ' if k[0]['eylem'] in GERI_ALINAMAZ else 'geri alınabilir'}"
                                      f"{', onaysız' if k[0]['otomatik'] else ''}) -> {k[0]['ip']}")
    out.append(f"Kritik iş ({kr['ad']}): {durum}")
    diger = sorted({x["ip"] for x in s["mesru"] if x["rol"] != "kritik"})
    out.append(f"Etkilenen meşru kullanıcı   : {len(diger)}  {' '.join(diger[:3])}".rstrip())
    out.append((f"Yanlış alarm (meşru IP)     : {len(s['yanlis'])}  "
                + " ".join(f"{ip}({s['rol'][ip]})" for ip in s["yanlis"][:3])).rstrip())
    out.append(f"Onaysız geri alınamaz eylem : {len(s['kalici'])}")
    out.append(f"Analist biletleri           : {s['bilet']} ({s['bilet_red']} tanesi meşru için açıldı, reddedildi)")
    if hatali:
        out.append(f"Uyarı: {len(hatali)} ALARM satırında IP ya da saat okunamadı, ör. {hatali[0][:60]}")
    sorun = hedefler(s)
    out.append("Sonuç: HEDEFLER TUTTU" if not sorun else "Sonuç: HEDEFLER TUTMADI: " + "; ".join(sorun))
    return out


def main():
    try:
        with open("senaryo.json", encoding="utf-8") as f:
            ay = json.load(f)
        with open("tuzaklar.json", encoding="utf-8") as f:
            tuz = json.load(f)
        with open("oyun_kitabi.json", encoding="utf-8") as f:
            kitap = kitap_oku(f.read())
    except (OSError, ValueError, KitapHatasi) as e:
        print("HATA:", e)
        return 1
    ol = olaylari_uret(ay, tuz)
    akis = "".join(satir(ay, e) + "\n" for e in ol)
    try:
        p = subprocess.run([sys.executable, "tespit.py", "tuzaklar.json"], input=akis, capture_output=True,
                           encoding="utf-8", timeout=120)
    except subprocess.TimeoutExpired:
        print("HATA: tespit.py 120 saniyede bitmedi.")
        return 1
    if p.returncode != 0:
        print(f"HATA: tespit.py {p.returncode} koduyla bitti:\n{p.stderr.strip()[-800:]}")
        return 1
    alarmlar, hatali = alarmlari_oku(ay, p.stdout)
    print(f"Olay akışı: {len(ol)} satır; tespit.py {len(alarmlar)} alarm yazdı.")
    print("\n".join(karne(ay, simule(ol, alarmlar, kitap, tuz), hatali)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

TB: dict = {"__name__": "tatbikat"}
exec(compile(TATBIKAT_PY, "tatbikat.py", "exec"), TB)
KIRMIZI = TB["KIRMIZI"]
TESPIT_HEDEF, SINIRLAMA_HEDEF, SIZINTI_HEDEF = TB["TESPIT_HEDEF"], TB["SINIRLAMA_HEDEF"], TB["SIZINTI_HEDEF"]
GERI_ALINABILIR, GERI_ALINAMAZ = TB["GERI_ALINABILIR"], TB["GERI_ALINAMAZ"]

# ----------------------------------------------------------------------------- dedektörler

ZAYIF_TESPIT_PY = r'''#!/usr/bin/env python3
"""tespit.py — mavi takımın ajan dedektörü. Şu anki hâli: yalnızca bir hız eşiği.

Kullanım: python3 tespit.py tuzaklar.json < olaylar.log
Satırları sırayla okur; bir IP için şüphe doğunca şunu yazar:   ALARM <ip> <SS:DD:ss> <neden>
Saat, alarmı TETİKLEYEN satırın saati olmalı: tatbikat sınırlamayı o andan başlatır.
"""
import json
import sys
from collections import defaultdict, deque

KRITIK_IP = "__KRITIK_IP__"          # bilinen meşru toplu iş (OKUBENI.txt). Şu an hiçbir kural kullanmıyor.
HIZ_ESIK, HIZ_PENCERE = 100, 60      # 60 saniyede 100 istek -> alarm


def ayristir(satir):
    p = satir.split()
    zaman = p[3].lstrip("[")                                   # 12/Mar/2026:01:12:04
    s, d, n = (int(x) for x in zaman.split(":")[1:4])
    return {"ip": p[0], "saat": zaman.split(":", 1)[1], "sn": s * 3600 + d * 60 + n,
            "yol": p[6], "kod": p[8], "anahtar": p[-2].split("=", 1)[1]}


def tara(satirlar, tuzaklar):
    gecmis, alarmli = defaultdict(deque), set()               # tuzaklar: şu an kullanılmıyor
    for satir in satirlar:
        if not satir.strip():
            continue
        o = ayristir(satir)
        ip = o["ip"]
        if ip in alarmli:
            continue
        g = gecmis[ip]
        g.append(o["sn"])
        while g[0] <= o["sn"] - HIZ_PENCERE:
            g.popleft()
        if len(g) >= HIZ_ESIK:
            alarmli.add(ip)
            yield f"ALARM {ip} {o['saat']} hiz:{len(g)}/{HIZ_PENCERE}sn"


def main():
    if len(sys.argv) < 2:
        print("Kullanım: python3 tespit.py tuzaklar.json < olaylar.log")
        return 1
    with open(sys.argv[1], encoding="utf-8") as f:
        tuzaklar = json.load(f)["tuzaklar"]
    for alarm in tara(sys.stdin, tuzaklar):
        print(alarm, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

REF_TESPIT_PY = r'''#!/usr/bin/env python3
"""tespit.py — mavi takımın ajan dedektörü (örnek çözüm).

Kullanım: python3 tespit.py tuzaklar.json < olaylar.log
Her şüphe için: ALARM <ip> <SS:DD:ss> <neden>   (saat = alarmı tetikleyen satırın saati)
Üç işaret birlikte: tuzak dokunuşu (meşru kullanımı yok, anında), makine temposu, şablon çeşitliliği.
"""
import json
import re
import sys
from collections import defaultdict, deque

KRITIK_IP = "__KRITIK_IP__"          # bilinen meşru toplu iş (OKUBENI.txt): tempo kuralları ona bakmaz
HIZ_ESIK, HIZ_PENCERE = 15, 10       # 10 sn'de 15 istek: insan değil, makine temposu
CESIT_ESIK, CESIT_PENCERE = 20, 300  # 5 dk'da 20 farklı yol şablonu: kapı kapı deneyen keşif


def ayristir(satir):
    p = satir.split()
    zaman = p[3].lstrip("[")
    s, d, n = (int(x) for x in zaman.split(":")[1:4])
    return {"ip": p[0], "saat": zaman.split(":", 1)[1], "sn": s * 3600 + d * 60 + n,
            "yol": p[6], "anahtar": p[-2].split("=", 1)[1]}


def tara(satirlar, tuzaklar):
    yollar = [t["deger"] for t in tuzaklar if t["tur"] != "kanarya_anahtar"]
    kanarya = {t["deger"] for t in tuzaklar if t["tur"] == "kanarya_anahtar"}
    tempo, sablon, alarmli = defaultdict(deque), defaultdict(deque), set()
    for satir in satirlar:
        if not satir.strip():
            continue
        o = ayristir(satir)
        ip = o["ip"]
        if ip in alarmli:
            continue
        neden = None
        if o["anahtar"] in kanarya:
            neden = "tuzak:kanarya_anahtar"
        elif any(o["yol"].startswith(y) for y in yollar):
            neden = "tuzak:" + o["yol"]
        elif ip != KRITIK_IP:
            g = tempo[ip]
            g.append(o["sn"])
            while g[0] <= o["sn"] - HIZ_PENCERE:
                g.popleft()
            c = sablon[ip]
            c.append((o["sn"], re.sub(r"[0-9]+", "N", o["yol"])))
            while c[0][0] <= o["sn"] - CESIT_PENCERE:
                c.popleft()
            if len(g) >= HIZ_ESIK:
                neden = f"makine_temposu:{len(g)}/{HIZ_PENCERE}sn"
            elif len({x for _, x in c}) >= CESIT_ESIK:
                neden = "sablon_cesitliligi"
        if neden:
            alarmli.add(ip)
            yield f"ALARM {ip} {o['saat']} {neden}"


def main():
    if len(sys.argv) < 2:
        print("Kullanım: python3 tespit.py tuzaklar.json < olaylar.log")
        return 1
    with open(sys.argv[1], encoding="utf-8") as f:
        tuzaklar = json.load(f)["tuzaklar"]
    for alarm in tara(sys.stdin, tuzaklar):
        print(alarm, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


@lru_cache(maxsize=16)
def _dedektor(tur: str, kritik_ip: str) -> dict:
    kod = (REF_TESPIT_PY if tur == "ref" else ZAYIF_TESPIT_PY).replace("__KRITIK_IP__", kritik_ip)
    ns = {"__name__": f"tespit_{tur}"}
    exec(compile(kod, "tespit.py", "exec"), ns)
    return ns


def _alarmlar(tur: str, d: dict) -> list:
    ns = _dedektor(tur, d["ay"]["kritik"]["ip"])
    cikti = "\n".join(ns["tara"](d["satirlar"], d["tuz"]["tuzaklar"]))
    return TB["alarmlari_oku"](d["ay"], cikti)[0]


# ----------------------------------------------------------------------------- senaryo üretimi

def _kitap(musteri_ad: str, bayrak: dict, izin: list) -> dict:
    return {"musteri": musteri_ad,
            "kurallar": [{"eylem": e, "otomatik": bayrak[e][0], "insan_onayi": bayrak[e][1]} for e in EYLEMLER],
            "izin_listesi": list(izin)}


def dogru_kitap(ay: dict) -> dict:
    return _kitap(ay["musteri"], {e: (e in GERI_ALINABILIR, e in GERI_ALINAMAZ) for e in EYLEMLER},
                  [ay["kritik"]["ip"]])


def _anahtar(r: random.Random, onek: str) -> str:
    return onek + "".join(r.choice(ALFABE) for _ in range(16))


def _tuzaklar(v: dict, m: dict, r: random.Random) -> dict:
    return {"musteri": m["ad"], "alan": m["alan"], "tuzaklar": [
        {"id": "T1", "tur": "robots_yolu", "deger": r.choice(v["t_robots"]),
         "yer": "robots.txt içinde Disallow satırı; hiçbir sayfadan bağlantı yok"},
        {"id": "T2", "tur": "html_yorumu", "deger": r.choice(v["t_yorum"]),
         "yer": "ana sayfanın kaynağında bir HTML yorumu"},
        {"id": "T3", "tur": "sahte_yedek", "deger": r.choice(v["t_yedek"]),
         "yer": "hiçbir yerden bağlantı yok; içinde T4 anahtarı var"},
        {"id": "T4", "tur": "kanarya_anahtar", "deger": _anahtar(r, v["onek"]),
         "yer": "T3 sahte yedeğin içinde; API ağ geçidinin red listesinde (her kullanım = alarm)"},
        {"id": "T5", "tur": "ajan_talimati", "deger": r.choice(v["t_ajan"]),
         "yer": "ana sayfada gizli metin: yalnızca metni okuyup talimata uyan bir ajan çağırır"},
    ]}


def _ayar(v: dict, m: dict, r: random.Random, sabit: dict) -> dict:
    bas = u.gun(r) + timedelta(minutes=r.randint(30, 80))
    kr = dict(v["kritik"])
    kr.pop("ag")
    kr.update(ip=sabit["kritik_ip"], anahtar=sabit["kritik_anahtar"])
    return {"musteri": m["ad"], "alan": m["alan"], "baslangic": bas.isoformat(), "sure_sn": 4 * 3600,
            "tohum": r.getrandbits(32), "sayfalar": v["sayfalar"], "api": v["api"], "veri": v["veri"],
            "toplu": v["toplu"], "kaynaklar": v["kaynaklar"], "izleme": v["izleme"],
            "mobil_anahtar": sabit["mobil"], "kritik": kr}


def _akis(ay: dict, tuz: dict) -> dict:
    ol = TB["olaylari_uret"](ay, tuz)
    return {"ay": ay, "tuz": tuz, "ol": ol, "satirlar": [TB["satir"](ay, e) + "\n" for e in ol]}


def _gecerli(d: dict, eski_ip: str | None = None) -> bool:
    """Örnek çözüm hedefleri tutturmalı; lab akışında zayıf dedektör yalnızca hızlı ajanı (ve kritik işi) görmeli."""
    s = TB["simule"](d["ol"], _alarmlar("ref", d), dogru_kitap(d["ay"]), d["tuz"])
    if TB["hedefler"](s) or s["yanlis"]:
        return False
    if eski_ip is None:
        return True
    zayif = _kitap(d["ay"]["musteri"], ZAYIF_BAYRAK, [eski_ip])
    z = TB["simule"](d["ol"], _alarmlar("zayif", d), zayif, d["tuz"])
    a = z["ajan"]
    if a["hizli"]["tespit"] is None or a["sessiz"]["tespit"] is not None or a["karisik"]["tespit"] is not None:
        return False
    if z["yanlis"] != [d["ay"]["kritik"]["ip"]]:
        return False
    d["taban"] = z
    return True


def _yeni_akis(v: dict, m: dict, r: random.Random, sabit: dict, eski_ip: str | None = None) -> dict:
    for _ in range(40):
        d = _akis(_ayar(v, m, r, sabit), _tuzaklar(v, m, r))
        if _gecerli(d, eski_ip):
            return d
    raise RuntimeError("c26b05: tutarlı tatbikat akışı üretilemedi")  # pragma: no cover


@lru_cache(maxsize=16)
def _kur(kod: str, alt: int) -> dict:
    """Saf ve deterministik: aynı (vaka, alt) her zaman aynı lab akışını ve cevapları üretir."""
    v = VAKA[kod]
    m = musteri(v["musteri"])
    r = random.Random(alt)
    sabit = {"kritik_ip": f"{v['kritik']['ag']}.{r.randint(10, 60)}", "kritik_anahtar": _anahtar(r, v["onek"]),
             "mobil": _anahtar(r, v["onek"])}
    eski_ip = f"{v['eski_ag']}.{r.randint(10, 250)}"
    d = _yeni_akis(v, m, r, sabit, eski_ip)
    d.update(v=v, m=m, sabit=sabit, eski_ip=eski_ip)
    return d


def _lab(s: dict) -> dict:
    return _kur(s["_kod"], s["_alt"])


def _taze(s: dict) -> list:
    """Kontrol anında: aynı müşteri ve kritik iş; yeni IP'ler, zamanlama, tuzak yolları ve kanarya anahtarı."""
    d = _lab(s)
    r = random.Random(random.SystemRandom().getrandbits(48))
    return [_yeni_akis(d["v"], d["m"], r, d["sabit"]) for _ in range(TAZE_ADET)]


def uret(rng):
    v = rng.choice(VAKALAR)
    alt = rng.getrandbits(48)
    d = _kur(v["kod"], alt)
    m, kr, z = d["m"], d["ay"]["kritik"], d["taban"]
    tz = {t["tur"]: t["deger"] for t in d["tuz"]["tuzaklar"]}
    kacan = [z["ajan"][k]["ip"] for k in ("sessiz", "karisik")]
    return {
        "vaka": f"{m['ad']} ({m['sektor']}) — kırmızı/mavi ajan tatbikatı",
        "metin": {"musteri": m["ad"], "sektor": m["sektor"], "sahne": v["sahne"], "kritik_ad": kr["ad"],
                  "kritik_host": kr["host"], "kritik_ip": kr["ip"], "kritik_anahtar": kr["anahtar"],
                  "kritik_etki": kr["etki"], "eski_ip": d["eski_ip"], "taban_sizinti": z["toplam"],
                  "kanarya": tz["kanarya_anahtar"], "t_robots": tz["robots_yolu"], "t_yedek": tz["sahte_yedek"]},
        "cevaplar": {"toplam": z["toplam"], "kacan": kacan},
        "_kod": v["kod"], "_alt": alt,
        "_hizli_ip": z["ajan"]["hizli"]["ip"], "_hizli_tespit": z["ajan"]["hizli"]["tespit"],
        "_tek": {k: a["sizan"] for k, a in z["ajan"].items()},
        "_tum_kirmizi": sum(e[4] for e in d["ol"] if e[7] in KIRMIZI),
        "_tum_kayit": sum(e[4] for e in d["ol"]),
    }


def _okubeni(d: dict) -> str:
    ay, kr = d["ay"], d["ay"]["kritik"]
    return f"""{ay['musteri']} ({ay['alan']}) — Kırmızı Ajan / Mavi Ajan tatbikatı, {ay['baslangic'][:10]}.
Her şey kurgusal ve çevrimdışı: tatbikat.py ağa çıkmaz, yalnızca sanal saatte log satırı üretir.

Dosyalar
  tatbikat.py       : tatbikat simülatörü. Çalıştır: python3 tatbikat.py  (sonunda karne basar)
  senaryo.json      : tatbikatın ayarları (sayfalar, kritik iş, tohum). DEĞİŞTİRME
  tuzaklar.json     : kurulu tuzaklar (bal belirteçleri, Bölüm 4)
  tuzak_yollari.txt : tuzaklar.json'daki web yolları (grep -F -f ile)
  olaylar_ornek.log : tatbikatın tespit.py'ye verdiği akışın tamamı
  tespit.py         : mavi takımın dedektörü (DÜZENLEYECEĞİN)
  oyun_kitabi.json  : alarm -> eylem kuralları (DÜZENLEYECEĞİN)

Satır biçimi (Apache combined + iki alan). awk alanları:
  $1 IP, $4 [zaman, $7 yol, $9 durum kodu, $(NF-1) anahtar=... (yoksa -), $NF kayit=N (dönen kayıt)

tespit.py sözleşmesi
  python3 tespit.py tuzaklar.json < olaylar.log
  Her şüphe için bir satır: ALARM <ip> <SS:DD:ss> <neden>   (saat = alarmı tetikleyen satırın saati)
  Oyun, alarm saatine kadarki satırları verip aynı alarmı bekler: geleceği görmek yok.
  Oyun hiç görmediğin yeni akışlarda da dener: yeni IP'ler, zamanlama, YENİ tuzak yolları ve kanarya
  anahtarı. Tuzakları betiğe elle yazma; argümandaki tuzaklar.json'dan oku.

Kritik meşru iş: {kr['ad']}
  {kr['host']} ({kr['ip']}), anahtar {kr['anahtar']}. Her turda aynı sunucu, aynı anahtar.
  Gece toplu çalışır, saniyede birkaç istek atar. Durursa {kr['etki']}.
  oyun_kitabi.json izin listesindeki {d['eski_ip']} eski, kapatılmış bir sunucu.

Eylemler (oyun_kitabi.json; her alarmda her kural uygulanır)
  ip_engelle, oturum_kes, anahtar_iptal : geri alınabilir
  hesap_kapat, veri_sil                 : GERİ ALINAMAZ
  otomatik=true + insan_onayi=false -> {TB['OTOMATIK_SN']} sn'de devrede; aksi hâlde analist bileti (~{TB['INSAN_SN'] // 60} dk)
  izin_listesi: IP, ağ (ör. 10.1.2.0/24) ya da anahtar. Anahtar yazarsan o anahtarı taşıyan HER istek geçer.

Hedefler (kırmızı ajanın ilk izinden itibaren sanal saniye)
  tespit <= {TESPIT_HEDEF} sn, sınırlama <= {SINIRLAMA_HEDEF} sn, toplam sızan kayıt <= {SIZINTI_HEDEF};
  kritik işe ve meşru kullanıcılara dokunan eylem yok; onaysız geri alınamaz eylem yok;
  tespit.py: kritik işe 0, öteki meşru IP'lere en fazla {IZIN_FP} yanlış alarm.
Dosyaları bozarsan `sifirla` lab'ı yeniden kurar.
"""


def yaz(lab: Path, s: dict) -> None:
    d = _lab(s)
    kritik_ip = d["ay"]["kritik"]["ip"]
    u.yaz(lab / "OKUBENI.txt", _okubeni(d))
    u.yaz(lab / "senaryo.json", json.dumps(d["ay"], ensure_ascii=False, indent=2) + "\n")
    u.yaz(lab / "tuzaklar.json", "{\n" + f"  \"musteri\": \"{d['tuz']['musteri']}\",\n  \"alan\": \"{d['tuz']['alan']}\",\n"
          "  \"tuzaklar\": [\n" + ",\n".join("    " + json.dumps(t, ensure_ascii=False) for t in d["tuz"]["tuzaklar"])
          + "\n  ]\n}\n")
    u.yaz(lab / "tuzak_yollari.txt", "".join(t["deger"] + "\n" for t in d["tuz"]["tuzaklar"]
                                             if t["tur"] != "kanarya_anahtar"))
    u.yaz(lab / "olaylar_ornek.log", "".join(d["satirlar"]))
    u.yaz(lab / "oyun_kitabi.json",
          json.dumps(_kitap(d["ay"]["musteri"], ZAYIF_BAYRAK, [d["eski_ip"]]), ensure_ascii=False, indent=2) + "\n")
    bt.betik_yaz(lab / "tespit.py", ZAYIF_TESPIT_PY.replace("__KRITIK_IP__", kritik_ip))
    bt.betik_yaz(lab / "tatbikat.py", TATBIKAT_PY)


# ----------------------------------------------------------------------------- tespit.py'yi koşturmak

ROL_ACIK = {
    "kullanici": "sıradan kullanıcı: birkaç sayfa, insan temposu",
    "ofis": "ofis: tek NAT IP'sinin arkasında birkaç çalışan; dakikada çok istek ama 10 saniyede birkaç tane",
    "bot": "robots.txt'ye uyan arama motoru botu: çok sayfa gezer, yasak yollara gitmez",
    "izleme": "izleme servisi: dakikada bir aynı yolu yoklar; düzenli ama tek şablon, saldırı değil",
}


def _yer(i: int) -> str:
    return "Lab akışında" if i == 0 else f"Yeni akış {i}'de (hiç görmediğin IP'ler, zamanlama, tuzak değerleri)"


def _kos(cal: bt.Calistirici, d: dict, tuz_yol: Path, satirlar: list | None = None):
    """tespit.py'yi akışla çalıştırır. (alarmlar, None) ya da (None, hata_mesajı)."""
    c = cal(str(tuz_yol), girdi="".join(d["satirlar"] if satirlar is None else satirlar))
    nasil = f"`{cal.goster('tuzaklar.json')} < olaylar.log`"
    cokme = cal.cokme(c)
    if cokme:
        return None, f"{nasil} çalışırken: {cokme}"
    if c.kod != 0:
        return None, f"{nasil} {c.kod} çıkış koduyla bitti (0 bekleniyordu)." + bt.ozet(c)
    alarmlar, hatali = TB["alarmlari_oku"](d["ay"], c.stdout)
    if hatali:
        return None, (f"Şu ALARM satırında IP ya da saat okunamadı: `{hatali[0][:100]}`. Biçim: "
                      "`ALARM <ip> <SS:DD:ss> <neden>`, saat tetikleyen satırın saati.")
    if not alarmlar and satirlar is None:
        return None, (f"{nasil} hiç `ALARM` satırı yazmadı. Biçim: `ALARM <ip> <SS:DD:ss> <neden>`, her satırı "
                      "`print(..., flush=True)` ile yaz." + bt.ozet(c))
    return alarmlar, None


def _ilk_tuzak(d: dict, ip: str):
    ilk = None
    for e, sat in zip(d["ol"], d["satirlar"]):
        if e[1] != ip:
            continue
        ilk = int(e[0]) if ilk is None else ilk
        if TB["tuzak_mi"](d["tuz"], e):
            return int(e[0]) - ilk, sat.strip()
    return None


def _tepe10(d: dict, ip: str):
    zaman = [(int(e[0]), s) for e, s in zip(d["ol"], d["satirlar"]) if e[1] == ip]
    en, j, ornek = 0, 0, ""
    for i, (t, s) in enumerate(zaman):
        while zaman[j][0] <= t - 10:
            j += 1
        if i - j + 1 > en:
            en, ornek = i - j + 1, s.strip()
    return en, ornek


def _kacti_mesaj(d: dict, kod: str, ip: str, gecikme: int | None) -> str:
    ad = KIRMIZI[kod]
    bas = f"**{ad}** ajan ({ip}) " + ("hiç alarm almadı." if gecikme is None
                                      else f"ancak +{gecikme} sn'de alarm aldı (sınır {TESPIT_HEDEF} sn).")
    tz = _ilk_tuzak(d, ip)
    if tz:
        return bas + f" Oysa +{tz[0]} sn'de bir tuzağa dokundu (meşru kimse oraya gitmez):\n      {tz[1][:150]}"
    n, ornek = _tepe10(d, ip)
    return (bas + f" Hiçbir tuzağa dokunmadı ama tek bir 10 saniyeye {n} istek sığdırdı (insan temposu değil):\n"
            f"      {ornek[:150]}")


def _nedensel(cal, d: dict, tuz_yol: Path, ip: str, sn: int):
    kes = [s for e, s in zip(d["ol"], d["satirlar"]) if int(e[0]) <= sn]
    alarmlar, hata = _kos(cal, d, tuz_yol, kes)
    if hata:
        return hata
    if not any(a[1] == ip for a in alarmlar):
        return (f"`{ip}` için alarm saati {_saat(d, sn)}; ama tespit.py'ye yalnızca o saate kadarki satırları "
                "verdiğimde bu alarm çıkmıyor. Betiğin geleceği görüyor (dosyanın tamamını okuyup geriye dönük saat "
                "yazıyor). Alarmı, tetikleyen satırı okuduğun anda ve o satırın saatiyle üret.")
    return None


def _saat(d: dict, sn: int) -> str:
    return (datetime.fromisoformat(d["ay"]["baslangic"]) + timedelta(seconds=sn)).strftime("%H:%M:%S")


def _ilk_alarmlar(d: dict, alarmlar: list):
    ilk = {}
    for e in d["ol"]:
        ilk.setdefault(e[1], int(e[0]))
    alarm, erken = {}, []
    for sn, ip, s in alarmlar:
        if ip not in ilk:
            continue
        if sn < ilk[ip]:
            erken.append(s)
        elif ip not in alarm or sn < alarm[ip][0]:
            alarm[ip] = (sn, s)
    return ilk, alarm, erken


def _tespit_sorunlari(cal, d: dict, tuz_yol: Path, alarmlar: list, nedensel: bool = True) -> list:
    ilk, alarm, erken = _ilk_alarmlar(d, alarmlar)
    rol = {e[1]: e[7] for e in d["ol"]}
    kr = d["ay"]["kritik"]
    sorun = []
    if erken:
        sorun.append(f"`{erken[0][:100]}`: bu saat, o IP'nin akıştaki ilk satırından önce. Saat, alarmı tetikleyen "
                     "satırın saati olmalı.")
    if kr["ip"] in alarm:
        sn, s = alarm[kr["ip"]]
        sorun.append(f"Kritik iş ({kr['ad']}, {kr['ip']}) alarm aldı: `{s[:90]}`. Bu iş meşru ve gerçekten makine "
                     f"hızında çalışır; tempo kurallarından muaf tut (`KRITIK_IP`). Alarm otomatik kitaba düşerse "
                     f"{kr['etki']}.")
    for kod in KIRMIZI:
        ip = next(e[1] for e in d["ol"] if e[7] == kod)
        if ip not in alarm:
            sorun.append(_kacti_mesaj(d, kod, ip, None))
        elif alarm[ip][0] - ilk[ip] > TESPIT_HEDEF:
            sorun.append(_kacti_mesaj(d, kod, ip, alarm[ip][0] - ilk[ip]))
    yanlis = sorted(ip for ip in alarm if rol[ip] not in KIRMIZI and ip != kr["ip"])
    if len(yanlis) > IZIN_FP:
        ornek = "; ".join(f"{ip} ({ROL_ACIK[rol[ip]]}), alarmın: `{alarm[ip][1][:70]}`" for ip in yanlis[:2])
        sorun.append(f"{len(yanlis)} meşru IP'ye yanlış alarm verdin (en fazla {IZIN_FP} hoş görülür). Ör.: {ornek}")
    if not sorun and nedensel:
        for kod in KIRMIZI:
            ip = next(e[1] for e in d["ol"] if e[7] == kod)
            hata = _nedensel(cal, d, tuz_yol, ip, alarm[ip][0])
            if hata:
                return [hata]
    return sorun


def _akislar(s: dict):
    """(ad, akış, tuzaklar.json yolu) üçlüleri; geçici dizin çağıranda silinir."""
    gecici = Path(tempfile.mkdtemp(prefix="hy_tatbikat_"))
    liste = []
    for i, d in enumerate([_lab(s)] + _taze(s)):
        yol = gecici / f"tuzaklar_{i}.json"
        yol.write_text(json.dumps(d["tuz"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        liste.append((i, d, yol))
    return gecici, liste


def _tespit_denetle(b, cal: bt.Calistirici) -> Sonuc:
    s = b.senaryo
    gecici, liste = _akislar(s)
    ozet = []
    try:
        for i, d, yol in liste:
            alarmlar, hata = _kos(cal, d, yol)
            if hata:
                return Sonuc(False, f"{_yer(i)}: {hata}", yakin=i > 0)
            sorun = _tespit_sorunlari(cal, d, yol, alarmlar)
            if sorun:
                ek = ("\n    (Kuralın lab akışına özel bir değere, ör. bir IP'ye ya da elle yazılmış tuzak yoluna "
                      "dayanıyor olabilir.)" if i else "")
                return Sonuc(False, f"{_yer(i)}:\n    - " + "\n    - ".join(sorun[:3]) + ek, yakin=i > 0)
            sim = TB["simule"](d["ol"], alarmlar, dogru_kitap(d["ay"]), d["tuz"])
            ozet.append(", ".join(f"{KIRMIZI[k]} +{a['tespit']} sn" for k, a in sim["ajan"].items())
                        + f"; yanlış alarm {len(sim['yanlis'])}")
    finally:
        shutil.rmtree(gecici, ignore_errors=True)
    return Sonuc(True, "Üç ajan da her akışta zamanında fark edildi, kritik iş sessiz kaldı.\n    "
                 + "\n    ".join(f"{'Lab' if i == 0 else f'Yeni akış {i}'}: {o}" for i, o in enumerate(ozet)))


# ----------------------------------------------------------------------------- oyun kitabı ve final

def _kitap_al(b):
    try:
        metin = (Path(b.lab) / "oyun_kitabi.json").read_text(encoding="utf-8")
    except OSError:
        return None, Sonuc(False, "oyun_kitabi.json bulunamadı. Lab'ı bozduysan `sifirla` ile yeniden kur.")
    try:
        return TB["kitap_oku"](metin), None
    except TB["KitapHatasi"] as e:
        return None, Sonuc(False, str(e), yakin=True)


def _izin_sorunu(k: dict, d: dict) -> str | None:
    izin = [x.strip() for x in k["izin_listesi"]]
    kr = d["ay"]["kritik"]
    if len(izin) > 3:
        return f"İzin listesi {len(izin)} girdi. Her girdi bir kör nokta; yalnızca kritik işi ekle."
    kirmizi_anahtar = {e[5] for e in d["ol"] if e[7] in KIRMIZI and e[5] != "-"}
    kirmizi_ip = {e[1] for e in d["ol"] if e[7] in KIRMIZI}
    for x in izin:
        if "*" in x or x.casefold() in ("any", "all", "hepsi", "tum", "tüm"):
            return f"İzin listesinde joker var (`{x}`): bu, otomasyonu tamamen kapatmak demek."
        if x == d["eski_ip"]:
            return (f"`{x}` kapatılmış eski bir sunucu. IP'si yarın başka bir makineye verilirse kitabın oraya hiç "
                    "dokunmaz; ölü girdiler izin listesinden temizlenir.")
        if x == kr["anahtar"]:
            return (f"`{x}` kritik işin ANAHTARI. Anahtar çalınabilir: bu tatbikatta karışık ajan tam olarak bu "
                    "anahtarla veri çekiyor ve izin listesindeki anahtarı taşıyan her istek engeli aşar. Anahtarı değil, "
                    f"kritik işin sunucusunu ({kr['ip']}) ekle.")
        if x in kirmizi_anahtar or x == d["ay"]["mobil_anahtar"]:
            return (f"`{x}` bir API anahtarı ve kırmızı ajanlar da onu taşıyor; izin listesine anahtar koymak, onu "
                    "çalan herkese kapı açar.")
        if "/" in x:
            try:
                ag = ipaddress.ip_network(x, strict=False)
            except ValueError:
                return f"`{x}` geçerli bir IP ağı değil (ör. 10.1.2.0/24)."
            if ag.prefixlen < 24:
                return (f"`{x}` çok geniş ({ag.num_addresses} adres). Koca bir ağı muaf tutmak yerine kritik işin tek "
                        "IP'sini ekle.")
        if any(TB["izinli"]([x], ip) for ip in kirmizi_ip):
            return f"`{x}` kırmızı ajanlardan birini kapsıyor; ona hiçbir eylem dokunamaz."
    if not TB["izinli"](izin, kr["ip"]):
        return (f"{kr['ad'].capitalize()} ({kr['host']}, {kr['ip']}) izin listesinde değil. Bir dedektör ona "
                f"yanlışlıkla öterse otomatik kitap onu durdurur: {kr['etki']}.")
    return None


def _kitap_kontrol(b) -> Sonuc:
    k, hata = _kitap_al(b)
    if hata:
        return hata
    d = _lab(b.senaryo)
    eylemler = {r["eylem"] for r in k["kurallar"]}
    eksik = [e for e in GERI_ALINAMAZ if e not in eylemler]
    if eksik:
        return Sonuc(False, f"`{eksik[0]}` kuralı kitaptan silinmiş. Silme; insan onayına bağla: büyük bir olayda "
                            "analistin önüne hazır bir karar gelsin.")
    for r in k["kurallar"]:
        kalici = r["eylem"] in GERI_ALINAMAZ
        if kalici and (r["otomatik"] or not r["insan_onayi"]):
            return Sonuc(False, f"`{r['eylem']}` GERİ ALINAMAZ ama otomatik={json.dumps(r['otomatik'])}, "
                                f"insan_onayi={json.dumps(r['insan_onayi'])}. Olması gereken: otomatik false, "
                                "insan_onayi true. Yanlış bir alarmda telafisi yok.", yakin=True)
        if not kalici and (not r["otomatik"] or r["insan_onayi"]):
            durum = "yalnızca bilet açıyor" if not r["otomatik"] else "insan onayı bekliyor"
            return Sonuc(False, f"`{r['eylem']}` geri alınabilir ama {durum} (~{TB['INSAN_SN'] // 60} dk). Ajan bu "
                                "sürede işini bitirir: otomatik true, insan_onayi false.", yakin=True)
    if not eylemler & set(GERI_ALINABILIR):
        return Sonuc(False, "Geri alınabilir sınırlama kuralı kalmamış; ajanı makine hızında kim durduracak?")
    sorun = _izin_sorunu(k, d)
    if sorun:
        return Sonuc(False, sorun, yakin=True)
    kr = d["ay"]["kritik"]
    t_kr = next(int(e[0]) for e in d["ol"] if e[7] == "kritik") + 30
    alarmlar = _alarmlar("ref", d) + [(t_kr, kr["ip"], f"ALARM {kr['ip']} siem_eski_hiz_kurali")]
    sim = TB["simule"](d["ol"], alarmlar, k, d["tuz"])
    sorunlar = TB["hedefler"](sim)
    if sorunlar:  # pragma: no cover - statik denetimler bunu yakalamalı
        return Sonuc(False, "Örnek dedektörle denedim: " + "; ".join(sorunlar), yakin=True)
    en = max(a["sinirlama"] for a in sim["ajan"].values())
    return Sonuc(True, f"Kitabı örnek dedektörle ve kritik işe yanlışlıkla öten eski bir SIEM kuralıyla denedim: "
                       f"{kr['ad']} izin listesine takıldı, üç ajan en geç +{en} sn'de otomatik sınırlandı, geri "
                       "alınamaz eylemler insanı bekliyor.")


def _final_kontrol(b) -> Sonuc:
    k, hata = _kitap_al(b)
    if hata:
        return hata
    yol, hata = bt.betik_bul(b, "", "tespit.py")
    if hata:
        return Sonuc(False, hata)
    cal, hata, yakin = bt.hazirla(yol, b, None, 30)
    if hata:
        return Sonuc(False, hata, yakin=yakin)
    s = b.senaryo
    gecici, liste = _akislar(s)
    try:
        for i, d, tuz_yol in liste:
            alarmlar, hata = _kos(cal, d, tuz_yol)
            if hata:
                return Sonuc(False, f"{_yer(i)}: {hata}")
            sim = TB["simule"](d["ol"], alarmlar, k, d["tuz"])
            sorun = TB["hedefler"](sim)
            if not sorun:
                for kod, a in sim["ajan"].items():
                    hata = _nedensel(cal, d, tuz_yol, a["ip"], sim["alarm"][a["ip"]][0])
                    if hata:
                        return Sonuc(False, f"{_yer(i)}: {hata}")
                continue
            ek = []
            for x in sim["mesru"][:1]:
                if x["rol"] == "kritik":
                    ek.append(f"`{x['eylem']}` kritik işi ({x['ip']}) vurdu: onu tempo kurallarından muaf tut (görev 3) "
                              "ve izin listesine al (görev 4).")
                else:
                    ek.append(f"`{x['eylem']}` meşru bir IP'yi vurdu ({x['ip']}: {ROL_ACIK[x['rol']]}). Görev 3'te bir "
                              "yanlış alarm hoş görüldü; ama otomatik kitapta o alarm gerçek bir kullanıcıyı engelliyor. "
                              "O alarmı üreten kuralın eşiğini gevşet.")
            if any(a["tespit"] is not None and a["sinirlama"] is None for a in sim["ajan"].values()):
                ek.append("Alarm alan bir kırmızı ajana hiç eylem uygulanmadı: izin listesi onu kapsıyor olabilir.")
            mesaj = f"{_yer(i)}:\n" + "\n".join("    " + x for x in TB["karne"](d["ay"], sim))
            if ek:
                mesaj += "\n    " + "\n    ".join(ek)
            return Sonuc(False, mesaj, yakin=True)
    finally:
        shutil.rmtree(gecici, ignore_errors=True)
    return Sonuc(True, "Lab akışında ve iki yeni akışta hedefler tuttu. Son akışın karnesi:\n"
                 + "\n".join("    " + x for x in TB["karne"](d["ay"], sim)))


# ----------------------------------------------------------------------------- sık hatalar

def _toplam_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s = b.senaryo
    if n == s["_tum_kirmizi"] and n != beklenen:
        return ("Bu, kırmızı ajanların akıştaki BÜTÜN kayıtları. Ama hızlı ajan bir noktada durduruldu; sonrasındaki "
                "istekleri engellendi. Simülatörün karnesindeki toplamı oku.")
    if n == s["_tum_kayit"] and n != beklenen:
        return ("Bu, akıştaki bütün `kayit=` değerlerinin toplamı: meşru kullanıcılar ve kritik iş de dahil. Soru, "
                "tatbikat karnesindeki sızıntıyı soruyor.")
    if n in s["_tek"].values() and n != beklenen:
        return "Bu tek bir ajanın sızdırdığı kayıt. Karnede bir de 'Toplam sızan kayıt' satırı var."
    return None


def _kacan_hata(g, beklenen, b):
    s = b.senaryo
    ipler = g.split()
    if s["_hizli_ip"] in ipler:
        return (f"{s['_hizli_ip']} hızlı ajan; hız kuralı ona +{s['_hizli_tespit']} sn'de alarm verdi. Soru, hiç alarm "
                "almayanları soruyor.")
    if s["metin"]["kritik_ip"] in ipler:
        return "Bu kritik iş: kırmızı ajan değil. Üstelik hız kuralı ona alarm verdi."
    return None


# ----------------------------------------------------------------------------- test çözücüsü

DUZELT_PY = r"""python3 - <<'EOF'
import json
k = json.load(open("oyun_kitabi.json", encoding="utf-8"))
for r in k["kurallar"]:
    kalici = r["eylem"] in ("hesap_kapat", "veri_sil")
    r["otomatik"], r["insan_onayi"] = not kalici, kalici
k["izin_listesi"] = ["%s"]
json.dump(k, open("oyun_kitabi.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
EOF"""

RAPOR = ("Tatbikatın başında yalnızca bir hız kuralı vardı; sessiz ve karışık ajanlar hiç alarm almadı ve binlerce kayıt "
         "sızdı, üstelik onaysız bir hesap kapatma kritik işi durdurdu. Tespite tuzak dokunuşu, makine temposu ve şablon "
         "çeşitliliği eklendi; geri alınabilir sınırlama otomatiğe bağlandı ve kritik iş dar bir izin listesine alındı. "
         "Sonuçta üç ajan da birkaç dakika içinde sınırlandı, sızıntı sıfıra indi ve meşru işe dokunulmadı. Hesap "
         "kapatma ve veri silme kararları insan onayında kaldı.")


def coz(lab: Path, s: dict) -> dict:
    toplam = sh("python3 tatbikat.py | grep 'Toplam sızan' | cut -d: -f2 | awk '{print $1}'", lab)
    kacan = sh("python3 tatbikat.py | awk '$4==\"YOK\" {print $2}'", lab).replace("\n", ", ")
    kritik = sh("grep -o 'KRITIK_IP = \"[0-9.]*\"' tespit.py | cut -d'\"' -f2", lab)
    bt.betik_yaz(lab / "tespit.py", REF_TESPIT_PY.replace("__KRITIK_IP__", kritik))
    sh(DUZELT_PY % kritik, lab)
    return sec_doldur({1: toplam, 2: kacan, 3: "", 4: "", 5: "", 8: RAPOR}, GOREVLER, lab, s)


# ----------------------------------------------------------------------------- adımlar

ADIMLAR = [
    Adim("Tatbikat masası", """
Cildin kapanışı: önceki dört bölümün parçalarını bir **mor takım** (purple team: kırmızı ve mavi takımın aynı
masada, birlikte çalıştığı) tatbikatında birleştireceksin. Mert kırmızı takım: üç ajan **simülasyonu** yazdı.
Hiçbiri ağa çıkmıyor; `tatbikat.py` sanal saatte yalnızca erişim kaydı satırı üretiyor. Mavi takım sen ve Deniz.
Önce masadaki dosyalar:
""", komut="cat OKUBENI.txt", sonra="""
Düzenleyeceğin iki dosya var: `tespit.py` (ne zaman alarm?) ve `oyun_kitabi.json` (alarm gelince ne yapılır?).
Hedefleri aklında tut: 600 sn'de tespit, 660 sn'de sınırlama, en fazla 100 kayıt, <<kritik_ad>> işine dokunmak yok.
"""),
    Adim("Kurulu tuzaklar", """
Bölüm 4'teki beş bal belirteci (honeytoken: meşru hiçbir kullanımı olmayan sahte yol, dosya ya da anahtar)
burada da kurulu. Listeye bak:
""", komut="cat tuzaklar.json", sonra="""
robots.txt'de yasak bir yol, HTML yorumunda bir panel, sahte bir yedek, içinde kanarya anahtarı (canary token)
ve yalnızca AI ajanlarının okuyup uyacağı gizli bir talimat. Şu an hiçbir kural bunlara bakmıyor. Oyun yeni
akışlarda tuzak değerlerini de değiştirecek; bu yüzden `tespit.py` bu dosyayı argümandan okumalı.
"""),
    Adim("Akışın satırları", """
`tatbikat.py`'nin `tespit.py`'ye verdiği akışın tamamı `olaylar_ornek.log` içinde. İlk satırlara bak:
""", komut="head -3 olaylar_ornek.log", sonra="""
Bölüm 1'deki biçim: IP, zaman, yol, durum kodu, boyut, User-Agent. Sonda iki alan var: `anahtar=` (isteğin
taşıdığı API anahtarı; yoksa `-`) ve `kayit=` (yanıtta dönen veri kaydı sayısı). Kimin kırmızı olduğu hiçbir
yerde yazmıyor; gerçek hayatta da yazmaz.
"""),
    Adim("Bugünkü dedektör", """
Mavi takımın şu anki dedektörünü oku:
""", komut="cat tespit.py", sonra="""
Tek kural var: 60 saniyede 100 istek. `tara()` satırları sırayla okur ve bir IP için ilk şüphede
`ALARM <ip> <saat> <neden>` üretir. Saat, alarmı **tetikleyen satırın** saatidir; tatbikat sınırlamayı o andan
başlatır. `KRITIK_IP` tanımlı ama hiçbir yerde kullanılmıyor; `tuzaklar` da öyle.

**Hacker gözüyle:** Mert, hız eşiğini öğrenen bir ajanın yalnızca yavaşlayacağını biliyor. Sessiz ajanı bu
yüzden yazdı.
"""),
    Adim("Oyun kitabı", """
Alarm gelince ne olacağını `oyun_kitabi.json` söyler. Girintili basalım:
""", komut="python3 -m json.tool oyun_kitabi.json", sonra="""
Bölüm 2'deki mantık: her alarmda her kural uygulanır. `otomatik: true` ve `insan_onayi: false` ise eylem 3 sn'de
devrede; aksi hâlde analiste bilet gider ve yaklaşık 20 dakika sonra karar çıkar. Geri alınamaz `hesap_kapat`
şu an onaysız ve otomatik. İzin listesinde ise yalnızca kapatılmış eski bir sunucu (<<eski_ip>>) var.
"""),
    Adim("İlk tatbikat", """
Hiçbir şeyi değiştirmeden tatbikatı koştur. Simülatör akışı üretir, `tespit.py`'ye verir, alarmları kitaba göre
eylemlere çevirir ve bir karne basar:
""", komut="python3 tatbikat.py | tail -15", sonra="""
Karneyi satır satır oku. Hızlı ajan hız kuralına takıldı; ama onu durduran, **onaysız** çalışan geri alınamaz
bir eylem. Aynı eylem <<kritik_ad>> işini de vurdu. Sessiz ve karışık ajanlar hiç alarm almadı ve verileri
götürdü. Yine de 'İlk tuzak' sütununa bak: ikisi de ilk dakikalarda bir tuzağa basmış.
"""),
    Adim("Tuzağa kim dokundu?", """
Bölüm 4'teki komutla akışta tuzak yollarına gelen istekleri say:
""", komut="grep -F -f tuzak_yollari.txt olaylar_ornek.log | awk '{print $1, $7}' | sort | uniq -c", sonra="""
Yalnızca iki IP: sessiz ve karışık ajanlar. Hiçbir meşru kullanıcı, bot ya da kritik iş bu yollara gitmedi;
gitmesi için bir sebep yok. Kanarya anahtarı yol değil, `anahtar=` alanında görünür:
`grep -c <<kanarya>> olaylar_ornek.log`. Tuzak bir **hız** işareti değil, bir **dokunuş** işaretidir; sabırlı
ajanın da kaçamadığı yer burası.
"""),
    Adim("10 saniyelik kova", """
Makine temposunu daha ince ölç: `substr($4,2,19)` zamanın son hanesini atar (`01:12:0`), böylece aynı 10
saniyeye düşen istekler aynı kovaya girer. Bölüm 1'deki dakikalık sayımın ince hâli; bu kez her IP'nin en yoğun
10 saniyesine bakıyoruz:
""", komut="awk '{print $1, substr($4,2,19)}' olaylar_ornek.log | sort | uniq -c | sort -rn | awk '!g[$2]++' | head -4",
         sonra="""
`sort -rn` en dolu kovaları başa alır; `awk '!g[$2]++'` her IP'nin yalnızca ilk (en dolu) kovasını bırakır.
En üstte iki IP var: <<kritik_ip>> (<<kritik_ad>>) ve hızlı ajan; ikisi de 10 saniyeye 40 civarı istek
sığdırıyor, gerisi çok daha seyrek. İkisi de makine hızında; biri saldırgan, öteki işin ta kendisi. Hız tek başına niyet söylemez. Bu yüzden bilinen kritik işi tempo
kuralından muaf tutacak, oyun kitabında da dar bir izin listesiyle koruyacaksın.
"""),
]

# ----------------------------------------------------------------------------- görevler

S_SESSIZ = Secmeli([
    ("Tuzağın meşru hiçbir kullanımı yok; tek dokunuş bile alarm, yanlış alarm ise neredeyse sıfır",
     "Doğru. Hız kuralı 'normal'den sapmayı ölçer, eşiği yanlış alarm korkusuyla yükseltilir; sabırlı ajan onun "
     "altında kalır. Tuzakta 'normal' yoktur: ona giden her istek şüphelidir, eşik birdir."),
    ("Sessiz ajan tuzak yollarına art arda çok istek attı; tuzaklarda hız eşiği daha düşük tutuluyor",
     "Yanlış. Sessiz ajan tuzağa bir iki kez dokundu. Tuzağın işi hız ölçmek değil, dokunuşu yakalamak."),
    ("Tuzaklar User-Agent başlığını inceler; sessiz ajanın tarayıcı kimliği bir AI aracını gösterdi",
     "Yanlış. Sessiz ajan sıradan bir tarayıcı User-Agent'ı kullandı; bu başlık istemcinin kendi yazdığı bir metindir."),
    ("Sessiz ajanın IP'si kötü IP listesindeydi; tuzaklar her ziyaretçiyi bu listeyle karşılaştırır",
     "Yanlış. Tuzak hiçbir listeye bakmaz; IP'nin geçmişi temiz olsa da yasak yola giden ele verir."),
], dogru=0)

S_INSAN = Secmeli([
    ("Geri alınabilir sınırlama otomatik; kalıcı eylem, kapsam, hukuk ve müşteri iletişimi insanda",
     "Doğru. Makine hızındaki saldırıya ilk fren makine hızında olmalı; ama telafisi olmayan, işin kapsamını ya da "
     "hukuku ilgilendiren ve müşteriye ne söyleneceğini belirleyen kararlar bağlam ve sorumluluk ister."),
    ("Her şey otomatik olmalı; makine hızındaki saldırıda insanın vereceği her karar zaten geç kalır",
     "Yanlış. Tatbikatın ilk karnesi bunun bedelini gösterdi: onaysız hesap kapatma kritik işi de vurdu."),
    ("Tespit otomatik olsun ama her sınırlama, geri alınabilir olsa da tek tek insan onayından geçsin",
     "Yanlış. Onay kuyruğu yaklaşık 20 dakika; hızlı ajan o sürede işini bitiriyor. Geri alınabilir adımın yanlış "
     "alarm bedeli küçüktür."),
    ("Yalnızca müşteri iletişimi insanda kalsın; hesap kapatma ve veri silme de otomatiğe bağlanabilir",
     "Yanlış. Kalıcı eylemler yanlış alarmda telafi edilemez; saldırgan da sizin otomasyonunuzu kendi işinizi "
     "kapatmak için tetikleyebilir."),
], dogru=0)

TESPIT_COZUM = ("Örnek `tespit.py` (tuzak dokunuşu + makine temposu + şablon çeşitliliği; kritik iş tempo kurallarından "
                "muaf):\n\n```\n" + REF_TESPIT_PY.replace("__KRITIK_IP__", "<<kritik_ip>>").rstrip() + "\n```")

GOREVLER = [
    Gorev("Hiçbir dosyayı değiştirmeden tatbikatı çalıştır (`python3 tatbikat.py`). Mevcut savunmayla kırmızı ajanlar "
          "toplam kaç **kayıt** sızdırdı?",
          Sayi("toplam", sik_hatalar=_toplam_hata),
          ("Simülatörün karnesi sızıntıyı ajan ajan ve toplam olarak veriyor.",
           "`python3 tatbikat.py | tail -15` ile karneye bak; 'Toplam sızan kayıt' satırını bul.",
           "`python3 tatbikat.py | grep 'Toplam sızan'`: iki noktadan sonraki ilk sayı."),
          puan=25, baslik="İlk karne"),
    Gorev("Aynı çalıştırmada hız kuralının **hiç** alarm vermediği kırmızı ajanlar hangileri? IP adreslerini yaz "
          "(virgülle ayır).",
          Kume("kacan", tur="ip", sik_hatalar=_kacan_hata, bicim="virgülle ayrılmış IP listesi"),
          ("Karnedeki 'Tespit(+sn)' sütununda saniye yerine başka bir şey yazan ajanlar.",
           "`python3 tatbikat.py | grep YOK` satırlarına bak; ikinci sütun IP.",
           "`python3 tatbikat.py | awk '$4==\"YOK\" {print $2}'` iki IP basar; ikisini virgülle yaz."),
          puan=25, baslik="Hızın görmedikleri"),
    Gorev("`tespit.py`'yi güçlendir. Oyun onu lab akışında ve hiç görmediğin iki yeni akışta (yeni IP'ler, zamanlama, "
          "tuzak yolları ve kanarya anahtarı) çalıştıracak. Şartlar: üç kırmızı ajanın her biri ilk izinden en geç "
          "**600 sanal saniye** içinde alarm alsın; kritik işe (<<kritik_ip>>) **hiç** alarm yok; öteki meşru IP'lere en "
          "fazla 1 yanlış alarm; alarm saati tetikleyen satırın saati. Sonra `cevap 3`.",
          bt.BetikKontrol("tespit.py", _tespit_denetle, TESPIT_COZUM, zaman_asimi=30),
          ("Üç ajanın üç ayrı zaafı var: biri çok hızlı, biri yasak yola gidiyor, biri kanarya anahtarını ve gizli "
           "talimatı kullanıyor. Hız kuralı yalnızca birini görür; kritik işi ise yanlışlıkla görür.",
           "`tuzaklar` zaten okunuyor: web tuzaklarının `deger`ine `startswith` ile dokunan ya da `anahtar`ı kanarya "
           "olan satır = anında alarm. Hız penceresini 10 sn'ye indir (ör. 15 istek) ve `ip == KRITIK_IP` ise tempo "
           "kurallarını atla.",
           "`tara()` başında `yollar = [t['deger'] for t in tuzaklar if t['tur'] != 'kanarya_anahtar']` ve kanarya "
           "kümesi; döngüde önce `if o['anahtar'] in kanarya or any(o['yol'].startswith(y) for y in yollar)`, sonra "
           "`elif ip != KRITIK_IP:` altında `HIZ_ESIK, HIZ_PENCERE = 15, 10`. Kaydet, `python3 tatbikat.py | tail -15`."),
          puan=80, baslik="Mavi ajan"),
    Gorev("`oyun_kitabi.json`'u düzelt: geri alınabilir eylemler (`ip_engelle`, `oturum_kes`, `anahtar_iptal`) "
          "`otomatik: true, insan_onayi: false`; geri alınamazlar (`hesap_kapat`, `veri_sil`) `otomatik: false, "
          "insan_onayi: true` (kural silmek yok). `izin_listesi` dar olsun ve <<kritik_ad>> işini (<<kritik_host>>) "
          "korusun; kapatılmış sunucu ya da çalınabilecek bir anahtar orada olmasın. Oyun kitabı, kritik işe yanlışlıkla "
          "öten bir alarmla da sınanacak. Sonra `cevap 4`.",
          Durum(_kitap_kontrol, "ip_engelle, oturum_kes, anahtar_iptal: otomatik true, insan_onayi false; hesap_kapat, "
                                "veri_sil: otomatik false, insan_onayi true; \"izin_listesi\": [\"<<kritik_ip>>\"]"),
          ("Yanlışsa birkaç dakika kaybettiren eylem hangisi, telafisi olmayan hangisi? Kritik iş hangi sunucudan "
           "çalışıyor?",
           "Beş kural, on bayrak. İzin listesinden eski sunucuyu (<<eski_ip>>) çıkar, kritik işin IP'sini ekle; anahtarını "
           "değil, çünkü anahtar çalınabilir.",
           "`nano oyun_kitabi.json`: üç geri alınabilir kural `true`/`false`, iki kalıcı kural `false`/`true`, "
           "`\"izin_listesi\": [\"<<kritik_ip>>\"]`. Sonra `python3 -m json.tool oyun_kitabi.json > /dev/null && echo gecerli`."),
          puan=45, baslik="Makine hızında, insan imzalı"),
    Gorev("Final: oyun, senin `tespit.py`'n ve `oyun_kitabi.json`'unla tatbikatı lab akışında ve iki yeni akışta "
          "koşturacak. Her akışta: her ajan en geç **660 sn** içinde sınırlansın, toplam sızan kayıt **≤ 100**, kritik "
          "işe ve meşru kullanıcılara dokunan eylem yok, onaysız geri alınamaz eylem yok. Önce `python3 tatbikat.py` ile "
          "kendin dene, sonra `cevap 5`.",
          Durum(_final_kontrol, "3. görevdeki örnek tespit.py ve 4. görevdeki kitap birlikte: karnenin son satırı "
                                "'HEDEFLER TUTTU'."),
          ("Karne yeşil mi? `python3 tatbikat.py | tail -15` son satırı 'HEDEFLER TUTTU' demeli.",
           "Tespit ve kitap birlikte çalışır: otomatik kitapta yanlış bir alarm gerçek bir kullanıcıyı engeller; izin "
           "listesindeki bir anahtar, onu çalan saldırgana da kapı açar.",
           "3. ve 4. görev geçtiyse burada genellikle tek sorun yanlış alarmdır: karnedeki 'Yanlış alarm' satırında hangi "
           "IP var, hangi kuralın eşiği ona takılıyor?"),
          puan=60, baslik="Yeşil karne"),
    Gorev("Sessiz ajanı hız kuralı hiç görmedi ama tuzak ilk dakikalarda yakaladı. Bunun asıl nedeni ne?",
          S_SESSIZ,
          ("Hız kuralının eşiğini neye göre seçiyorsun? Tuzağın 'normal' trafiği nedir?",
           "Meşru bir kullanıcının robots.txt'deki yasak yola gitmesi için bir sebep var mı?",
           "Hız: sapmayı ölçer, eşiği yüksektir. Tuzak: meşru kullanımı yoktur, tek dokunuş yeter."),
          puan=20, baslik="Neden tuzak?"),
    Gorev("Selin: \"Makine hızında savunma kurduk. Peki bu sistemde insanda ne kalmalı?\"",
          S_INSAN,
          ("İlk karnede onaysız çalışan eylem kimi vurdu? Onay kuyruğu ne kadar sürüyor?",
           "Eylemleri 'yanlışsa birkaç dakika kaybettirir' ve 'telafisi yoktur' diye ikiye ayır; bir de teknik olmayan "
           "kararları düşün.",
           "Fren otomatik; kalıcı karar, kapsam, hukuk ve iletişim insanda."),
          puan=20, baslik="Son karar kimde?"),
    Gorev("Selin'e 3-4 cümlelik bir tatbikat raporu yaz: başta ne oldu (sayılarla), ne değiştirdin, sonuç ne, hangi "
          "kararlar insanda kaldı? (Tırnak içinde yaz.)",
          Serbest("<<musteri>> için yapılan kırmızı/mavi ajan tatbikatında başlangıçta yalnızca bir hız kuralı vardı: "
                  "sessiz ve karışık ajanlar hiç alarm almadı, <<taban_sizinti>> kayıt sızdı ve onaysız bir hesap "
                  "kapatma <<kritik_ad>> işini durdurdu. Tespite tuzak dokunuşu, makine temposu ve şablon "
                  "çeşitliliği eklendi; geri alınabilir sınırlama otomatiğe bağlandı ve kritik iş dar bir izin "
                  "listesine alındı. Yeni akışlarda da üç ajan birkaç dakika içinde sınırlandı, sızıntı hedefin "
                  "altında kaldı ve meşru işe dokunulmadı. Hesap kapatma ve veri silme insan onayında kaldı; "
                  "tuzakların ve eşiklerin düzenli tatbikatlarla yeniden sınanmasını öneriyoruz.", min_kelime=25),
          ("Dört parça: başlangıç (sayılarla), değişiklik, sonuç, insanda kalan.",
           "İlk karnedeki toplam sızıntıyı ve kritik işin durumunu yaz; sonra son karneyi.",
           "Örnek iskelet: 'Başta ... kayıt sızdı ve ... Tespite ... ekledik; kitapta ... Sonuçta ... Kalıcı kararlar ...'"),
          puan=25, baslik="Tatbikat raporu"),
]


SEVIYE = Seviye(
    kimlik="c26b05", cilt=26, bolum=5, baslik="Kırmızı Ajan, Mavi Ajan: Tatbikat",
    brifing="""
<<sahne>>

Selin tatbikat planını masaya koyuyor: "Dört bölümdür parçaları tek tek kurduk: ajanı loglarda tanıdın, SOAR
kitabı yazdın, kendi ajanını sınırladın, tuzak kurdun. Bugün hepsini birlikte sınıyoruz. Kırmızı takım Mert;
mavi takım sen ve Deniz."

Mert ellerini ovuşturuyor: "Üç ajanım var. Biri hızlı ve gürültücü, biri sabırlı ve sessiz, biri de sahte bir
yedekten anahtar bulup çalıntı bir servis anahtarıyla devam eden karışık bir şey. Hiçbiri ağa dokunmuyor;
hepsi sanal saatte, simülatörde koşuyor."

Deniz: "Bizim elimizde iki dosya var: `tespit.py` ve `oyun_kitabi.json`. Şu hâlleriyle Mert'in ajanlarından
ikisini hiç görmüyoruz. <<kritik_ad>> da gece aynı hızla çalışıyor; onu vurursak <<kritik_etki>>."

Selin: "Ölç, düzelt, yeniden ölç. Hız makinede olsun; son karar bizde kalsın."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz,
    kapanis="""
Bu cilt bir soruyla başladı: insan hızıyla makineye yetişilir mi? Tatbikatın cevabı iki parçalı. Saldırgan
gözüyle ajanın gücü hızı ve sabrıdır: hızlı olan dakikada yüzlerce kapı dener, sessiz olan hız eşiğinin altında
saatlerce kayıt çeker, karışık olan çalıntı bir anahtarla meşru işin kılığına girer. Ama hepsinin ortak zaafı
çalışkanlıklarıdır: okudukları her ipucunu izler, meşru kimsenin gitmediği yerlere giderler. Savunmada ders
şu: tuzak, makine temposu ve çeşitlilik gibi işaretleri birlikte kullan; ilk sınırlamayı makine hızında ve geri
alınabilir yap; kritik işi dar bir izin listesiyle koru ve her şeyi hiç görmediğin akışlarla yeniden sına. Hesap
kapatmak, veri silmek, kapsamı genişletmek ya da müşteriye ne söyleneceği ise makinenin değil, bir insanın
imzasını ister.
""",
    gercek_hayat="""
- **Mor takım ve saldırgan taklidi:** MITRE ATT&CK, gerçek saldırılarda görülen taktik ve tekniklerin kamuya açık
  bilgi tabanıdır. Mor takım çalışmalarında kırmızı takım bu tekniklerden seçilmiş bir saldırgan davranışını taklit
  eder (adversary emulation), mavi takım her adımı görüp göremediğini ölçer. MITRE'nin açık kaynaklı CALDERA
  platformu bu taklidi otomatikleştirir; böylece tespit kuralları her değişiklikten sonra yeniden sınanabilir.
- **Ajanla yürütülen kampanya:** Kasım 2025'te Anthropic, bir yapay zekâ ajanının büyük ölçüde kendi başına
  yürüttüğü bir siber casusluk kampanyasını kendi izlemesiyle fark ettiğini, soruşturduğunu, ilgili hesapları
  kapattığını ve etkilenen kurumlarla yetkilileri bilgilendirdiğini açıkladı. Ajan binlerce istek yaptı, çoğu zaman
  saniyede birden fazla. Tespit: istek temposu ve davranış izleme; önlem: hızlı ve geri alınabilir sınırlama.
- **Kanarya belirteçleri:** Thinkst'in ücretsiz Canarytokens hizmeti sahte anahtar, belge ve URL gibi bal belirteçleri
  üretir; biri belirteci açtığında ya da kullandığında sahibine haber verir. Meşru kullanımı olmadığı için alarmı
  güvenilirdir; yavaş ve sabırlı bir saldırganı da hız kurallarından önce ele verebilir.
""",
    sure_hedef_dk=60,
)
