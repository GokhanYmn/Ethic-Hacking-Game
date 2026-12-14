"""Cilt 26 · Bölüm 1 — Makine Hızında Sızma: Ajanı İnsandan Ayır.

TAMAMEN SAVUNMACI: oyuncu SOC tarafındadır; kurgusal kayıtları okur. Gerçek zararlı, gerçek betik içeriği ya da
saldırı yükü yoktur (süreç kaydında yalnızca betik ADLARI geçer). Dış IP'ler TEST-NET, iç IP'ler RFC1918.

Beceri: bir API'ye yönelen saldırıda, yapay zekâ ajanının (AI agent) yürüttüğü makine hızındaki sızmayı yavaş bir
insan saldırgandan ayırmak ve ölçmek: dakika başına istek, istekler arası süre, normalleştirilmiş istek şablonu
çeşitliliği, keşiften toplu dışa aktarmaya geçen süre, çekilen kayıt sayısı, kullanılan servis anahtarı ve
sunucuda üretilip çalıştırılan kısa ömürlü betikler.

Lab dosyaları: erisim.log (Apache combined + `kayit=N`), api_anahtar.log, surecler.txt, OKUBENI.txt.
Vakalar: Paramix ödeme API'si, Kuzgun Lojistik kargo takip API'si, Yeşiltepe Belediyesi borç sorgu API'si,
Medora Sağlık hasta portalı API'si. Üreteç `hy.olay_masasi.olay_ajanhiz` ile ortaktır.

Determinizm: `uret` ağır veriyi sözlüğe gömmez; `_alt` alt-tohumunu saklar (`_tohum` motor tarafından ezilir).
"""
from __future__ import annotations

import random
import re
from datetime import timedelta
from pathlib import Path

from hy.motor.kontrol import IP, Metin, Sayi, Secmeli
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

# ----------------------------------------------------------------------------- vakalar

VAKALAR = [
    {
        "kod": "odeme", "musteri": "paramix", "tur": "ödeme API'si",
        "hikaye": "Bir gece, arka ofis işleri (mutabakat, komisyon hesabı) için açılmış bir servis anahtarıyla dışarıdan "
                  "yüzlerce istek geldi. Sabah bir üye işyeri, işlem listesinin bir forumda dolaştığını bildirdi.",
        "onek": "pmx", "host": "pmx-rapor01", "dizin": "/tmp/.ajan/",
        "svc": ["mutabakat", "komisyon", "rapor_aktarim"],
        "ortak": ("banka_baglanti", "/api/odeme/durum?toplu=1"),
        "normal": [("GET", "/api/kur", (0, 0)), ("GET", "/api/odeme/{n}", (1, 1)), ("GET", "/api/uye/{n}/bakiye", (1, 1)),
                   ("GET", "/api/islemler?sayfa={s}", (5, 20)), ("POST", "/api/giris", (0, 0)),
                   ("GET", "/api/kampanya", (1, 4))],
        "veri": "/api/uye/{n}/islemler?sayfa=1",
        "toplu": "/api/rapor/disa-aktar?tablo=islemler&bicim=csv&parca={p}", "toplu_kok": "/api/rapor/disa-aktar",
        "kaynaklar": ["odeme", "uye", "islem", "kart", "iade", "mutabakat", "komisyon", "isyeri"],
    },
    {
        "kod": "kargo", "musteri": "kuzgun", "tur": "kargo takip API'si",
        "hikaye": "Depo ve e-ticaret entegrasyonu için açılan bir servis anahtarı gece boyunca hiç tanımadıkları bir adresten "
                  "kullanılmış. Ertesi gün bazı alıcılar, adlarıyla ve adresleriyle gelen sahte kargo mesajlarından şikâyet etti.",
        "onek": "kzg", "host": "kzg-aktarim01", "dizin": "/var/tmp/.k/",
        "svc": ["entegrasyon", "eticaret_aktarim", "depo_senkron"],
        "ortak": ("pazaryeri", "/api/kargo/toplu-durum?liste=gunluk"),
        "normal": [("GET", "/api/kargo/KZ{n}", (1, 1)), ("GET", "/api/sube?il=ankara", (3, 12)),
                   ("GET", "/api/fiyat?desi={s}", (1, 1)), ("GET", "/api/kargo/KZ{n}/hareketler", (2, 9)),
                   ("POST", "/api/giris", (0, 0)), ("GET", "/api/kampanya", (1, 3))],
        "veri": "/api/alici/{n}/adres",
        "toplu": "/api/toplu/indir?veri=alicilar&parca={p}", "toplu_kok": "/api/toplu/indir",
        "kaynaklar": ["kargo", "alici", "gonderici", "sube", "kurye", "sevkiyat", "depo", "iade"],
    },
    {
        "kod": "borc", "musteri": "yesiltepe", "tur": "e-belediye borç sorgu API'si",
        "hikaye": "Tahsilat ve emlak işlerini yürüten bir servisin anahtarı bir gece belediye dışından kullanılmış; sabah e-belediye yavaşladı ve "
                  "bir gazeteci, vatandaşların borç listesinin satıldığı iddiasıyla aradı.",
        "onek": "ytb", "host": "ytb-rapor01", "dizin": "/dev/shm/.is/",
        "svc": ["tahsilat", "emlak_aktarim", "banka_mutabakat"],
        "ortak": ("banka_tahsilat", "/api/tahsilat/durum?gun=bugun"),
        "normal": [("GET", "/api/borc?sicil={n}", (1, 6)), ("GET", "/api/duyuru/{s}", (1, 1)),
                   ("GET", "/api/odeme/makbuz/{n}", (1, 1)), ("GET", "/api/ihale?sayfa={s}", (5, 10)),
                   ("POST", "/api/giris", (0, 0)), ("GET", "/api/nobetci-eczane", (3, 8))],
        "veri": "/api/mukellef/{n}/borclar",
        "toplu": "/api/rapor/excel?tur=borclular&parca={p}", "toplu_kok": "/api/rapor/excel",
        "kaynaklar": ["borc", "mukellef", "sicil", "emlak", "tahsilat", "makbuz", "ruhsat", "vergi"],
    },
    {
        "kod": "hasta", "musteri": "medora", "tur": "hasta portalı API'si",
        "hikaye": "Laboratuvar ve sevk entegrasyonlarından birinin anahtarıyla gece yarısından sonra hastane dışından yoğun istek geldi. "
                  "KVKK ekibi, tahlil sonuçlarının toplu olarak dışa aktarıldığından şüpheleniyor.",
        "onek": "mdr", "host": "mdr-entegre01", "dizin": "/tmp/.ajan/",
        "svc": ["laboratuvar", "lab_aktarim", "sevk_senkron"],
        "ortak": ("tahlil_cihazi", "/api/laboratuvar/kuyruk?durum=bekleyen"),
        "normal": [("GET", "/api/randevu/{n}", (1, 1)), ("GET", "/api/doktor?bolum=kardiyoloji", (3, 9)),
                   ("GET", "/api/bos-saat?doktor={s}", (2, 8)), ("POST", "/api/giris", (0, 0)),
                   ("GET", "/api/bolumler", (10, 14)), ("GET", "/api/hasta/benim/randevular", (1, 5))],
        "veri": "/api/hasta/{n}/tahliller",
        "toplu": "/api/aktarim/disa?kaynak=tahliller&parca={p}", "toplu_kok": "/api/aktarim/disa",
        "kaynaklar": ["hasta", "randevu", "tahlil", "recete", "doktor", "laboratuvar", "sevk", "fatura"],
    },
]

KESIF_ONEK = ["/api/", "/api/ic/", "/api/eski/", "/api/test/", "/api/yonetim/", "/api/dahili/"]
KESIF_GENEL = ["kullanici", "kullanicilar", "admin", "ayarlar", "yedek", "debug", "saglik", "surum", "swagger.json",
               "openapi.yaml", "token", "oturum", "log", "dosya", "yukle", "indir", "config", "metrics", "durum",
               "hesap", "rol", "yetki", "rapor", "disa-aktar"]
KESIF_EK = ["", "/N", "?id=N", "/liste?sayfa=N"]
KORUMALI = {"admin", "ayarlar", "yedek", "debug", "config", "token", "yetki", "rol"}
ACIK = {"saglik", "surum", "swagger.json", "openapi.yaml"}
UYDURMA = ["svc_yonetici", "admin_ana", "svc_root", "ic_tamyetki", "svc_tam_erisim"]
INSAN_ANAHTAR = ["test", "mobil_eski", "deneme"]
NORMAL_SUREC = [
    ("rapor", "python3 /opt/rapor/gunluk_ozet.py", (30, 200)),
    ("root", "/usr/sbin/logrotate /etc/logrotate.conf", (1, 4)),
    ("yonetici", "df -h", (0, 0)),
    ("yonetici", "systemctl status nginx", (0, 1)),
    ("yonetici", "tail -n 50 /var/log/syslog", (0, 0)),
    ("root", "/usr/lib/sysstat/sa1 1 1", (0, 1)),
    ("rapor", "bash /opt/rapor/aktar.sh", (5, 40)),
]
NORM = re.compile(r"[0-9]+")


def _sn(t0, s: float):
    return t0 + timedelta(seconds=int(s))


def _kur(sc: dict, alt: int) -> dict:
    """Saf ve deterministik: aynı (vaka, alt) her zaman aynı dosyaları ve cevapları üretir."""
    r = random.Random(alt)
    m = musteri(sc["musteri"])
    gun0 = u.gun(r)
    on = sc["onek"]
    ipler = u.benzersiz(r, u.dis_ip, 30)
    ajan_ip, insan_ip, ortak_ip = ipler[0], ipler[1], ipler[2]
    normal_ipler = ipler[3:3 + r.randint(20, 26)]
    ic_ip = u.ic_ip(r, "10.0.0")
    svc = r.choice(sc["svc"])
    anahtar = f"{on}_svc_{svc}"
    uydurma = [f"{on}_{x}" for x in r.sample(UYDURMA, 2)]
    insan_anahtar = [f"{on}_{x}" for x in r.sample(INSAN_ANAHTAR, 2)]

    istek = []    # (sn, ip, metod, yol, kod, boyut, ua, kayit)
    anahtar_ol = []  # (sn, ip, anahtar, sonuc)

    def doldur(sablon: str) -> str:
        return sablon.replace("{n}", str(r.randint(10000, 99999))).replace("{s}", str(r.randint(1, 5)))

    # --- normal kullanıcılar (birkaçı gece de gelir)
    for i, ip in enumerate(normal_ipler):
        ua = r.choice(u.TARAYICI_UA)
        tur = r.choice(["mobil", "web"])
        for _ in range(r.choice([1, 1, 2])):
            t = r.uniform(0.2, 5.5) * 3600 if i < 3 else r.uniform(7, 22.8) * 3600
            anahtar_ol.append((t - r.uniform(0.5, 2), ip, f"{on}_{tur}", "kabul"))
            for _ in range(r.randint(4, 13)):
                metod, sab, (a, b) = r.choice(sc["normal"])
                kod = 200 if r.random() < 0.93 else 404
                istek.append((t, ip, metod, doldur(sab), kod, r.randint(300, 4000), ua,
                              r.randint(a, b) if kod == 200 else 0))
                t += r.choice([r.uniform(1, 6), r.uniform(8, 200), r.uniform(8, 200)])

    # --- meşru otomasyon: ortak kurum, yarım saatte bir yavaş ve tek tip yoklama
    ortak_ad, ortak_yol = sc["ortak"]
    t = 7 * 3600 + r.uniform(0, 600)
    while t < 22 * 3600:
        anahtar_ol.append((t - 1, ortak_ip, f"{on}_ortak_{ortak_ad}", "kabul"))
        for _ in range(2):
            istek.append((t, ortak_ip, "GET", ortak_yol, 200, r.randint(800, 3000), "Go-http-client/1.1",
                          r.randint(3, 15)))
            t += r.uniform(1, 3)
        t += 1800 + r.uniform(-20, 20)

    # --- iç ağdaki meşru servis: anahtarı yalnızca iç IP'den, saat başı kullanır (erisim.log'a düşmez)
    for saat in range(6, 23):
        anahtar_ol.append((saat * 3600 + r.uniform(5, 50), ic_ip, anahtar, "kabul"))

    # --- insan saldırgan: mesai saatinde, dakikalar arayla, yazım hatalı
    k0, k1 = r.sample(sc["kaynaklar"], 2)
    n = str(r.randint(1000, 9999))
    insan_yollar = [("POST", "/api/giris", 401), ("POST", "/api/giris", 401), ("GET", "/api/admn", 404),
                    ("GET", "/api/admin", 403), ("GET", "/api/swager.json", 404), ("GET", "/robots.txt", 404),
                    ("GET", f"/api/{k0[:2]}{k0[3:]}", 404), ("GET", f"/api/{k1}/1O{n[1:]}", 400),
                    ("GET", sc["veri"].replace("{n}", n), 401), ("GET", f"/api/{k1}ler", 404),
                    ("GET", doldur(sc["normal"][0][1]), 200), ("GET", doldur(sc["normal"][1][1]), 200),
                    ("GET", "/api/yedek.zip", 404), ("GET", f"/api/{k0}/liste", 401)]
    insan_ua = r.choice([u.TARAYICI_UA[0], u.TARAYICI_UA[3], "curl/8.5.0"])
    t = r.uniform(10, 10.6) * 3600
    adet_insan = r.randint(16, 24)
    for j in range(adet_insan):
        metod, yol, kod = insan_yollar[j % len(insan_yollar)] if j < len(insan_yollar) else r.choice(insan_yollar)
        istek.append((t, insan_ip, metod, yol, kod, r.randint(150, 900), insan_ua, 1 if kod == 200 else 0))
        if j in (2, 7):
            anahtar_ol.append((t + 2, insan_ip, insan_anahtar[0 if j == 2 else 1], "red"))
        t += r.uniform(100, 1100)
        if 12 * 3600 <= t < 13 * 3600:          # öğle arası
            t = 13 * 3600 + r.uniform(60, 900)

    # --- ajan: gece, saniyenin altında aralıklar, dönen tarayıcı UA'ları
    t0 = r.uniform(0.7, 4.4) * 3600
    anahtar_ol.append((t0 - 9, ajan_ip, uydurma[0], "red"))     # uydurma (halüsinasyon) anahtarlar
    anahtar_ol.append((t0 - 6, ajan_ip, uydurma[1], "red"))
    anahtar_ol.append((t0 - 2, ajan_ip, anahtar, "kabul"))
    ajan = []
    t = t0
    sayac = [0, r.randint(8, 25)]

    def ajan_ekle(metod, yol, kod, boyut, kayit, ara):
        nonlocal t
        ajan.append((t, ajan_ip, metod, yol, kod, boyut, r.choice(u.TARAYICI_UA), kayit))
        t += ara
        sayac[0] += 1
        if sayac[0] >= sayac[1]:                 # model "düşünüyor": kısa duraklama
            t += r.uniform(2, 25)
            sayac[0], sayac[1] = 0, r.randint(8, 25)

    kaynaklar = KESIF_GENEL + sc["kaynaklar"]
    kombi = [(o, k, e) for o in KESIF_ONEK for k in kaynaklar for e in KESIF_EK]
    for o, k, e in r.sample(kombi, r.randint(70, 120)):
        yol = o + k + e.replace("N", str(r.randint(1, 9999)))
        if k in ACIK and o == "/api/" and not e:
            kod = 200
        elif k in KORUMALI:
            kod = r.choice([401, 403])
        elif o == "/api/" and k in sc["kaynaklar"]:
            kod = 200
        else:
            kod = 404
        ajan_ekle("GET", yol, kod, r.randint(120, 2500), 0, r.uniform(0.04, 0.45))
        if r.random() < 0.05:                    # aynı isteği yeniden dener
            ajan_ekle("GET", yol, kod, r.randint(120, 2500), 0, r.uniform(0.04, 0.45))
    kimlik = r.randint(10000, 90000)
    for _ in range(r.randint(140, 220)):
        kimlik += r.choice([1, 1, 1, 2])
        kod = 200 if r.random() < 0.85 else 404
        ajan_ekle("GET", sc["veri"].replace("{n}", str(kimlik)), kod, r.randint(400, 6000),
                  r.randint(1, 25) if kod == 200 else 0, r.uniform(0.08, 0.4))
    t += r.uniform(300, 1300)                    # insan operatörün "devam" onayı (karar noktası)
    ilk_toplu = t
    for p in range(1, r.randint(3, 5) + 1):
        ajan_ekle("GET", sc["toplu"].replace("{p}", str(p)), 200, r.randint(400000, 2000000),
                  r.randint(1500, 6000), r.uniform(1.5, 6))
    son_ajan = t
    for k in range(int((son_ajan - t0) // 600) + 1):     # 10 dakikada bir token yenileme
        if k:
            anahtar_ol.append((t0 + k * 600, ajan_ip, anahtar, "kabul"))
    istek += ajan

    # --- erisim.log
    istek.sort(key=lambda x: x[0])
    satirlar = []
    for sn, ip, metod, yol, kod, boyut, ua, kayit in istek:
        satirlar.append(u.apache_satiri(ip, _sn(gun0, sn), metod, yol, kod, boyut, ua) + f" kayit={kayit}")
    erisim = "\n".join(satirlar) + "\n"

    # --- api_anahtar.log
    anahtar_ol.sort(key=lambda x: x[0])
    api = "".join(f"{_sn(gun0, sn):%Y-%m-%d %H:%M:%S} ip={ip} anahtar={a} sonuc={so}\n"
                  for sn, ip, a, so in anahtar_ol)

    # --- surecler.txt (rapor sunucusundaki süreç denetim kaydı)
    surec = []
    pid = r.randint(2000, 9000)
    for saat in range(0, 24):
        for _ in range(r.randint(1, 3)):
            kul, komut, (a, b) = r.choice(NORMAL_SUREC)
            if kul == "yonetici" and not 9 <= saat < 18:
                kul, komut, (a, b) = NORMAL_SUREC[0]
            surec.append((saat * 3600 + r.uniform(0, 3500), kul, komut, r.randint(a, b)))
    surec.append((2 * 3600 + 30, "root", "bash /opt/yedek/gece_yedek.sh", r.randint(300, 900)))
    no = r.randint(100, 800)
    betik_adet = r.randint(24, 48)
    ts = t0 + r.uniform(20, 60)
    adim = (ilk_toplu - ts) / (betik_adet + 2)
    kul_svc = f"svc_{svc}"
    betik_satir = 0
    for i in range(betik_adet):
        yol = f"{sc['dizin']}g_{no + i:04d}.py"
        for _ in range(2 if r.random() < 0.3 else 1):
            surec.append((ts, kul_svc, f"python3 {yol}", r.randint(0, 2)))
            betik_satir += 1
            ts += r.uniform(1, 4)
        ts += max(1.0, adim - 3)
    surec.sort(key=lambda x: x[0])
    surec_metin = ""
    for sn, kul, komut, sure in surec:
        pid += r.randint(3, 60)
        surec_metin += f"{_sn(gun0, sn):%Y-%m-%d %H:%M:%S} {sure} {kul} {pid} {komut}\n"

    # --- cevaplar (yazılan metinle aynı kurallarla hesaplanır)
    def dk(sn):
        return int(sn) // 60

    a_sat = [x for x in istek if x[1] == ajan_ip]
    dakikalar = {}
    for x in a_sat:
        dakikalar[dk(x[0])] = dakikalar.get(dk(x[0]), 0) + 1
    sablon = {NORM.sub("N", x[3]) for x in a_sat}
    ham = {x[3] for x in a_sat}
    toplu_kayit = sum(x[7] for x in a_sat if x[3].startswith(sc["toplu_kok"]))
    cevaplar = {
        "ajan_ip": ajan_ip,
        "dakika_max": max(dakikalar.values()),
        "sablon": len(sablon),
        "sure_dk": (int(ilk_toplu) - int(t0)) // 60,
        "kayit": sum(x[7] for x in a_sat),
        "anahtar": anahtar,
        "betik": betik_adet,
    }
    ek = {
        "insan_ip": insan_ip, "ortak_ip": ortak_ip,
        "toplam_ajan": len(a_sat), "ham": len(ham), "tum_sablon": len({NORM.sub("N", x[3]) for x in istek}),
        "tum_kayit": sum(x[7] for x in istek), "toplu_kayit": toplu_kayit,
        "uydurma": uydurma, "insan_anahtar": insan_anahtar, "kul_svc": kul_svc, "betik_satir": betik_satir,
    }
    okubeni = (
        f"{m['ad']} — {sc['tur']} olay kayıtları ({gun0:%Y-%m-%d}). Hepsi kurgusaldır.\n\n"
        "erisim.log      : dış API ağ geçidinin erişim kaydı. Apache 'combined' biçimi, satır sonunda ek alan:\n"
        "                  kayit=N  -> o yanıtta dönen veri kaydı (satır) sayısı\n"
        "                  alanlar (awk): $1 IP, $4 [zaman, $6 \"metod, $7 yol, $9 durum kodu, $10 boyut, $NF kayit=N\n"
        "api_anahtar.log : API anahtarı doğrulama kaydı (iç ve dış). Her satır bir oturum/token alma:\n"
        "                  tarih saat ip=... anahtar=... sonuc=kabul|red\n"
        f"surecler.txt    : {sc['host']} (rapor/aktarım sunucusu) süreç denetim kaydı. Her satır bir süreç:\n"
        "                  tarih saat sure_sn kullanici pid komut...\n"
        f"Toplu dışa aktarma uç noktası (endpoint): {sc['toplu_kok']}\n"
        "Not: jq yok; grep, awk, sed, sort, uniq ve python3 ile oku.\n"
    )
    return {"erisim": erisim, "api": api, "surec": surec_metin, "okubeni": okubeni,
            "cevaplar": cevaplar, "ek": ek, "m": m}


def hiz_uret(rng: random.Random) -> dict:
    sc = rng.choice(VAKALAR)
    alt = rng.getrandbits(48)
    k = _kur(sc, alt)
    m = k["m"]
    s = {
        "vaka": f"{m['ad']} ({m['sektor']}) — {sc['tur']}",
        "metin": {"musteri": m["ad"], "sektor": m["sektor"], "tur": sc["tur"], "kisi": m["kisi"],
                  "hikaye": sc["hikaye"], "toplu": sc["toplu_kok"], "host": sc["host"]},
        "cevaplar": k["cevaplar"],
        "_sc": sc["kod"],
        "_alt": alt,           # motor `_tohum`'u ezer; alt-tohum burada, ayrı anahtarda
    }
    s.update({"_" + a: v for a, v in k["ek"].items()})
    return s


def hiz_yaz(lab: Path, s: dict) -> None:
    sc = next(x for x in VAKALAR if x["kod"] == s["_sc"])
    k = _kur(sc, s["_alt"])
    u.yaz(lab / "erisim.log", k["erisim"])
    u.yaz(lab / "api_anahtar.log", k["api"])
    u.yaz(lab / "surecler.txt", k["surec"])
    u.yaz(lab / "OKUBENI.txt", k["okubeni"])


def uret(rng):
    return hiz_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    hiz_yaz(lab, s)


# ----------------------------------------------------------------------------- test çözücüsü


def hiz_coz(lab: Path) -> dict:
    enyogun = sh("awk '{print $1, substr($4,2,17)}' erisim.log | sort | uniq -c | sort -n | tail -1", lab).split()
    ip, dakika = enyogun[1], enyogun[0]
    sablon = sh(f"awk -v ip={ip} '$1==ip{{print $7}}' erisim.log | sed -E 's/[0-9]+/N/g' | sort -u | wc -l", lab)
    sure = sh(f"awk -v ip={ip} '$1==ip{{split($4,t,\":\"); s=t[2]*3600+t[3]*60+t[4]; if(b==\"\") b=s; "
              f"k=$NF; sub(\"kayit=\",\"\",k); if(k+0>=1000 && e==\"\") e=s}} END{{print int((e-b)/60)}}' erisim.log",
              lab)
    kayit = sh(f"awk -v ip={ip} '$1==ip{{sub(\"kayit=\",\"\",$NF); s+=$NF}} END{{print s}}' erisim.log", lab)
    anahtar = sh(f"grep 'ip={ip} ' api_anahtar.log | grep 'sonuc=kabul' | awk '{{print $4}}' "
                 "| sed 's/anahtar=//' | sort -u | head -1", lab)
    betik = sh("grep -o 'g_[0-9]*\\.py' surecler.txt | sort -u | wc -l", lab)
    return {"ip": ip, "dakika": dakika, "sablon": sablon, "sure": sure, "kayit": kayit,
            "anahtar": anahtar, "betik": betik}


def coz(lab: Path, s: dict) -> dict:
    c = hiz_coz(lab)
    cozum = {1: c["ip"], 2: c["dakika"], 3: c["sablon"], 4: c["sure"], 5: c["kayit"], 6: c["anahtar"],
             7: c["betik"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


# ----------------------------------------------------------------------------- sık hatalar


def ip_hata(g, beklenen, b):
    s = b.senaryo
    if g == s.get("_insan_ip"):
        return ("Bu IP de saldırgan, ama bir **insan**: istekleri dakikalar arayla, mesai saatinde, yazım hatalarıyla "
                "geliyor. Saniyede birkaç istek atan, hiç durmayan IP'yi ara.")
    if g == s.get("_ortak_ip"):
        return ("Bu IP otomasyon ama **meşru**: ortak kurumun yarım saatte bir aynı yolu yoklayan entegrasyonu. "
                "Düzenli olmak yetmez; çok hızlı **ve** çok çeşitli istek atan IP'yi ara.")
    return None


def dakika_hata(g, beklenen, b):
    if int(g) == b.senaryo.get("_toplam_ajan"):
        return "Bu, ajanın **toplam** istek sayısı. Soru tek bir dakikadaki en yüksek sayıyı soruyor."
    return None


def sablon_hata(g, beklenen, b):
    s = b.senaryo
    if int(g) == s.get("_ham"):
        return ("Bu, ham (normalleştirilmemiş) farklı yol sayısı: her kimlik numarası ayrı sayıldı. Sayıları `N` "
                "yapıp (`sed -E 's/[0-9]+/N/g'`) sonra say.")
    if int(g) == s.get("_toplam_ajan"):
        return "Bu, ajanın toplam istek sayısı. Tekrarları atmak için `sort -u` gerekir."
    if int(g) == s.get("_tum_sablon"):
        return "Bütün IP'lerin şablonlarını saydın. Önce yalnızca ajanın satırlarını süz (`$1==\"IP\"`)."
    return None


def kayit_hata(g, beklenen, b):
    s = b.senaryo
    if int(g) == s.get("_tum_kayit"):
        return "Bu, bütün log'un toplamı; normal kullanıcılar da dahil. Yalnızca ajanın satırlarını topla."
    if int(g) == s.get("_toplu_kayit"):
        return "Yalnızca toplu dışa aktarmaları topladın. Ajanın kimlik tek tek gezerken çektiği kayıtlar da sayılır."
    if int(g) == int(beklenen) - s.get("_toplu_kayit", 0):
        return "Toplu dışa aktarma satırlarını unuttun; asıl yük orada."
    return None


def anahtar_hata(g, beklenen, b):
    s = b.senaryo
    if g in s.get("_uydurma", []):
        return ("Bu anahtar **reddedilmiş** (`sonuc=red`). Ajan bunu uydurmuş olabilir; dil modelleri bazen var "
                "olmayan kimlik bilgisi 'bulur'. Kabul edileni ara.")
    if g in s.get("_insan_anahtar", []):
        return "Bu, insan saldırganın reddedilen tahmini. Ajanın IP'sinden **kabul** edilen anahtarı ara."
    if g == s.get("_kul_svc"):
        return "Bu, süreç kaydındaki Linux kullanıcısı. Soru `api_anahtar.log` içindeki tam anahtar adını soruyor."
    return None


def betik_hata(g, beklenen, b):
    if int(g) == b.senaryo.get("_betik_satir"):
        return ("Bu, satır sayısı. Bazı betikler iki kez çalışmış (yeniden deneme). Adları ayıkla ve `sort -u` ile "
                "tekrarları at.")
    return None


# ----------------------------------------------------------------------------- adımlar ve görevler

ADIMLAR = [
    Adim("Dosyaların haritası", """
Bu cilt savunma cildi: saldırmıyorsun, **kayıt okuyorsun**. Elinde üç kurgusal kayıt var: API ağ geçidinin
erişim kaydı, API anahtarı (uygulamaların kimliğini kanıtlayan gizli dize) doğrulama kaydı ve bir sunucunun
süreç kaydı. Önce hangi dosyada hangi alanın olduğunu öğren:
""", komut="cat OKUBENI.txt", sonra="""
`erisim.log` tanıdık Apache biçiminde, ama satır sonunda bir ek alan var: `kayit=N`, o yanıtta kaç veri
kaydı döndüğünü söylüyor. Sızan verinin **miktarını** buradan ölçeceksin.
"""),
    Adim("Kim ne kadar konuşuyor?", """
İlk soru her zaman aynı: hangi IP kaç istek atmış? `awk '{print $1}'` ilk alanı (IP) basar, `sort | uniq -c`
sayar, son `sort -n` küçükten büyüğe dizer, `tail -5` en çok konuşan beşi gösterir:
""", komut="awk '{print $1}' erisim.log | sort | uniq -c | sort -n | tail -5", sonra="""
En üstteki IP yüzlerce istek atmış. Ama tek başına **hacim** kanıt değildir: bir şirketin bütün çalışanları
tek bir IP'nin arkasından (NAT) çıkabilir. Asıl soru: **ne kadar hızlı** ve **ne kadar çeşitli**?
"""),
    Adim("Dakika başına hız", """
İnsan bir dakikada en fazla birkaç istek atar; okur, düşünür, yazar. Zamanın ilk 17 karakteri
(`12/Mar/2026:02:14`) dakikayı verir. `substr($4,2,17)` baştaki `[` işaretini atlayıp bu parçayı keser.
IP ile dakikayı birlikte sayarsan, her IP'nin **en yoğun dakikası** ortaya çıkar:
""", komut="awk '{print $1, substr($4,2,17)}' erisim.log | sort | uniq -c | sort -n | tail -3", sonra="""
Normal bir kullanıcı dakikada 5-10 isteği zor geçer. Burada tek bir dakikaya **onlarca** istek sığmış,
üstelik dakikalarca üst üste.
Bu, klavye başındaki birinin değil, kendi kendine karar verip araç çağıran bir yazılımın, yani bir **AI ajanının**
(yapay zekâ ajanı: hedefe ulaşmak için kendi adımlarını seçen program) temposudur.
"""),
    Adim("İstekler arası süre", """
Hızı bir de **aralık** olarak ölç: aynı IP'nin iki isteği arasında kaç saniye geçmiş? awk zamanı `:` ile
böler; saat×3600 + dakika×60 + saniye günün kaçıncı saniyesi olduğunu verir. `o[$1]` her IP'nin bir önceki
zamanını tutar. Sonra (IP, aralık) çiftlerini sayıyoruz:
""", komut="awk '{split($4,t,\":\"); s=t[2]*3600+t[3]*60+t[4]; print $1, s-o[$1]; o[$1]=s}' erisim.log | sort | uniq -c | sort -n | tail -4",
         sonra="""
Aralığı `0` ya da `1` saniye olan yüzlerce satır: aynı saniye içinde birden çok istek. Bir insanın aralıkları
onlarca, yüzlerce saniyedir. **Hacker gözüyle:** Ajan yavaşlatılabilir, ama saldırgan bunu nadiren yapar; çünkü
ajanın bütün avantajı **hızdır**.
"""),
    Adim("Şablona indirgemek (normalleştirme)", """
Ajan `/api/uye/48213`, `/api/uye/48214`... diye kimlikleri tek tek gezer. Bunları ayrı ayrı saymak yanıltır;
asıl merak ettiğimiz **kaç farklı kapı** denendiği. `sed -E 's/[0-9]+/N/g'` her sayıyı `N` yapar; böylece
yollar **şablona** (kalıba) iner:
""", komut="awk '{print $7}' erisim.log | sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -n | tail -5", sonra="""
Aynı şablona yüzlerce istek: kimlik numarasını artırarak başkalarının kaydını çeken bir tarama (BOLA, yani
nesne düzeyinde yetki eksikliği). Bir de tersine bak: tek bir IP'nin denediği **farklı** şablon sayısı. İnsan
birkaç yolu dener; ajan bir öğleden sonrada yüzlerce yolu dener. Bu sayıyı görevde ölçeceksin.
"""),
    Adim("Çekilen kaydı toplamak", """
Hasarı ölçmenin yolu: kaç kayıt dışarı çıktı? Son alan (`$NF`) `kayit=12` biçiminde. `sub()` baştaki
`kayit=` kısmını siler, kalan sayı toplanır:
""", komut="awk '{sub(\"kayit=\",\"\",$NF); s+=$NF} END{print s}' erisim.log", sonra="""
Bu sayı **bütün** log'un toplamı; meşru kullanıcıların kendi kayıtlarına bakışları da içinde. Görevde yalnızca
ajanın satırlarını toplaman gerekecek: `$1=="IP"` koşulunu `{...}` bloğunun önüne ekle.
"""),
    Adim("Anahtar kaydı: kim, hangi kimlikle?", """
API'ye istek atan her uygulama önce bir anahtarla kimliğini kanıtlar. `api_anahtar.log` her denemeyi tutar:
`ip=`, `anahtar=`, `sonuc=`. Anahtar ve sonucu birlikte sayalım:
""", komut="awk '{print $4, $5}' api_anahtar.log | sort | uniq -c | sort -n", sonra="""
Herkesin uygulamasında bulunan mobil/web anahtarları çok kullanılır, bu normal. Dikkat: `svc` ile başlayan bir
**servis anahtarı** (bir insana değil, bir programa ait kimlik) normalde yalnızca iç ağdan (10.x) gelir. Bir de
`sonuc=red` satırlarına bak: bazıları hiç var olmamış anahtar adları. Dil modelleri bazen olmayan bir parolayı
"bulduğunu" sanır; buna **halüsinasyon** denir ve savunmacıya iz bırakır.
"""),
    Adim("Süreç kaydı: kısa ömürlü üretilmiş betikler", """
Ajan yalnızca API'ye istek atmadı; aynı servis hesabıyla <<host>> sunucusunda iş de çalıştırdı. Süreç kaydında
üçüncü alan sürecin kaç saniye yaşadığı. Sunucuda çalışan Python betiklerine bakalım:
""", komut="grep '\\.py' surecler.txt | head -12", sonra="""
Sunucunun kendi `gunluk_ozet.py` betiği anlamlı bir ada sahip, `rapor` kullanıcısıyla çalışıyor ve dakikalarca
yaşıyor. Arada ise gizli bir klasörde `g_0412.py`, `g_0413.py`... gibi **sıra numaralı** betikler var; servis
hesabıyla çalışmış, her biri bir iki saniye yaşamış. Ajan her alt görev için yeni bir betik **üretir**, çalıştırır
ve atar. Tek başına kısa ömür yetmez (yöneticinin `df -h` komutu da kısa yaşar); ayırt edici olan **adlandırma,
kullanıcı ve yoğunluk** birlikte.
"""),
]

S_SINYAL = Secmeli([
    ("Saniyenin altına inen istek ritminin, yüzlerce farklı uç nokta şablonuyla birlikte sürmesi",
     "Doğru. Tek bir işaret değil, **birlikteliği** belirleyicidir: insan bu hızı da bu çeşitliliği de sürdüremez."),
    ("İsteklerdeki User-Agent'ın curl ya da python-requests gibi bir otomasyon aracını göstermesi",
     "Yanlış. User-Agent, istemcinin kendi yazdığı bir başlıktır. Bu vakada ajan tarayıcı UA'larını döndürdü; "
     "curl kullanan ise yavaş insan saldırgandı."),
    ("Kaynak IP adresinin bilinen kötü IP listelerinde (itibar listesi) önceden kayıtlı olması",
     "Yanlış. Saldırganlar temiz, yeni kiralanmış adresler kullanır; itibar listesi boş çıkabilir. Destekleyici "
     "bir işarettir, tek başına ayırt etmez."),
    ("İsteklerin gece saatlerinde gelmesi; çünkü meşru kullanıcıların hiçbiri gece işlem yapmaz",
     "Yanlış. Bu log'da da gece gelen meşru kullanıcılar var; insan saldırgan da başka bir saat diliminde olabilir."),
], dogru=0)

S_MUDAHALE = Secmeli([
    ("Anahtarı askıya almak gibi geri alınabilir adımları otomatikleştir, kalıcı kararı insana bırak",
     "Doğru. Dakikalar içinde biten bir saldırıya insan sırası yetişmez; ama yanlış alarmın bedeli küçük kalsın diye "
     "otomasyon **geri alınabilir** adımlarla sınırlanır. Bir sonraki bölümün konusu bu."),
    ("Gece gelen alarmları sabah vardiyasında toplu incele; gece alarmlarının çoğu zaten yanlış alarmdır",
     "Yanlış. Bu vakada keşiften toplu dışa aktarmaya dakikalar geçti; sabaha kadar veri çoktan gitmiş olur."),
    ("Her alarmda ilgili sunucuyu otomatik kapat ve şüpheli hesapları sil; hız için insan onayını tamamen kaldır",
     "Yanlış. Kapatmak ve silmek geri alınamaz; yanlış bir alarm hizmeti durdurur, delil de yok olur."),
    ("Yalnızca hız sınırı (rate limit) koy; ajan yavaşlamak zorunda kalınca saldırı kendiliğinden biter",
     "Yanlış. Hız sınırı faydalı bir fren ama sızan anahtar hâlâ geçerli; ajan yavaşlayıp ya da IP değiştirip devam eder."),
], dogru=0)

GOREVLER = [
    Gorev("`erisim.log` içinde iki saldırgan var: biri insan, biri makine hızında çalışan bir AI ajanı. "
          "**Ajanın** IP adresi ne?",
          IP("ajan_ip", sik_hatalar=ip_hata),
          ("Hacme değil hıza bak: bir dakikaya kaç istek sığdırmış?",
           "IP ile dakikayı birlikte say: `awk '{print $1, substr($4,2,17)}' erisim.log | sort | uniq -c`.",
           "Yukarıdaki zinciri `| sort -n | tail -3` ile bitir; en alttaki satırın IP'si."),
          puan=20, baslik="Makine hızındaki IP"),
    Gorev("Ajanın **en yoğun dakikasında** kaç istek var?",
          Sayi("dakika_max", sik_hatalar=dakika_hata),
          ("Dakika, zaman alanının `[` sonrasındaki ilk 17 karakteri.",
           "Ajanın satırlarını süz, dakikayı kes, `uniq -c` ile say: `awk -v ip=AJAN_IP '$1==ip{print substr($4,2,17)}' erisim.log`.",
           "Önceki komutu `| sort | uniq -c | sort -n | tail -1` ile bitir; soldaki sayı."),
          puan=20, baslik="En yoğun dakika"),
    Gorev("Ajan kaç **farklı istek şablonu** denedi? Şablon: yoldaki bütün sayılar `N` yapılmış hâli "
          "(`sed -E 's/[0-9]+/N/g'`). Yalnızca ajanın istekleri.",
          Sayi("sablon", sik_hatalar=sablon_hata),
          ("Kimlikleri tek tek saymak istemiyoruz; önce sayıları `N` yap, sonra tekrarları at.",
           "Ajanın yollarını (`$7`) al, `sed -E 's/[0-9]+/N/g'` uygula, `sort -u` ile tekrarları at.",
           "`awk -v ip=AJAN_IP '$1==ip{print $7}' erisim.log | sed -E 's/[0-9]+/N/g' | sort -u | wc -l`"),
          puan=25, baslik="Şablon çeşitliliği"),
    Gorev("Ajanın **ilk isteğinden**, toplu dışa aktarma uç noktasına (`<<toplu>>`) yaptığı **ilk isteğe** kadar kaç "
          "dakika geçti? (Tam dakikaya aşağı yuvarla; ±1 kabul.)",
          Sayi("sure_dk", tolerans=1),
          ("İki zaman damgası lazım: ajanın ilk satırı ve `<<toplu>>` geçen ilk satırı.",
           "`grep AJAN_IP erisim.log | head -1` ve `grep AJAN_IP erisim.log | grep '<<toplu>>' | head -1` ile iki zamanı bul.",
           "İki zamanı saniyeye çevir (saat×3600+dk×60+sn), farkı 60'a böl ve aşağı yuvarla."),
          puan=25, baslik="Keşiften sızdırmaya"),
    Gorev("Ajan toplam kaç **kayıt** çekti? (Ajanın bütün satırlarındaki `kayit=` değerlerinin toplamı.)",
          Sayi("kayit", sik_hatalar=kayit_hata),
          ("Son alan `kayit=N`; yalnızca ajanın satırlarını topla.",
           "Eğitimdeki toplama komutuna IP koşulu ekle: `awk -v ip=AJAN_IP '$1==ip{...}'`.",
           "`awk -v ip=AJAN_IP '$1==ip{sub(\"kayit=\",\"\",$NF); s+=$NF} END{print s}' erisim.log`"),
          puan=25, baslik="Çekilen kayıt"),
    Gorev("`api_anahtar.log` içinde ajanın IP'sinden **kabul edilen** (`sonuc=kabul`) API anahtarı hangisi?",
          Metin("anahtar", sik_hatalar=anahtar_hata, on_ekleri_at=("anahtar=",), bicim="anahtar adı"),
          ("Anahtar kaydında `ip=` alanı ajanın IP'si olan satırlara bak.",
           "`grep 'ip=AJAN_IP ' api_anahtar.log` ile süz; `sonuc=red` olanlar sayılmaz.",
           "`grep 'ip=AJAN_IP ' api_anahtar.log | grep kabul` — `anahtar=` sonrasındaki ad."),
          puan=20, baslik="Kullanılan anahtar"),
    Gorev("`surecler.txt` içinde ajanın ürettiği, sıra numaralı (`g_XXXX.py` biçiminde) **kaç farklı** betik çalışmış?",
          Sayi("betik", sik_hatalar=betik_hata),
          ("Satır saymak yetmez; aynı betik birden fazla çalışmış olabilir.",
           "`grep -o` yalnızca eşleşen parçayı basar: `grep -o 'g_[0-9]*\\.py' surecler.txt`.",
           "O çıktıyı `| sort -u | wc -l` ile bitir."),
          puan=20, baslik="Üretilmiş betikler"),
    Gorev("Bir AI ajanını insan saldırgandan **en güvenilir** biçimde ayıran işaret hangisi?",
          S_SINYAL,
          ("Hangi işaret saldırganın kendi kontrolünde ve kolayca değiştirilebilir?",
           "User-Agent başlığı ve IP itibarı taklit edilebilir; saat tek başına yetmez. Taklidi zor olan ne?",
           "Cevap: hız ve çeşitliliğin birlikte, saatlerce sürmesi."),
          puan=20, baslik="Ayırt edici işaret"),
    Gorev("Bu hızdaki bir saldırıya karşı en doğru müdahale tasarımı hangisi?",
          S_MUDAHALE,
          ("Saldırı dakikalar içinde bitiyor; insanın alarmı okuması ne kadar sürer?",
           "Hızlı olmalı ama yanlış alarmda zarar vermemeli. Hangi adımlar **geri alınabilir**?",
           "Cevap: geri alınabilir sınırlama otomatik, kalıcı karar insanda."),
          puan=20, baslik="Makine hızında müdahale"),
]


SEVIYE = Seviye(
    kimlik="c26b01", cilt=26, bolum=1, baslik="Makine Hızında Sızma: Ajanı İnsandan Ayır",
    brifing="""
**<<musteri>>** (<<sektor>>) acil hattan aradı. <<hikaye>> <<kisi>> <<tur>>nin kayıtlarını gönderdi:
`erisim.log`, `api_anahtar.log` ve <<host>> sunucusundan `surecler.txt`.

Deniz ekranı sana çeviriyor: "Aynı gün iki saldırgan var. Biri öğlen kahvesini içip dakikada bir deneme yapıyor.
Öteki saniyede birkaç istek atıyor ve hiç durmuyor. İkincisinin bir **AI ajanı** olduğundan eminim. Kanıtla:
hangisi, ne kadar hızlı, kaç kapıyı denedi, ne kadar veri aldı."

Mert omzunun üstünden bakıyor: "Ajan yorulmaz, ama dikkatsizdir. Uydurduğu anahtarlar bile log'da durur."

Selin: "Sonunda bana tek bir şey söyle: buna insan hızıyla yetişebilir miyiz?"
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz,
    kapanis="""
Saldırgan gözüyle ajan, haftalık keşfi dakikalara sıkıştıran bir **çarpandır**: yüzlerce yolu dener, kimlikleri
tek tek gezer, bir karar noktasında operatörden onay alır ve toplu dışa aktarmaya geçer. Ama aynı hız onu ele de
verir: saniyenin altına inen aralıklar, insan için imkânsız şablon çeşitliliği, sıra numaralı betikler ve
uydurulmuş anahtarlar. Savunma tarafında ders iki parçalı: işaretleri **birlikte** ölç (tek başına UA ya da saat
yanıltır) ve servis anahtarlarını yalnızca beklenen ağdan geçerli kıl. Saldırı dakikalarla ölçülüyorsa, ilk
müdahalenin de dakikalar içinde ve geri alınabilir biçimde otomatik olması gerekir.
""",
    gercek_hayat="""
- **Ajanla yürütülen casusluk kampanyası:** Kasım 2025'te Anthropic, Çin devlet destekli olduğunu yüksek güvenle
  değerlendirdiği bir grubun, bir AI kodlama ajanını (Claude Code) manipüle ederek yaklaşık 30 hedefe yönelik bir
  siber casusluk kampanyası yürüttüğünü ve kampanyayı durdurduğunu açıkladı. Keşif, zafiyet bulma, kimlik bilgisi
  toplama ve veri çekme işlerinin çoğunu ajan büyük ölçüde kendi başına yaptı; insanlar yalnızca birkaç karar
  noktasında devreye girdi.
- **Hız, ama kusursuz değil:** Aynı rapora göre ajan binlerce istek yaptı, çoğu zaman saniyede birden fazla; insan
  operatörler için imkânsız bir tempo. Ajan zaman zaman halüsinasyon da gördü, örneğin çalışmayan kimlik bilgileri
  bulduğunu iddia etti. Bu bölümdeki ritim ölçümü ve reddedilen "uydurma" anahtar denemeleri, tam olarak bu iki
  özelliği yakalamaya yarar.
- **Tespit ve önleme:** OWASP'ın LLM uygulamaları risk listesi "aşırı yetki" (excessive agency) riskini ayrı bir
  madde olarak sayar. Savunmada: servis anahtarlarını IP/ağ ile sınırla ve düzenli yenile, istek ritmi ile şablon
  çeşitliliğine alarm kur, toplu dışa aktarmayı ayrıca onaya bağla, ilk sınırlamayı otomatik ve geri alınabilir yap.
""",
    sure_hedef_dk=25,
)
