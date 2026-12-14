"""Cilt 18 · Bölüm 5 — Gölge AI ve Açıkta Kalan AI Altyapısı.

Beceri: proxy ve DLP (veri sızıntısı önleme) kayıtlarından onaysız AI servislerini ve onlara giden veriyi
bulmak; sızan veriyi şirketin sınıflandırma politikasına göre değerlendirmek; şirketin kendi AI bileşenleri
envanterinde internete açık, kimlik doğrulamasız ya da bilinen zafiyetli olanı seçmek; yasak yerine
politika ile (onaylı kurumsal alternatif + DLP + eğitim) yanıt vermek. Oyuncu yalnızca kurgusal kayıt okur.

Dikkat: envanterdeki CVE kimlikleri (`CVE-2026-7xxx`) ve ürün adları **kurgusaldır**. Bütün alan adları,
AI servisleri dahil, `.lab` ile biter.

Vakalar: banka (müşteri listesi sohbet botunda), lojistik (kaynak kod ve anahtar kod asistanında), hastane
(hasta notları özetleme aracında). Bu modül veri üretecini de barındırır; Olay Masası `olay_golgeai` aynı
üreteci kullanır.
"""
from __future__ import annotations

import random
from datetime import timedelta
from pathlib import Path

from hy.motor.kontrol import Kume, Metin, Sayi, Secmeli
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

# Kurum dışı ama AI olmayan siteler (biri adında "ai" geçen bir haber sitesi: tuzak)
DIS_NORMAL = [("gundem-haber.lab", "haber"), ("ai-gundem.lab", "haber"), ("ara-bul.lab", "arama"),
              ("video-izle.lab", "eglence"), ("hava-durumu.lab", "haber")]
BULUT = "dosya-paylas.lab"

SENARYOLAR = [
    {
        "kod": "ferah", "musteri": "ferahbank", "tur": "müşteri listesi sohbet botunda", "ag": "10.20.4",
        "hikaye": "Şube satış ekibinden biri, kampanya mektubu yazdırmak için müşteri listesini internetteki ücretsiz "
                  "bir sohbet botuna yapıştırmış. İç denetim bunu bir ekran görüntüsünden öğrendi.",
        "ana": ["sohbet-asistan.lab", "hizli-sohbet.lab"],
        "diger": ["cevirmen-yz.lab", "sunum-yap.lab", "yazi-duzelt.lab", "gorsel-uret.lab"],
        "onayli": ["kurumsal-ai.ferahbank.lab", "ceviri.ferahbank.lab"],
        "is": ["posta.ferahbank.lab", "crm.ferahbank.lab", "intranet.ferahbank.lab"],
        "kritik": ["TCKN", "kart_no"], "gizli": ["musteri_listesi"], "ic": ["ic_belge", "toplanti_notu"],
        "ana_desen": "musteri_listesi",
        "envanter": [("fb-llm-api", "model sunucusu", "ModelSun 2.3", "dijital bankacılık"),
                     ("fb-defter", "notebook", "DefterLab 4.1", "risk analitiği"),
                     ("fb-vektor", "vektör DB", "VektorDepo 1.8", "dijital bankacılık"),
                     ("fb-ajan", "ajan çatısı", "AjanKur 0.9", "müşteri hizmetleri"),
                     ("fb-kume", "hesaplama kümesi", "IsKume 2.4", "veri bilimi"),
                     ("fb-etiket", "veri etiketleme", "EtiketPro 3.0", "veri bilimi"),
                     ("fb-izleme", "model izleme paneli", "ModelGoz 1.2", "BT operasyon")],
    },
    {
        "kod": "kuzgun", "musteri": "kuzgun", "tur": "kaynak kod ve anahtarlar kod asistanında", "ag": "10.30.8",
        "hikaye": "Yazılım ekibi, hata ayıklarken kaynak kodu ve ayar dosyalarını internetteki bir kod asistanına "
                  "yapıştırıyor. Bir geliştiricinin ekranında, üretim ortamının anahtarlarını taşıyan bir ayar dosyası görüldü.",
        "ana": ["kodpilot.lab", "kod-tamamla.lab"],
        "diger": ["hata-coz.lab", "cevirmen-yz.lab", "sql-yaz.lab", "yazi-duzelt.lab"],
        "onayli": ["kod-asistan.kuzgun.lab", "yz-portal.kuzgun.lab"],
        "is": ["posta.kuzgun.lab", "depo.kuzgun.lab", "takip.kuzgun.lab"],
        "kritik": ["api_anahtari", "veritabani_parolasi"], "gizli": ["kaynak_kod", "musteri_adresi"],
        "ic": ["ic_belge", "toplanti_notu"],
        "ana_desen": "kaynak_kod",
        "envanter": [("kzg-kod-model", "model sunucusu", "ModelSun 2.1", "yazılım ekibi"),
                     ("kzg-defter", "notebook", "DefterLab 3.8", "rota optimizasyonu"),
                     ("kzg-vektor", "vektör DB", "VektorDepo 1.6", "yazılım ekibi"),
                     ("kzg-ajan", "ajan çatısı", "AjanKur 1.1", "müşteri hizmetleri"),
                     ("kzg-kume", "hesaplama kümesi", "IsKume 2.2", "rota optimizasyonu"),
                     ("kzg-rota-model", "model sunucusu", "TahminSun 5.0", "planlama"),
                     ("kzg-izleme", "model izleme paneli", "ModelGoz 1.0", "BT")],
    },
    {
        "kod": "medora", "musteri": "medora", "tur": "hasta notları özetleme aracında", "ag": "172.16.12",
        "hikaye": "Yoğun bir serviste bazı asistan hekimler, epikriz yazmak için hasta notlarını internetteki bir "
                  "özetleme aracına yüklüyor. KVKK ekibi bunu bir hemşirenin sorusu üzerine fark etti.",
        "ana": ["ozetle-ai.lab", "not-ozet.lab"],
        "diger": ["cevirmen-yz.lab", "sunum-yap.lab", "yazi-duzelt.lab", "sohbet-asistan.lab"],
        "onayli": ["klinik-ai.medora.lab", "yz-portal.medora.lab"],
        "is": ["posta.medora.lab", "hbys.medora.lab", "intranet.medora.lab"],
        "kritik": ["saglik_verisi", "TCKN"], "gizli": ["hasta_adi", "personel_listesi"],
        "ic": ["ic_belge", "toplanti_notu"],
        "ana_desen": "hasta_adi",
        "envanter": [("md-klinik-llm", "model sunucusu", "ModelSun 2.3", "klinik bilişim"),
                     ("md-defter", "notebook", "DefterLab 4.0", "araştırma birimi"),
                     ("md-vektor", "vektör DB", "VektorDepo 1.7", "klinik bilişim"),
                     ("md-ajan", "ajan çatısı", "AjanKur 0.8", "hasta hizmetleri"),
                     ("md-kume", "hesaplama kümesi", "IsKume 2.3", "araştırma birimi"),
                     ("md-goruntu-model", "model sunucusu", "GoruntuYZ 1.4", "radyoloji"),
                     ("md-izleme", "model izleme paneli", "ModelGoz 1.2", "bilgi işlem")],
    },
]


# ----------------------------------------------------------------------------- veri üreteci


def _kur(sc: dict, alt: int) -> dict:
    """Saf ve deterministik: aynı (senaryo, alt) her zaman aynı dosyaları ve cevapları üretir."""
    r = random.Random(alt)
    m = musteri(sc["musteri"])
    kisiler = u.isimler(r, 10)
    lider, onayci, bulutcu = kisiler[0], kisiler[1], kisiler[2]
    gc_adet = r.randint(2, 3)
    golgeciler = kisiler[3:3 + gc_adet]
    ipler = dict(zip(kisiler, u.benzersiz(r, lambda x: u.ic_ip(x, sc["ag"]), len(kisiler))))
    onayli = list(sc["onayli"])
    ana = r.choice(sc["ana"])
    golge = [ana] + r.sample(sc["diger"], r.randint(2, 3))
    k_sizan = r.choice(sc["kritik"])
    k_diger = next(k for k in sc["kritik"] if k != k_sizan)

    olay = []   # (kullanici, alan, yontem, bayt, kategori, dlp listesi [(desen, adet)])

    # sıradan iş ve internet trafiği
    for _ in range(r.randint(42, 52)):
        k = r.choice(kisiler)
        if r.random() < 0.55:
            alan, kat = r.choice(sc["is"]), "is_uygulamasi"
        else:
            alan, kat = r.choice(DIS_NORMAL)
        if kat == "is_uygulamasi" and r.random() < 0.4:
            olay.append((k, alan, "POST", r.randint(800, 14000), kat, []))
        else:
            olay.append((k, alan, "GET", r.randint(300, 2400), kat, []))

    # onaysız AI: lider (ana servise büyük yüklemeler)
    for i in range(r.randint(3, 5)):
        dlp = [(k_sizan, r.randint(40, 400)), (sc["ana_desen"], r.randint(1, 3))]
        olay.append((lider, ana if i < 2 or r.random() < 0.6 else r.choice(golge[1:]),
                     "POST", r.randint(120000, 260000), "yapay_zeka", dlp))
    olay.append((lider, ana, "GET", r.randint(400, 1500), "yapay_zeka", []))

    # onaysız AI: diğerleri (küçük yüklemeler); her gölge servis en az bir kez görülsün
    kucuk_kritik = r.choice(golgeciler)
    for i, alan in enumerate(golge[1:] + [r.choice(golge) for _ in range(r.randint(2, 4))]):
        k = golgeciler[i % len(golgeciler)]
        dlp = []
        if r.random() < 0.6:
            dlp.append((r.choice(sc["gizli"] + sc["ic"]), r.randint(1, 6)))
        olay.append((k, alan, "POST", r.randint(8000, 85000), "yapay_zeka", dlp))
    olay.append((kucuk_kritik, r.choice(golge), "POST", r.randint(9000, 40000), "yapay_zeka",
                 [(k_sizan, r.randint(3, 12))]))

    # onaylı AI: herkes biraz, lider de biraz
    for k in r.sample(kisiler[3:], 4) + [lider]:
        dlp = [(r.choice(sc["ic"]), r.randint(1, 5))] if r.random() < 0.5 else []
        olay.append((k, r.choice(onayli), "POST", r.randint(15000, 70000), "yapay_zeka", dlp))
    # onaylı servise kritik veri (kurumsal sözleşmeli araç: izinli)
    olay.append((r.choice(kisiler[3:]), onayli[0], "POST", r.randint(20000, 60000), "yapay_zeka",
                 [(k_diger, r.randint(20, 150))]))
    olay.append((r.choice(kisiler[3:]), r.choice(onayli), "POST", r.randint(20000, 60000), "yapay_zeka",
                 [(k_sizan, r.randint(15, 90))]))

    def toplam(fn):
        t = {}
        for k, alan, _y, b, kat, _d in olay:
            if fn(alan, kat):
                t[k] = t.get(k, 0) + b
        return t

    # lider, onaysız AI'ya yüklemede açık ara önde olsun
    while True:
        gb = toplam(lambda a, c: c == "yapay_zeka" and a not in onayli)
        if gb[lider] > max(v for k, v in gb.items() if k != lider) * 1.3:
            break
        olay.append((lider, ana, "POST", r.randint(120000, 260000), "yapay_zeka",
                     [(k_sizan, r.randint(40, 400)), (sc["ana_desen"], r.randint(1, 3))]))
    # onaylı servisin yoğun kullanıcısı: toplam AI trafiğinde lideri geçsin
    ai_lider = toplam(lambda a, c: c == "yapay_zeka").get(lider, 0)
    while toplam(lambda a, c: c == "yapay_zeka").get(onayci, 0) <= ai_lider * 1.25:
        olay.append((onayci, onayli[0], "POST", r.randint(150000, 300000), "yapay_zeka",
                     [(r.choice(sc["ic"]), r.randint(1, 4))] if r.random() < 0.4 else []))
    # bulut depolamaya büyük yükleme: toplam trafikte herkesi geçsin
    while True:
        genel = toplam(lambda a, c: True)
        if genel.get(bulutcu, 0) > max(v for k, v in genel.items() if k != bulutcu) * 1.2:
            break
        olay.append((bulutcu, BULUT, "POST", r.randint(900000, 1800000), "bulut_depolama", []))

    r.shuffle(olay)
    t0 = u.gun(r) + timedelta(hours=8, minutes=30)
    zamanlar = u.zamanlar(r, t0, len(olay), 30, 360)
    proxy, dlp = [], []
    for t, (k, alan, y, b, kat, dl) in zip(zamanlar, olay):
        z = f"{t:%Y-%m-%dT%H:%M:%S}"
        proxy.append(f"{z} {k} {ipler[k]} {alan} {y} {b} {kat}")
        for desen, adet in dl:
            dlp.append(f"{z} {k} {alan} {desen} {adet}")

    # envanter: A = açık + kimlik doğrulamasız; B = açık + bilinen zafiyet; C = kapalı + doğrulamasız;
    # D = kapalı + bilinen zafiyet; diğerleri kimlik doğrulamalı, zafiyetsiz
    sira = list(range(len(sc["envanter"])))
    r.shuffle(sira)
    a_i, b_i, c_i, d_i = sira[:4]
    cve_b, cve_d = u.benzersiz(r, lambda x: f"CVE-2026-{x.randint(7000, 7999)}", 2)
    env = ["varlik,tur,surum,internete_acik,kimlik_dogrulama,bilinen_zafiyet,sahibi"]
    for i, (varlik, tur, surum, sahip) in enumerate(sc["envanter"]):
        acik, kd, zf = ("evet" if r.random() < 0.4 else "hayir"), "var", "-"
        if i == a_i:
            acik, kd = "evet", "yok"
        elif i == b_i:
            acik, zf = "evet", cve_b
        elif i == c_i:
            acik, kd = "hayir", "yok"
        elif i == d_i:
            acik, zf = "hayir", cve_d
        env.append(f"{varlik},{tur},{surum},{acik},{kd},{zf},{sahip}")

    golge_bayt = toplam(lambda a, c: c == "yapay_zeka" and a not in onayli)
    golge_kul = sorted(golge_bayt)
    ai_kul = sorted(toplam(lambda a, c: c == "yapay_zeka"))
    sizan_hepsi = sum(a for dl in (o[5] for o in olay) for d, a in dl if d == k_sizan)
    sizan_golge = sum(a for o in olay if o[1] not in onayli for d, a in o[5] if d == k_sizan)
    sizan_satir = sum(1 for o in olay if o[1] not in onayli for d, _a in o[5] if d == k_sizan)
    env_ad = [x[0] for x in sc["envanter"]]
    cevaplar = {
        "golge": sorted(golge),
        "en_cok": lider,
        "desen": k_sizan,
        "kayit": sizan_golge,
        "acik": env_ad[a_i],
        "yama": [env_ad[b_i], cve_b],
        "kul_sayisi": len(golge_kul),
    }
    ek = {"onayci": onayci, "bulutcu": bulutcu, "k_diger": k_diger, "sizan_hepsi": sizan_hepsi,
          "sizan_satir": sizan_satir, "ai_kul": len(ai_kul), "c": env_ad[c_i], "d": [env_ad[d_i], cve_d],
          "a": env_ad[a_i], "b": env_ad[b_i], "onayli": onayli, "gizli": sc["gizli"] + sc["ic"]}
    return {"proxy": "\n".join(proxy) + "\n", "dlp": "\n".join(dlp) + "\n", "env": "\n".join(env) + "\n",
            "onayli": "\n".join(onayli) + "\n", "cevaplar": cevaplar, "ek": ek, "m": m, "ana": ana}


def golge_uret(rng: random.Random) -> dict:
    sc = rng.choice(SENARYOLAR)
    alt = rng.getrandbits(48)
    k = _kur(sc, alt)
    m = k["m"]
    return {
        "vaka": f"{m['ad']} ({m['sektor']}) — {sc['tur']}",
        "metin": {"musteri": m["ad"], "sektor": m["sektor"], "kisi": m["kisi"], "hikaye": sc["hikaye"]},
        "cevaplar": k["cevaplar"],
        "_sc": sc["kod"],
        "_alt": alt,           # motor `_tohum`'u ezer; alt-tohum burada, ayrı anahtarda
        "_ek": k["ek"],
    }


def golge_yaz(lab: Path, s: dict) -> None:
    sc = next(x for x in SENARYOLAR if x["kod"] == s["_sc"])
    k = _kur(sc, s["_alt"])
    u.yaz(lab / "proxy.log", k["proxy"])
    u.yaz(lab / "onayli_ai.txt", k["onayli"])
    u.yaz(lab / "dlp_olaylari.log", k["dlp"])
    u.yaz(lab / "ai_envanter.csv", k["env"])
    u.yaz(lab / "OKUBENI.txt",
          f"{k['m']['ad']} — gölge AI incelemesi. Bütün kayıtlar KURGUSALDIR.\n\n"
          "proxy.log        : zaman kullanici kaynak_ip hedef_alan yontem gonderilen_bayt kategori\n"
          "                   (boşlukla ayrılmış; gonderilen_bayt = kullanıcının dışarı YÜKLEDİĞİ veri)\n"
          "onayli_ai.txt    : şirketin onayladığı AI servisleri (satır başına bir alan adı)\n"
          "dlp_olaylari.log : zaman kullanici hedef_alan desen adet\n"
          "                   (DLP şu an yalnızca İZLEME modunda: yakalar ama engellemez)\n"
          "ai_envanter.csv  : şirketin kendi AI bileşenleri (virgülle ayrılmış, ilk satır başlık)\n\n"
          "Veri sınıflandırma politikası (desen adları):\n"
          f"  KRİTİK : {', '.join(sc['kritik'])}\n"
          f"  GİZLİ  : {', '.join(sc['gizli'])}\n"
          f"  İÇ     : {', '.join(sc['ic'])}\n\n"
          "Not: ai_envanter.csv'deki ürün adları ve CVE-2026-7xxx kimlikleri kurgusaldır.\n")


def uret(rng):
    return golge_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    golge_yaz(lab, s)


# ----------------------------------------------------------------------------- test çözücüsü

GOLGE = "grep yapay_zeka proxy.log | grep -v -f onayli_ai.txt"


def golge_coz(lab: Path) -> dict:
    golge = sh(GOLGE + " | awk '{print $4}' | sort -u", lab).split()
    en_cok = sh(GOLGE + " | awk '{t[$2]+=$6} END{for(k in t) print t[k], k}' | sort -rn | head -1 | awk '{print $2}'", lab)
    desen = sh("grep -v -f onayli_ai.txt dlp_olaylari.log | awk '{print $4}' | sort -u | "
               "grep -xFf <(grep 'KRİTİK' OKUBENI.txt | cut -d: -f2 | tr ', ' '\\n\\n' | grep .)", lab)
    kayit = sh(f"grep -v -f onayli_ai.txt dlp_olaylari.log | awk -v d='{desen}' '$4==d {{t+=$5}} END{{print t}}'", lab)
    acik = sh("awk -F, '$4==\"evet\" && $5==\"yok\" {print $1}' ai_envanter.csv", lab)
    yama = sh("awk -F, 'NR>1 && $4==\"evet\" && $6!=\"-\" {print $1}' ai_envanter.csv", lab)
    kul = sh(GOLGE + " | awk '{print $2}' | sort -u | wc -l", lab)
    return {"golge": " ".join(golge), "en_cok": en_cok, "desen": desen, "kayit": kayit, "acik": acik,
            "yama": yama, "kul_sayisi": kul}


def coz(lab: Path, s: dict) -> dict:
    c = golge_coz(lab)
    cozum = {1: c["golge"], 2: c["en_cok"], 3: c["desen"], 4: c["kayit"], 5: c["acik"], 6: c["yama"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


# ----------------------------------------------------------------------------- sık hatalar


def _ek(b) -> dict:
    return b.senaryo.get("_ek", {})


def golge_hata(g, beklenen, b):
    parca = set(g.split())
    if parca & {x.casefold() for x in _ek(b).get("onayli", [])}:
        return ("Listende onaylı bir servis var. `onayli_ai.txt`'deki alan adları şirketin izin verdiği araçlar; "
                "`grep -v -f onayli_ai.txt` ile onları çıkar.")
    if parca & {"ai-gundem.lab", "gundem-haber.lab"}:
        return ("Adında 'ai' geçmesi bir siteyi AI servisi yapmaz; o bir haber sitesi. Proxy'nin `kategori` "
                "sütununa (`yapay_zeka`) göre süz.")
    return None


def en_cok_hata(g, beklenen, b):
    e = _ek(b)
    if g == e.get("onayci"):
        return ("Bu kişi en çok AI trafiği üretiyor ama onaylı kurumsal servise. Toplamdan önce `onayli_ai.txt`'deki "
                "alanları çıkar.")
    if g == e.get("bulutcu"):
        return ("Bütün trafiği toplamışsın; bu kişi bulut depolamaya yüklüyor. Yalnızca `yapay_zeka` kategorisinde, "
                "onaylı olmayan alanlara giden baytları topla.")
    return None


def desen_hata(g, beklenen, b):
    e = _ek(b)
    if g == str(e.get("k_diger", "")).casefold():
        return ("Bu da KRİTİK sınıfta ama yalnızca onaylı (sözleşmeli) servise gitmiş. Onaylı alanları DLP "
                "kayıtlarından çıkarıp tekrar bak.")
    if g in {x.casefold() for x in e.get("gizli", [])}:
        return "Bu desen GİZLİ ya da İÇ sınıfta. `OKUBENI.txt`'deki sınıflandırmada KRİTİK olanlara bak."
    return None


def kayit_hata(g, beklenen, b):
    e = _ek(b)
    try:
        n = int(g)
    except ValueError:
        return None
    if n == e.get("sizan_hepsi"):
        return "Onaylı servise giden kayıtları da toplamışsın. Önce `grep -v -f onayli_ai.txt` ile onları çıkar."
    if n == e.get("sizan_satir"):
        return "Satır saymışsın. Her satırda `adet` (5. sütun) kadar kayıt var; `awk` ile topla."
    return None


def acik_hata(g, beklenen, b):
    e = _ek(b)
    if g == str(e.get("c", "")).casefold():
        return "Bu bileşende kimlik doğrulama yok ama internete kapalı (`internete_acik` = hayir). İkisini birlikte ara."
    if g == str(e.get("b", "")).casefold():
        return "Bu internete açık ama kimlik doğrulaması var. Aranan, `kimlik_dogrulama` = yok olan."
    return None


def yama_hata(g, beklenen, b):
    e = _ek(b)
    if g in {str(x).casefold() for x in e.get("d", [])}:
        return ("Bu bileşenin de zafiyeti var ama internete kapalı. Önce internetten erişilebilen zafiyetli "
                "bileşen yamalanır.")
    if g == str(e.get("a", "")).casefold():
        return ("Bu bileşen kimlik doğrulamasız ve açık (çok riskli) ama bilinen zafiyeti yok; o, bir önceki görevin "
                "cevabı. `bilinen_zafiyet` sütununa bak.")
    return None


def kul_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    if n == _ek(b).get("ai_kul"):
        return "Onaylı servisi kullananları da saymışsın. Yalnızca onaysız AI servislerine gidenler."
    return None


# ----------------------------------------------------------------------------- eğitim adımları

ADIMLAR = [
    Adim("Gölge AI: BT'nin görmediği yapay zekâ", """
**Gölge AI** (shadow AI), çalışanların şirketin onaylamadığı yapay zekâ servislerini iş için kullanmasıdır:
müşteri listesini bir sohbet botuna yapıştırmak, kaynak kodu bir kod asistanına vermek, hasta notunu bir
özetleme aracına yüklemek. Niyet çoğu zaman iyidir (işi hızlandırmak), ama veri şirketten çıkar ve kimin
elinde, ne kadar süre kalacağı bilinmez. İşin ikinci yüzü de var: şirketin **kendi** kurduğu AI sunucuları.
Önce klasörde ne olduğuna bak:
""", komut="cat OKUBENI.txt", sonra="""
**DLP** (Data Loss Prevention, veri sızıntısı önleme) giden trafikte TCKN, kart numarası, kaynak kod gibi
desenleri arayan sistemdir. Burada **izleme modunda**: görüyor ama durdurmuyor. Sınıflandırma politikasını
aklında tut; birazdan ona göre karar vereceksin.
"""),
    Adim("Proxy kaydı: kim, nereye, ne kadar yükledi?", """
Şirketin web proxy'si (çalışanların internete çıktığı ara sunucu) her isteği kaydeder. Bize en önemli iki
sütun `hedef_alan` (4.) ve `gonderilen_bayt` (6.): dışarı **yüklenen** veri miktarı. GET genelde küçüktür;
büyük bir POST, bir yere bir şey **gönderildiğini** gösterir:
""", komut="head -5 proxy.log"),
    Adim("Kategoriye göre süzmek", """
Proxy, her alan adını bir kategoriye koyar. AI servisleri `yapay_zeka` kategorisinde. Adında "ai" geçen
her site AI servisi değildir; kategoriye güven. `awk '{print $4}'` dördüncü sütunu (alan adı) basar,
`sort | uniq -c` her alandan kaç istek olduğunu sayar:
""", komut="grep yapay_zeka proxy.log | awk '{print $4}' | sort | uniq -c", sonra="""
Bu listede hem onaylı hem onaysız servisler var. Hangileri onaylı? Şirketin listesine bakalım.
"""),
    Adim("Onaylı servis listesi", """
Gölge AI'ı bulmanın yolu "AI trafiğini" değil, **onaysız** AI trafiğini aramaktır. Şirketin sözleşmeli,
verinin şirkette kaldığı kurumsal AI aracı serbesttir; hatta asıl çözümün parçasıdır:
""", komut="cat onayli_ai.txt"),
    Adim("grep -v -f: listedekileri çıkar", """
`grep -f dosya`, desenleri bir dosyadan okur; `-v` eşleşmeyenleri bırakır. Böylece `onayli_ai.txt`'deki
bütün alanları tek hamlede atarsın. Önce AI satırlarını al, sonra onaylıları çıkar:
""", komut="grep yapay_zeka proxy.log | grep -v -f onayli_ai.txt | head -5", sonra="""
Kalan her satır, şirket verisinin onaysız bir AI servisine gittiği bir an. Dikkat: `onayli_ai.txt`'de boş
satır olsaydı boş desen her şeyle eşleşir ve `-v` hiçbir şey bırakmazdı; desen dosyalarını temiz tut.
"""),
    Adim("Kullanıcı başına bayt toplamak", """
`awk` bir sütunu kullanıcıya göre toplayabilir: `t[$2]+=$6` her kullanıcının (2. sütun) baytlarını
(6. sütun) biriktirir, `END` bloğu sonuçları basar. Şimdilik **bütün** trafiği topla:
""", komut="awk '{t[$2]+=$6} END{for(k in t) print t[k], k}' proxy.log | sort -rn | head -3", sonra="""
En üstteki kişi büyük ihtimalle bulut depolamaya dosya yüklüyor; bu, AI sorusunun cevabı değil. Doğru
soru için önce **süz** (onaysız AI satırları), **sonra** topla. Sıra önemlidir.
"""),
    Adim("DLP: hangi veri türleri yakalandı?", """
Proxy "ne kadar" gittiğini söyler, DLP "**ne**" gittiğini. 4. sütun deseni (veri türünü), 5. sütun o
olaydaki kayıt sayısını verir. Desenlerin dağılımına bak:
""", komut="awk '{print $4}' dlp_olaylari.log | sort | uniq -c", sonra="""
Bu sayım satır sayısıdır, kayıt sayısı değil. Bir satırda 300 TCKN olabilir. Ayrıca bazı satırlar onaylı
servise gidiyor; kurumsal sözleşmeli araçta veri şirket kontrolünde kalır. Asıl soru: **KRİTİK** sınıftaki
hangi veri **onaysız** bir servise gitti?
"""),
    Adim("Kendi AI altyapın: envanter", """
Gölge AI'ın öbür yüzü, şirketin kendi kurduğu model sunucuları, notebook'lar (kod çalıştırılan etkileşimli
defterler), vektör veritabanları ve ajan çatılarıdır. Bunlar hızla kurulur, çoğu zaman güvenlik ekibinin
haberi olmadan internete açılır. `awk -F,` virgülden böler; başlığı ve internete açık olanları göster:
""", komut="awk -F, 'NR==1 || $4==\"evet\"' ai_envanter.csv", sonra="""
**Hacker gözüyle:** Saldırgan için kimlik doğrulamasız bir notebook ya da iş kümesi, hazır bir kod
çalıştırma kapısıdır; üstelik bu sunucular çoğu zaman API anahtarları ve eğitim verisi taşır. Önce
`kimlik_dogrulama` = yok olanlara, sonra `bilinen_zafiyet` dolu olanlara bak.
"""),
]


# ----------------------------------------------------------------------------- görevler

GOREVLER = [
    Gorev("`proxy.log` içinde çalışanların bağlandığı **onaysız** AI servislerinin alan adlarını yaz (virgülle ayır).",
          Kume("golge", sik_hatalar=golge_hata, bicim="virgülle ayrılmış alan adları"),
          ("AI servisleri proxy'de bir kategoriyle işaretli; onaylılar ayrı bir dosyada.",
           "`grep yapay_zeka` ile AI satırlarını al, `grep -v -f onayli_ai.txt` ile onaylıları çıkar.",
           "`grep yapay_zeka proxy.log | grep -v -f onayli_ai.txt | awk '{print $4}' | sort -u`"),
          puan=25, baslik="Onaysız AI servisleri"),
    Gorev("Onaysız AI servislerine **en çok veri yükleyen** (gonderilen_bayt toplamı en yüksek) kullanıcı kim?",
          Metin("en_cok", sik_hatalar=en_cok_hata, bicim="kullanıcı adı"),
          ("Önce süz, sonra topla: yalnızca onaysız AI satırları.",
           "Görev 1'deki süzgecin çıktısını `awk '{t[$2]+=$6} END{...}'` ile kullanıcıya göre topla.",
           "`grep yapay_zeka proxy.log | grep -v -f onayli_ai.txt | awk '{t[$2]+=$6} END{for(k in t) print t[k], k}' | sort -rn`"),
          puan=25, baslik="En çok yükleyen"),
    Gorev("DLP'nin **onaysız** bir AI servisine giderken yakaladığı, sınıflandırma politikasına göre **KRİTİK** "
          "sınıftaki veri türü (desen) hangisi?",
          Metin("desen", sik_hatalar=desen_hata, bicim="desen adı"),
          ("`OKUBENI.txt`'deki sınıflandırmada KRİTİK desenler yazıyor; DLP kaydında hangisi onaysız servise gitmiş?",
           "`grep -v -f onayli_ai.txt dlp_olaylari.log` ile onaylıları çıkar, 4. sütundaki desenlere bak.",
           "`grep -v -f onayli_ai.txt dlp_olaylari.log | awk '{print $4}' | sort | uniq -c` — KRİTİK listesindeki desen."),
          puan=25, baslik="Sızan kritik veri"),
    Gorev("Bu kritik veriden onaysız AI servislerine **toplam kaç kayıt** (DLP `adet` toplamı) gitti?",
          Sayi("kayit", sik_hatalar=kayit_hata),
          ("Satır sayısı değil, her satırdaki `adet` değerlerinin toplamı.",
           "Onaylıları çıkardıktan sonra `awk` ile 4. sütun o desen olan satırların 5. sütununu topla.",
           "`grep -v -f onayli_ai.txt dlp_olaylari.log | awk '$4==\"<desen>\" {t+=$5} END{print t}'`"),
          puan=25, baslik="Kaç kayıt sızdı"),
    Gorev("`ai_envanter.csv` içinde **hem internete açık hem de kimlik doğrulaması olmayan** AI bileşeni hangisi?",
          Metin("acik", sik_hatalar=acik_hata, bicim="varlık adı"),
          ("İki koşul birlikte: 4. sütun ve 5. sütun.",
           "`awk -F,` ile `$4==\"evet\"` ve `$5==\"yok\"` koşullarını `&&` ile birleştir.",
           "`awk -F, '$4==\"evet\" && $5==\"yok\"' ai_envanter.csv` — satırın ilk alanı."),
          puan=25, baslik="Kapısı açık sunucu"),
    Gorev("İnternete açık AI bileşenlerinden hangisinde **bilinen (kurgusal) bir zafiyet** var, yani ilk yamalanması "
          "gereken hangisi? (Varlık adı ya da CVE kimliği.)",
          Metin("yama", sik_hatalar=yama_hata, bicim="varlık adı ya da CVE kimliği"),
          ("İnternete açık olanlar arasında `bilinen_zafiyet` sütunu `-` olmayanı ara.",
           "`awk -F,` ile `$4==\"evet\"` ve `$6!=\"-\"` koşulunu birleştir; başlık satırını `NR>1` ile atla.",
           "`awk -F, 'NR>1 && $4==\"evet\" && $6!=\"-\"' ai_envanter.csv`"),
          puan=25, baslik="Önce yamalanacak"),
    Gorev("Yönetim bulguları gördü. Gölge AI için en doğru **kurumsal yanıt** hangisi?",
          Secmeli([
              ("Onaylı kurumsal AI aracını sun, DLP'yi engellemeye al, eğitim ve kullanım politikası yayımla",
               "Doğru. İnsanlar AI'ı iş için kullanmak istiyor; güvenli bir yol verip veriyi DLP ile korur, kuralı "
               "eğitimle anlatırsın. Kullanım görünür kalır."),
              ("Bütün yapay zekâ sitelerini proxy'de engelle ve her türlü AI kullanımını genelgeyle tamamen yasakla",
               "Yanlış. Topyekûn yasak, kullanımı kişisel telefonlara ve evdeki bilgisayarlara iter; gölge AI "
               "büyür ama artık hiç görünmez."),
              ("Veriyi yükleyen çalışanlara uyarı e-postası gönder, sistemde başka hiçbir değişiklik yapma",
               "Yanlış. Uyarı tek başına davranışı değiştirmez; onaylı bir alternatif ve teknik kontrol olmadan "
               "aynı şey yarın tekrarlanır."),
              ("Yalnızca en çok veri giden alan adını proxy'de engelle, diğer servislere şimdilik dokunma",
               "Yanlış. Kullanıcı ertesi gün listedeki başka bir servise geçer; tek alan adı engellemek sorunu "
               "taşır, çözmez."),
          ], dogru=0),
          ("Yasak mı, yönetim mi? İnsanların AI'ı neden kullandığını düşün.",
           "Hangi şık hem güvenli bir alternatif hem teknik kontrol hem de eğitim içeriyor?",
           "Onaylı araç + DLP engelleme + eğitim/politika."),
          puan=20, baslik="Doğru yanıt"),
    Gorev("İnternete açık bir model sunucusu ya da notebook neden bu kadar tehlikelidir?",
          Secmeli([
              ("Çoğu kod çalıştırabilir; üstelik API anahtarı, eğitim verisi ve iç ağa erişim barındırır",
               "Doğru. Notebook ve iş kümeleri tasarım gereği kod çalıştırır; kimlik doğrulamasızsa bu kapı herkese "
               "açıktır. Yanındaki anahtarlar ve veri de saldırganın olur."),
              ("Tek risk modelin yanlış cevap üretmesidir; sunucunun kendisi saldırgana bir şey kazandırmaz",
               "Yanlış. Yanlış cevap en küçük sorundur; asıl risk, sunucuda kod çalıştırmak ve üzerindeki sırlara "
               "ulaşmaktır."),
              ("Sadece bant genişliği tüketirler; üzerlerinde veri, anahtar ya da yetkili hesap bulunmaz",
               "Yanlış. Bu sunucular çoğu zaman eğitim verisi, bulut anahtarları ve servis hesapları taşır."),
              ("Model dosyaları şifreli tutulduğu için risk düşüktür; internete açık olmaları sorun değildir",
               "Yanlış. Model dosyasının şifreli olması, sunucunun kod çalıştırma yeteneğini ve sırlarını korumaz."),
          ], dogru=0),
          ("Notebook ve iş kümesinin asıl işi nedir? Kodu kim çalıştırıyor?",
           "Sunucunun yapabildiklerini ve üzerinde neler durduğunu düşün.",
           "Kod çalıştırma + sırlar ve veri."),
          puan=20, baslik="Neden tehlikeli?"),
]


def _kapanis():
    return """
Gölge AI bir "kötü çalışan" sorunu değil, bir **görünürlük** sorunudur: insanlar işlerini hızlandırmak
ister, güvenli bir yol bulamazsa bulduğu yolu kullanır. Saldırgan gözüyle iki kapı var: dışarıda, sözleşmesi
olmayan bir servise yapıştırılmış müşteri verisi ve kaynak kod; içeride, aceleyle kurulup internete açık
bırakılmış, kimlik doğrulamasız bir notebook ya da model sunucusu. Savunmada proxy ve DLP kayıtları gölgeyi
görünür kılar, envanter kendi AI altyapını gösterir. Çözüm yasak değil yönetimdir: onaylı kurumsal araç,
engelleme modunda DLP, kısa ve anlaşılır bir politika, bir de eğitim.
"""


SEVIYE = Seviye(
    kimlik="c18b05", cilt=18, bolum=5, baslik="Gölge AI ve Açıkta Kalan AI Altyapısı",
    brifing="""
**<<musteri>>** (<<sektor>>) aradı. <<hikaye>> <<kisi>> proxy kayıtlarını, DLP olaylarını, onaylı AI
servisleri listesini ve şirketin kendi AI bileşenleri envanterini gönderdi.

Selin: "Buna **gölge AI** diyoruz: BT'nin onaylamadığı yapay zekâ servislerini iş için kullanmak. Kimse
kötü niyetli değil, ama veri dışarı çıkıyor. Hangi servisler, kim, hangi veri? Bir de şirketin kendi kurduğu
AI sunucularına bak; aceleyle kurulanlar genelde internete açık kalır."

Deniz: "DLP, yani **veri sızıntısı önleme** sistemi, şu an yalnızca izliyor. Ne kaçtığını o söyleyecek."

Mert: "Kayıtlar kurgusal. Sonunda yönetim 'hepsini yasaklayalım mı?' diye soracak; cevabın hazır olsun."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz, kapanis=_kapanis(),
    gercek_hayat="""
- **Kaynak kod sohbet botunda:** 2023'te Samsung mühendislerinin gizli kaynak kodu ve toplantı notlarını ChatGPT'ye
  yapıştırdığı basına yansıdı; şirket ardından şirket cihazlarında üretken AI araçlarının kullanımını kısıtladı.
  Proxy'de AI kategorisine giden büyük yüklemeleri izleyen bir DLP kuralı bu tür olayı günler değil dakikalar
  içinde gösterir; onaylı bir kurumsal araç ise ihtiyacı güvenli yola çeker.
- **Açıkta kalan AI altyapısı:** 2024'te güvenlik firması Oligo, "ShadowRay" adını verdiği kampanyayı duyurdu:
  saldırganlar internete açık Ray (dağıtık AI hesaplama çatısı) kümelerinin kimlik doğrulamasız iş API'sini
  (tartışmalı CVE-2023-48022) kullanarak veri ve kimlik bilgisi çaldı, kripto para kazdırdı. Envanter, internete
  açıklık ve kimlik doğrulama kontrolü bu bölümde yaptığın üç basit sorgudur.
- **Belgelenmiş riskler:** OWASP'ın LLM uygulamaları için Top 10 listesi "hassas bilgi ifşası" ve "tedarik zinciri"
  risklerini ayrı maddeler olarak sayar. Önleme: veri sınıflandırması, AI kategorisine DLP kuralı, onaylı araç listesi
  ve AI sunucularını kimlik doğrulamasız internete açmamak.
""",
    sure_hedef_dk=30,
)
