"""Cilt 21 · Bölüm 4 — Siber + Fraud Füzyonu: İki Ekranı Birleştir.

Beceri: SOC'un SIEM alarmlarını (oturum, cihaz, IP) fraud ekibinin transfer kaydıyla ortak anahtar
(oturum kimliği) üzerinden birleştirmek; alarmdan ilk sahte transfere kadar geçen süreyi (koordinasyon
açığı), alarmdan sonra çıkan transfer sayısını ve tutarını, katır hesapları (para katırı / money mule)
ve aynı katırlara para gönderen ikinci kurban oturumunu bulmak; müdahale matrisinde "kim token iptal
eder, kim transferi durdurur" sorusunu önceden cevaplamak.

Vakalar: Ferah Bank (internet şubesi FAST/EFT), Paramix (üye işyeri hakediş ödemeleri), Kuzgun Lojistik
(bayi hakediş ödemeleri). Bu modül veri üretecini de barındırır; Olay Masası `olay_fuzyon` aynı üreteci
kullanır. Bütün kişi, hesap ve IBAN'lar kurgusaldır (IBAN'lar `TR00-KURGU-` biçiminde, gerçek değildir).
"""
from __future__ import annotations

import json
import random
from datetime import timedelta
from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Metin, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c21_dolandiricilik.ortak import csv_yaz, sec_doldur, sh

MATRIS = "mudahale_matrisi.json"

# ekip rolleri -> vakadaki ekip kodu
VAKALAR = [
    {
        "kod": "ferah", "musteri": "ferahbank", "vaka": "internet şubesi FAST/EFT patlaması",
        "siem": "siem_alarmlari.log", "tx": "transferler.csv",
        "hesap_sutun": "musteri_no", "alici_sutun": "alici_iban", "oturum_onek": "IB",
        "kanallar": ["FAST", "FAST", "EFT", "havale"], "fraud_kanal": ["FAST", "FAST", "EFT"],
        "mesru_tutar": (150, 14000), "fraud_tutar": (8000, 45000), "n_hesap": 30,
        "fraud_kisi": "Ayla Tekin (fraud operasyon şefi)",
        "on_kural": "basarisiz_giris_coklu", "ana_kural": "oturum_token_tekrari",
        "son_kural": "hizli_yeni_alici", "w_kural": "yeni_cihaz_girisi", "on_kaynak": "dis",
        "sikayet": "Müşterimiz {k} sabah aradı: dün öğleden sonra hesabından tanımadığı FAST transferleri "
                   "çıkmış. Bizim ekranda her şey doğru şifre, doğru oturum görünüyor.",
        "ekip": {"soc": "soc", "iam": "iam", "fraud": "fraud_ops", "uyum": "uyum", "ag": "ag_ekibi",
                 "iletisim": "cagri_merkezi"},
    },
    {
        "kod": "paramix", "musteri": "paramix", "vaka": "yönlendirilen üye işyeri hakedişleri",
        "siem": "soc_alarmlari.log", "tx": "hakedis_odemeleri.csv",
        "hesap_sutun": "uye_isyeri", "alici_sutun": "hakedis_iban", "oturum_onek": "API",
        "kanallar": ["hakedis", "hakedis", "hakedis", "erken_hakedis"], "fraud_kanal": ["erken_hakedis"],
        "mesru_tutar": (1500, 60000), "fraud_tutar": (12000, 75000), "n_hesap": 26,
        "fraud_kisi": "Ece Hanım (risk ve fraud müdürü)",
        "on_kural": "api_anahtari_toplu_deneme", "ana_kural": "api_anahtari_yeni_ip",
        "son_kural": "iban_degisikligi_sonrasi_odeme", "w_kural": "api_anahtari_yeni_ip", "on_kaynak": "dis",
        "sikayet": "Üye işyerimiz {k} hakedişinin gelmediğini söyledi. Bakınca ödemeler çıkmış ama başka "
                   "IBAN'lara, üstelik erken hakediş olarak. Paneldeki işlemleri onlar yapmamış.",
        "ekip": {"soc": "soc", "iam": "iam", "fraud": "risk_fraud", "uyum": "uyum", "ag": "ag_ekibi",
                 "iletisim": "uye_isyeri_destek"},
    },
    {
        "kod": "kuzgun", "musteri": "kuzgun", "vaka": "bayi hakediş ödemeleri",
        "siem": "guvenlik_alarmlari.log", "tx": "bayi_odemeleri.csv",
        "hesap_sutun": "onaylayan", "alici_sutun": "bayi_iban", "oturum_onek": "ERP",
        "kanallar": ["toplu_odeme", "toplu_odeme", "EFT"], "fraud_kanal": ["EFT", "toplu_odeme"],
        "mesru_tutar": (4000, 90000), "fraud_tutar": (20000, 95000), "n_hesap": 8,
        "fraud_kisi": "Hülya Demir (finans kontrol müdürü)",
        "on_kural": "oltalama_baglantisi_tiklandi", "ana_kural": "erp_oturum_cerezi_tekrari",
        "son_kural": "yeni_iban_ile_odeme", "w_kural": "erp_yeni_cihaz", "on_kaynak": "ic",
        "sikayet": "Finans uzmanımız {k} öğleden sonra toplu ödeme yapmadığını söylüyor, ama sistemde onun "
                   "oturumundan bayilere EFT çıkmış. Üç bayi de hakedişini alamadığı için arıyor.",
        "ekip": {"soc": "soc", "iam": "bt_kimlik", "fraud": "finans_kontrol", "uyum": "hukuk_uyum",
                 "ag": "ag_ekibi", "iletisim": "bayi_iliskileri"},
    },
]

EKIP_ACIKLAMA = {
    "soc": "Güvenlik operasyon merkezi: SIEM alarmlarını izler, olayı yönetir",
    "iam": "Kimlik ve erişim yönetimi: oturum/token iptali, parola ve MFA sıfırlama",
    "fraud": "Dolandırıcılık operasyonu: transferleri izler, bekletir, geri çağırır",
    "uyum": "Uyum: şüpheli işlem bildirimi, karşı kurumlarla yazışma",
    "ag": "Ağ ekibi: güvenlik duvarı ve IP engelleme",
    "iletisim": "Müşteri/iş ortağı iletişimi",
}

GURULTU = [("basarisiz_giris", "DUSUK"), ("yeni_cihaz_girisi", "DUSUK"), ("parola_degisti", "DUSUK"),
           ("vpn_cikis_noktasi", "DUSUK"), ("basarisiz_giris_coklu", "ORTA"), ("yeni_cihaz_girisi", "ORTA"),
           ("imkansiz_yolculuk", "YUKSEK")]


# ----------------------------------------------------------------------------- veri üreteci


def _hesap(kod: str, r: random.Random) -> str:
    if kod == "ferah":
        return f"FB-{r.randint(100000, 999999)}"
    if kod == "paramix":
        return f"PMX-{r.randint(1000, 9999)}"
    return f"finans.{r.choice(u.ISIMLER)}"


def _iban(r: random.Random) -> str:
    return f"TR00-KURGU-{r.randint(100000, 999999)}"


def _dk(a, b) -> int:
    return int((b - a).total_seconds() // 60)


def _tuzak_sozluk(ciftler: list) -> dict:
    """{yanlış_değer: neden}; iki neden aynı değeri verirse 'iki' (belirsiz) olur."""
    d = {}
    for deger, neden in ciftler:
        d[deger] = "iki" if deger in d and d[deger] != neden else neden
    return d


def _kur(sc: dict, alt: int) -> dict:
    """Saf ve deterministik: aynı (vaka, alt) her zaman aynı dosyaları ve cevapları üretir."""
    r = random.Random(alt)
    m = musteri(sc["musteri"])
    gun = u.gun(r)
    hesaplar = u.benzersiz(r, lambda x: _hesap(sc["kod"], x), sc["n_hesap"])
    kurban, ikinci = hesaplar[0], hesaplar[1]
    oturumlar = set()

    def oturum():
        o = u.benzersiz(r, lambda x: f"{sc['oturum_onek']}-{x.randrange(16 ** 6):06x}", 1, oturumlar)[0]
        oturumlar.add(o)
        return o

    def an(bas, son):
        return gun + timedelta(seconds=r.randint(int(bas * 3600), int(son * 3600)))

    def tutar(aralik):
        return r.randint(aralik[0] // 10, aralik[1] // 10) * 10

    alicilar = u.benzersiz(r, _iban, 34)
    populer, mesru_alici, katirlar = alicilar[:3], alicilar[3:28], alicilar[28:28 + r.randint(3, 5)]
    ip_ev = {h: (u.ic_ip(r) if sc["kod"] == "kuzgun" else u.dis_ip(r)) for h in hesaplar}
    sald_ip, w_ip = u.benzersiz(r, u.dis_ip, 2, set(ip_ev.values()))

    tx, siem = [], []        # tx: (t, oturum, hesap, alici, tutar, kanal, durum); siem: (t, onem, kul, ot, ip, kural)
    ot_sahibi = {}
    # --- meşru trafik
    for h in hesaplar[1:]:
        for _ in range(r.randint(1, 3) if sc["kod"] != "kuzgun" else r.randint(3, 4)):
            o = oturum()
            ot_sahibi[o] = h
            t = an(8, 19.5)
            for _ in range(r.randint(1, 3) if sc["kod"] != "kuzgun" else r.randint(2, 5)):
                t += timedelta(seconds=r.randint(40, 600))
                alici = r.choice(populer) if r.random() < 0.35 else r.choice(mesru_alici)
                durum = "reddedildi" if r.random() < 0.05 else "tamamlandi"
                tx.append((t, o, h, alici, tutar(sc["mesru_tutar"]), r.choice(sc["kanallar"]), durum))
    # --- kurbanın sabah oturumu (meşru)
    o_sabah = oturum()
    t = an(8.5, 10)
    for _ in range(r.randint(1, 2)):
        t += timedelta(seconds=r.randint(60, 400))
        tx.append((t, o_sabah, kurban, r.choice(mesru_alici), tutar(sc["mesru_tutar"]), r.choice(sc["kanallar"]),
                   "tamamlandi"))
    # --- saldırı oturumu: kurban girer, meşru işlem yapar, token tekrar kullanılır, sahte transferler
    V = oturum()
    t_giris = an(12.5, 14.5)
    t = t_giris
    once_alicilar = []
    for _ in range(r.randint(1, 2)):
        t += timedelta(seconds=r.randint(90, 360))
        a = r.choice(populer)
        once_alicilar.append(a)
        tx.append((t, V, kurban, a, tutar(sc["mesru_tutar"]), r.choice(sc["kanallar"]), "tamamlandi"))
    t_alarm = t + timedelta(seconds=r.randint(180, 600))
    t_on = t_alarm - timedelta(minutes=r.randint(25, 95), seconds=r.randint(0, 59))
    on_ip = ip_ev[kurban] if sc["on_kaynak"] == "ic" else sald_ip
    siem.append((t_on, "ORTA", kurban, "-", on_ip, sc["on_kural"]))
    siem.append((t_alarm, "YUKSEK", kurban, V, sald_ip, sc["ana_kural"]))
    bosluk = r.randint(6, 28)
    t_f0 = t_alarm + timedelta(minutes=bosluk)
    n_tam, n_red = r.randint(6, 10), r.randint(1, 3)
    durumlar = ["tamamlandi"] + r.sample(["tamamlandi"] * (n_tam - 1) + ["reddedildi"] * n_red, n_tam - 1 + n_red)
    sira = list(katirlar) + [r.choice(katirlar) for _ in range(n_tam + n_red - len(katirlar))]
    r.shuffle(sira)
    fraud = []
    t = t_f0
    for i, (d, a) in enumerate(zip(durumlar, sira)):
        if i:
            t += timedelta(seconds=r.randint(40, 200))
        fraud.append((t, V, kurban, a, tutar(sc["fraud_tutar"]), r.choice(sc["fraud_kanal"]), d))
    # her katır en az bir tamamlanmış transfer alsın
    tam_alici = {f[3] for f in fraud if f[6] == "tamamlandi"}
    for i, f in enumerate(fraud):
        if f[6] == "reddedildi" and f[3] not in tam_alici:
            fraud[i] = f[:3] + (r.choice(sorted(tam_alici)),) + f[4:]
    tx += fraud
    t_son = fraud[2][0] + timedelta(seconds=r.randint(5, 40))
    siem.append((t_son, "KRITIK", kurban, V, sald_ip, sc["son_kural"]))
    # --- ikinci kurban: aynı katırlara para gönderen başka bir oturum
    W = oturum()
    t_w = t_f0 + timedelta(minutes=r.randint(8, 40), seconds=r.randint(0, 59))
    siem.append((t_w, "ORTA", ikinci, W, w_ip, sc["w_kural"]))
    t = t_w
    w_tx = []
    for a in r.sample(sorted(tam_alici), r.randint(2, min(3, len(tam_alici)))):
        t += timedelta(seconds=r.randint(120, 420))
        w_tx.append((t, W, ikinci, a, tutar(sc["fraud_tutar"]), r.choice(sc["fraud_kanal"]), "tamamlandi"))
    tx += w_tx
    # --- gürültü alarmları (başka kullanıcılar); biri yanlış pozitif "imkansiz_yolculuk"
    diger = [o for o, h in ot_sahibi.items() if h not in (kurban, ikinci)]
    for i in range(r.randint(24, 32)):
        kural, onem = GURULTU[-1] if i == 0 else r.choice(GURULTU[:-1])
        o = r.choice(diger)
        h = ot_sahibi[o]
        if kural.startswith("basarisiz"):
            o = "-"
        ip = u.dis_ip(r) if kural in ("imkansiz_yolculuk", "vpn_cikis_noktasi") else ip_ev[h]
        siem.append((an(7.5, 20), onem, h, o, ip, kural))
    tx.sort(key=lambda x: x[0])
    siem.sort(key=lambda x: x[0])

    def topla(liste, sadece_tam=True):
        return sum(x[4] for x in liste if x[6] == "tamamlandi" or not sadece_tam)

    once = [x for x in tx if x[1] == V and x[0] < t_alarm]
    cevaplar = {
        "oturum": V,
        "dakika": bosluk,
        "adet": n_tam,
        "tutar": topla(fraud),
        "katirlar": sorted(tam_alici),
        "ikinci": W,
    }
    tuzak = {
        "dk_on": _dk(t_on, t_f0), "dk_son": abs(_dk(t_f0, t_son)), "dk_w": abs(_dk(t_alarm, t_w)),
        "adet": _tuzak_sozluk([(n_tam + n_red, "red"), (n_tam + len(once), "once"),
                               (n_tam + n_red + len(once), "hepsi"), (n_tam + len(w_tx), "w")]),
        "tutar": _tuzak_sozluk([(topla(fraud, False), "red"), (topla(fraud) + topla(once), "once"),
                                (topla(fraud, False) + topla(once), "hepsi"), (topla(fraud) + topla(w_tx), "w")]),
        "mesru": sorted(set(once_alicilar) | set(populer)),
        "W": W, "V": V, "o_sabah": o_sabah,
    }
    ornek = max((o for o in diger), key=lambda o: sum(1 for x in tx if x[1] == o))
    siem_metin = "".join(f"{t:%Y-%m-%d %H:%M:%S} | {on} | kullanici={k} | oturum={o} | kaynak={ip} | kural={kr}\n"
                         for t, on, k, o, ip, kr in siem)
    tx_satir = [f"{t:%Y-%m-%d %H:%M:%S},{o},{h},{a},{tt},{k},{d}" for t, o, h, a, tt, k, d in tx]
    return {"m": m, "kurban": kurban, "cevaplar": cevaplar, "tuzak": tuzak, "siem": siem_metin,
            "tx": tx_satir, "ornek": ornek, "n_tx": len(tx), "n_siem": len(siem)}


def matris_ilk(sc: dict) -> dict:
    e = sc["ekip"]
    return {
        "kurum": musteri(sc["musteri"])["ad"],
        "ekipler": {e[k]: EKIP_ACIKLAMA[k] for k in ("soc", "iam", "fraud", "uyum", "ag", "iletisim")},
        "eylemler": {
            "oturum_token_iptali": {"sahip": e["fraud"], "hedef_sure_dk": 15},
            "giden_transfer_dondurma": {"sahip": "", "hedef_sure_dk": 5},
            "katir_hesap_bildirimi": {"sahip": e["ag"], "hedef_sure_dk": 60},
            "musteri_bilgilendirme": {"sahip": e["iletisim"], "hedef_sure_dk": 120},
        },
        "ortak_tetik": {
            "etkin": False,
            "kaynak": "siem",
            "min_onem": "KRITIK",
            "kapsam": "tum_musteriler",
            "eylem": "sadece_bildir",
            "bildir": [e["soc"]],
        },
        "_secenekler": {
            "min_onem": ["DUSUK", "ORTA", "YUKSEK", "KRITIK"],
            "kapsam": ["oturum", "hesap", "tum_musteriler"],
            "eylem": ["sadece_bildir", "ip_engelle", "giden_transfer_beklet", "hesabi_kapat"],
        },
    }


DAKIKA_PY = r'''#!/usr/bin/env python3
"""dakika.py: iki zaman damgası arasındaki farkı dakika ve saniye olarak yazar.

Kullanım: python3 dakika.py "2026-03-04 09:52:10" "2026-03-04 10:07:10"
Aynı gün içindeyse yalnızca saat de yeter: python3 dakika.py 09:52:10 10:07:10
"""
import sys
from datetime import datetime


def oku(s):
    for bicim in ("%Y-%m-%d %H:%M:%S", "%H:%M:%S", "%H:%M"):
        try:
            return datetime.strptime(s.strip(), bicim)
        except ValueError:
            pass
    sys.exit(f"Zamanı okuyamadım: {s!r}")


if len(sys.argv) != 3:
    sys.exit(__doc__)
fark = int((oku(sys.argv[2]) - oku(sys.argv[1])).total_seconds())
d, s = divmod(abs(fark), 60)
print(f"{'-' if fark < 0 else ''}{d} dakika {s} saniye")
'''


def fuzyon_uret(rng: random.Random) -> dict:
    sc = rng.choice(VAKALAR)
    alt = rng.getrandbits(48)
    k = _kur(sc, alt)
    m = k["m"]
    return {
        "vaka": f"{m['ad']} — {sc['vaka']}",
        "metin": {"musteri": m["ad"], "kurban": k["kurban"], "siem": sc["siem"], "tx": sc["tx"],
                  "fraud_kisi": sc["fraud_kisi"], "sikayet": sc["sikayet"].format(k=k["kurban"]),
                  "hesap_sutun": sc["hesap_sutun"], "alici_sutun": sc["alici_sutun"], "ornek": k["ornek"],
                  "matris": MATRIS, "fraud_ekip": sc["ekip"]["fraud"], "soc_ekip": sc["ekip"]["soc"],
                  "iam_ekip": sc["ekip"]["iam"]},
        "cevaplar": k["cevaplar"],
        "_sc": sc["kod"],
        "_alt": alt,           # motor `_tohum`'u ezer; alt-tohum burada, ayrı anahtarda
        "_tuzak": k["tuzak"],
        "_ekip": sc["ekip"],
    }


def _sc(s: dict) -> dict:
    return next(x for x in VAKALAR if x["kod"] == s["_sc"])


def fuzyon_yaz(lab: Path, s: dict, matris: bool = True) -> None:
    sc = _sc(s)
    k = _kur(sc, s["_alt"])
    u.yaz(lab / sc["siem"], k["siem"])
    csv_yaz(lab / sc["tx"], f"zaman,oturum,{sc['hesap_sutun']},{sc['alici_sutun']},tutar,kanal,durum", k["tx"])
    u.yaz(lab / "dakika.py", DAKIKA_PY, mod=0o755)
    metin = (f"{k['m']['ad']} — siber + fraud füzyonu (kurgusal veri)\n\n"
             f"{sc['siem']:<24}: SOC'un SIEM alarmları ({k['n_siem']} satır). Ayraç ' | ':\n"
             "                          zaman | onem | kullanici=.. | oturum=.. | kaynak=IP | kural=..\n"
             "                          onem: DUSUK < ORTA < YUKSEK < KRITIK; oturum=- ise alarm oturuma bağlı değil\n"
             f"{sc['tx']:<24}: fraud ekibinin transfer kaydı ({k['n_tx']} satır), CSV:\n"
             f"                          zaman,oturum,{sc['hesap_sutun']},{sc['alici_sutun']},tutar,kanal,durum\n"
             "                          tutar tam TL; durum: tamamlandi | reddedildi\n"
             "dakika.py               : iki zaman arasındaki farkı yazar (python3 dakika.py 09:52:00 10:07:00)\n")
    if matris:
        metin += (f"{MATRIS:<24}: müdahale matrisi: hangi eylemi hangi ekip yapar, SIEM alarmı hangi\n"
                  "                          otomatik eylemi tetikler. Düzenle, sonra `cevap <görev no>`.\n")
    metin += ("\nOrtak anahtar: iki dosyada da 'oturum' sütunu var. IBAN'lar TR00-KURGU-... biçiminde, gerçek değildir.\n"
              "jq yok; grep, awk, sort, uniq ve python3 ile oku.\n")
    u.yaz(lab / "OKUBENI.txt", metin)
    if matris:
        u.yaz(lab / MATRIS, json.dumps(matris_ilk(sc), indent=2, ensure_ascii=False) + "\n")


def uret(rng):
    return fuzyon_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    fuzyon_yaz(lab, s)


# ----------------------------------------------------------------------------- test çözücüsü


def fuzyon_coz(lab: Path, s: dict) -> dict:
    """Cevapları lab'da gerçek komutlarla bulur (oturum, dakika, adet, tutar, katirlar, ikinci)."""
    sc = _sc(s)
    siem, tx, kur = sc["siem"], sc["tx"], s["metin"]["kurban"]
    oturum = sh(f"comm -12 <(grep 'kullanici={kur} ' {siem} | grep -v 'oturum=- ' | awk -F' [|] ' '{{print $4}}' "
                f"| sed 's/^oturum=//' | sort -u) <(awk -F, '$3==\"{kur}\" {{print $2}}' {tx} | sort -u)", lab)
    ilk = f"A=$(grep 'oturum={oturum} ' {siem} | head -1 | cut -c1-19); "
    sonra = f"awk -F, -v t=\"$A\" '$2==\"{oturum}\" && $1>t' {tx}"
    fark = sh(ilk + f"B=$({sonra} | head -1 | cut -d, -f1); python3 dakika.py \"$A\" \"$B\"", lab)
    adet = sh(ilk + f"{sonra} | awk -F, '$7==\"tamamlandi\"' | wc -l", lab)
    tutar = sh(ilk + f"{sonra} | awk -F, '$7==\"tamamlandi\" {{t+=$5}} END {{print t}}'", lab)
    katir = sh(ilk + f"{sonra} | cut -d, -f4 | sort -u", lab).split()
    ikinci = sh(f"awk -F, 'NR==FNR {{m[$1]; next}} FNR>1 && ($4 in m) && $2!=\"{oturum}\" {{print $2}}' "
                f"<(printf '%s\\n' {' '.join(katir)}) {tx} | sort -u", lab)
    return {"oturum": oturum, "dakika": fark.split()[0], "adet": adet, "tutar": tutar,
            "katirlar": ", ".join(katir), "ikinci": ikinci}


MATRIS_COZ = r'''
import json, sys
soc, iam, fr = sys.argv[1:4]
d = json.load(open("mudahale_matrisi.json", encoding="utf-8"))
e = d["eylemler"]
e["oturum_token_iptali"]["sahip"] = iam
e["giden_transfer_dondurma"]["sahip"] = fr
e["katir_hesap_bildirimi"]["sahip"] = fr
d["ortak_tetik"].update(etkin=True, min_onem="YUKSEK", kapsam="oturum", eylem="giden_transfer_beklet",
                        bildir=[soc, fr])
json.dump(d, open("mudahale_matrisi.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
'''


def coz(lab: Path, s: dict) -> dict:
    c = fuzyon_coz(lab, s)
    e = s["_ekip"]
    sh(f"python3 - {e['soc']} {e['iam']} {e['fraud']} <<'SON'\n{MATRIS_COZ}\nSON", lab)
    cozum = {1: c["oturum"], 2: c["dakika"], 3: c["adet"], 4: c["tutar"], 5: c["katirlar"], 6: c["ikinci"], 7: ""}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


# ----------------------------------------------------------------------------- sık hatalar


def oturum_hata(g, beklenen, b):
    t = b.senaryo["_tuzak"]
    if g == t["W"].casefold():
        return ("O oturum da aynı katır hesaplara para göndermiş ama başka bir kurbana ait. Önce şikâyet eden "
                f"**{b.senaryo['metin']['kurban']}** hesabının oturumuna bak.")
    if g == t["o_sabah"].casefold():
        return ("Bu, kurbanın sabahki kendi oturumu; SIEM'de bu oturuma bağlı bir alarm yok. İki dosyada da "
                "geçen (SIEM alarmı olan **ve** transfer yapan) oturumu ara.")
    if g == "-":
        return "`oturum=-` alarmı bir oturuma bağlı değil. Kurbanın oturum kimliği olan alarmları ara."
    return None


def dakika_hata(g, beklenen, b):
    t = b.senaryo["_tuzak"]
    try:
        n = abs(int(g))
    except ValueError:
        return None
    if n == t["dk_on"]:
        return ("Oturuma bağlı olmayan (`oturum=-`) daha erken bir alarmdan saymışsın. Soru, **o oturumdaki** ilk "
                "alarmı soruyor: ortak anahtar oturum kimliği.")
    if n == t["dk_son"]:
        return ("Oturumdaki **son** (KRITIK) alarmı almışsın; o, transferler başladıktan sonra geldi. İlk alarm "
                "daha önce, YUKSEK önemde.")
    if n == t["dk_w"]:
        return "Bu, ikinci kurbanın oturumundaki alarm. Kurbanın oturumundaki ilk alarmı kullan."
    return None


ADET_MESAJ = {
    "red": "`reddedildi` olanları da saymışsın. Soru **gerçekleşen** (tamamlandi) transferleri soruyor.",
    "once": ("Alarmdan **önceki** transferleri de saymışsın; onlar kurbanın kendi meşru işlemleri. Zaman sütununu "
             "alarm zamanıyla karşılaştır (`$1 > alarm_zamani`)."),
    "hepsi": ("Oturumun bütün satırlarını saymışsın: hem alarmdan önceki meşru işlemleri hem de reddedilenleri "
              "ayıkla."),
    "w": "İkinci kurbanın oturumunu da katmışsın. Bu soru yalnızca ilk kurbanın oturumu hakkında.",
    "iki": ("Fazla saymışsın: `reddedildi` olanları, alarmdan önceki meşru transferleri ya da ikinci kurbanın "
            "oturumunu katmış olabilirsin. Oturumu, zamanı ve durumu birlikte süz."),
}


def adet_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    tur = b.senaryo["_tuzak"]["adet"].get(n)
    return ADET_MESAJ[tur] if tur and n != beklenen else None


def tutar_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    tur = b.senaryo["_tuzak"]["tutar"].get(n)
    if tur and n != beklenen:
        return ADET_MESAJ[tur].replace("saymışsın", "toplamışsın")
    return None


def katir_hata(g, beklenen, b):
    mesru = {x.casefold() for x in b.senaryo["_tuzak"]["mesru"]}
    if set(g.split()) & mesru:
        return ("Listende meşru bir alıcı var: kurbanın alarmdan önce kendi gönderdiği ya da pek çok müşterinin "
                "düzenli ödeme yaptığı bir hesap. Katır hesap yalnızca **alarmdan sonraki** transferlerin alıcısıdır.")
    return None


# ----------------------------------------------------------------------------- müdahale matrisi (Durum)


def matris_kontrol(b) -> Sonuc:
    e = b.senaryo["_ekip"]
    yol = Path(b.lab) / MATRIS
    try:
        d = json.loads(yol.read_text(encoding="utf-8"))
    except OSError:
        return Sonuc(False, f"{MATRIS} yok. Bozduysan `sifirla` ile lab'ı yeniden kur.")
    except json.JSONDecodeError as h:
        return Sonuc(False, f"{MATRIS} geçerli JSON değil (satır {h.lineno}): {h.msg}. Virgül ve tırnakları kontrol et.")
    ekipler = set(d.get("ekipler", {}))
    ey = d.get("eylemler", {})
    tet = d.get("ortak_tetik", {})

    def sahip(ad):
        return str(ey.get(ad, {}).get("sahip", "")).strip()

    for ad in ("oturum_token_iptali", "giden_transfer_dondurma", "katir_hesap_bildirimi"):
        if sahip(ad) and sahip(ad) not in ekipler:
            return Sonuc(False, f"`{ad}` sahibi `{sahip(ad)}` diye bir ekip yok; `ekipler` listesindeki kodlardan "
                         "birini yaz.", yakin=True)
    if sahip("oturum_token_iptali") not in (e["soc"], e["iam"]):
        return Sonuc(False, "Oturum/token iptali kimlik sistemine dokunur; o yetki ödeme tarafında değil. Sahibi "
                     f"`{e['iam']}` (kimlik ve erişim) ya da `{e['soc']}` olmalı.", yakin=True)
    if not sahip("giden_transfer_dondurma"):
        return Sonuc(False, "Giden transferi dondurmanın sahibi boş. Sahipsiz eylem, gece üçte kimsenin yapmadığı "
                     "eylemdir. Ödeme sistemine kim dokunabilir?", yakin=True)
    if sahip("giden_transfer_dondurma") != e["fraud"]:
        return Sonuc(False, f"Transferi bekletme yetkisi ödeme sistemini işleten ekipte: `{e['fraud']}`. SOC alarmı "
                     "görür ama transfer kuyruğuna dokunamaz.", yakin=True)
    if sahip("katir_hesap_bildirimi") not in (e["fraud"], e["uyum"]):
        return Sonuc(False, "Katır hesap bildirimi (karşı kuruma 'bu hesap para katırı' uyarısı) ağ ya da kimlik "
                     f"işi değil; `{e['fraud']}` ya da `{e['uyum']}` yapar.", yakin=True)
    if tet.get("etkin") is not True:
        return Sonuc(False, "Ortak tetik kapalı (`\"etkin\": true` olmalı; tırnaksız). Eylem sahipleri doğru ama "
                     "alarm hâlâ fraud tarafına otomatik ulaşmıyor.", yakin=True)
    onem = str(tet.get("min_onem", "")).upper()
    if onem == "KRITIK":
        return Sonuc(False, "`min_onem` KRITIK kalırsa bu olaydaki ilk alarm (YUKSEK) tetiği çalıştırmaz; KRITIK "
                     "alarm transferler başladıktan sonra geldi. Eşiği YUKSEK yap.", yakin=True)
    if onem in ("DUSUK", "ORTA"):
        return Sonuc(False, f"`min_onem` {onem} olursa her yeni cihaz girişinde müşterinin transferi bekler; yanlış "
                     "alarm çığ gibi büyür. YUKSEK yeter.", yakin=True)
    if onem != "YUKSEK":
        return Sonuc(False, "`min_onem` için `_secenekler` listesinden bir değer seç.", yakin=True)
    kapsam = tet.get("kapsam")
    if kapsam == "tum_musteriler":
        return Sonuc(False, "Tek bir oturumdaki alarm yüzünden **bütün müşterilerin** transferini bekletmek bankayı "
                     "durdurur. Kapsamı alarmın geldiği `oturum` (ya da `hesap`) ile sınırla.", yakin=True)
    if kapsam not in ("oturum", "hesap"):
        return Sonuc(False, "`kapsam` için `_secenekler` listesinden bir değer seç.", yakin=True)
    eylem = tet.get("eylem")
    mesaj = {"sadece_bildir": "Bildirim parayı durdurmaz; bu olayda alarm zaten vardı. Eylem transferi **beklet**meli.",
             "ip_engelle": "IP engellemek tek başına yetmez: saldırgan IP değiştirir, çalınan oturum başka yerden "
                           "kullanılır. Transferi bekletmek gerekir.",
             "hesabi_kapat": "Hesabı kapatmak geri dönüşü zor, orantısız bir adım; alarm yanlış pozitif de olabilir. "
                             "Önce giden transferi beklet, sonra incele."}
    if eylem != "giden_transfer_beklet":
        return Sonuc(False, mesaj.get(eylem, "`eylem` için `_secenekler` listesinden bir değer seç."), yakin=True)
    bildir = tet.get("bildir") or []
    if not isinstance(bildir, list) or not {e["soc"], e["fraud"]} <= set(bildir):
        return Sonuc(False, f"Tetik iki ekibe birden haber vermeli: `bildir` listesinde hem `{e['soc']}` hem "
                     f"`{e['fraud']}` olsun. Füzyonun özü bu.", yakin=True)
    return Sonuc(True, "Matris tamam: token iptali kimlik tarafında, transfer dondurma ve katır bildirimi fraud/uyum "
                       "tarafında; YUKSEK bir oturum alarmı o oturumun giden transferlerini otomatik bekletiyor ve "
                       "iki ekibe birden düşüyor.")


# ----------------------------------------------------------------------------- adımlar ve görevler

ADIMLAR = [
    Adim("İki ekran, bir olay", """
Bu olayda iki ekip var ve ikisi de **kendi ekranına** bakıyordu. SOC (güvenlik operasyon merkezi)
SIEM'de (alarmları toplayan güvenlik kayıt sistemi) giriş ve oturum alarmlarını görür; fraud ekibi
ödeme sisteminde transferleri görür. Klasörün haritası:
""", komut="cat OKUBENI.txt", sonra="""
İki dosyada ortak bir sütun var: **oturum**. Füzyon (iki kaynağı birleştirmek) bu anahtar üzerinden
yapılır. Bir girişte açılan oturum kimliği, o girişten sonra yapılan her transferin satırına da yazılır.
"""),
    Adim("SIEM'de neler çalıyor?", """
Önce alarm ekranına kuş bakışı. `awk -F' [|] '` satırı ` | ` ayracından böler; 2. alan önem derecesi.
`sort | uniq -c` her dereceden kaç alarm olduğunu sayar:
""", komut="awk -F' [|] ' '{print $2}' <<siem>> | sort | uniq -c", sonra="""
Günde onlarca alarm akar ve çoğu gürültüdür (yanlış şifre, VPN, yeni telefon). SOC analisti hepsine
bakamaz; fraud ekibi ise bu ekranı hiç görmez. Saldırganın sığındığı boşluk tam burası.
"""),
    Adim("Fraud tarafından başla: kurbanın transferleri", """
Şikâyet eden hesap belli: **<<kurban>>**. Transfer kaydında 3. sütun (<<hesap_sutun>>) hesabı, 2. sütun
oturumu gösterir. `grep` o hesabın bütün satırlarını getirir:
""", komut="grep <<kurban>> <<tx>>", sonra="""
Kurbanın birden fazla oturumu var. Hangisi saldırganın? Sadece bu dosyaya bakarak emin olamazsın:
tutarlar ve alıcılar "olağan dışı" görünebilir ama kanıt değil. Kanıt öbür ekranda.
"""),
    Adim("SOC tarafı: aynı hesabın alarmları", """
Şimdi aynı hesabı SIEM'de ara. Hangi oturuma, hangi IP'den, hangi kural alarm üretmiş?
""", komut="grep <<kurban>> <<siem>>", sonra="""
`oturum=-` olan alarm oturuma bağlı değil (örneğin başarısız girişler ya da bir oltalama tıklaması).
Oturum kimliği olan alarmlar ise transfer kaydıyla **birleştirilebilir**. Alarmın oturum kimliği ile
transfer satırındaki oturum aynıysa, iki ekranın aynı olayı gördüğünü kanıtladın.

**Hacker gözüyle:** Saldırgan şifreyi kırmak zorunda değil; çalınan oturum token'ı (oturumun dijital
bileti) ile kurbanın zaten açtığı kapıdan girer. Fraud tarafı için her şey "doğru şifre, doğru oturum"
görünür; farkı yalnızca SOC'un gördüğü yeni IP söyler.
"""),
    Adim("Oturuma göre süzmek", """
Bir oturumun bütün transferlerini `awk` ile süzebilirsin: `$2` oturum sütunu. Örnek olarak kayıttaki
en kalabalık meşru oturumu dene:
""", komut="awk -F, '$2==\"<<ornek>>\"' <<tx>>", sonra="""
Zaman sütunu `2026-03-04 14:05:10` biçiminde olduğu için **metin olarak karşılaştırılabilir**: `$1 > "..."`
o andan sonraki satırları verir. `awk -F, '$2=="OTURUM" && $1 > "ALARM_ZAMANI"'` kalıbı, "alarmdan sonra
bu oturumdan ne çıktı?" sorusunun cevabıdır. `durum` (7. sütun) `tamamlandi` mı, ona da bak.
"""),
    Adim("Koordinasyon açığını ölçmek", """
Alarm ile ilk sahte transfer arasındaki süre, iki ekibin **birbirini aramaya** ne kadar vakti olduğunu
gösterir. `dakika.py` iki zaman arasındaki farkı yazar. Önce örnekle dene:
""", komut="python3 dakika.py 09:52:00 10:07:00", sonra="""
15 dakika. Gerçek olayda bu süre içinde alarm bir kuyrukta beklerken para birkaç katır hesaba dağılır.
Sıra önemli: **ilk** alarm (oturumdaki en erken satır) ile **ilk** sahte transfer.
"""),
    Adim("Alıcılar: en çok para alan katır değildir", """
Katır hesap (para katırı, money mule), çalınan parayı alıp hızla başka yere aktararak izini kaybettiren
aracı hesaptır. Bütün kayıtta en çok para alan alıcılara bak:
""", komut="cut -d, -f4 <<tx>> | sort | uniq -c | sort -rn | head -5", sonra="""
En üsttekiler büyük olasılıkla **meşru** popüler alıcılardır (fatura, kira, düzenli ödeme). Katırı sayı
değil **bağlam** ele verir: yalnızca şüpheli oturumlardan, alarmdan sonra para alan hesaplar. Aynı katıra
başka bir oturumdan da para gidiyorsa, o oturum da büyük olasılıkla ele geçirilmiştir.
"""),
    Adim("Toplam: awk ile para saymak", """
`awk` bir sütunu toplayabilir: `{t+=$5}` her satırda 5. sütunu (tutar) ekler, `END` sonunda yazar.
Bütün kayıttaki **tamamlanmış** transferlerin toplamı:
""", komut="awk -F, '$7==\"tamamlandi\" {t+=$5} END {print t}' <<tx>>", sonra="""
Aynı kalıba oturum ve zaman koşulunu eklersen, saldırganın alarmdan sonra gerçekten çıkardığı parayı
bulursun. Reddedilen (`reddedildi`) transferler para çıkarmaz; onları sayma.
"""),
]

SECMELI_ILK = Secmeli([
    ("Oturumun giden transferlerini beklet, token'larını iptal et, sonra incele",
     "Doğru. Önce kanamayı durdur (para ve erişim), sonra soruştur. İkisi de geri alınabilir, orantılı adımlar."),
    ("Sabahki fraud toplantısını bekle; alarmı orada iki ekip birlikte konuşsun",
     "Yanlış. Bu olayda ilk alarmla ilk sahte transfer arasında yalnızca dakikalar vardı; sabaha para dağılmış olur."),
    ("Yalnızca kaynak IP'yi güvenlik duvarında engelle, oturuma ise hiç dokunma",
     "Yanlış. Saldırgan IP değiştirir; çalınan oturum başka adresten kullanılmaya devam eder, transferler sürer."),
    ("Bütün müşterilerin hesaplarını dondur, etkilenen hesabı sonra ayrıca araştır",
     "Yanlış. Orantısız: binlerce masum müşteriyi durdurur. Alarm tek bir oturumu gösteriyor; kapsam o oturum."),
])

GOREVLER = [
    Gorev("SIEM alarmını sahte transferlere bağlayan **oturum kimliği** hangisi? (Şikâyet eden hesap: "
          "**<<kurban>>**.)",
          Metin("oturum", sik_hatalar=oturum_hata, on_ekleri_at=("oturum=",), bicim="oturum kimliği"),
          ("İki dosyada da geçen ortak sütun ne? Kurbanın hem alarmı hem transferi olan oturumunu ara.",
           "`grep <<kurban>> <<siem>>` ile alarmlardaki oturumları, `grep <<kurban>> <<tx>>` ile transferlerdeki "
           "oturumları gör.",
           "İki listede de geçen oturum kimliği; `oturum=-` olan alarm oturuma bağlı değil."),
          puan=25, baslik="Ortak anahtar"),
    Gorev("O oturumdaki **ilk** SIEM alarmı ile o oturumdan çıkan **ilk sahte** transfer arasında kaç dakika var?",
          Sayi("dakika", sik_hatalar=dakika_hata),
          ("İki zamana ihtiyacın var: oturumdaki ilk alarm satırı ve alarmdan sonraki ilk transfer.",
           "`grep 'oturum=OTURUM ' <<siem>> | head -1` ve `awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\"' <<tx>> | head -1`; "
           "sonra `python3 dakika.py`.",
           "`python3 dakika.py \"<alarm zamanı>\" \"<ilk sahte transfer zamanı>\"`, dakika kısmını yaz."),
          puan=30, baslik="Koordinasyon açığı"),
    Gorev("İlk alarmdan **sonra** o oturumdan kaç transfer **gerçekleşti** (`tamamlandi`)?",
          Sayi("adet", sik_hatalar=adet_hata),
          ("Üç koşul birlikte: doğru oturum, alarmdan sonraki zaman, durum tamamlandi.",
           "`awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\" && $7==\"tamamlandi\"' <<tx>>`",
           "Yukarıdaki komutun sonuna `| wc -l` ekle."),
          puan=25, baslik="Alarmdan sonra"),
    Gorev("Alarmdan sonra o oturumdan **gerçekleşen** transferlerin toplam tutarı kaç TL?",
          Sayi("tutar", sik_hatalar=tutar_hata),
          ("Önceki görevin satırlarını say yerine topla.",
           "`awk` ile 5. sütunu topla: `{t+=$5} END {print t}`.",
           "`awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\" && $7==\"tamamlandi\" {t+=$5} END {print t}' <<tx>>`"),
          puan=25, baslik="Kayıp tutar"),
    Gorev("Alarmdan sonra o oturumdan para gönderilen **katır hesapları** (<<alici_sutun>>) yaz.",
          Kume("katirlar", sik_hatalar=katir_hata, bicim="IBAN'lar, virgülle ayrılmış"),
          ("Alıcı 4. sütun. Alarmdan önceki meşru transferlerin alıcıları katır değildir.",
           "Alarmdan sonraki satırların 4. sütununu tekilleştir: `cut -d, -f4 | sort -u`.",
           "`awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\"' <<tx>> | cut -d, -f4 | sort -u`"),
          puan=30, baslik="Katır hesaplar"),
    Gorev("Aynı katır hesaplara para gönderen **başka bir oturum** daha var: ikinci kurban. Oturum kimliği ne?",
          Metin("ikinci", on_ekleri_at=("oturum=",), bicim="oturum kimliği"),
          ("Katır listesini bütün transfer kaydında ara; ilk kurbanın oturumu dışında kim gönderiyor?",
           "`grep -e IBAN1 -e IBAN2 <<tx>>` ile katırlara giden bütün satırları gör, 2. sütuna bak.",
           "`grep -e IBAN1 -e IBAN2 ... <<tx>> | cut -d, -f2 | sort -u` çıktısında ilk kurbanınki dışındaki oturum. "
           "SIEM'de bu oturumun alarmını da bul: kimse bakmamış."),
          puan=30, baslik="İkinci kurban"),
    Gorev("`<<matris>>` dosyasını düzelt: oturum/token iptali kimlik tarafında (`<<iam_ekip>>` ya da `<<soc_ekip>>`), "
          "giden transfer dondurma `<<fraud_ekip>>` ekibinde, katır hesap bildirimi fraud ya da uyum ekibinde olsun. "
          "`ortak_tetik`'i aç: YUKSEK ve üstü bir alarm, alarmın geldiği oturumun giden transferlerini otomatik "
          "bekletsin ve iki ekibe birden (SOC + fraud) haber versin. Sonra `cevap 7`.",
          Durum(matris_kontrol, "eylemler: oturum_token_iptali=<<iam_ekip>>, giden_transfer_dondurma=<<fraud_ekip>>, "
                "katir_hesap_bildirimi=<<fraud_ekip>>; ortak_tetik: etkin=true, min_onem=YUKSEK, kapsam=oturum, "
                "eylem=giden_transfer_beklet, bildir=[<<soc_ekip>>, <<fraud_ekip>>]"),
          ("Kim neye dokunabilir? Kimlik sistemine kimlik ekibi, ödeme kuyruğuna fraud ekibi.",
           "`nano <<matris>>` ile aç ya da python3'te `json.load` / `json.dump` kullan. Seçenekler dosyanın "
           "`_secenekler` bölümünde.",
           "`ortak_tetik`: `\"etkin\": true`, `\"min_onem\": \"YUKSEK\"`, `\"kapsam\": \"oturum\"`, "
           "`\"eylem\": \"giden_transfer_beklet\"`, `\"bildir\": [\"<<soc_ekip>>\", \"<<fraud_ekip>>\"]`."),
          puan=40, baslik="Müdahale matrisi"),
    Gorev("Aktif bir bankacılık oturumuna YUKSEK önemli bir alarm düştü. **İlk hamle** hangisi olmalı?",
          SECMELI_ILK,
          ("Önce kanamayı durdur, sonra soruştur.",
           "Hangi şık hem parayı hem erişimi, yalnızca o oturum için durduruyor?",
           "Orantılı ve geri alınabilir iki adım: transferi beklet, token'ı iptal et."),
          puan=20, baslik="İlk hamle"),
]

SEVIYE = Seviye(
    kimlik="c21b04",
    cilt=21,
    bolum=4,
    baslik="Siber + Fraud Füzyonu: İki Ekranı Birleştir",
    brifing="""
**<<musteri>>** aradı. Hattaki <<fraud_kisi>>: "<<sikayet>>" Deniz, SOC'un `<<siem>>` dosyasını, fraud ekibi de
`<<tx>>` dökümünü gönderdi.

Selin: "Bu olayın iki yarısı var ve iki ayrı ekranda duruyor. SOC alarmı gördü, fraud ekibi parayı gördü;
kimse ikisini yan yana koymadı. Senin işin **füzyon** (iki kaynağı ortak bir anahtarla birleştirmek): hangi
oturum, alarmdan kaç dakika sonra para çıktı, kaç transfer, ne kadar, hangi katır hesaplara."

Mert: "Bir de `<<matris>>` var: kim token iptal eder, kim transferi durdurur? Doldurmuşlar ama yanlış.
Gece üçte kimin aranacağı önceden yazılı değilse, kimse aranmaz."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Bu olayda kimse uyumuyordu: SIEM alarmı üretti, ödeme sistemi her transferi kaydetti. Para yine de gitti,
çünkü alarm ile para **farklı ekranlarda** ve aralarında kimse yoktu. Saldırgan gözüyle ders: çalınan bir
oturumla "doğru şifre, doğru oturum" görünürsün; fraud kuralları seni meşru müşteri sanar, SOC ise paraya
bakmaz. Savunmacı için ders: iki ekibi ortak bir anahtar (oturum, cihaz, hesap) üzerinden birleştir, kimin
neyi durduracağını **önceden** yaz ve YUKSEK bir oturum alarmını otomatik olarak o oturumun transferlerini
bekletmeye bağla. Katır hesapları bulmak yalnızca bu olayı değil, aynı katırı kullanan sonraki kurbanları da
ortaya çıkarır.
""",
    gercek_hayat="""
- **Bangladeş Merkez Bankası (2016):** Bankanın sistemlerine sızan saldırganlar, SWIFT üzerinden sahte ödeme
  talimatları gönderdi. Yaklaşık 81 milyon dolar Filipinler'deki hesaplar üzerinden kayboldu; çok daha büyük
  bir tutar denendi ama çoğu durduruldu. Siber bir sızmanın ödeme dolandırıcılığına dönüştüğü klasik vakadır.
  Tespit: ödeme sistemine erişen olağandışı oturumlarla ödeme talimatlarını aynı ekranda izlemek; önleme:
  yüksek riskli talimatları otomatik bekletmek.
- **Para katırları:** Çalınan paranın izini kaybettirmek için katır hesaplar yaygın bir kanaldır; Europol her
  yıl ortak "EMMA" operasyonlarıyla katır hesaplara karşı kampanya yürütür. Aynı katıra birden çok kurbandan
  para gelmesi, yeni kurbanları bulmanın en hızlı yoludur.
- **İş e-postası dolandırıcılığı (BEC):** FBI'ın IC3 raporları, BEC'i maddi kaybı en yüksek suç türlerinden
  biri olarak gösterir. Orada da aynı açık vardır: güvenlik ekibi ele geçirilen e-posta hesabını, finans ekibi
  değişen IBAN'ı görür; ikisini birleştiren süreç yoksa ödeme çıkar.
""",
    sure_hedef_dk=40,
)
