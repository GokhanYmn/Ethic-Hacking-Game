"""Cilt 26 · Bölüm 2 — Otomatik Müdahale: SOAR Oyun Kitabı.

Beceri: makine hızındaki bir saldırıya insan kuyruğuyla yetişilemeyeceğini ölçmek; geri alınabilir
sınırlamayı (token iptali, oturum kesme) otomatikleştirmek, geri alınamaz kararları (hesap kapatma,
veri silme) insan onayında tutmak ve meşru kritik işi (bordro, gece yedeği, entegratör) izin
listesiyle korumak.

Laboratuvar: JSON bir oyun kitabı, JSONL bir alarm akışı ve okunabilir bir simülatör (soar_sim.py).
Durum görevleri simülatörün aynı kodunu oyun içinde çalıştırır; son görev oyuncunun kitabını kontrol
anında üretilen, hiç görülmemiş bir alarm akışında dener (saldırganın IP'sini ezberlemek işe yaramaz).

Vakalar: Paramix ödeme API'si, Medora hasta portalı, Kuzgun kargo API'si.
"""
from __future__ import annotations

import ipaddress
import json
import random
from collections import Counter
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

from hy.motor.kontrol import Durum, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import betik as bt
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

SALDIRI_SN = 40 * 60          # saldırgan akışta 40 dakika boyunca çalışır (durdurulmazsa)
DOKTORLAR = ["dr.aydin", "dr.celik", "dr.sahin", "dr.ozturk", "dr.kilic", "dr.arslan", "dr.dogan", "dr.kurt"]

VAKALAR = [
    {
        "kod": "paramix", "vaka": "Paramix — ödeme API'sinde çalıntı anahtar", "sistem": "ödeme API'si",
        "a_tur": "api_hiz", "a_acik": "bir API anahtarından olağandışı hızda istek",
        "b_tur": "yeni_alici_transfer", "b_acik": "daha önce hiç para gönderilmemiş bir alıcıya transfer",
        "birim": "transfer",
        "eylemler": ("token_iptal", "transfer_dondur", "hesap_kapat"),
        "eylem_acik": ("API anahtarını geçersiz kılar; üye işyeri yeni anahtar alır",
                       "anahtarın yeni transferlerini askıya alır; tek tıkla açılır",
                       "üye işyeri hesabını kalıcı kapatır; sözleşme ve bakiye kapanır"),
        "kurallar": ("api_anahtari_patlamasi", "supheli_transfer_dalgasi", "hesabi_kalici_kapat"),
        "is_ad": "bordro toplu ödemesi", "is_hesap": "svc-bordro", "is_ag": "10.20.4",
        "is_etki": "yüzlerce çalışanın maaşı yatmaz", "eski_ag": "10.20.9", "kimlik": "pmx-key-",
        "sahne": "Paramix'ten Ece Hanım (CTO) arıyor: \"Bir üye işyerimizin API anahtarı çalınmış. Biri, daha "
                 "doğrusu bir şey, saniyeler arayla sorgu atıp yeni alıcılara para gönderiyor. SOAR kurallarımız "
                 "bilet açıyor, nöbetçi analist yirmi dakika sonra bakıyor.\"",
    },
    {
        "kod": "medora", "vaka": "Medora Sağlık — hasta portalında ele geçirilmiş hesap", "sistem": "hasta portalı",
        "a_tur": "kayit_okuma_hizi", "a_acik": "bir hesaptan olağandışı hızda hasta kaydı okuma",
        "b_tur": "toplu_indirme", "b_acik": "bir hasta dosyasının PDF olarak dışarı indirilmesi",
        "birim": "hasta dosyası",
        "eylemler": ("oturum_kes", "ip_engelle", "veri_sil"),
        "eylem_acik": ("hesabın açık oturumlarını sonlandırır; kullanıcı yeniden giriş yapar",
                       "kaynağı güvenlik duvarında geçici engeller; kural kaldırılınca açılır",
                       "etkilenen portal sunucusundaki hasta verisini siler, sunucuyu sıfırlar"),
        "kurallar": ("portal_okuma_patlamasi", "dosya_cekme_engeli", "sunucuyu_sifirla"),
        "is_ad": "gece yedeklemesi", "is_hesap": "svc-yedek", "is_ag": "10.30.2",
        "is_etki": "hastanenin gece yedeği alınmaz", "eski_ag": "10.30.8", "kimlik": "hasta-",
        "sahne": "Medora Sağlık'tan Dr. Aslı Hanım (bilgi işlem sorumlusu) arıyor: \"Bir doktorumuzun portal "
                 "hesabıyla biri saniyeler arayla hasta kaydı okuyup dosya indiriyor. Bu hızda çalışan bir insan "
                 "yok; Deniz 'yapay zekâ ajanı' diyor. Otomatik kurallarımız ya hiç çalışmıyor ya da gece "
                 "yedeğimizi vuruyor.\"",
    },
    {
        "kod": "kuzgun", "vaka": "Kuzgun Lojistik — kargo API'sinde sızan entegrasyon anahtarı",
        "sistem": "kargo takip API'si",
        "a_tur": "takip_sorgu_hizi", "a_acik": "bir anahtardan olağandışı hızda kargo takip sorgusu",
        "b_tur": "adres_disari_aktarim", "b_acik": "bir alıcı adresinin toplu olarak dışarı aktarılması",
        "birim": "alıcı adresi",
        "eylemler": ("anahtar_askiya_al", "ip_engelle", "entegrasyon_sil"),
        "eylem_acik": ("entegrasyon anahtarını askıya alır; tek tıkla yeniden açılır",
                       "kaynağı güvenlik duvarında geçici engeller; kural kaldırılınca açılır",
                       "iş ortağının entegrasyon kaydını ve anahtarlarını kalıcı siler"),
        "kurallar": ("takip_tarama_patlamasi", "adres_aktarim_engeli", "entegrasyonu_kalici_sil"),
        "is_ad": "entegratör toplu sorgusu", "is_hesap": "svc-entegrator", "is_ag": None,
        "is_etki": "e-ticaret entegratörünün ertesi gün kargo bilgileri güncellenmez", "eski_ag": "10.40.1",
        "kimlik": "kzg-api-",
        "sahne": "Kuzgun Lojistik'ten Serdar Bey (IT sorumlusu) arıyor: \"Bir iş ortağımızın entegrasyon "
                 "anahtarı sızmış. Biri takip API'mizi saniyeler arayla tarayıp alıcı adreslerini dışarı "
                 "aktarıyor. Geçen ay kurduğumuz otomatik kural da en büyük entegratörümüzü silmeye "
                 "hazırlanıyormuş.\"",
    },
]
VAKA = {v["kod"]: v for v in VAKALAR}


# ----------------------------------------------------------------------------- simülatör
# Lab'a aynen yazılır; oyun da Durum kontrollerinde AYNI kodu süreç içinde çalıştırır.

SIM_PY = r'''#!/usr/bin/env python3
"""soar_sim.py — SOAR oyun kitabı simülatörü (Kalkan Güvenlik eğitim aracı, kurgusal veri).

Kullanım: python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl

Alarmlar zaman sırasıyla oynatılır. Her kural, kendi alarm türü için her KAYNAĞIN (IP) son
`pencere_sn` saniyedeki alarmlarını sayar; sayı `esik`e ulaşınca kural o kaynak için bir kez tetiklenir:
  - otomatik=true, insan_onayi=false -> eylem HEMEN uygulanır (makine hızı ama kör: kime vurduğunu bilmez)
  - diğer durumlarda analiste bilet açılır -> INSAN_SN saniye sonra analist karar verir
    (yavaş ama doğru: meşru işi reddeder, saldırganı onaylar)
izin_listesi'ndeki IP, ağ (ör. 10.1.2.0/24) ya da hesaplara hiçbir kural uygulanmaz.
Alarmlardaki "inceleme" alanı olay SONRASI incelemenin sonucudur: kurallar onu göremez,
simülatör sadece sonucu puanlamak (ve analistin kararını taklit etmek) için okur.
"""
import ipaddress
import json
import sys
from bisect import bisect_left
from collections import Counter
from datetime import datetime, timedelta

HEDEF_SN = 300     # hedef: saldırgan ilk alarmından en geç 5 dakika sonra sınırlansın
INSAN_SN = 1200    # gece vardiyasında bir biletin alınıp incelenip onaylanması: ~20 dakika
GERI_ALINABILIR = {"token_iptal", "transfer_dondur", "oturum_kes", "ip_engelle", "anahtar_askiya_al"}
GERI_ALINAMAZ = {"hesap_kapat", "veri_sil", "entegrasyon_sil"}
BAZ = datetime(2000, 1, 1)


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
        if not isinstance(r, dict) or not isinstance(r.get("tetik"), dict):
            raise KitapHatasi(f"{i}. kuralda 'tetik' bölümü yok.")
        ad, t = r.setdefault("ad", f"{i}. kural"), r["tetik"]      # adsız kural sıra numarasıyla anılır
        if not isinstance(t.get("alarm_turu"), str):
            raise KitapHatasi(f"'{ad}': tetik.alarm_turu eksik.")
        for alan in ("esik", "pencere_sn"):
            if type(t.get(alan)) is not int or t[alan] < 1:
                raise KitapHatasi(f"'{ad}': tetik.{alan} 1 ya da daha büyük bir tam sayı olmalı (tırnaksız).")
        if not isinstance(r.get("eylem"), str) or r["eylem"] not in GERI_ALINABILIR | GERI_ALINAMAZ:
            raise KitapHatasi(f"'{ad}': bilinmeyen eylem {r.get('eylem')!r}.")
        for alan in ("otomatik", "insan_onayi"):
            if type(r.get(alan)) is not bool:
                raise KitapHatasi(f"'{ad}': {alan} true ya da false olmalı (tırnaksız, küçük harf).")
    if not all(isinstance(x, str) for x in k["izin_listesi"]):
        raise KitapHatasi('izin_listesi yalnızca metin içermeli, ör. ["10.1.2.3", "svc-yedek"].')
    return k


def alarmlari_oku(satirlar):
    alarmlar = []
    for s in satirlar:
        if s.strip():
            a = json.loads(s)
            a["sn"] = (datetime.fromisoformat(a["zaman"]) - BAZ).total_seconds()
            alarmlar.append(a)
    return sorted(alarmlar, key=lambda a: a["sn"])


def izinli(izin, kaynak, kimlik):
    for x in izin:
        x = x.strip()
        if x in ("*", kaynak, kimlik):
            return True
        if "/" in x:
            try:
                if ipaddress.ip_address(kaynak) in ipaddress.ip_network(x, strict=False):
                    return True
            except ValueError:
                pass
    return False


def simule(kitap, alarmlar):
    gecmis, tetiklenen, eylemler, biletler = {}, set(), [], []
    for a in alarmlar:
        zamanlar = gecmis.setdefault((a["tur"], a["kaynak"]), [])
        zamanlar.append(a["sn"])
        if izinli(kitap["izin_listesi"], a["kaynak"], a["kimlik"]):
            continue
        for i, r in enumerate(kitap["kurallar"]):
            t = r["tetik"]
            if t["alarm_turu"] != a["tur"] or (i, a["kaynak"]) in tetiklenen:
                continue
            if len(zamanlar) - bisect_left(zamanlar, a["sn"] - t["pencere_sn"]) < t["esik"]:
                continue
            tetiklenen.add((i, a["kaynak"]))
            e = dict(kural=r["ad"], eylem=r["eylem"], kaynak=a["kaynak"], kimlik=a["kimlik"],
                     inceleme=a["inceleme"], tetik=a["sn"], otomatik=r["otomatik"] and not r["insan_onayi"])
            if e["otomatik"]:
                e["zaman"] = a["sn"]
            else:                                   # bilet: analist INSAN_SN sonra karar verir
                biletler.append(e)
                if a["inceleme"] != "saldirgan":
                    continue                        # meşru iş: analist eylemi reddeder
                e["zaman"] = a["sn"] + INSAN_SN
            eylemler.append(e)
    saldirgan = [a for a in alarmlar if a["inceleme"] == "saldirgan"]
    ilk = saldirgan[0]["sn"] if saldirgan else None
    vuran = sorted((e for e in eylemler if e["inceleme"] == "saldirgan"), key=lambda e: e["zaman"])
    sinir = vuran[0] if vuran else None
    son = sinir["zaman"] if sinir else float("inf")
    # saldırgan durdurulduktan sonra ona yeni eylem uygulanmaz
    eylemler = [e for e in eylemler if e["inceleme"] != "saldirgan" or e["zaman"] <= son]
    return {
        "ilk": ilk, "sinirlama": sinir, "sure": None if sinir is None else round(son - ilk),
        "zarar": Counter(a["tur"] for a in saldirgan if a["sn"] < son),
        "mesru": [e for e in eylemler if e["inceleme"] != "saldirgan"],
        "kalici": [e for e in eylemler if e["eylem"] in GERI_ALINAMAZ and e["otomatik"]],
        "biletler": biletler,
    }


def saat(sn):
    return (BAZ + timedelta(seconds=sn)).strftime("%H:%M:%S")


def rapor(kitap, alarmlar, s):
    print(f"SOAR simülasyonu: {len(kitap['kurallar'])} kural, {len(alarmlar)} alarm")
    if s["ilk"] is None:
        print("Akışta saldırgan yok.")
        return
    a = next(a for a in alarmlar if a["inceleme"] == "saldirgan")
    print(f"Saldırganın ilk alarmı : {saat(s['ilk'])}  ({a['kaynak']}, {a['kimlik']})")
    e = s["sinirlama"]
    if e:
        nasil = "otomatik" if e["otomatik"] else "analist onayıyla"
        print(f"Sınırlama              : {saat(e['zaman'])}  {e['eylem']} (kural: {e['kural']}, {nasil})")
        durum = "TAMAM" if s["sure"] <= HEDEF_SN else "HEDEF AŞILDI"
        print(f"Sınırlama süresi       : {s['sure']} sn (~{round(s['sure'] / 60)} dk)  hedef <= {HEDEF_SN} sn -> {durum}")
    else:
        print("Sınırlama              : YOK (saldırgan akış boyunca hiç durdurulmadı)")
    zarar = ", ".join(f"{n} {tur}" for tur, n in s["zarar"].most_common())
    print(f"Sınırlamaya kadar saldırgan: {zarar}")
    print(f"Meşru işe dokunan eylem: {len(s['mesru'])}")
    for e in s["mesru"][:5]:
        tur = "GERİ ALINAMAZ" if e["eylem"] in GERI_ALINAMAZ else "geri alınabilir"
        print(f"  {saat(e['zaman'])} {e['eylem']} -> {e['kaynak']} / {e['kimlik']} ({e['inceleme']}) [{tur}]")
    print(f"Onaysız geri alınamaz eylem: {len(s['kalici'])}")
    red = sum(1 for b in s["biletler"] if b["inceleme"] != "saldirgan")
    print(f"Analist biletleri      : {len(s['biletler'])} ({red} tanesi meşru iş için açıldı, reddedildi)")


def main(argv):
    if len(argv) != 3:
        print("Kullanım: python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl")
        return 1
    try:
        with open(argv[1], encoding="utf-8") as f:
            kitap = kitap_oku(f.read())
    except KitapHatasi as e:
        print("HATA:", e)
        return 1
    with open(argv[2], encoding="utf-8") as f:
        alarmlar = alarmlari_oku(f)
    rapor(kitap, alarmlar, simule(kitap, alarmlar))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''

SIM: dict = {"__name__": "soar_sim"}
exec(compile(SIM_PY, "soar_sim.py", "exec"), SIM)
HEDEF_SN, INSAN_SN = SIM["HEDEF_SN"], SIM["INSAN_SN"]
GERI_ALINAMAZ, GERI_ALINABILIR = SIM["GERI_ALINAMAZ"], SIM["GERI_ALINABILIR"]


# ----------------------------------------------------------------------------- veri üretimi

def _kimlik(rng, v, saldirgan=False):
    if v["kod"] == "medora":
        return rng.choice(DOKTORLAR) if saldirgan else f"hasta-{rng.randint(10000, 99999)}"
    return v["kimlik"] + "".join(rng.choice("0123456789abcdef") for _ in range(4))


def _akis_uret(rng, v, is_ip, baz, haric):
    """Zaman sıralı alarm satırları (JSONL) + saldırganın IP'si ve hesabı."""
    a_tur, b_tur = v["a_tur"], v["b_tur"]
    ol = []
    t = rng.randint(10 * 60, 50 * 60)                       # kritik iş: önce hazırlık, sonra toplu iş
    for _ in range(rng.randint(40, 70)):
        t += rng.randint(1, 3)
        ol.append((t, a_tur, is_ip, v["is_hesap"], "kritik_is"))
    for _ in range(rng.randint(260, 360)):
        t += rng.randint(1, 2)
        ol.append((t, b_tur if rng.random() < 0.75 else a_tur, is_ip, v["is_hesap"], "kritik_is"))
    sal_ip = u.benzersiz(rng, u.dis_ip, 1, set(haric) | {is_ip})[0]
    sal_kim = _kimlik(rng, v, saldirgan=True)
    t0 = t = rng.randint(5 * 60, 60 * 60)                   # yapay zekâ ajanı: keşif, sonra veri/para
    kesif = t0 + rng.randint(150, 200)
    ol.append((t, a_tur, sal_ip, sal_kim, "saldirgan"))
    while t < t0 + SALDIRI_SN:
        t += rng.randint(3, 6)
        tur = a_tur if t < kesif or rng.random() >= 0.35 else b_tur
        ol.append((t, tur, sal_ip, sal_kim, "saldirgan"))
    son = max(x[0] for x in ol)
    ipler = u.benzersiz(rng, u.dis_ip, rng.randint(18, 26), set(haric) | {is_ip, sal_ip})
    kimler = u.benzersiz(rng, lambda r: _kimlik(r, v), len(ipler), {sal_kim, v["is_hesap"]})
    for ip, kim in zip(ipler, kimler):                       # meşru kullanıcılar: seyrek, 60 sn'de en çok 3
        while True:
            zs = sorted(rng.randint(0, son) for _ in range(rng.randint(2, 6)))
            if rng.random() < 0.35:
                b0 = rng.randint(0, son - 60)
                zs = sorted(zs + [b0, b0 + rng.randint(5, 20), b0 + rng.randint(25, 45)])
            if all(zs[i + 3] - zs[i] > 60 for i in range(len(zs) - 3)):
                break
        ol += [(z, a_tur, ip, kim, "normal") for z in zs]
        if rng.random() < 0.3:
            ol.append((rng.randint(0, son), b_tur, ip, kim, "normal"))
    ol.sort(key=lambda x: x[0])
    satirlar = tuple(json.dumps({"zaman": (baz + timedelta(seconds=x[0])).isoformat(), "tur": x[1], "kaynak": x[2],
                                 "kimlik": x[3], "inceleme": x[4]}, ensure_ascii=False) for x in ol)
    return satirlar, sal_ip, sal_kim


@lru_cache(maxsize=16)
def _akislar(kod: str, tohum: int, is_ip: str, eski_ip: str):
    """(lab akışı, taze akış). Taze akış senaryodan + tuzdan türetilir; lab'dakinden farklı saldırgan."""
    v = VAKA[kod]
    rng = random.Random(tohum)
    baz = u.gun(rng) + timedelta(hours=1)
    lab = _akis_uret(rng, v, is_ip, baz, {eski_ip})
    kullanilan = {eski_ip} | {json.loads(s)["kaynak"] for s in lab[0]}
    trng = random.Random(f"{tohum}:taze-akis")
    taze = _akis_uret(trng, v, is_ip, u.gun(trng) + timedelta(hours=1), kullanilan)
    return lab, taze


def _akis(s: dict, taze: bool = False):
    return _akislar(s["v"]["kod"], s["tohum"], s["is_ip"], s["eski_ip"])[1 if taze else 0]


def _alarmlar(s: dict, taze: bool = False) -> list:
    return SIM["alarmlari_oku"](_akis(s, taze)[0])


def ilk_kitap(s: dict) -> dict:
    v = s["v"]
    (e_a, e_b, e_k), (r1, r2, r3) = v["eylemler"], v["kurallar"]
    return {
        "musteri": v["vaka"].split(" — ")[0],
        "kurallar": [
            {"ad": r1, "tetik": {"alarm_turu": v["a_tur"], "esik": s["esik1"], "pencere_sn": 300},
             "eylem": e_a, "otomatik": False, "insan_onayi": False},
            {"ad": r2, "tetik": {"alarm_turu": v["b_tur"], "esik": s["esik2"], "pencere_sn": 600},
             "eylem": e_b, "otomatik": False, "insan_onayi": True},
            {"ad": r3, "tetik": {"alarm_turu": v["b_tur"], "esik": 100, "pencere_sn": 600},
             "eylem": e_k, "otomatik": True, "insan_onayi": False},
        ],
        "izin_listesi": [s["eski_ip"]],
    }


def _ornek_cozum(s: dict) -> dict:
    """Referans düzeltme: genel eşikler, kritik işin servis hesabı izinli, kalıcı eylem insan onaylı."""
    k = ilk_kitap(s)
    for r in k["kurallar"]:
        if r["eylem"] in GERI_ALINAMAZ:
            r["otomatik"], r["insan_onayi"] = False, True
        else:
            r["otomatik"], r["insan_onayi"] = True, False
            r["tetik"]["esik"], r["tetik"]["pencere_sn"] = (10, 60) if r["tetik"]["alarm_turu"] == s["v"]["a_tur"] \
                else (5, 300)
    k["izin_listesi"] = [s["v"]["is_hesap"]]
    return k


def _temiz_mi(r: dict) -> bool:
    return r["sure"] is not None and r["sure"] <= HEDEF_SN and not r["mesru"] and not r["kalici"]


def uret(rng):
    v = rng.choice(VAKALAR)
    m = musteri(v["kod"])
    is_ip = u.dis_ip(rng) if v["is_ag"] is None else u.ic_ip(rng, v["is_ag"])
    eski_ip = u.ic_ip(rng, v["eski_ag"])
    s = {"v": v, "is_ip": is_ip, "eski_ip": eski_ip,
         "esik1": rng.choice([120, 150, 200]), "esik2": rng.choice([20, 25, 30])}
    for _ in range(40):
        s["tohum"] = rng.randint(1, 10**9)
        lab = _alarmlar(s)
        r = SIM["simule"](ilk_kitap(s), lab)
        if r["sure"] is None or r["sure"] < 900 or not r["kalici"] or not r["mesru"]:
            continue
        ornek = _ornek_cozum(s)
        if _temiz_mi(SIM["simule"](ornek, lab)) and _temiz_mi(SIM["simule"](ornek, _alarmlar(s, True))):
            break
    else:  # pragma: no cover - üretim tutarsızsa erken fark edilsin
        raise RuntimeError("c26b02: tutarlı alarm akışı üretilemedi")
    (e_a, e_b, e_k), (r1, r2, r3) = v["eylemler"], v["kurallar"]
    s.update({
        "vaka": v["vaka"], "musteri": m,
        "n_alarm": len(lab), "_sure": r["sure"], "_tetik_dk": round((r["sinirlama"]["tetik"] - r["ilk"]) / 60),
        "_a_zarar": r["zarar"][v["a_tur"]], "_toplam": sum(r["zarar"].values()),
        "_tum_b": sum(1 for a in lab if a["inceleme"] == "saldirgan" and a["tur"] == v["b_tur"]),
        "metin": {"musteri": m["ad"], "kisi": m["kisi"], "sahne": v["sahne"], "sistem": v["sistem"],
                  "a_tur": v["a_tur"], "b_tur": v["b_tur"], "birim": v["birim"], "e_a": e_a, "e_b": e_b, "e_k": e_k,
                  "r1": r1, "r2": r2, "r3": r3, "is_ad": v["is_ad"], "is_hesap": v["is_hesap"],
                  "is_etki": v["is_etki"], "eski_ip": eski_ip, "insan_dk": INSAN_SN // 60},
        "cevaplar": {"dk": round(r["sure"] / 60), "zarar": r["zarar"][v["b_tur"]]},
    })
    return s


def yaz(lab: Path, s: dict) -> None:
    v = s["v"]
    satirlar, _, _ = _akis(s)
    u.yaz(lab / "alarmlar.jsonl", "\n".join(satirlar) + "\n")
    u.yaz(lab / "oyun_kitabi.json", json.dumps(ilk_kitap(s), ensure_ascii=False, indent=2) + "\n")
    bt.betik_yaz(lab / "soar_sim.py", SIM_PY)
    eylemler = "\n".join(f"  {ad:<20}: {acik} ({'GERİ ALINAMAZ' if ad in GERI_ALINAMAZ else 'geri alınabilir'})"
                         for ad, acik in zip(v["eylemler"], v["eylem_acik"]))
    u.yaz(lab / "OKUBENI.txt", f"""{s['musteri']['ad']} — SOAR oyun kitabı provası (kurgusal veri)

Dosyalar
  alarmlar.jsonl    : {v['sistem']} alarm akışı, satır başına bir JSON ({len(satirlar)} alarm)
  oyun_kitabi.json  : SOAR kuralları (DÜZENLEYECEĞİN dosya)
  soar_sim.py       : simülatör. Kullanım: python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl

Alarm türleri
  {v['a_tur']:<20}: {v['a_acik']}
  {v['b_tur']:<20}: {v['b_acik']} (her biri bir {v['birim']})

Eylemler
{eylemler}

Kural alanları
  tetik        : aynı kaynaktan (IP) pencere_sn saniye içinde esik kadar alarm_turu gelirse kural tetiklenir
  otomatik     : true ise SOAR eylemi kendisi uygular; false ise yalnızca analiste bilet açar
  insan_onayi  : true ise eylem, analist onaylamadan uygulanmaz (gece vardiyasında ~{INSAN_SN // 60} dakika)
  izin_listesi : hiçbir kuralın dokunamayacağı IP, ağ (ör. 10.1.2.0/24) ya da servis hesapları

Kritik meşru iş
  {v['is_ad']} (servis hesabı {v['is_hesap']}). Toplu çalışır, çok alarm üretir; durursa {v['is_etki']}.
  İzin listesindeki {s['eski_ip']} eski, kapatılmış bir sunucu.

Hedefler
  1. Saldırgan, ilk alarmından en geç 5 dakika (300 sn) sonra sınırlansın.
  2. Kritik iş ve meşru kullanıcılar hiçbir eylemden etkilenmesin.
  3. Geri alınamaz eylemler: otomatik=false, insan_onayi=true.
     Geri alınabilir sınırlama eylemleri: otomatik=true, insan_onayi=false.
  4. Oyun kitabını hiç görmediğin yeni bir alarm akışında da dener: kuralını saldırganın
     IP'sine değil, DAVRANIŞINA göre yaz.

Not: alarmlardaki "inceleme" alanı olaydan SONRA yapılan incelemenin etiketidir
(saldirgan / kritik_is / normal). Kurallar bu alanı göremez; simülatör sadece puanlamak için okur.
Dosyayı bozarsan `sifirla` lab'ı yeniden kurar.
""")


# ----------------------------------------------------------------------------- kontroller

def _kitap(b):
    yol = Path(b.lab) / "oyun_kitabi.json"
    try:
        metin = yol.read_text(encoding="utf-8")
    except OSError:
        return None, Sonuc(False, "oyun_kitabi.json bulunamadı. Lab'ı bozduysan `sifirla` ile yeniden kur.")
    try:
        return SIM["kitap_oku"](metin), None
    except SIM["KitapHatasi"] as e:
        return None, Sonuc(False, str(e), yakin=True)


def _ilk_dakikalar(s: dict, alarmlar: list) -> str:
    v = s["v"]
    sal = [a for a in alarmlar if a["inceleme"] == "saldirgan"]
    t0 = sal[0]["sn"]
    bir = Counter(a["tur"] for a in sal if a["sn"] - t0 <= 60)
    bes = Counter(a["tur"] for a in sal if a["sn"] - t0 <= 300)
    return (f"Saldırgan ilk 60 sn'de {bir[v['a_tur']]} `{v['a_tur']}`, ilk 5 dakikada {bes[v['a_tur']]} "
            f"`{v['a_tur']}` ve {bes[v['b_tur']]} `{v['b_tur']}` alarmı üretiyor; eşiğini bu hıza göre seç.")


def _yavas_neden(k: dict, r: dict, s: dict, alarmlar: list) -> str:
    otomatik = [x for x in k["kurallar"] if x["eylem"] in GERI_ALINABILIR and x["otomatik"] and not x["insan_onayi"]]
    e = r["sinirlama"]
    if e is None:
        bas = "Saldırgan akış boyunca hiç durdurulmadı: hiçbir kuralın eşiğine ulaşmadı."
    else:
        bas = f"Sınırlama {r['sure']} sn (~{round(r['sure'] / 60)} dk) sürdü; hedef ≤ {HEDEF_SN} sn."
        if not e["otomatik"]:
            bas += (f" Saldırganı yakalayan kural `{e['kural']}` ama eylemi analist onayı bekliyor "
                    f"(+{INSAN_SN // 60} dk).")
        else:
            bas += (f" Otomatik kural `{e['kural']}` ancak {round(e['tetik'] - r['ilk'])} sn sonra tetiklendi: "
                    "eşik çok yüksek ya da pencere çok kısa.")
    if not otomatik:
        bas += (" Kitapta otomatik çalışan (otomatik: true, insan_onayi: false) geri alınabilir hiçbir kural yok; "
                "makine hızına bilet kuyruğuyla yetişilmez.")
    return bas + " " + _ilk_dakikalar(s, alarmlar)


def _sinirlama_kontrol(b) -> Sonuc:
    k, hata = _kitap(b)
    if hata:
        return hata
    s = b.senaryo
    _, sal_ip, sal_kim = _akis(s)
    if SIM["izinli"](k["izin_listesi"], sal_ip, sal_kim):
        return Sonuc(False, "Saldırganın kaynağı ya da hesabı izin listesinde (ya da listede `*` var): hiçbir kural "
                            "ona dokunamaz. İzin listesini daralt.")
    alarmlar = _alarmlar(s)
    r = SIM["simule"](k, alarmlar)
    if r["sure"] is not None and r["sure"] <= HEDEF_SN:
        e = r["sinirlama"]
        ek = ""
        if r["mesru"]:
            ek = (f" Ama {len(r['mesru'])} eylem meşru işe de dokunuyor; bir sonraki görevde düzelteceksin.")
        nasil = "otomatik" if e["otomatik"] else "analist onayıyla"
        return Sonuc(True, f"Saldırgan {r['sure']} sn içinde sınırlandı (`{e['eylem']}`, {nasil}).{ek}")
    return Sonuc(False, _yavas_neden(k, r, s, alarmlar), yakin=r["sure"] is not None)


def _izin_sorunu(k: dict, sal_ip: str, sal_kim: str):
    izin = [x.strip() for x in k["izin_listesi"]]
    if len(izin) > 5:
        return (f"İzin listesi {len(izin)} girdiye çıkmış. Her girdi, saldırganın saklanabileceği bir kör nokta; "
                "yalnızca kritik işi (ve gerekiyorsa birkaç bilinen servisi) ekle.")
    for x in izin:
        if "*" in x or x.casefold() in ("any", "hepsi", "tum", "tüm", "all"):
            return f"İzin listesinde joker var (`{x}`): bu, otomasyonu tamamen kapatmak demek."
        if "/" in x:
            try:
                ag = ipaddress.ip_network(x, strict=False)
            except ValueError:
                return f"`{x}` geçerli bir IP ağı değil (ör. 10.1.2.0/24)."
            if ag.prefixlen < 24:
                return (f"`{x}` çok geniş ({ag.num_addresses} adres). Koca bir ağı muaf tutmak yerine kritik işin "
                        "tek IP'sini ya da servis hesabını ekle.")
    if SIM["izinli"](izin, sal_ip, sal_kim):
        return "Saldırganın kaynağı ya da hesabı izin listesinde! Ona hiçbir kural dokunamaz."
    return None


def _mesru_anlat(r: dict, s: dict) -> str:
    v = s["v"]
    kritik = [e for e in r["mesru"] if e["inceleme"] == "kritik_is"]
    normal = [e for e in r["mesru"] if e["inceleme"] != "kritik_is"]
    parca = []
    if kritik:
        e = kritik[0]
        tur = "GERİ ALINAMAZ" if e["eylem"] in GERI_ALINAMAZ else "geri alınabilir"
        parca.append(f"Kritik iş ({v['is_ad']}) vuruldu: `{e['kural']}` → {e['eylem']} [{tur}] → "
                     f"{e['kaynak']} / {e['kimlik']}. Durursa {v['is_etki']}.")
    if normal:
        e = normal[0]
        parca.append(f"{len(normal)} meşru kullanıcı da vuruldu (ör. `{e['kural']}` → {e['kimlik']}). Eşiğin "
                     "normal kullanıcıların hızına inmiş: onlar 60 sn'de en fazla birkaç alarm üretir.")
    return " ".join(parca)


def _mesru_kontrol(b) -> Sonuc:
    k, hata = _kitap(b)
    if hata:
        return hata
    s, v = b.senaryo, b.senaryo["v"]
    _, sal_ip, sal_kim = _akis(s)
    sorun = _izin_sorunu(k, sal_ip, sal_kim)
    if sorun:
        return Sonuc(False, sorun, yakin=True)
    r = SIM["simule"](k, _alarmlar(s))
    if r["mesru"]:
        ipucu = "" if SIM["izinli"](k["izin_listesi"], s["is_ip"], v["is_hesap"]) else \
            " Kritik işin servis hesabını ya da kaynak IP'sini izin listesine ekle."
        return Sonuc(False, _mesru_anlat(r, s) + ipucu, yakin=True)
    if not SIM["izinli"](k["izin_listesi"], s["is_ip"], v["is_hesap"]):
        return Sonuc(False, f"Şu an hiçbir eylem meşru işe dokunmuyor ama {v['is_ad']} izin listesinde değil. "
                            "Eşikler sıkılaşınca ilk vurulan o olur; servis hesabını ya da IP'sini ekle.", yakin=True)
    return Sonuc(True, f"{v['is_ad'].capitalize()} izin listesinde, liste dar; lab akışında hiçbir meşru iş ya da "
                       "kullanıcı etkilenmedi.")


def _bool(x) -> str:
    return json.dumps(x)


def _onay_kontrol(b) -> Sonuc:
    k, hata = _kitap(b)
    if hata:
        return hata
    v = b.senaryo["v"]
    kalici = [r for r in k["kurallar"] if r["eylem"] in GERI_ALINAMAZ]
    gecici = [r for r in k["kurallar"] if r["eylem"] in GERI_ALINABILIR]
    if not kalici:
        return Sonuc(False, f"`{v['eylemler'][2]}` kuralı kitaptan silinmiş. Silme; insan onayına bağla: büyük bir "
                            "olayda analistin önüne hazır bir karar gelsin.")
    for r in kalici:
        if r["otomatik"] or not r["insan_onayi"]:
            return Sonuc(False, f"`{r['ad']}` geri alınamaz bir eylem (`{r['eylem']}`) çalıştırıyor ama "
                                f"otomatik={_bool(r['otomatik'])}, insan_onayi={_bool(r['insan_onayi'])}. "
                                "Olması gereken: otomatik false, insan_onayi true.", yakin=True)
    if not gecici:
        return Sonuc(False, "Geri alınabilir sınırlama kuralı kalmamış; saldırganı hızlıca kim durduracak?")
    for r in gecici:
        if not r["otomatik"] or r["insan_onayi"]:
            durum = "yalnızca bilet açıyor" if not r["otomatik"] else "insan onayı bekliyor"
            return Sonuc(False, f"`{r['ad']}` geri alınabilir bir eylem (`{r['eylem']}`) ama {durum}. Geri alınabilir "
                                "sınırlama otomatik olmalı: otomatik true, insan_onayi false.", yakin=True)
    return Sonuc(True, "Geri alınabilir sınırlamalar makine hızında çalışıyor; kalıcı kararı bir insan imzalıyor.")


TAZE_EK = ("\n    (Bu, hiç görmediğin yeni bir alarm akışıydı: saldırganın IP'si, hesabı ve zamanlaması farklı. "
           "Kuralın IP'ye değil davranışa bakmalı.)")


def _taze_kontrol(b) -> Sonuc:
    k, hata = _kitap(b)
    if hata:
        return hata
    s = b.senaryo
    for taze in (False, True):
        _, sal_ip, sal_kim = _akis(s, taze)
        ek = TAZE_EK if taze else " (lab akışında)"
        sorun = _izin_sorunu(k, sal_ip, sal_kim)
        if sorun:
            return Sonuc(False, sorun + ek, yakin=True)
        alarmlar = _alarmlar(s, taze)
        r = SIM["simule"](k, alarmlar)
        if r["kalici"]:
            e = r["kalici"][0]
            return Sonuc(False, f"`{e['kural']}` geri alınamaz `{e['eylem']}` eylemini onaysız uyguladı "
                                f"({e['kimlik']})." + ek, yakin=True)
        if r["mesru"]:
            return Sonuc(False, _mesru_anlat(r, s) + ek, yakin=True)
        if r["sure"] is None or r["sure"] > HEDEF_SN:
            return Sonuc(False, _yavas_neden(k, r, s, alarmlar) + ek, yakin=r["sure"] is not None)
    r = SIM["simule"](k, _alarmlar(s, True))
    return Sonuc(True, f"Yeni akışta da saldırgan {r['sure']} sn'de sınırlandı; hiçbir meşru iş etkilenmedi, "
                       "kalıcı eylem onaysız çalışmadı. Kitabın davranışa bakıyor, IP'ye değil.")


def _dk_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s = b.senaryo
    if n == s["_sure"]:
        return "Bu saniye cinsinden. Soru dakika istiyor; çıktıdaki `~` işaretli değeri yaz."
    if abs(n - s["_tetik_dk"]) <= 1:
        return (f"Bu, kuralın TETİKLENDİĞİ an. Eylem analist onayını bekledi (+{INSAN_SN // 60} dk); sınırlama, eylemin "
                "UYGULANDIĞI an.")
    if n == 5:
        return "5 dakika hedef. Mevcut kitabın gerçek süresini simülatörün çıktısından oku."
    return None


def _zarar_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s, v = b.senaryo, b.senaryo["v"]
    if n == s["_a_zarar"]:
        return f"Bu `{v['a_tur']}` sayısı. Soru `{v['b_tur']}` alarmlarını (her biri bir {v['birim']}) soruyor."
    if n == s["_toplam"]:
        return f"Bu iki türün toplamı. Sadece `{v['b_tur']}` sayısını yaz."
    if n == s["_tum_b"]:
        return ("Dosyadaki bütün saldırgan alarmlarını saydın. Sınırlamadan SONRAKİLER gerçekleşmedi; simülatörün "
                "'Sınırlamaya kadar' satırına bak.")
    return None


# ----------------------------------------------------------------------------- test çözücüsü

DUZELT_PY = r"""python3 - <<'EOF'
import json
YIKICI = {"hesap_kapat", "veri_sil", "entegrasyon_sil"}
k = json.load(open("oyun_kitabi.json", encoding="utf-8"))
for r in k["kurallar"]:
    if r["eylem"] in YIKICI:
        r["otomatik"], r["insan_onayi"] = False, True
    else:
        r["otomatik"], r["insan_onayi"] = True, False
        if r["tetik"]["alarm_turu"] == "%(a_tur)s":
            r["tetik"]["esik"], r["tetik"]["pencere_sn"] = 10, 60
        else:
            r["tetik"]["esik"], r["tetik"]["pencere_sn"] = 5, 300
k["izin_listesi"] = ["%(hesap)s"]
json.dump(k, open("oyun_kitabi.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
EOF"""


def coz(lab: Path, s: dict) -> dict:
    v = s["v"]
    sim = "python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl"
    dk = sh(f"{sim} | grep -o '~[0-9]* dk' | grep -o '[0-9]*'", lab)
    zarar = sh(f"{sim} | grep -oE '[0-9]+ {v['b_tur']}' | cut -d' ' -f1", lab)
    hesap = sh("grep -o 'svc-[a-z]*' OKUBENI.txt | head -1", lab)
    sh(DUZELT_PY % {"a_tur": v["a_tur"], "hesap": hesap}, lab)
    return sec_doldur({1: "", 2: dk, 3: zarar, 4: "", 5: "", 6: "", 7: "", 8: ""}, GOREVLER, lab, s)


# ----------------------------------------------------------------------------- eğitim

ADIMLAR = [
    Adim("Dakikalarla yarışmak", """
Bir yapay zekâ ajanı (kendi başına adım atabilen yapay zekâ programı) saldırıyı **dakikalar** içinde
ilerletir; bilet açıp sıraya koyan klasik bir SOC (güvenlik operasyon merkezi) ise **saatlerle**
çalışır. Bu bölümde bir SOAR (güvenlik orkestrasyonu, otomasyonu ve müdahalesi; alarmlara kurallarla
otomatik tepki veren sistem) **oyun kitabını** (playbook: "şu alarm gelirse şunu yap" kuralları)
düzelteceksin. Önce klasörün haritası:
""", komut="cat OKUBENI.txt", sonra="""
Üç dosya var: alarm akışı, düzenleyeceğin kitap ve bir simülatör. Hedefleri aklında tut: **5 dakikada
sınırla**, **meşru işe dokunma**, **kalıcı kararı insana bırak**.
"""),
    Adim("Alarm akışı: satır başına bir JSON", """
SIEM'den (log toplayıp alarm üreten sistem) gelen alarmlar **JSONL** biçiminde: her satır kendi başına
bir JSON nesnesi. Böylece dosya satır satır `grep`, `head`, `wc` ile işlenebilir:
""", komut="head -3 alarmlar.jsonl", sonra="""
`zaman`, `tur` (alarm türü), `kaynak` (IP), `kimlik` (hesap/anahtar) ve `inceleme`. Son alan olaydan
**sonra** yapılan incelemenin etiketidir; gerçek hayatta alarm anında bilinmez, kurallar da göremez.
"""),
    Adim("En gürültülü kim?", """
Otomasyon kuralları çoğu zaman "çok alarm üreteni durdur" mantığıyla yazılır. Peki en çok alarmı kim
üretiyor? Kaynakları sayalım:
""", komut="""grep -o '"kaynak": "[^"]*"' alarmlar.jsonl | sort | uniq -c | sort -rn | head -4""", sonra="""
İlk iki sıraya bak: biri saldırgan, öbürü büyük olasılıkla **<<is_ad>>** (<<is_hesap>>). Meşru kritik
iş de saldırgan kadar gürültülüdür. Yalnızca eşikle ayırmaya çalışırsan onu da vurursun; bunun ilacı
dar bir **izin listesi**dir (allowlist: kuralların dokunamayacağı bilinen kaynaklar).
"""),
    Adim("Oyun kitabını okumak", """
Kitap bir JSON dosyası. `python3 -m json.tool` onu düzgün girintiyle basar ve bozuksa hata verir:
""", komut="python3 -m json.tool oyun_kitabi.json", sonra="""
Her kural: bir **tetik** (hangi alarm türü, kaç tane, kaç saniyede), bir **eylem** ve iki bayrak.
`otomatik: false` → SOAR yalnızca bilet açar. `insan_onayi: true` → eylem, bir analist onaylamadan
uygulanmaz. Eylemler ikiye ayrılır: **geri alınabilir** (<<e_a>>, <<e_b>>: yanlışsa tek tıkla geri
açılır) ve **geri alınamaz** (<<e_k>>: yanlışsa telafisi yok).
"""),
    Adim("Simülatörü çalıştırmak", """
`soar_sim.py`, alarmları zaman sırasıyla oynatıp kitabın ne yapacağını gösterir. SOC'lerde başarı
ortalama tespit süresi (MTTD) ve ortalama müdahale/sınırlama süresi (MTTR, MTTC) gibi metriklerle
ölçülür; simülatör sana bu olaydaki **sınırlama süresini** verir:
""", komut="python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl", sonra="""
Satırları tek tek oku: saldırgan ne zaman başladı, ne zaman ve hangi eylemle durduruldu, o arada kaç
<<birim>> götürdü, meşru işe hangi eylem dokundu?

**Hacker gözüyle:** Ajan için 20 dakikalık bir bilet kuyruğu, bedava 20 dakika demektir. Ama savunmacı
her şeyi otomatiğe bağlarsa saldırgan da otomasyonu silah yapar: kritik işi andıran bir gürültüyle
kurbanın kendi SOAR'ına kendi işini kapattırabilir.
"""),
    Adim("İnsan ne kadar sürede?", """
Simülatör kısa ve okunabilir; tahmin etmek yerine kurallarını kendin gör. Sabitler en üstte:
""", komut="grep -n '_SN =' soar_sim.py", sonra="""
`INSAN_SN` bir biletin gece vardiyasında alınıp incelenip onaylanma süresi, `HEDEF_SN` ise hedefin.
İnsan **yavaş ama doğru** (meşru işi tanır, reddeder); otomasyon **hızlı ama kör**. İyi bir kitap ikisini
doğru yere koyar. Merak edersen `less soar_sim.py` ile `simule` fonksiyonunu oku.
"""),
    Adim("Düzenlemeden önce yedekle, sonra doğrula", """
Kitabı `nano oyun_kitabi.json` ile düzenleyeceksin. JSON affetmez: son elemandan sonra virgül, `True`
(büyük harf) ya da tek tırnak dosyayı bozar. Önce bir yedek al, sonra dosyanın geçerli olduğunu
kontrol eden kısa bir alışkanlık edin:
""", komut="cp oyun_kitabi.json oyun_kitabi.yedek.json && python3 -m json.tool oyun_kitabi.json > /dev/null && echo gecerli",
         sonra="""
`&&` bir önceki komut başarılıysa sonrakini çalıştırır; JSON bozuksa `gecerli` yazısını görmezsin.
Her düzenlemeden sonra simülatörü yeniden çalıştır, sonra `cevap <no>` ile kontrol et.
"""),
]

GOREVLER = [
    Gorev("Makine hızındaki bir saldırıya karşı SOAR eylemlerini nasıl paylaştırırsın?",
          Secmeli([
              ("Geri alınabilir sınırlamalar otomatik; hesap kapatma gibi kalıcı kararlar insan onaylı",
               "Doğru. Token iptali yanlışsa müşteri yeni anahtar alır, birkaç dakika kaybolur. Kapanan hesap ya da "
               "silinen veri geri gelmez; o karar bir insanın imzasını ister."),
              ("Hepsi otomatik; makine hızındaki saldırıya ancak hiç insan beklemeyen bir akışla yetişilebilir",
               "Yanlış. Otomasyon kördür: yanlış alarmda meşru işi de aynı hızla vurur. Kalıcı eylem otomatikse "
               "hatanın telafisi yoktur."),
              ("Hepsi insan onaylı; meşru bir işi yanlışlıkla durdurmanın bedeli geç kalmaktan daha yüksektir",
               "Yanlış. İnsan kuyruğu dakikalar, bazen saatler sürer; ajan bu sürede işini bitirir. Geri alınabilir "
               "bir adımın yanlış alarm bedeli küçüktür."),
              ("Kalıcı eylemler otomatik çünkü saldırıyı kesin bitirir; geçiciler sık tetiklendiği için onaylı",
               "Yanlış. Tam tersi: kalıcı eylem yanlış alarmda telafi edilemez; geçici eylem ise hızlı olmalı ki "
               "saldırı dakikalar içinde kesilsin."),
          ], dogru=0),
          ("Yanlış alarm olursa hangi eylemin bedeli birkaç dakikadır, hangisinin bedeli kalıcıdır?",
           "Eylemleri 'geri alınabilir' ve 'geri alınamaz' diye ikiye ayır; OKUBENI.txt'te listeli.",
           "Hızlı olması gereken geri alınabilir olandır; insan imzası gereken kalıcı olan."),
          puan=20, baslik="Kim otomatik?"),
    Gorev("Simülatörü **mevcut** kitapla çalıştır. Saldırgan, ilk alarmından kaç **dakika** sonra sınırlanıyor?",
          Sayi("dk", tolerans=1, sik_hatalar=_dk_hata),
          ("Simülatörün çıktısında sınırlama süresini veren satıra bak.",
           "`python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl` çalıştır; 'Sınırlama süresi' satırı saniye ve dakika verir.",
           "`python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl | grep süresi` satırındaki `~` işaretli sayı."),
          puan=25, baslik="Mevcut MTTC"),
    Gorev("Mevcut kitapla saldırgan, sınırlanana kadar kaç `<<b_tur>>` alarmı (her biri bir <<birim>>) "
          "üretebildi?",
          Sayi("zarar", sik_hatalar=_zarar_hata),
          ("Simülatör, sınırlamaya kadar saldırganın ne yaptığını tür tür sayıyor.",
           "Çıktıdaki 'Sınırlamaya kadar saldırgan' satırını oku.",
           "`python3 soar_sim.py oyun_kitabi.json alarmlar.jsonl | grep 'kadar'` satırında `<<b_tur>>` yanındaki sayı."),
          puan=25, baslik="Kaçan zarar"),
    Gorev("`oyun_kitabi.json`'u düzelt: saldırgan, ilk alarmından en geç **5 dakika** (300 sn) içinde sınırlansın. "
          "Simülatörle dene, sonra `cevap 4` yaz.",
          Durum(_sinirlama_kontrol, "<<r1>>: esik 10, pencere_sn 60, otomatik true, insan_onayi false "
                                    "(ya da <<r2>>: esik 5, pencere_sn 300, otomatik true, insan_onayi false)"),
          ("İki sorun var: kural ya yalnızca bilet açıyor ya da insan bekliyor; üstelik eşik saldırganın hızının üstünde.",
           "Geri alınabilir bir sınırlama kuralını (`<<r1>>` ya da `<<r2>>`) `otomatik: true`, `insan_onayi: false` yap. "
           "Eşiği saldırganın ilk dakikalarındaki hızına göre düşür: 300 sn'de 150 alarm, ajan için bile çok.",
           "`nano oyun_kitabi.json`: `<<r1>>` kuralında `\"esik\": 10`, `\"pencere_sn\": 60`, `\"otomatik\": true`. "
           "Kaydet, simülatörü çalıştır, 'Sınırlama süresi' 300 sn'nin altında mı bak."),
          puan=50, baslik="5 dakikada sınırla"),
    Gorev("Kritik meşru işi koru: **<<is_ad>>** (<<is_hesap>>) hiçbir eylemden etkilenmesin; meşru kullanıcılar da. "
          "İzin listesi **dar** kalsın (joker `*` ya da koca bir ağ yok). Sonra `cevap 5`.",
          Durum(_mesru_kontrol, "\"izin_listesi\": [\"<<is_hesap>>\"] (ve geri alınamaz kural insan onaylı)"),
          ("Simülatörün 'Meşru işe dokunan eylem' satırlarına bak: kim, hangi kuralla vuruluyor?",
           "Kritik işin servis hesabını ya da kaynak IP'sini `izin_listesi`ne ekle. İçerideki <<eski_ip>> artık "
           "kullanılmayan bir sunucu; listeyi şişirme. Geri alınamaz kural da onu otomatik vuruyorsa onu da düzelt.",
           "`\"izin_listesi\": [\"<<is_hesap>>\"]` yeterli. IP'yi istersen: `grep -m1 <<is_hesap>> alarmlar.jsonl`."),
          puan=45, baslik="Kritik işi koru"),
    Gorev("Bayrakları düzelt: geri alınamaz eylemli kural (`<<e_k>>`) `otomatik: false`, `insan_onayi: true`; "
          "geri alınabilir sınırlama kuralları (`<<e_a>>`, `<<e_b>>`) `otomatik: true`, `insan_onayi: false` olsun. "
          "Kural silmek yok. Sonra `cevap 6`.",
          Durum(_onay_kontrol, "<<r3>>: otomatik false, insan_onayi true; <<r1>> ve <<r2>>: otomatik true, "
                               "insan_onayi false"),
          ("Her kuralın `eylem` alanına bak ve OKUBENI.txt'teki listeyle karşılaştır.",
           "Üç kural, altı bayrak. `grep -n 'otomatik\\|insan_onayi\\|eylem' oyun_kitabi.json` hangi satırda ne "
           "olduğunu gösterir.",
           "`<<r3>>`: `\"otomatik\": false, \"insan_onayi\": true`. `<<r1>>` ve `<<r2>>`: `\"otomatik\": true, "
           "\"insan_onayi\": false`."),
          puan=40, baslik="İnsan nerede?"),
    Gorev("Genelleme sınavı: oyun, kitabını şimdi **hiç görmediğin yeni bir alarm akışında** (aynı müşteri; saldırganın "
          "IP'si, hesabı ve zamanlaması farklı) çalıştıracak. Orada da 5 dakikada sınırlama, sıfır meşru etki ve "
          "onaysız kalıcı eylem yok şartı aranır. `cevap 7` yaz.",
          Durum(_taze_kontrol, "Davranışa dayalı eşikler (ör. <<a_tur>>: 60 sn'de 10; <<b_tur>>: 300 sn'de 5), "
                               "izin listesinde yalnızca <<is_hesap>>, <<e_k>> insan onaylı."),
          ("Kuralların bir IP'ye ya da bu akışa özel bir sayıya mı dayanıyor, yoksa davranışa mı?",
           "Eşik, saldırganın hızıyla meşru kullanıcının hızı arasında rahat bir boşlukta olmalı. Saldırganın IP'sini "
           "izin listesine ya da kurala gömmek yeni akışta işe yaramaz.",
           "Örnek: `<<r1>>` için 60 sn'de 10, `<<r2>>` için 300 sn'de 5; izin listesinde yalnızca `<<is_hesap>>`."),
          puan=60, baslik="Yeni akış"),
    Gorev("Mert: \"İnsan yavaşsa hepsini otomatiğe bağlayalım, gece vardiyasını da kaldıralım.\" Bu fikrin asıl "
          "zayıflığı nedir?",
          Secmeli([
              ("Otomasyon kördür; yanlış alarmda kritik işi de durdurur, saldırgan bunu bile isteye tetikler",
               "Doğru. Hız, yönü doğruysa değerlidir. Kalıcı ve iş etkisi büyük kararlar insan bağlamı ister; "
               "saldırgan da sizin otomasyonunuzu kendi işinizi kapatmak için kullanabilir."),
              ("SOAR araçları yalnızca mesai saatlerinde eylem uygular; gece hiçbir otomatik kural çalışmaz",
               "Yanlış. SOAR'ın varlık nedeni günün her saatinde çalışmasıdır; sorun hız değil, körlüktür."),
              ("Otomatik eylemler hiçbir kayıt bırakmaz; olaydan sonra kim neyi neden yaptı incelenemez",
               "Yanlış. SOAR araçları her adımı kaydeder; denetim izi aslında otomasyonun güçlü yanıdır."),
              ("Otomasyon insandan yavaştır; eylemlerini saniyeler içinde değil, ancak saatler içinde uygular",
               "Yanlış. Simülatörde gördüğün gibi otomatik eylem tetiklendiği saniyede uygulanır."),
          ], dogru=0),
          ("Simülatörde geri alınamaz kural otomatikken kimi vurdu?",
           "Otomasyonun hızı mı, yoksa kime vurduğunu bilmemesi mi sorun?",
           "Hız iyi; körlük ve kalıcılık kötü."),
          puan=20, baslik="Her şey otomatik mi?"),
]


SEVIYE = Seviye(
    kimlik="c26b02", cilt=26, bolum=2, baslik="Otomatik Müdahale: SOAR Oyun Kitabı",
    brifing="""
<<sahne>>

Selin: "Bir önceki bölümde ajanın izini loglarda tanıdın. Sorun şu: ajan dakikalar içinde ilerliyor,
bizim bilet kuyruğumuz yirmi dakikada dönüyor. <<musteri>> için yazılmış SOAR oyun kitabını (SOAR:
güvenlik orkestrasyonu, otomasyonu ve müdahalesi; alarmlara kurallarla otomatik tepki veren sistem)
düzeltmeni istiyorum: saldırgan 5 dakikada sınırlansın, <<is_ad>> bozulmasın, geri alınamaz kararlar
insanda kalsın."

Deniz: "Simülatör hazır. Önce mevcut kitabın ne kadar yavaş olduğunu ölç; sonra düzelt."

Mert: "Robota karşı robot. Yalnız bizimkinin eline 'kalıcı sil' düğmesi vermeyelim; gece üçte kimse onu
geri alamaz."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz,
    kapanis="""
Mevcut kitap saldırganı yarım saate yakın bir sürede durdurabiliyordu; düzelttiğin kitap birkaç dakikada.
Fark yeni bir araç değil, iş bölümüydü: geri alınabilir sınırlama makineye, kalıcı karar insana, bilinen
kritik iş dar bir izin listesine. Saldırgan gözüyle ders iki yönlü: yavaş bir SOC, ajan için bedava
zamandır; ama kör bir otomasyon da saldırganın eline verilmiş bir uzaktan kumandadır. Bu yüzden iyi oyun
kitapları sürekli yeni akışlarla sınanır; bugünkü saldırganın IP'sine değil, yarınkinin davranışına göre
yazılır.
""",
    gercek_hayat="""
- **Makine hızında saldırı:** Anthropic, Kasım 2025'te yayımladığı raporda, bir casusluk kampanyasında bir
  yapay zekâ ajanının taktik adımların büyük kısmını büyük ölçüde kendi başına yürüttüğünü ve çoğu zaman
  saniyede birden çok istek gibi, insan ekiplerin elle yetişemeyeceği bir tempoda çalıştığını anlattı.
  Tespit: kısa sürede tek kaynaktan yoğun ve düzenli istek dizileri; önlem: geri alınabilir sınırlamayı
  otomatikleştirmek.
- **Yayılma hızı:** 2017'deki WannaCry ve NotPetya salgınları kurum ağlarında saatler içinde yayıldı; elle
  müdahale eden ekipler çoğu zaman yayılmanın arkasından koştu. Bu olaylar ağ bölütlemenin, yamanın ve
  hızlı izolasyonun (bulaşan makineyi ağdan ayırma) neden ilk savunma hattı olduğunu gösterdi.
- **SOAR ve metrikler:** SOC'lerde oyun kitapları ve SOAR araçları yaygın bir uygulamadır; başarı ortalama
  tespit süresi (MTTD) ve ortalama müdahale süresi (MTTR) gibi metriklerle izlenir. Yaygın iyi uygulama:
  geri alınabilir adımları otomatikleştirmek, kalıcı ve iş etkisi büyük kararları insan onayına bağlamak,
  meşru kritik işler için düzenli gözden geçirilen dar istisnalar tutmak.
""",
    sure_hedef_dk=40,
)
