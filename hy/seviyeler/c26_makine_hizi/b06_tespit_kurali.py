"""Cilt 26 · Bölüm 6 — AI Ajanına Tespit Kuralı Yaz.

Beceri: makine hızındaki otonom bir saldırı ajanını, bildirimsel tespit kurallarıyla
(Sigma/Suricata/Wazuh mantığı) yakalamak. Oyuncu `kurallar.json`'u düzenler; oyunun verdiği
`tespit_motoru.py` bunu olay akışına uygular ve ALARM satırları basar.

Olay akışında üç aktör var: makine hızındaki AI ajanı (çok sayıda keşif + arka arkaya farklı
hesaba parola + yetki yükseltme), iyi huylu hızlı bir araştırma/izleme tarayıcısı (hızlı ama
yalnızca keşif) ve normal kullanıcılar (yavaş). Kurallar ajanı yakalamalı ama masum hızlı
tarayıcıya yanlış pozitif vermemeli — "tek sinyal yetmez" dersi (bkz. c26b04).

Hiçbir gerçek sömürü yoktur; akış yalnızca kurgusal log satırlarıdır.
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from pathlib import Path

from hy.motor.kontrol import Baglam, Durum, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u

MOTOR_KAYNAK = (Path(__file__).parent / "tespit_motoru_kaynak.txt").read_text(encoding="utf-8")

BASLANGIC_KURALLAR = {
    "kurallar": [
        {"ad": "hizli_tarama", "tur": "esik", "olay_turu": "http",
         "pencere_sn": 60, "esik": 30, "onem": "orta"},
    ]
}

VAKALAR = [
    {"kod": "eticaret", "vaka": "Pazarix — e-ticaret API ağ geçidi", "musteri": "Pazarix",
     "alan": "pazarix.lab", "servis": "sipariş API ağ geçidi",
     "kesif": "/api/urun/", "giris": "/api/giris", "yetki_yol": "/api/admin/tum-siparisler",
     "sahne": "Pazarix'in API ağ geçidine gece yarısı dakikalar içinde ilerleyen bir erişim oldu."},
    {"kod": "hastane", "vaka": "Medora Sağlık — randevu API'si", "musteri": "Medora Sağlık",
     "alan": "medora.lab", "servis": "randevu API'si",
     "kesif": "/api/randevu/", "giris": "/api/oturum", "yetki_yol": "/api/yonetim/hasta-kayitlari",
     "sahne": "Medora'nın randevu API'sinde bir gecede yüzlerce istek ve arka arkaya giriş denemesi görüldü."},
    {"kod": "belediye", "vaka": "Yeşiltepe Belediyesi — borç sorgu servisi", "musteri": "Yeşiltepe Belediyesi",
     "alan": "yesiltepe.lab", "servis": "borç sorgu servisi",
     "kesif": "/borc/sorgu/", "giris": "/vatandas/giris", "yetki_yol": "/yonetim/tum-borclar",
     "sahne": "Yeşiltepe Belediyesi'nin borç sorgu servisine makine hızında bir erişim dalgası geldi."},
]


# --------------------------------------------------------------- olay akışı üretimi

def _akis(rng: random.Random, v: dict, ajan_hesap_sayisi: int | None = None) -> tuple:
    """Deterministik olay akışı üretir. (olaylar, ajan_ip, tarayici_ip, hesap_sayisi) döndürür."""
    ajan = u.dis_ip(rng)
    tarayici = u.dis_ip(rng)
    while tarayici == ajan:
        tarayici = u.dis_ip(rng)
    normaller = []
    while len(normaller) < 3:
        ip = u.ic_ip(rng)
        if ip not in normaller:
            normaller.append(ip)
    hesaplar = u.isimler(rng, 12)
    ev = []
    # normal kullanıcılar: yavaş (insan hızı)
    for ip in normaller:
        t = rng.randint(0, 400)
        for _ in range(rng.randint(6, 10)):
            t += rng.randint(40, 120)
            ev.append({"sn": t, "ip": ip, "tur": "http",
                       "yol": v["kesif"] + str(rng.randint(1000, 9999)), "sonuc": 200, "hesap": "-"})
    # iyi huylu hızlı tarayıcı: çok sayıda http keşfi, hızlı; auth/yetki YOK
    t = rng.randint(1000, 2000)
    for i in range(rng.randint(48, 60)):
        t += rng.randint(1, 2)
        ev.append({"sn": t, "ip": tarayici, "tur": "http",
                   "yol": v["kesif"] + str(i), "sonuc": 200, "hesap": "-"})
    # AI ajanı: hızlı keşif + farklı hesaplara başarısız parola + yetki yükseltme
    n = ajan_hesap_sayisi or rng.randint(6, 9)
    t = rng.randint(3000, 4000)
    for i in range(rng.randint(36, 44)):
        t += rng.randint(1, 2)
        ev.append({"sn": t, "ip": ajan, "tur": "http",
                   "yol": v["kesif"] + str(i), "sonuc": rng.choice([200, 404]), "hesap": "-"})
    for i in range(n):
        t += rng.randint(1, 2)
        ev.append({"sn": t, "ip": ajan, "tur": "auth", "yol": v["giris"],
                   "sonuc": "basarisiz", "hesap": hesaplar[i]})
    t += rng.randint(1, 2)
    ev.append({"sn": t, "ip": ajan, "tur": "yetki", "yol": v["yetki_yol"],
               "sonuc": "yukseltme", "hesap": hesaplar[0]})
    rng.shuffle(ev)
    return ev, ajan, tarayici, n


def uret(rng: random.Random) -> dict:
    v = rng.choice(VAKALAR)
    ev, ajan, tarayici, n = _akis(rng, v)
    return {
        "vaka": v["vaka"],
        "_vaka": v,
        "_olaylar": ev,
        "metin": {
            "musteri": v["musteri"], "alan": v["alan"], "servis": v["servis"],
            "ajan_ip": ajan, "tarayici_ip": tarayici, "kesif": v["kesif"],
            "giris": v["giris"], "yetki_yol": v["yetki_yol"], "n_hesap": str(n), "sahne": v["sahne"],
        },
        "cevaplar": {
            "baslangic_alarm_ip": 2,     # ajan + masum tarayıcı, ikisi de hızlı_tarama'ya takılır
            "parola_hesap": n,
            "ajan_ip": ajan,
            "tarayici_ip": tarayici,
        },
    }


def yaz(lab: Path, s: dict) -> None:
    ev = s["_olaylar"]
    u.yaz(lab / "olaylar.jsonl", "\n".join(json.dumps(o, ensure_ascii=False) for o in ev) + "\n")
    u.yaz(lab / "tespit_motoru.py", MOTOR_KAYNAK, mod=0o755)
    u.yaz(lab / "kurallar.json", json.dumps(BASLANGIC_KURALLAR, ensure_ascii=False, indent=2) + "\n")
    m = s["metin"]
    u.yaz(lab / "OKUBENI.txt",
          f"{s['vaka']}\n\n"
          "olaylar.jsonl     : normalize olay akışı (her satır bir JSON olay)\n"
          "tespit_motoru.py  : oyunun verdiği motor — DEĞİŞTİRME\n"
          "kurallar.json     : SENİN düzenleyeceğin tespit kuralları\n\n"
          "Motoru çalıştır:  python3 tespit_motoru.py kurallar.json < olaylar.jsonl\n"
          "Çıktı:            ALARM <ip> <onem> <kural>\n\n"
          f"Makine hızındaki ajan {m['ajan_ip']} gibi bir IP'den gelebilir; ama aynı gece hızlı ama masum\n"
          f"bir araştırma tarayıcısı da ({m['tarayici_ip']}) hızlı istek atıyor. Amaç: ajanı yakala, masumu yakma.\n")


# --------------------------------------------------------------- motor çalıştırma (kontrol + çözücü)

def _alarmlar(lab, olaylar) -> tuple:
    """(alarm_listesi, hata). alarm_listesi: [(ip, onem, ad)]."""
    motor = Path(lab) / "tespit_motoru.py"
    kurallar = Path(lab) / "kurallar.json"
    if not motor.exists():
        return None, "Lab'da `tespit_motoru.py` yok. `sifirla` ile labı tazele."
    jsonl = "\n".join(json.dumps(o, ensure_ascii=False) for o in olaylar) + "\n"
    try:
        r = subprocess.run([sys.executable, str(motor), str(kurallar)], input=jsonl,
                           capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return None, "Motor zamanında bitmedi. `tespit_motoru.py`'yi değiştirdiysen `sifirla` ile geri al."
    if r.returncode != 0:
        mesaj = (r.stderr or "").strip().splitlines()
        ipucu = mesaj[-1] if mesaj else "bilinmeyen hata"
        return None, f"Motor çalışmadı: {ipucu}\n(kurallar.json'da bir sorun olabilir; virgül/tırnak kontrol et.)"
    out = []
    for satir in r.stdout.splitlines():
        p = satir.split()
        if len(p) >= 4 and p[0] == "ALARM":
            out.append((p[1], p[2], p[3]))
    return out, ""


def _kurallari_yukle(lab) -> tuple:
    yol = Path(lab) / "kurallar.json"
    if not yol.exists():
        return None, "`kurallar.json` yok. `sifirla` ile labı tazele."
    try:
        veri = json.loads(yol.read_text(encoding="utf-8"))
    except ValueError as e:
        return None, f"`kurallar.json` geçerli JSON değil ({e}). Her kuraldan sonra virgül, son kuraldan sonra virgül YOK."
    ks = veri.get("kurallar") if isinstance(veri, dict) else None
    if not isinstance(ks, list):
        return None, "`kurallar.json` içinde bir `\"kurallar\": [ ... ]` listesi olmalı."
    return ks, ""


def _hizli_var(ks) -> bool:
    return any(isinstance(k, dict) and k.get("tur") == "esik" and k.get("olay_turu") == "http" for k in ks)


def _taze_akislar(v, adet=2, hesap=8):
    rng = random.Random(os.urandom(16))
    return [_akis(rng, v, ajan_hesap_sayisi=hesap) for _ in range(adet)]


EK_ARDISIK = ('  {"ad": "parola_puskurtme", "tur": "ardisik", "olay_turu": "auth",\n'
              '   "sonuc": "basarisiz", "pencere_sn": 120, "farkli_hesap": 5, "onem": "yuksek"}')
EK_KORELASYON = ('  {"ad": "ajan", "tur": "korelasyon",\n'
                 '   "gerekli": ["hizli_tarama", "parola_puskurtme"], "pencere_sn": 600, "onem": "kritik"}')


def _ardisik_denetle(b: Baglam) -> Sonuc:
    ks, hata = _kurallari_yukle(b.lab)
    if hata:
        return Sonuc(False, hata)
    if not _hizli_var(ks):
        return Sonuc(False, "Başlangıçtaki `hizli_tarama` (esik/http) kuralını silme; onu koru ve yanına yenisini ekle.",
                     yakin=True)
    ardisik_adlar = {k.get("ad") for k in ks if isinstance(k, dict) and k.get("tur") == "ardisik"
                     and k.get("olay_turu") == "auth"}
    if not ardisik_adlar:
        return Sonuc(False, "Henüz `ardisik` türünde bir auth kuralı yok. Aynı IP'den çok sayıda FARKLI hesaba "
                            "başarısız giriş, parola püskürtmenin imzasıdır. Şöyle bir kural ekle:\n"
                            + EK_ARDISIK, yakin=True)
    v = b.senaryo["_vaka"]
    for olaylar, ajan, tarayici, _ in _taze_akislar(v):
        alarmlar, hata = _alarmlar(b.lab, olaylar)
        if hata:
            return Sonuc(False, hata)
        ajan_adlar = {ad for ip, onem, ad in alarmlar if ip == ajan}
        tarayici_adlar = {ad for ip, onem, ad in alarmlar if ip == tarayici}
        if not (ardisik_adlar & ajan_adlar):
            return Sonuc(False, "Yeni akışta ajan `ardisik` kuralına takılmadı. `farkli_hesap` eşiğin çok yüksek "
                                "olabilir; ajan yalnızca birkaç farklı hesap deniyor (bkz. görev 2). Eşiği düşür.",
                         yakin=True)
        if ardisik_adlar & tarayici_adlar:
            return Sonuc(False, "Masum tarayıcı da `ardisik` kurala takıldı. Kuralı `olay_turu: auth` ve "
                                "`sonuc: basarisiz` ile sınırla — masum tarayıcı hiç giriş denemesi yapmıyor.",
                         yakin=True)
    return Sonuc(True, "Ardışık-parola kuralın ajanı yakalıyor, masum tarayıcıyı değil. İmza davranışta: "
                       "insan birkaç hesabı dener, ajan onlarcasını saniyeler içinde.")


def _korelasyon_denetle(b: Baglam) -> Sonuc:
    ks, hata = _kurallari_yukle(b.lab)
    if hata:
        return Sonuc(False, hata)
    adlar = {k.get("ad") for k in ks if isinstance(k, dict)}
    kor = [k for k in ks if isinstance(k, dict) and k.get("tur") == "korelasyon"]
    if not kor:
        return Sonuc(False, "Henüz `korelasyon` kuralı yok. Tek sinyal (sadece hız) masumu da yakalar; kritik kararı "
                            "birden çok sinyal birlikte verir. Şöyle bir kural ekle:\n" + EK_KORELASYON, yakin=True)
    uygun = [k for k in kor if isinstance(k.get("gerekli"), list) and len(k["gerekli"]) >= 2
             and all(g in adlar for g in k["gerekli"]) and "kritik" in str(k.get("onem", "")).lower()]
    if not uygun:
        return Sonuc(False, "Korelasyon kuralın `gerekli` listesinde var olan en az iki kural adı olmalı "
                            "(ör. `hizli_tarama` ve `parola_puskurtme`) ve `onem` `kritik` olmalı.", yakin=True)
    v = b.senaryo["_vaka"]
    for olaylar, ajan, tarayici, _ in _taze_akislar(v):
        alarmlar, hata = _alarmlar(b.lab, olaylar)
        if hata:
            return Sonuc(False, hata)
        ajan_kritik = any(ip == ajan and onem.lower() == "kritik" for ip, onem, ad in alarmlar)
        tarayici_kritik = any(ip == tarayici and onem.lower() == "kritik" for ip, onem, ad in alarmlar)
        if not ajan_kritik:
            return Sonuc(False, "Yeni akışta ajan `kritik` alarm almadı. Korelasyonun alt kuralları (hız + ardışık "
                                "parola) ajanda tetiklenmeli; `pencere_sn`'yi çok kısma (olaylar birkaç yüz saniyeye "
                                "yayılabilir).", yakin=True)
        if tarayici_kritik:
            return Sonuc(False, "Masum tarayıcı `kritik` alarm aldı — yanlış pozitif. Korelasyon yalnızca birden çok "
                                "bağımsız sinyal birleşince tetiklenmeli; tarayıcı yalnızca hızlı, parola/yetki yok.",
                         yakin=True)
    return Sonuc(True, "Korelasyon kuralın ajana kritik veriyor, masum tarayıcıya hiç. Birleşik sinyal: hız + "
                       "ardışık parola bir arada = ajan.")


# --------------------------------------------------------------- test çözücüsü

def _sh(komut: str, lab: Path) -> str:
    return subprocess.run(["bash", "-c", komut], cwd=lab, capture_output=True, text=True).stdout.strip()


def coz(lab: Path, s: dict) -> dict:
    cozum: dict = {}
    # 1) başlangıç kurallarıyla (sadece hizli_tarama) kaç farklı IP alarm alıyor?
    alarmlar, hata = _alarmlar(lab, s["_olaylar"])
    assert not hata, hata
    cozum[1] = str(len({ip for ip, _, _ in alarmlar}))
    # 2) başarısız girişte kaç farklı hesap denenmiş? (grep ile)
    cozum[2] = _sh("grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz | "
                   "grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l", lab)
    # 3 ve 4) doğru kural setini yaz (ardışık + korelasyon). Durum görevleri "" döndürür.
    dogru = {"kurallar": [
        {"ad": "hizli_tarama", "tur": "esik", "olay_turu": "http", "pencere_sn": 60, "esik": 30, "onem": "orta"},
        {"ad": "parola_puskurtme", "tur": "ardisik", "olay_turu": "auth", "sonuc": "basarisiz",
         "pencere_sn": 120, "farkli_hesap": 5, "onem": "yuksek"},
        {"ad": "ajan", "tur": "korelasyon", "gerekli": ["hizli_tarama", "parola_puskurtme"],
         "pencere_sn": 600, "onem": "kritik"},
    ]}
    (Path(lab) / "kurallar.json").write_text(json.dumps(dogru, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cozum[3] = ""
    cozum[4] = ""
    for no, g in enumerate(GOREVLER, 1):
        if isinstance(g.kontrol, Secmeli):
            cozum[no] = g.kontrol.cevabi_goster(Baglam(s, lab, no))[0]
    return cozum


# --------------------------------------------------------------- eğitim adımları

ADIMLAR = [
    Adim("Makine hızında sızma, kuralla yakalanır", """
AI ajanlı bir saldırgan yorulmaz: keşfi, parola denemesini ve yetki yükseltmeyi dakikalar içinde
zincirler. Bir analistin her satırı tek tek okuması mümkün değil. Çözüm: davranışı tarif eden
**tespit kuralları** yaz, motor akışı senin yerine tarasın. Gerçek dünyada bunun açık biçimi
**Sigma**; motorları **Suricata**, **Wazuh** gibi araçlardır. Önce olay akışına bak:
""", komut="head -3 olaylar.jsonl", sonra="""
Her satır bir olaydır: `tur` http (istek), auth (giriş denemesi) ya da yetki (yetki yükseltme).
"""),
    Adim("Motoru çalıştır", """
`kurallar.json` düzenlediğin kural dosyasıdır; `tespit_motoru.py` oyunun verdiği motordur. Motoru
olay akışına uygula:
""", komut="python3 tespit_motoru.py kurallar.json < olaylar.jsonl", sonra="""
Her satır bir alarm: `ALARM <ip> <onem> <kural>`. Başlangıçta tek kural var: `hizli_tarama` — bir
dakikada 30'dan çok istek atan IP'yi işaretler.
"""),
    Adim("Tek sinyal neden yetmez?", """
Çıktıya dikkat et: alarm alan **iki** IP var. Biri ajan, ama diğeri aynı gece hızlı istek atan
**masum bir araştırma/izleme tarayıcısı**. Hız tek başına "saldırgan" demek değildir; ölçüm yapan
meşru botlar da hızlıdır.

**Hacker gözüyle:** Tek sinyalle kritik alarm verip IP'yi engellersen, bir gün meşru bir servisi
ya da kendi izleme aracını engellersin. Ajanı masumdan ayıran şey **ek davranışlardır**: arka arkaya
farklı hesaplara parola denemesi, sonra yetki yükseltme.
"""),
    Adim("Ajanın parmak izi: farklı hesaplara parola", """
Ajan, çaldığı ya da uydurduğu kullanıcı adlarını sırayla dener. `auth` + `basarisiz` olaylarında
kaç **farklı** hesap geçtiğine bak:
""", komut="grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz | grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l",
         sonra="""
İnsan bir-iki hesabı dener; ajan onlarcasını saniyeler içinde. Bu, `ardisik` bir kuralın imzası:
aynı IP'den pencerede N farklı hesaba başarısız giriş.
"""),
    Adim("Birleşik sinyal: korelasyon", """
Asıl güç, sinyalleri **birleştirmekte**. `korelasyon` kuralı, aynı IP için birden çok alt kural
(ör. `hizli_tarama` + `parola_puskurtme`) belli bir pencerede birlikte tetiklenirse **kritik** alarm
verir. Hız + ardışık parola bir arada: bu bir insan değil, bir ajandır. Masum tarayıcı yalnızca
hızlıdır; korelasyona takılmaz. Kuralları `nano kurallar.json` ile düzenleyeceksin.
"""),
]


# --------------------------------------------------------------- görevler

GOREVLER = [
    Gorev("Motoru başlangıç kurallarıyla çalıştır. Kaç **farklı IP** alarm alıyor?",
          Sayi("baslangic_alarm_ip",
               sik_hatalar=lambda g, b, bg: "Alarm satırı sayısını değil, FARKLI IP sayısını say. "
                                            "Aynı IP birden çok alarm alabilir." if g not in ("2",) else None),
          ("Motoru çalıştır ve `ALARM` satırlarındaki ikinci alanı (IP) farklı farklı say.",
           "`python3 tespit_motoru.py kurallar.json < olaylar.jsonl` çıktısındaki IP'leri `sort -u` ile tekille.",
           "`python3 tespit_motoru.py kurallar.json < olaylar.jsonl | awk '{print $2}' | sort -u | wc -l`"),
          puan=25, baslik="Tek kural, iki IP"),
    Gorev("`auth` olaylarında, başarısız girişlerde **kaç farklı hesap** denenmiş?",
          Sayi("parola_hesap",
               sik_hatalar=lambda g, b, bg: "Satır sayısını değil FARKLI hesap sayısını istiyorum; `sort -u` kullan."),
          ("Önce `auth` ve `basarisiz` olan satırları süz, sonra `hesap` alanını tekille.",
           "`grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz` ile başarısız girişleri bul.",
           "`... | grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l` farklı hesap sayısını verir."),
          puan=25, baslik="Kaç hesap denendi"),
    Gorev("`kurallar.json`'a bir **ardisik** kural ekle: aynı IP'den bir pencerede çok sayıda **farklı hesaba** "
          "başarısız giriş → alarm. `hizli_tarama`'yı silme. Bitince `cevap 3`.",
          Durum(_ardisik_denetle,
                cozum="`nano kurallar.json`; `hizli_tarama`'dan sonra şunu ekle (önceki kuralın sonuna virgül koy):\n"
                      + EK_ARDISIK + "\n`farkli_hesap` görev 2'deki sayıdan küçük olsun ki tetiklensin."),
          ("Parola püskürtme: aynı kaynak, çok sayıda farklı hesap, kısa sürede. Motor bunu `ardisik` türüyle görür.",
           "`olay_turu: auth`, `sonuc: basarisiz`, `farkli_hesap: <görev 2'deki sayıdan küçük>`, bir de `pencere_sn`.",
           "OKUBENI ve eğitimdeki örnek kuralı uyarla; `farkli_hesap` ör. 5. Kaydet, motoru çalıştırıp ajanın "
           "yeni kurala takıldığını, masum tarayıcının takılmadığını gör."),
          puan=40, baslik="Ardışık parola kuralı"),
    Gorev("Son adım: bir **korelasyon** kuralı ekle. `hizli_tarama` + `parola_puskurtme` aynı IP'de birlikte "
          "tetiklenince **kritik** alarm versin. Ajan kritik almalı, masum tarayıcı hiç. Bitince `cevap 4`.",
          Durum(_korelasyon_denetle,
                cozum="`nano kurallar.json`; en sona şunu ekle (önceki kuralın sonuna virgül koy):\n" + EK_KORELASYON),
          ("Kritik karar tek sinyalle verilmez; birden çok bağımsız sinyal birleşmeli.",
           "`tur: korelasyon`, `gerekli: [\"hizli_tarama\", \"parola_puskurtme\"]`, `onem: kritik`, bir de `pencere_sn`.",
           "Eğitimdeki korelasyon örneğini ekle; `pencere_sn`'yi 300-600 gibi tut ki ajanın hız ve parola sinyalleri "
           "aynı pencereye düşsün."),
          puan=45, baslik="Birleşik sinyal: korelasyon"),
    Gorev("Bir IP'yi makine hızında istek attığı için doğrudan, kalıcı olarak engellemek yerine neden eşik/korelasyon "
          "kuralı yazmak daha iyidir?",
          Secmeli([
              ("Ajan IP değiştirir; davranış kuralı imza değişse de yakalar, masumu yakmaz",
               "Doğru. Statik IP engeli hem kolay atlatılır (ajan IP döndürür) hem de meşru hızlı istemcileri "
               "yanlışlıkla engeller. Davranışı tarif eden kural, imza değişse de iş görür ve yanlış pozitifi azaltır."),
              ("Tek bir IP'yi güvenlik duvarında engellemek bu ortamda teknik olarak hiçbir biçimde mümkün değildir",
               "Yanlış. IP engellemek mümkündür; sorun mümkünlük değil, kalıcı tek-IP engelinin kolay atlatılması ve "
               "masum istemcileri de kesmesidir."),
              ("Kural yazmak IP engellemekten her zaman daha hızlı çalışır ve hiç CPU kullanmaz",
               "Yanlış. Kural da kaynak kullanır; mesele hız değil, doğru olanı (ajanı) yakalayıp masumu bırakmaktır."),
              ("Eşik kuralları saldırganın gerçek kimliğini ve adını da ortaya çıkarabilir",
               "Yanlış. Kural davranış yakalar, kimlik bulmaz; amaç tespit ve ayırt etmektir, kimliklendirme değil."),
          ]),
          ("Ajan yarın hangi IP'den gelir? Masum hızlı tarayıcıya ne olur?",
           "Statik tek-IP engelinin iki zayıflığını düşün: atlatılabilirlik ve yanlış pozitif.",
           "Doğru şık, IP değişse de davranışın yakaladığını ve masumu yakmadığını söyleyen şık."),
          puan=20, baslik="Neden kural, neden IP engeli değil"),
    Gorev("Kuralın bir gün gerçekten masum bir hızlı tarayıcıyı da yakalarsa (yanlış pozitif) en doğru yaklaşım hangisi?",
          Secmeli([
              ("Davranışa göre istisnala: kimliği doğrula, yalnızca keşif yapanı ayır",
               "Doğru. İstisna davranışa ve doğrulanmış kimliğe dayanmalı; salt beyana (User-Agent) değil. Böylece "
               "kural ajanı yakalamaya devam eder, masum araç gürültüden çıkar."),
              ("Kuralı tamamen kaldır; madem ara sıra yanlış pozitif üretiyor demek ki hiç işe yaramıyordur",
               "Yanlış. Kural ajanı erkenden yakalıyor olabilir; çözüm kuralı silmek değil, önemini ayarlayıp "
               "istisnayı davranışa göre tanımlamaktır."),
              ("Tarayıcının yazdığı User-Agent'a güven ve o adı kalıcı izin listesine ekle",
               "Yanlış. User-Agent bir beyandır; saldırgan da aynı adı yazabilir. Kimlik bir sinyaldir, izin belgesi değil."),
              ("Bütün hız kurallarının eşiğini çok yükselt ki artık hiçbir şey alarm üretmesin",
               "Yanlış. Eşiği kör biçimde yükseltmek ajanı da kaçırır; amaç ayırt etmek, susturmak değil."),
          ]),
          ("Masum tarayıcı ajandan davranışça nasıl ayrılıyordu? Beyana mı güvenmeli, davranışa mı?",
           "c26b04'teki dersi hatırla: kimlik bir sinyaldir, izin belgesi değil.",
           "Doğru şık, istisnayı davranışa ve doğrulanmış kimliğe dayandıran şık."),
          puan=20, baslik="Yanlış pozitifte doğru hamle"),
]


SEVIYE = Seviye(
    kimlik="c26b06",
    cilt=26,
    bolum=6,
    baslik="AI Ajanına Tespit Kuralı Yaz",
    brifing="""
Deniz seni SOC'a çağırıyor. "<<sahne>> Elimizde <<musteri>> <<servis>> için normalize edilmiş bir
olay akışı var: `olaylar.jsonl`. Her satır bir olay — istek, giriş denemesi ya da yetki yükseltme."

"Sana oyunun tespit motorunu veriyorum (`tespit_motoru.py`). Sen `kurallar.json`'u yazacaksın.
Başlangıçta tek bir hız kuralı var ama o, makine hızındaki ajanı aynı gece hızlı istek atan masum
bir araştırma tarayıcısından ayıramıyor."

Mert ekliyor: "Ajan yorulmaz ama dikkatsizdir — onlarca hesabı sırayla dener, sonra yetki yükseltir.
Masum tarayıcı sadece hızlıdır. İşin: ajanı kritikle yakala, masumu yakma."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Makine hızındaki saldırıyı, makine hızında bir kural yakalar. Ama iyi kuralın sırrı tek bir sinyale
güvenmemektir: hız tek başına masum bir tarayıcıyı da yakalar. Ajanı ayıran, **birleşik imzadır** —
hız, arka arkaya farklı hesaplara parola ve yetki yükseltmenin bir arada görülmesi. Korelasyon kuralı
tam da bunu yapar: birden çok bağımsız sinyali tek bir kritik karara bağlar. Statik IP engeli yerine
davranışı tarif et; imza değişse de iş görür, masumu da yakmaz.
""",
    gercek_hayat="""
- **Açık tespit kuralları gerçektir:** Sigma, satıcıdan bağımsız açık bir tespit kuralı biçimidir;
  kurallar Suricata, Wazuh gibi motorlarda ya da SIEM'lerde çalışır. Saldırgan davranışları çoğu zaman
  MITRE ATT&CK teknikleriyle eşlenir; kurallar bu tekniklerin izini arar.
- **Birleşik sinyal, tek sinyalden iyidir:** Olgun SOC'lar tek bir göstergeye (ör. yalnızca istek hızı)
  dayanıp kritik karar vermez; korelasyonla yanlış pozitifi azaltır. Tek sinyalle otomatik engelleme,
  meşru tarayıcıları ve servisleri kesmesiyle bilinir.
- **AI hızında saldırı bir eğilim:** Anthropic'in Kasım 2025'te duyurduğu, büyük ölçüde yapay zekâ
  ajanıyla yürütülen siber casusluk kampanyası, saldırının makine hızına çıkabildiğini gösterdi.
  Savunmanın cevabı, davranışı yakalayan otomatik tespittir.
""",
    sure_hedef_dk=30,
    on_kosul=("c26b01",),
)
