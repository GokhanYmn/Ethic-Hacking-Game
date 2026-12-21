"""Cilt 27 · Bölüm 4 — Capstone: Ajan Olayından Rapora.

İki cildi birleştirir: önce makine hızındaki bir AI ajanı olayını **tespit** et (ajanı ve kanıtı
olay akışından çıkar), sonra aynı olayı bir **rapor bulgusuna** çevir (kanıt, etki, çözüm; kritik
önem). Tespit motoru ve olay akışı c26b06 ile aynı; rapor şablonu c08/c27 ile aynı.
"""
from __future__ import annotations

import json
import random
import subprocess
from pathlib import Path

from hy.motor.kontrol import Baglam, Durum, IP, Sayi, Secmeli, Serbest, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.seviyeler.c08_meslek import ortak as o
from hy.seviyeler.c26_makine_hizi import b06_tespit_kurali as b06

ALANLAR = ["Başlık", "Önem", "Açıklama", "Kanıt", "Etki", "Çözüm"]


def uret(rng: random.Random) -> dict:
    v = rng.choice(b06.VAKALAR)
    ev, ajan, tarayici, n = b06._akis(rng, v)
    return {
        "vaka": v["vaka"] + " — olay raporu",
        "_olaylar": ev,
        "metin": {
            "musteri": v["musteri"], "alan": v["alan"], "servis": v["servis"],
            "ajan_ip": ajan, "tarayici_ip": tarayici, "yetki_yol": v["yetki_yol"], "n_hesap": str(n),
        },
        "cevaplar": {"ajan_ip": ajan, "parola_hesap": n},
    }


def yaz(lab: Path, s: dict) -> None:
    ev = s["_olaylar"]
    u.yaz(lab / "olaylar.jsonl", "\n".join(json.dumps(e, ensure_ascii=False) for e in ev) + "\n")
    u.yaz(lab / "tespit_motoru.py", b06.MOTOR_KAYNAK, mod=0o755)
    u.yaz(lab / "kurallar.json", json.dumps(b06.BASLANGIC_KURALLAR, ensure_ascii=False, indent=2) + "\n")
    u.yaz(lab / "rapor_sablonu.md",
          "# Olay raporu bulgusu — bunu kopyalayıp doldur: olay_raporu.md\n"
          "Başlık: <olayın adı ve etkilenen varlık>\n"
          "Önem: <Kritik | Yüksek | Orta | Düşük>\n"
          "Açıklama: <ne oldu, hangi sistemde>\n"
          "Kanıt: <hangi IP, kaç hesap, hangi adımlar; olay akışından>\n"
          "Etki: <saldırgan bununla ne yapabildi>\n"
          "Çözüm: <somut düzeltme ve tespit önerisi>\n")
    m = s["metin"]
    u.yaz(lab / "OKUBENI.txt",
          f"{s['vaka']}\n\n"
          "olaylar.jsonl     : olay akışı (c26b06 ile aynı biçim)\n"
          "tespit_motoru.py  : oyunun verdiği tespit motoru\n"
          "kurallar.json     : başlangıç kuralları (istersen çalıştır)\n"
          "rapor_sablonu.md  : bulgu şablonu\n"
          "olay_raporu.md    : SENİN yazacağın rapor bulgusu (görev 3)\n\n"
          f"Önce ajanı ve kanıtı akıştan çıkar, sonra olayı tek bir rapor bulgusuna çevir.\n"
          f"Yetki yükseltme izi için yol ipucu: {m['yetki_yol']}\n")


def _olay_raporu(b: Baglam) -> Sonuc:
    s = b.senaryo
    yol = Path(b.lab) / "olay_raporu.md"
    if not yol.exists():
        return Sonuc(False, "Lab'da `olay_raporu.md` yok. Şablonu kopyala: `cp rapor_sablonu.md olay_raporu.md`.")
    alanlar = o.alan_oku(yol.read_text(encoding="utf-8", errors="replace"), ALANLAR)
    eksik = [a for a in ("baslik", "onem", "aciklama", "kanit", "etki", "cozum") if a not in alanlar]
    if eksik:
        return Sonuc(False, "Şu alanlar eksik: " + ", ".join(eksik) + ". Her alan `Alan: değer` biçiminde olmalı.",
                     yakin=True)
    for ad, deger in alanlar.items():
        if not deger or deger.startswith("<") or (ad != "onem" and len(deger) < 10):
            return Sonuc(False, f"`{ad}` alanı boş ya da şablon metni gibi. Kendi cümlelerinle doldur.", yakin=True)
    onem = o.ascii_norm(alanlar["onem"])
    if "kritik" not in onem:
        return Sonuc(False, "Bu bir yetki yükseltmeyle biten otonom saldırı: önem **Kritik** olmalı. "
                            "Tam sistem erişimi/tam kontrol = en yüksek etki.", yakin=True)
    kanit_govde = (alanlar["kanit"] + " " + alanlar["aciklama"]).replace(" ", "")
    if s["cevaplar"]["ajan_ip"].replace(".", "") not in kanit_govde.replace(".", ""):
        return Sonuc(False, f"Kanıt somut değil: saldırganın IP'sini (`{s['cevaplar']['ajan_ip']}`) açıklama ya da "
                            "kanıt alanında geçir. İyi bir bulgu kanıtı olayın izine bağlar.", yakin=True)
    if len(alanlar["cozum"].split()) < 4:
        return Sonuc(False, "Çözüm çok kısa; hem düzeltme hem tespit (ör. korelasyon kuralı) için somut adım yaz.",
                     yakin=True)
    return Sonuc(True, "Olayı eksiksiz bir rapor bulgusuna çevirdin: kanıt olayın izine bağlı, önem doğru, "
                       "çözüm somut. Tespitten rapora: döngüyü kapattın.")


def coz(lab: Path, s: dict) -> dict:
    cozum: dict = {}
    # 1) ajanın IP'si: yetki yükseltme yapan IP
    cozum[1] = o.sh("grep '\"tur\": \"yetki\"' olaylar.jsonl | grep -o '\"ip\": \"[^\"]*\"' | head -1 | "
                    "grep -o '[0-9.]\\+'", lab)
    # 2) kaç farklı hesaba başarısız giriş
    cozum[2] = o.sh("grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz | "
                    "grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l", lab)
    # 3) raporu yaz (Durum)
    m = s["metin"]
    (Path(lab) / "olay_raporu.md").write_text(
        f"Başlık: Otonom AI ajanıyla hesap ele geçirme ve yetki yükseltme ({m['alan']})\n"
        f"Önem: Kritik\n"
        f"Açıklama: {m['musteri']} {m['servis']} üzerinde makine hızında bir saldırı; keşif, çok sayıda hesaba "
        f"parola denemesi ve yetki yükseltme dakikalar içinde zincirlendi.\n"
        f"Kanıt: Saldırgan IP {m['ajan_ip']}; {m['n_hesap']} farklı hesaba başarısız giriş, ardından "
        f"{m['yetki_yol']} üzerinde yetki yükseltme (olaylar.jsonl).\n"
        f"Etki: Saldırgan yönetici düzeyine ulaşıp tüm kayıtlara erişebildi; tam sistem ele geçirme.\n"
        f"Çözüm: Çok faktörlü doğrulama ve hız sınırı ekle; servis hesabı yetkisini daralt; hız + ardışık "
        f"parola + yetki yükseltmeyi birleştiren korelasyon kuralıyla erken tespit kur.\n", encoding="utf-8")
    cozum[3] = ""
    for no, g in enumerate(GOREVLER, 1):
        if isinstance(g.kontrol, Secmeli):
            cozum[no] = g.kontrol.cevabi_goster(Baglam(s, lab, no))[0]
        elif isinstance(g.kontrol, Serbest):
            cozum[no] = g.kontrol.cevabi_goster(Baglam(s, lab, no))
    return cozum


ADIMLAR = [
    Adim("Stajın finali: olaydan rapora", """
Bu capstone iki beceriyi birleştirir. Önce makine hızındaki bir AI ajanı olayını **tespit**
edeceksin (Cilt 26), sonra onu bir **rapor bulgusuna** çevireceksin (bu cilt). Çünkü yakaladığın
saldırı, iyi anlatılmadıkça müşteri için bir değer taşımaz. Önce akışa bak:
""", komut="head -3 olaylar.jsonl", sonra="""
`tur` alanı: http (istek), auth (giriş denemesi), yetki (yetki yükseltme). Ajan üçünü de zincirler.
"""),
    Adim("Kanıtı akıştan çıkar", """
İyi bir rapor kanıtı olayın izine bağlar. Yetki yükseltmeyi kim yaptı? Kaç hesabı denedi? Bu
sayılar raporun `Kanıt` alanına girecek. Örneğin başarısız girişte kaç farklı hesap var:
""", komut="grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz | grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l",
         sonra="""
**Hacker gözüyle:** Rapora "çok sayıda deneme" yazmak zayıftır; "IP X'ten N farklı hesaba başarısız
giriş, ardından yetki yükseltme" güçlüdür. Sayı ve iz, bulguyu inandırıcı yapar.
"""),
    Adim("Olayı rapora çevir", """
Şimdi `rapor_sablonu.md`'yi `olay_raporu.md` olarak kopyalayıp dolduracaksın: başlık, önem (bu olayda
**Kritik** — yetki yükseltmeyle bitti), açıklama, kanıt (IP + hesap sayısı), etki ve çözüm. Çözümde
hem düzeltmeyi hem de erken tespiti (korelasyon kuralı) öner.
"""),
]

GOREVLER = [
    Gorev("Olay akışında **yetki yükseltmeyi** yapan saldırgan (AI ajanı) hangi IP?",
          IP("ajan_ip"),
          ("`yetki` türündeki olaya bak; onu yapan IP ajandır.",
           "`grep '\"tur\": \"yetki\"' olaylar.jsonl` ile yetki yükseltme olayını bul.",
           "O satırdaki `ip` alanı cevap: `grep '\"tur\": \"yetki\"' olaylar.jsonl`."),
          puan=25, baslik="Ajanı bul"),
    Gorev("Ajan, başarısız girişte **kaç farklı hesap** denedi? (rapor kanıtı için)",
          Sayi("parola_hesap",
               sik_hatalar=lambda g, b, bg: "Satır değil FARKLI hesap sayısını say; `sort -u` kullan."),
          ("Başarısız `auth` olaylarında `hesap` alanlarını tekille.",
           "`grep '\"tur\": \"auth\"' olaylar.jsonl | grep basarisiz` başarısız girişleri verir.",
           "`... | grep -o '\"hesap\": \"[^\"]*\"' | sort -u | wc -l`"),
          puan=25, baslik="Kanıt: hesap sayısı"),
    Gorev("`rapor_sablonu.md`'yi `olay_raporu.md` olarak doldur: önem **Kritik**, kanıtta saldırgan IP'si geçsin, "
          "çözümde hem düzeltme hem tespit olsun. Bitince `cevap 3`.",
          Durum(_olay_raporu,
                cozum="`cp rapor_sablonu.md olay_raporu.md && nano olay_raporu.md`; Önem: Kritik; Kanıt'ta ajan "
                      "IP'sini ve hesap sayısını yaz; Çözüm'de MFA/hız sınırı + korelasyon kuralı öner."),
          ("Tespitte bulduğun IP ve hesap sayısını kanıta taşı. Yetki yükseltmeyle biten saldırı Kritik'tir.",
           "Altı alanı da doldur; kanıtta `grep` ile bulduğun IP'yi aynen geçir.",
           "Çözümde hem önleme (MFA, hız sınırı, yetki daraltma) hem erken tespit (korelasyon kuralı) yaz."),
          puan=60, baslik="Olayı rapora çevir"),
    Gorev("Bu olayı neden tek bir sinyal (yalnızca istek hızı) yerine **kritik** saymak için birden çok sinyal "
          "aradık?",
          Secmeli([
              ("Hız tek başına masum tarayıcıda da olur; kritik kararı hız + parola + yetki birleşince verilir",
               "Doğru. Hız tek başına belirsizdir; ajanı kritik yapan, bağımsız sinyallerin (hız, ardışık parola, "
               "yetki yükseltme) aynı kaynakta birleşmesidir."),
              ("Tek sinyal her zaman yanlıştır; güvenlik kararları asla tek bir göstergeye dayanamaz ve dayanmamalı",
               "Yanlış. Bazı tek göstergeler güçlüdür; mesele 'asla' değil, bu olayda hızın tek başına masum "
               "tarayıcıyla karışmasıdır."),
              ("Birden çok sinyal aramak raporu uzatıp müşteriye daha ayrıntılı görünmesini sağladığı içindir",
               "Yanlış. Amaç raporu uzatmak değil; doğru olanı (ajanı) yakalayıp masumu elemektir."),
              ("Tek sinyal motoru yavaşlatır; birden çok sinyal her zaman daha az kaynak harcar",
               "Yanlış. Mesele kaynak değil; doğruluk ve yanlış pozitifi azaltmaktır."),
          ]),
          ("Masum hızlı tarayıcı ile ajan hızda benzerdi; farkı neydi?",
           "c26b06'daki korelasyon dersini hatırla: birleşik sinyal.",
           "Doğru şık, kritik kararın hız + parola + yetki birleşince verildiğini söyleyen şık."),
          puan=20, baslik="Neden birleşik sinyal"),
    Gorev("**Yönetici özeti:** Bu olayı teknik olmayan bir yöneticiye, risk odaklı, bir-iki cümleyle anlat. "
          "Cevabını tırnak içinde yaz.",
          Serbest("Otomatik bir saldırgan, dakikalar içinde çok sayıda hesabı deneyip yönetici düzeyine ulaştı ve "
                  "tüm kayıtlara erişebildi; bu kritik bir olaydır, acil müdahale ve çok faktörlü doğrulama gerekir.",
                  min_kelime=12),
          ("Yönetici IP, port, log bilmez. Ne oldu, kime zarar verdi, ne kadar acil?",
           "Teknik terim kullanmadan: otomatik saldırgan + tam erişim + acil.",
           "Yapı: '[Otomatik saldırgan] [kısa sürede] [tam erişim] sağladı; [kritik]; [acil düzeltme].'"),
          puan=25, baslik="İki kitle: yönetici"),
]

SEVIYE = Seviye(
    kimlik="c27b04",
    cilt=27,
    bolum=4,
    baslik="Capstone: Ajan Olayından Rapora",
    brifing="""
Selin ve Deniz birlikte geliyor. "Son iş," diyor Selin. "<<musteri>> <<servis>> dün gece makine
hızında bir saldırıya uğradı. Deniz akışı yakaladı; şimdi iş sende: önce ajanı ve kanıtı akıştan
çıkar, sonra bunu yönetim kurulunun da müdahale ekibinin de kullanacağı **tek bir rapor bulgusuna**
çevir."

Deniz ekliyor: "Tespit ettik ama rapor yazılmazsa müşteri için bu olay hiç yaşanmamış gibidir.
Kanıtı ize bağla, önemi doğru ver, çözümde hem önlemeyi hem erken tespiti yaz."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Tespit ve rapor, aynı işin iki yarısıdır. Ajanı akışta yakalamak ustalıktır; ama onu kanıta bağlı,
önemi doğru verilmiş, çözümü somut bir bulguya çevirmek, o ustalığı müşteri için değere dönüştürür.
İyi bir olay raporu iki şeyi birden yapar: olanı anlatır ve bir daha olmaması için hem önlemeyi hem
de erken tespiti (korelasyon kuralı) önerir.
""",
    gercek_hayat="""
- **Tespit + rapor birlikte değer üretir:** Gerçek olay müdahalesinde (IR) bir bulgu, kanıtı (hangi
  IP, hangi hesaplar, hangi adımlar) olay kayıtlarına bağlar; PTES/OWASP rapor yapısı ve CVSS gibi
  ortak ölçekler bunu tutarlı kılar.
- **Önem gerekçelidir:** Yetki yükseltmeyle biten, tam erişim sağlayan bir olay en yüksek önemle
  raporlanır; neden (etki + erişim düzeyi) açıkça yazılır.
- **Rapor önlemeyi de tespiti de kapsar:** İyi bir öneri yalnızca "düzelt" demez; bir daha olursa
  erken yakalayacak tespiti (ör. hız + ardışık parola + yetki yükseltmeyi birleştiren korelasyon)
  de içerir.
""",
    sure_hedef_dk=30,
    on_kosul=("c27b03", "c26b06"),
)
