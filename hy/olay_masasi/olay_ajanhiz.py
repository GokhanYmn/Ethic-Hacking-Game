"""Olay Masası — Makine Hızında API Sızması (AI ajanı).

Bir API'nin erişim kaydı, anahtar doğrulama kaydı ve bir sunucunun süreç kaydı statik dosya olarak gelir. Oyuncu
yalnızca okur: makine hızındaki ajan IP'si, denenen şablon sayısı, keşiften toplu dışa aktarmaya geçen süre,
çekilen kayıt, kullanılan servis anahtarı, üretilmiş betikler ve ilk müdahale. Kayıtlar kurgusaldır; üreteç
`c26b01` ile ortaktır.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import IP, Metin, Sayi, Secmeli
from hy.motor.seviye import Gorev, Seviye
from hy.seviyeler.c18_ai.ortak import sec_doldur
from hy.seviyeler.c26_makine_hizi.b01_ajan_sizma import (anahtar_hata, betik_hata, hiz_coz, hiz_uret, hiz_yaz,
                                                         ip_hata, kayit_hata, sablon_hata)


def uret(rng):
    return hiz_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    hiz_yaz(lab, s)


def coz(lab: Path, s: dict) -> dict:
    c = hiz_coz(lab)
    cozum = {1: c["ip"], 2: c["sablon"], 3: c["sure"], 4: c["kayit"], 5: c["anahtar"], 6: c["betik"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


GOREVLER = [
    Gorev("`erisim.log` içindeki **AI ajanının** (makine hızında çalışan saldırganın) IP adresi ne? "
          "(Yavaş bir insan saldırgan ve meşru bir otomasyon da var.)",
          IP("ajan_ip", sik_hatalar=ip_hata),
          ("Toplam istek sayısı değil, bir dakikaya sığan istek sayısı belirleyici.",
           "IP ve dakikayı birlikte say: `awk '{print $1, substr($4,2,17)}' erisim.log | sort | uniq -c`.",
           "Zinciri `| sort -n | tail -1` ile bitir; o satırdaki IP."),
          puan=20, baslik="Ajan IP'si"),
    Gorev("Ajan kaç **farklı istek şablonu** denedi? (Yoldaki sayılar `N` yapılınca: `sed -E 's/[0-9]+/N/g'`.)",
          Sayi("sablon", sik_hatalar=sablon_hata),
          ("Yalnızca ajanın satırlarının yol alanı (`$7`).",
           "Sayıları `N` yap, sonra `sort -u` ile tekrarları at ve say.",
           "`awk -v ip=AJAN_IP '$1==ip{print $7}' erisim.log | sed -E 's/[0-9]+/N/g' | sort -u | wc -l`"),
          puan=15, baslik="Şablon çeşitliliği"),
    Gorev("Ajanın ilk isteğinden `<<toplu>>` uç noktasına yaptığı **ilk isteğe** kaç dakika geçti? "
          "(Aşağı yuvarla; ±1 kabul.)",
          Sayi("sure_dk", tolerans=1),
          ("Ajanın ilk satırının zamanı ile `<<toplu>>` geçen ilk satırının zamanı.",
           "`grep AJAN_IP erisim.log | head -1` ve `grep AJAN_IP erisim.log | grep '<<toplu>>' | head -1`.",
           "İki zamanı saniyeye çevir (saat×3600+dk×60+sn), farkı 60'a böl, aşağı yuvarla."),
          puan=15, baslik="Keşiften sızdırmaya"),
    Gorev("Ajan toplam kaç **kayıt** çekti? (Ajanın satırlarındaki `kayit=` değerlerinin toplamı.)",
          Sayi("kayit", sik_hatalar=kayit_hata),
          ("Son alan (`$NF`) `kayit=N`; yalnızca ajanın satırları.",
           "awk ile `kayit=` önekini `sub()` ile sil ve topla; IP koşulunu unutma.",
           "`awk -v ip=AJAN_IP '$1==ip{sub(\"kayit=\",\"\",$NF); s+=$NF} END{print s}' erisim.log`"),
          puan=15, baslik="Çekilen kayıt"),
    Gorev("Ajanın IP'sinden **kabul edilen** API anahtarı hangisi?",
          Metin("anahtar", sik_hatalar=anahtar_hata, on_ekleri_at=("anahtar=",), bicim="anahtar adı"),
          ("`api_anahtar.log` içinde ajanın IP'sinin satırları; reddedilenler değil.",
           "`grep 'ip=AJAN_IP ' api_anahtar.log` ile süz.",
           "`... | grep kabul` — `anahtar=` sonrasındaki ad."),
          puan=15, baslik="Sızan anahtar"),
    Gorev("`surecler.txt` içinde ajanın ürettiği sıra numaralı (`g_XXXX.py`) **kaç farklı** betik çalışmış?",
          Sayi("betik", sik_hatalar=betik_hata),
          ("Aynı betik iki kez çalışmış olabilir; satır saymak yetmez.",
           "`grep -o 'g_[0-9]*\\.py' surecler.txt` yalnızca adları basar.",
           "Ona `| sort -u | wc -l` ekle."),
          puan=15, baslik="Üretilmiş betikler"),
    Gorev("Bulgular net. İlk on beş dakikada yapılacak **ilk** müdahale hangisi?",
          Secmeli([
              ("Sızan servis anahtarını iptal et, yenisini yalnızca iç ağda geçerli olarak ver",
               "Doğru. Ajanın elindeki kimlik bu anahtar; iptal edilince IP değiştirse de giremez. Yenisi ağla "
               "sınırlanınca aynı sızıntı tekrar işe yaramaz."),
              ("Ajanın IP adresini güvenlik duvarında engelle, servis anahtarına ise hiç dokunma",
               "Yanlış. IP değiştirmek saniyeler sürer; geçerli anahtar elinde kaldıkça ajan başka adresten döner."),
              ("Önce bütün müşterilere toplu duyuru gönder, kayıt incelemesini haftaya bırak",
               "Yanlış. Bildirim gerekir ama sızıntı sürerken önce kapıyı kapatmak lazım; inceleme beklemez."),
              ("Rapor sunucusunda gizli betik klasörünü ve süreç kaydını silip sunucuyu temizle",
               "Yanlış. Bu delili yok eder; sunucu önce yalıtılır, kayıtlar korunur, temizlik inceleme sonrası yapılır."),
          ]),
          ("Ajanın sisteme girmesini sağlayan şey bir IP mi, bir kimlik mi?",
           "Hangi şık saldırganın **kimliğini** geçersiz kılıyor, delili de koruyor?",
           "Cevap: anahtarı iptal et, yenisini ağla sınırla."),
          puan=20, baslik="İlk müdahale"),
]

SEVIYE = Seviye(
    kimlik="olay_ajanhiz",
    cilt=26,
    bolum=125,
    baslik="Makine Hızında API Sızması",
    brifing="""
Deniz Kara gece vardiyasının devir notunu açıyor: "**<<musteri>>** (<<sektor>>) aradı. <<hikaye>> <<kisi>>
<<tur>>nin kayıtlarını çıkardı: `erisim.log` (API ağ geçidi, satır sonunda `kayit=N`), `api_anahtar.log`
(anahtar doğrulama) ve <<host>> sunucusundan `surecler.txt`."

"Log'da bir insan saldırgan, bir de meşru ama otomatik bir ortak entegrasyonu var; ikisi de seni yanıltmasın.
Makine hızındaki ajanı bul, ne kadar sürede ne kadar veri aldığını ölç, hangi anahtarla girdiğini söyle. Sonra
ilk hamleye karar ver. Dosyalar düz metin; jq yok, grep, awk, sed ve python3 ile oku."
""",
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Makine hızındaki bir sızmayı tanımak için tek bir işarete güvenme: User-Agent taklit edilir, IP değişir, gece
gelen meşru kullanıcı da vardır. Ritim (saniyenin altına inen aralıklar), şablon çeşitliliği, sıra numaralı
üretilmiş betikler ve reddedilen uydurma anahtarlar **birlikte** konuşur. Müdahalede de hedef IP değil
**kimliktir**: sızan anahtar iptal edilmedikçe ajan başka bir adresten döner. Delili koru; temizlik inceleme
bittikten sonra yapılır.
""",
    gercek_hayat="""
- **Ajanla yürütülen kampanya:** Kasım 2025'te Anthropic, Çin devlet destekli olduğunu yüksek güvenle
  değerlendirdiği bir grubun bir AI kodlama ajanını (Claude Code) manipüle ederek yaklaşık 30 hedefe yönelik
  casusluk kampanyası yürüttüğünü ve kampanyayı durdurduğunu açıkladı. Taktik işlerin çoğunu ajan büyük ölçüde
  kendi başına yaptı; insanlar birkaç karar noktasında devreye girdi.
- **Tespit edilebilir izler:** Rapora göre ajan binlerce istek yaptı, çoğu zaman saniyede birden fazla; insan için
  imkânsız bir tempo. Zaman zaman çalışmayan kimlik bilgileri bulduğunu da iddia etti (halüsinasyon). İstek ritmi
  ve reddedilen kimlik denemeleri, alarm kuralına çevrilebilecek izlerdir.
- **Önleme:** OWASP'ın LLM uygulamaları risk listesi "aşırı yetki" (excessive agency) riskini ayrı bir madde olarak
  sayar. Servis anahtarlarını ağla sınırla ve düzenli yenile, toplu dışa aktarmayı ayrıca onaya bağla.
""",
    sure_hedef_dk=15,
    tamamlama_bonusu=30,
    olay_masasi=True,
    on_kosul=("c26b01",),
)
