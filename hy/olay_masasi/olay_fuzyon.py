"""Olay Masası — Siber + Fraud Füzyonu.

SOC'un SIEM alarmları ile fraud ekibinin transfer kaydı statik dosya olarak gelir. Oyuncu iki kaynağı
oturum kimliği üzerinden birleştirir: saldırı oturumu, alarmdan ilk sahte transfere geçen süre, alarmdan
sonra gerçekleşen transfer sayısı ve tutarı, katır hesaplar, aynı katırları besleyen ikinci kurban ve
iki ekibin olayı neden kaçırdığı. Kayıtlar kurgusaldır; üretici `c21b04` ile ortaktır.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import Kume, Metin, Sayi, Secmeli
from hy.motor.seviye import Gorev, Seviye
from hy.seviyeler.c21_dolandiricilik.b04_fuzyon import (adet_hata, dakika_hata, fuzyon_coz, fuzyon_uret, fuzyon_yaz,
                                                        katir_hata, oturum_hata, tutar_hata)
from hy.seviyeler.c21_dolandiricilik.ortak import sec_doldur


def uret(rng):
    return fuzyon_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    fuzyon_yaz(lab, s, matris=False)


def coz(lab: Path, s: dict) -> dict:
    c = fuzyon_coz(lab, s)
    cozum = {1: c["oturum"], 2: c["dakika"], 3: c["adet"], 4: c["tutar"], 5: c["katirlar"], 6: c["ikinci"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


GOREVLER = [
    Gorev("Şikâyet eden hesap **<<kurban>>**. SIEM alarmını sahte transferlere bağlayan **oturum kimliği** hangisi?",
          Metin("oturum", sik_hatalar=oturum_hata, on_ekleri_at=("oturum=",), bicim="oturum kimliği"),
          ("Ortak anahtar iki dosyada da geçen sütun.",
           "`grep <<kurban>> <<siem>>` ve `grep <<kurban>> <<tx>>` çıktılarındaki oturumları karşılaştır.",
           "Hem alarmı hem transferi olan oturum; `oturum=-` olan alarm oturuma bağlı değil."),
          puan=20, baslik="Ortak anahtar"),
    Gorev("O oturumdaki **ilk** alarm ile o oturumdan çıkan **ilk sahte** transfer arasında kaç dakika var?",
          Sayi("dakika", sik_hatalar=dakika_hata),
          ("Oturumdaki en erken alarm satırı ve ondan sonraki ilk transfer.",
           "`grep 'oturum=OTURUM ' <<siem>> | head -1`; transferde `$1 > \"ALARM\"` koşulu.",
           "`python3 dakika.py \"<alarm>\" \"<ilk sahte transfer>\"`, dakika kısmı."),
          puan=15, baslik="Koordinasyon açığı"),
    Gorev("İlk alarmdan **sonra** o oturumdan kaç transfer **gerçekleşti** (`tamamlandi`)?",
          Sayi("adet", sik_hatalar=adet_hata),
          ("Oturum, zaman ve durum koşulları birlikte.",
           "`awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\" && $7==\"tamamlandi\"' <<tx>>`",
           "Sonuna `| wc -l` ekle."),
          puan=15, baslik="Alarmdan sonra"),
    Gorev("Bu transferlerin toplam tutarı kaç TL?",
          Sayi("tutar", sik_hatalar=tutar_hata),
          ("Aynı satırları say yerine topla; tutar 5. sütun.",
           "`awk` ile `{t+=$5} END {print t}`.",
           "Önceki görevin awk koşuluna `{t+=$5} END {print t}` ekle."),
          puan=15, baslik="Kayıp tutar"),
    Gorev("Alarmdan sonra o oturumdan para alan **katır hesapları** (<<alici_sutun>>) yaz.",
          Kume("katirlar", sik_hatalar=katir_hata, bicim="IBAN'lar, virgülle ayrılmış"),
          ("Alarmdan önceki alıcılar kurbanın kendi meşru ödemeleri.",
           "Alarmdan sonraki satırların 4. sütununu tekilleştir.",
           "`awk -F, '$2==\"OTURUM\" && $1 > \"ALARM\"' <<tx>> | cut -d, -f4 | sort -u`"),
          puan=20, baslik="Katır hesaplar"),
    Gorev("Aynı katırlara para gönderen **ikinci kurbanın** oturum kimliği ne?",
          Metin("ikinci", on_ekleri_at=("oturum=",), bicim="oturum kimliği"),
          ("Katırları bütün transfer kaydında ara.",
           "`grep -e IBAN1 -e IBAN2 <<tx>> | cut -d, -f2 | sort -u`",
           "İlk kurbanın oturumu dışındaki oturum; SIEM'de onun da kimsenin bakmadığı bir alarmı var."),
          puan=20, baslik="İkinci kurban"),
    Gorev("Alarm da transfer kaydı da vardı. İki ekip bu olayı **neden** zamanında yakalayamadı?",
          Secmeli([
              ("Her ekip olayın bir parçasını gördü; ikisini oturum üzerinden birleştiren yoktu",
               "Doğru. SOC alarmı, fraud ekibi parayı gördü. Ortak anahtar ve ortak tetik olmadan iki doğru gözlem "
               "tek bir müdahaleye dönüşmez."),
              ("SIEM alarm üretmedi; saldırı transferler bitene kadar tamamen görünmez kaldı",
               "Yanlış. Kayıtta ilk sahte transferden dakikalar önce YUKSEK bir alarm var."),
              ("Transferler kayda geçmedi; fraud ekibinin elinde inceleyecek hiçbir veri yoktu",
               "Yanlış. Her transfer, oturum kimliğiyle birlikte kaydedilmiş; veri eksik değildi."),
              ("Saldırgan şifreli bağlantı kullandığı için iki ekibin kayıtları da okunamaz hâldeydi",
               "Yanlış. Kayıtlar düz metin ve eksiksiz; sorun okunamamak değil, birleştirilmemekti."),
          ]),
          ("Kayıtlar eksik miydi, yoksa ayrı mı duruyordu?",
           "Alarm ilk sahte transferden önce mi geldi? Peki fraud ekibi o alarmı görebiliyor muydu?",
           "Veri tamdı; eksik olan, iki ekranı birleştiren anahtar ve süreçti."),
          puan=15, baslik="Neden kaçtı?"),
]

SEVIYE = Seviye(
    kimlik="olay_fuzyon",
    cilt=21,
    bolum=126,
    baslik="Siber + Fraud Füzyonu Olayı",
    brifing="""
Deniz Kara iki monitörü birden sana çeviriyor: "**<<musteri>>** aradı. Hattaki <<fraud_kisi>>: \"<<sikayet>>\""

"Soldaki ekran bizim: `<<siem>>`, SOC'un SIEM alarmları. Sağdaki fraud ekibinin: `<<tx>>`, transfer kaydı.
Alarm bizde dakikalarca bekledi, para onların ekranından aktı; kimse ikisini yan yana koymadı. Ortak sütun
**oturum**. Saldırı oturumunu bul, alarmdan sonra ne kadar para gittiğini ve hangi katır hesaplara (para
katırı, money mule) gittiğini çıkar. O katırlara başka kim para gönderiyor, ona da bak. jq yok; grep, awk ve
`dakika.py` yeter."
""",
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Füzyon olaylarında eksik olan çoğu zaman veri değil, **bağlantıdır**: alarm SOC'ta, para fraud ekibinde,
ortak anahtar (oturum, cihaz, hesap) iki tabloda da duruyor ama kimse birleştirmiyor. Saldırgan bu boşluğu
bilir; çalınan oturumla meşru müşteri gibi görünür ve alarm kuyrukta beklerken parayı katırlara dağıtır.
Savunma: YUKSEK bir oturum alarmını o oturumun giden transferlerini otomatik bekletmeye bağla, alarmı iki
ekibe birden düşür, kimin token iptal edip kimin transfer donduracağını önceden yaz. Katırları bulmak,
aynı katırı kullanan sonraki kurbanı da gösterir.
""",
    gercek_hayat="""
- **Bangladeş Merkez Bankası (2016):** Bankanın sistemlerine sızan saldırganlar SWIFT üzerinden sahte ödeme
  talimatları gönderdi; yaklaşık 81 milyon dolar Filipinler'deki hesaplar üzerinden kayboldu, çok daha büyük
  bir tutar denendi ama çoğu durduruldu. Siber sızmanın ödeme dolandırıcılığına dönüştüğü klasik vaka. Önleme:
  ödeme sistemine erişen oturumları ve talimatları aynı ekranda izlemek, riskli talimatı otomatik bekletmek.
- **Para katırları:** Europol her yıl ortak "EMMA" operasyonlarıyla katır hesaplara karşı kampanya yürütür.
  Tespit: aynı alıcıya kısa sürede birden çok, birbiriyle ilgisiz göndericiden para gelmesi.
- **BEC:** FBI'ın IC3 raporları iş e-postası dolandırıcılığını maddi kaybı en yüksek suç türlerinden biri
  olarak gösterir; orada da ele geçirilen hesap güvenlik ekibinde, değişen IBAN finans ekibinde görünür.
""",
    sure_hedef_dk=20,
    tamamlama_bonusu=30,
    olay_masasi=True,
    on_kosul=("c21b04",),
)
