"""Olay Masası — Deepfake ile Acil Transfer Olayı.

Klonlanmış ses ya da sahte görüntülü görüşmeyle gelen "acil transfer" talebinden sonra para çıkmış. Oyuncu çağrı
kayıtlarını, rehberi, ödeme taleplerini ve e-postaları okuyup zinciri kurar: rehberde olmayan arayan numara,
doğrulamasız ödeme, onaylayan, kaybedilen tutar, taklit alan adı, baskı işaretleri ve ilk müdahale. Kayıtlar
kurgusaldır; üretici `c16b05` ile ortaktır.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import Metin, Sayi, Secmeli
from hy.motor.seviye import Gorev, Seviye
from hy.seviyeler.c16_sosyal.b05_deepfake import (alan_hata, baski_hata, deepfake_coz, deepfake_uret, deepfake_yaz,
                                                  numara_hata, onaylayan_hata, talep_hata)
from hy.seviyeler.c16_sosyal.ortak import sec_doldur


def uret(rng):
    return deepfake_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    deepfake_yaz(lab, s)


def coz(lab: Path, s: dict) -> dict:
    c = deepfake_coz(lab)
    cozum = {1: c["numara"], 2: c["talep"], 3: c["onaylayan"], 4: c["tutar"], 5: c["alan"], 6: c["baski"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


GOREVLER = [
    Gorev("Ekranda <<kisi>> adı görünen ama numarası `rehber.csv`'de **kayıtlı olmayan** çağrı hangi numaradan geldi?",
          Metin("numara", bicim="telefon numarası (+90 555 ...)", sik_hatalar=numara_hata),
          ("Aynı ad gün içinde iki kez arıyor; numaraları rehberle karşılaştır.",
           "Rehberin numara sütununu bir dosyaya al ve `grep -v -F -f` ile o numaraları içermeyen çağrıları süz.",
           "`cut -d, -f3 rehber.csv > kayitli.txt; grep -v -F -f kayitli.txt cagri_kayitlari.csv`: başlık "
           "dışındaki satırın 2. sütunu."),
          puan=20, baslik="Sahte arayan numara"),
    Gorev("Bu çağrıdan sonra **yeni alıcıya**, **geri arama yapılmadan** ödenen talebin `talep_no` değeri nedir?",
          Metin("talep", bicim="talep numarası", sik_hatalar=talep_hata),
          ("`yeni_alici` ve `geri_arama_yapildi` sütunları birlikte en riskli birleşimi gösterir.",
           "`awk -F,` ile 7. sütunu `evet`, 8. sütunu `hayir` olan satırı bul.",
           "`awk -F, '$7==\"evet\" && $8==\"hayir\"' odeme_talepleri.csv`: ilk sütun."),
          puan=20, baslik="Doğrulamasız ödeme"),
    Gorev("Bu ödemeyi **kim onaylamış**? (kullanıcı adı)",
          Metin("onaylayan", bicim="kullanıcı adı", sik_hatalar=onaylayan_hata),
          ("Talep eden ile onaylayan ayrı sütunlardır.",
           "Aynı satırın 4. sütunu.",
           "Önceki `awk` komutunun sonuna `{print $4}` ekle."),
          puan=15, baslik="Onaylayan"),
    Gorev("Bu sahte talepte kurum **kaç TL** kaybetti? (`tutar` sütunu, yalnızca sayı)",
          Sayi("tutar"),
          ("Aynı satırdaki tutar sütununa bak.",
           "`tutar` 5. sütundur.",
           "Önceki `awk` komutunda `{print $5}`."),
          puan=15, baslik="Kayıp tutar"),
    Gorev("Şüpheli talepteki IBAN'ı içeren takip e-postası hangi **benzer (taklit) alan adından** geldi? "
          "(yalnızca alan adı)",
          Metin("alan", bicim="alan adı (...lab)", sik_hatalar=alan_hata),
          ("IBAN'ın hangi e-postada geçtiğini bul, sonra göndericiye bak.",
           "`grep -l <IBAN> eposta/*` dosyayı, `grep '^Kimden:'` göndericiyi verir.",
           "`Kimden:` satırında `@` işaretinden sonrası; tanıdık bir adın bir harfi oynatılmış ya da eklenmiş hâli."),
          puan=20, baslik="Taklit alan adı"),
    Gorev("O e-postada, `OKUBENI.txt`'deki kurala göre **kaç satırda** en az bir baskı işareti var?",
          Sayi("baski", sik_hatalar=baski_hata),
          ("İşaretler `baski_isaretleri.txt` içinde; yalnızca o e-postanın dosyasını say.",
           "`grep -i -c -f baski_isaretleri.txt <dosya>` eşleşen satırları sayar.",
           "`grep -i -c -f baski_isaretleri.txt eposta/<sahte e-postanın dosyası>`; başlıklar da sayılır."),
          puan=15, baslik="Baskı işaretleri"),
    Gorev("Para bir saat önce çıktı. **İlk** ne yapılmalı?",
          Secmeli([
              ("Bankayı hemen arayıp transferi durdurtmak, kayıtları saklamak ve olayı bildirmek",
               "Doğru. İlk saatler, paranın durdurulabileceği tek pencere olabilir; kayıtlar soruşturma için gereklidir."),
              ("Sahte e-postadaki numarayı arayıp gönderilen paranın iade edilmesini nazikçe rica etmek",
               "Yanlış. O numara saldırganın; zaman kaybettirir ve saldırgana fark edildiğini haber verir."),
              ("İz kalmasın diye sahte e-postayı ve çağrı kaydını sistemden hemen silip olayı kapatmak",
               "Yanlış. Bunlar kanıttır; banka, sigorta ve kolluk bu kayıtlara ihtiyaç duyar."),
              ("Önce iç soruşturmayla suçluyu bulmak, bankaya haberi ancak sonraki gün vermek",
               "Yanlış. Para hesaptan hesaba hızla taşınır; beklemek geri alma şansını yok eder."),
          ]),
          ("Paranın peşinde zaman en önemli etken.",
           "Parayı durdurabilecek tek taraf hangisi?",
           "Önce banka, sonra kanıt ve resmî bildirim."),
          puan=20, baslik="İlk müdahale"),
]

SEVIYE = Seviye(
    kimlik="olay_deepfake",
    cilt=16,
    bolum=127,
    baslik="Deepfake ile Acil Transfer Olayı",
    brifing="""
Deniz Kara kulaklığını çıkarıyor: "Yeni vaka, acil. Dinle."

<<sahne>>

Deniz: "Ses ya da video kaydı yok, sadece kayıtların metin dökümü var: `rehber.csv`, `cagri_kayitlari.csv`,
`odeme_talepleri.csv`, `eposta/` ve baskı işaretleri listesi. Zinciri kur: sahte çağrı hangi numaradan geldi,
hangi talep onunla açıldı, kim onayladı, ne kadar gitti, takip e-postası hangi taklit alan adından geldi? Sonra
bankayla ne konuşacağımıza karar verelim. Saat işliyor."
""",
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Deepfake olaylarında saldırının teknik kısmı küçüktür; asıl iş zamanlama ve baskıdır. Zincir hep aynı:
tanıdık bir ses ya da yüz, "acil ve gizli" bir talep, normal onayı atlayan bir ödeme ve onu "belgeleyen" taklit
alan adlı bir e-posta. Müdahalede ilk saat bankayla geçer; sonra kanıt saklanır ve süreç düzeltilir: kayıtlı
numaradan geri arama, eşik üstüne çift onay, yeni IBAN'a bekleme süresi. Kimse suçlanmaz; bu tuzağa sesi
tanıyan herkes düşebilirdi.
""",
    gercek_hayat="""
- **Hong Kong, 2024:** Hong Kong polisi, bir çalışanın CFO'nun ve meslektaşlarının deepfake ile taklit edildiği bir
  görüntülü toplantıdan sonra yaklaşık 200 milyon HK doları (yaklaşık 25 milyon ABD doları) transfer ettiğini
  açıkladı; firma daha sonra kamuoyunda Arup olarak anıldı.
- **Ses klonlama, 2019:** Wall Street Journal'ın Euler Hermes'e dayanarak aktardığı vakada, bir enerji şirketinin
  CEO'su ana şirket yöneticisinin yapay zekâyla taklit edilen sesine inanıp yaklaşık 220.000 euro gönderdi.
- **Tespit ve önleme:** FBI IC3, iş e-postası dolandırıcılığını (BEC) en çok para kaybettiren suçlar arasında sayar
  ve kayıp fark edilince bankayla hemen iletişime geçilmesini önerir. Önleme tarafında: kayıtlı numaradan geri
  arama, çift onay, yeni IBAN'a bekleme süresi ve benzer alan adı izleme.
""",
    sure_hedef_dk=15,
    tamamlama_bonusu=30,
    olay_masasi=True,
    on_kosul=("c16b05",),
)
