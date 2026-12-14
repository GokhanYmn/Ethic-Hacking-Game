"""Olay Masası — Gölge AI Olayı.

Proxy kaydı, DLP olayları, onaylı AI listesi ve şirketin AI bileşen envanteri statik dosya olarak gelir.
Oyuncu yalnızca okur: onaysız AI servisleri, kaç kişinin kullandığı, en çok yükleyen, sızan kritik veri
türü, internete açık kimlik doğrulamasız bileşen, önce yamalanacak bileşen ve ilk müdahale. Kayıtlar
kurgusaldır; üretici `c18b05` ile ortaktır.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import Kume, Metin, Sayi, Secmeli
from hy.motor.seviye import Gorev, Seviye
from hy.seviyeler.c18_ai.b05_golge_ai import (acik_hata, desen_hata, en_cok_hata, golge_coz, golge_hata,
                                              golge_uret, golge_yaz, kul_hata, yama_hata)
from hy.seviyeler.c18_ai.ortak import sec_doldur


def uret(rng):
    return golge_uret(rng)


def yaz(lab: Path, s: dict) -> None:
    golge_yaz(lab, s)


def coz(lab: Path, s: dict) -> dict:
    c = golge_coz(lab)
    cozum = {1: c["golge"], 2: c["kul_sayisi"], 3: c["en_cok"], 4: c["desen"], 5: c["acik"], 6: c["yama"]}
    return sec_doldur(cozum, SEVIYE.gorevler, lab, s)


GOREVLER = [
    Gorev("`proxy.log` içinde bağlanılan **onaysız** AI servislerinin alan adları neler? (Virgülle ayır.)",
          Kume("golge", sik_hatalar=golge_hata, bicim="virgülle ayrılmış alan adları"),
          ("Kategori sütunu AI servislerini işaretliyor; onaylılar `onayli_ai.txt`'de.",
           "`grep yapay_zeka` ile süz, `grep -v -f onayli_ai.txt` ile onaylıları çıkar.",
           "Kalan satırların 4. sütununu `awk` ile al, `sort -u` ile tekilleştir."),
          puan=20, baslik="Onaysız servisler"),
    Gorev("Kaç **farklı kullanıcı** onaysız AI servislerine bağlanmış?",
          Sayi("kul_sayisi", sik_hatalar=kul_hata),
          ("Aynı süzgeç; bu kez alan adı değil kullanıcı sütunu.",
           "Onaysız AI satırlarının 2. sütununu tekilleştirip say.",
           "`... | awk '{print $2}' | sort -u | wc -l`"),
          puan=15, baslik="Kaç kişi"),
    Gorev("Onaysız AI servislerine **en çok bayt yükleyen** kullanıcı kim?",
          Metin("en_cok", sik_hatalar=en_cok_hata, bicim="kullanıcı adı"),
          ("Önce süz, sonra topla; onaylı trafik ve bulut depolama sayılmaz.",
           "Onaysız AI satırlarında `awk '{t[$2]+=$6} END{...}'` ile kullanıcı başına topla.",
           "Toplamları `sort -rn | head -1` ile sırala; en üstteki kullanıcı."),
          puan=15, baslik="En çok yükleyen"),
    Gorev("DLP'nin onaysız bir AI servisine giderken yakaladığı **KRİTİK** sınıftaki veri türü (desen) hangisi?",
          Metin("desen", sik_hatalar=desen_hata, bicim="desen adı"),
          ("Sınıflandırma `OKUBENI.txt`'de; DLP kayıtları `dlp_olaylari.log`'da.",
           "`grep -v -f onayli_ai.txt dlp_olaylari.log` ile onaylı servisleri çıkar, 4. sütuna bak.",
           "Kalan desenlerden KRİTİK listesinde olanı seç."),
          puan=15, baslik="Sızan kritik veri"),
    Gorev("`ai_envanter.csv` içinde hem **internete açık** hem **kimlik doğrulamasız** bileşen hangisi?",
          Metin("acik", sik_hatalar=acik_hata, bicim="varlık adı"),
          ("4. ve 5. sütunları birlikte kontrol et.",
           "`awk -F,` ile `$4==\"evet\" && $5==\"yok\"`.",
           "O satırın ilk alanı (varlık adı)."),
          puan=15, baslik="Kapısı açık sunucu"),
    Gorev("İnternete açık bileşenlerden **bilinen (kurgusal) zafiyeti** olan, ilk yamalanacak bileşen hangisi? "
          "(Varlık adı ya da CVE kimliği.)",
          Metin("yama", sik_hatalar=yama_hata, bicim="varlık adı ya da CVE kimliği"),
          ("Açık olanlar arasında `bilinen_zafiyet` sütunu dolu olanı ara.",
           "`awk -F, 'NR>1 && $4==\"evet\" && $6!=\"-\"' ai_envanter.csv`",
           "Tek satır kalır; ilk alan varlık, 6. alan CVE."),
          puan=15, baslik="Önce yamalanacak"),
    Gorev("İnternete açık, kimlik doğrulamasız bileşen için **ilk müdahale** hangisi?",
          Secmeli([
              ("Dış erişimi hemen kapat, kimlik doğrulamayı aç, anahtarları değiştir ve kayıtları incele",
               "Doğru. Önce kapıyı kapat, sonra açık kaldığı sürede çalınmış olabilecek sırları geçersiz kıl ve "
               "birinin girip girmediğini kayıtlardan araştır."),
              ("Sürümünü en yeniye yükselt ve internete açık bırak; yeni sürüm kendi güvenliğini kendisi sağlar",
               "Yanlış. Bilinen zafiyeti yoksa güncelleme bir şey değiştirmez; sorun kimlik doğrulamasız açık "
               "kapıdır ve kapı açık kalır."),
              ("Sunucuyu silip aynı ayarlarla yeniden kur, eski kayıtlara bakmaya da zaman harcama",
               "Yanlış. Aynı ayarlar aynı açığı getirir; kayıtları silmek de içeri girildiyse kanıtı yok eder."),
              ("Kayıtlarda saldırı izi görünmüyorsa hiçbir şey yapma, gelecek çeyrekte gözden geçir",
               "Yanlış. İz olmaması girilmediğini kanıtlamaz; açık kaldığı her gün risk sürer."),
          ]),
          ("Önce kapıyı kapat, sonra hasarı ölç.",
           "Hangi şık hem erişimi kesiyor hem sırları yeniliyor hem de inceleme yapıyor?",
           "Dış erişimi kapat + kimlik doğrulama + anahtar değişimi + kayıt incelemesi."),
          puan=20, baslik="İlk müdahale"),
]

SEVIYE = Seviye(
    kimlik="olay_golgeai",
    cilt=18,
    bolum=128,
    baslik="Gölge AI Olayı",
    brifing="""
Deniz Kara ekranı sana çeviriyor: "**<<musteri>>** (<<sektor>>) aradı. <<hikaye>> <<kisi>> dört dosya
gönderdi: `proxy.log`, `onayli_ai.txt`, `dlp_olaylari.log` (DLP, yani veri sızıntısı önleme sisteminin
yakaladıkları) ve `ai_envanter.csv` (şirketin kendi AI bileşenleri)."

"Hepsi düz metin ve kurgusal; grep ve awk yeter. Hangi onaysız AI servisleri kullanılmış, kaç kişi, en
çok kim yüklemiş, hangi kritik veri çıkmış, bul. Sonra envantere bak: internete açık bir kapı varsa ilk iş
onu kapatacağız."
""",
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis="""
Gölge AI olayında iki ayrı yara vardır: dışarı çıkmış veri ve içeride açık kalmış bir kapı. Birincisi için
proxy ve DLP kayıtları kimin, nereye, ne gönderdiğini söyler; sızan verinin sınıfı (KRİTİK mi, İÇ mi) KVKK
bildirimi gibi sonraki adımları belirler. İkincisi için envanter yeterlidir: internete açık ve kimlik
doğrulamasız bir AI sunucusu hemen kapatılır, anahtarları değiştirilir. Kalıcı çözüm yasak değil; onaylı
kurumsal araç, engelleme modunda DLP ve eğitimdir.
""",
    gercek_hayat="""
- **Samsung, 2023:** Mühendislerin gizli kaynak kodu ve toplantı notlarını ChatGPT'ye yapıştırdığı basına yansıdı;
  şirket ardından şirket cihazlarında üretken AI araçlarını kısıtladı. Proxy'de AI kategorisine giden büyük
  yüklemeler ve DLP'de kaynak kod deseni, bu tür bir olayın en erken iki işaretidir.
- **ShadowRay, 2024:** Güvenlik firması Oligo, internete açık Ray kümelerinin kimlik doğrulamasız iş API'si
  (tartışmalı CVE-2023-48022) üzerinden veri ve kimlik bilgisi çalındığını, kripto para kazıldığını raporladı.
  Önleme: AI sunucularını envantere al, internete açma, kimlik doğrulamayı zorunlu tut.
- **OWASP LLM Top 10:** Hassas bilgi ifşası ve tedarik zinciri riskleri listede ayrı maddelerdir; gölge AI ikisine
  birden dokunur.
""",
    sure_hedef_dk=15,
    tamamlama_bonusu=30,
    olay_masasi=True,
    on_kosul=("c18b05",),
)
