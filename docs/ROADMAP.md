# Skopos — İmplementasyon Yol Haritası

> **Amaç:** Skopos'u bugünkü *saf recon orkestratörü* halinden, HTB medium/hard
> makinelerinde **foothold / user flag'e kadar götüren**, akıllı ve **basit
> kullanımlı** bir araca dönüştürmek. Skopos exploit *atmaz*; ama exploit'e kadar
> olan her şeyi (keşif → derin enum → zafiyet eşleme → net sonraki adım) otomatikleştirir
> ve operatörü (insan veya ajan) doğru vektöre kilitler.

## Tasarım ilkeleri (değişmez)

1. **Basit kullanım.** Tek komut, akıllı varsayılanlar, az flag. `skopos -t <ip>`
   bir CTF makinesinde anlamlı sonuç vermeli; flag ezberletmemeli.
2. **Linux-only.** Sardığı araçlar Linux'ta çalışır; bu kabul.
3. **İnsan + araç birlikte.** Operatör tarayıcıdan/elle de footprint alır; Skopos
   bunu beslemeli, köstek olmamalı. Çıktı "şimdi şunu yap" netliğinde olmalı.
4. **Modül = tek dosya.** Mevcut `@register` + `ctx` zincir mimarisi korunur;
   her yeni yetenek bu desene oturur.
5. **Güvenli varsayılan.** `shell=False`, timeout watchdog, kimlik maskeleme,
   127.0.0.1 bağlama — bunlar bozulmaz. Saldırgan yetenekler profile + onayla kapılı.
6. **Türkçe, imzasız commit.** Proje dili Türkçe; commit'lerde tek contributor Toprak.

## Mevcut durum (kod analizi — 2026-12-29)

**Güçlü:**
- Temiz plugin mimarisi (`module_base.py`: `@register`, `ctx` ile modüller-arası zincir).
- Birleşik, severity'li `Finding` modeli (`core/finding.py`) → UI/rapor tek şemadan beslenir.
- Sonuç zinciri: nmap web portları → probe doğrular → fuzzing/web/nuclei zenginleşmiş set tarar.
- Kürasyon katmanı (`curate.py`): ffuf gürültüsünü ve nikto çöpünü eler, SPA yanlış-pozitif uyarısı.
- Native (pür-Python) modül desteği (probe, crtsh) — ek binary gerektirmez.
- Canlı web viewer (stdlib `http.server`), timeout watchdog, kaçış kapısı (`-x`).
- Profiller (stealth/normal/aggressive), interaktif sihirbaz, doctor/`--setup`, history.
- Test altyapısı (stdlib unittest, ~710 satır): karakterizasyon + birim.

**Boşluklar (foothold hedefine göre):**
- **Exploitation/aktif saldırı katmanı yok.** Enum eder, bulguyu raporlar; ama
  default-cred denemez, searchsploit eşlemez, zafiyeti aksiyona çevirmez.
- **Servis-tetiklemeli derin enum yok.** SMB/FTP/SNMP/NFS/redis/mysql açıkken
  otomatik ikinci-tur enum çalışmıyor; sadece metin önerisi veriyor.
- **`build_suggestions` statik.** Servis→metin eşlemesi; önceliklendirme,
  kanıt bağı, çalıştırılabilir plan yok.
- **vhost/subdomain aksiyonu yarım.** ffuf "hepsi aynı → vhost olabilir, /etc/hosts'a
  ekle" diyor ama otomatik denemiyor.
- **Sıralı yürütme.** Bağımsız modüller paralel değil; `-p-` yavaş.
- **HTB boot/erişim dayanıklılığı zayıf.** `-Pn` her zaman "host up" der; port
  çıkmazsa bekleme/retry yok. (İlk testte birebir yaşandı.)
- **Scope guard yok.** Kapsam dışı hedef reddi yok.
- **CI yok.** Testler elle çalışıyor.

## Fazlar

Her faz bağımsız değer üretir, kendi commit'(ler)ini alır ve sonunda **Haiku stajyer
ajan gerçek HTB makinesinde dener** → objektif rapor → bir sonraki faza girdi.

### Faz 0 — Altyapı & güven  *(hemen, düşük risk)*
- [ ] **CI (GitHub Actions):** her push'ta `python -m unittest` + lint. (Roadmap'in açık maddesi.)
- [ ] **Baseline test:** mevcut davranışı gerçek makinede doğrula, çıktı örneklerini sabitle.
- [ ] **Araç envanteri + kurulum planı:** eksik exploitation araçları (netexec, enum4linux-ng,
      searchsploit, smbclient, hydra, wpscan) — Toprak onayıyla kurulum.
- [ ] **ROADMAP.md + geliştirici notları** repoya.

### Faz 1 — "Basit kullanım" & dayanıklılık  *(yüksek değer)*
- [ ] **Akıllı varsayılan / `--auto`:** tek komutta HTB-dostu akış — `-Pn`, iki-aşamalı
      port keşfi, otomatik modül zinciri. Flag bilmeden foothold-öncesi tam resim.
- [ ] **Hedef erişim doğrulama:** `-Pn` yanıltmasına karşı gerçek TCP-connect ön kontrolü;
      erişilemiyorsa net mesaj.
- [ ] **Boot-bekleme / retry:** port çıkmazsa makine geç açılmış olabilir → otomatik
      bekle+tekrar (ilk testte yaşanan sorunun kalıcı çözümü).
- [ ] **İki-aşamalı nmap:** hızlı tüm-port keşfi (`-p- --min-rate`) → yalnız açık portlara
      `-sV -sC`. Hem hızlı hem güvenilir (VPN paket kaybına dayanıklı).
- [ ] **Foothold-odaklı CLI özeti:** "en olası giriş" en üstte, tek bakışta plan.

### Faz 2 — Derin servis enumerasyonu  *(foothold'un büyük kısmı)*
- [ ] **Servis-tetiklemeli otomatik enum** (ctx'teki açık portlara göre ikinci tur):
  - HTTP: derin içerik + `robots.txt`/`sitemap` + vhost fuzzing + teknoloji-özel kontrol.
  - SMB (139/445): `netexec`/`enum4linux-ng` → paylaşımlar, kullanıcılar, null session.
  - FTP (21): otomatik **anonim login** denemesi + listeleme.
  - SNMP/NFS/redis/mysql/postgres: servis-özel hızlı enum modülleri.
- [ ] **vhost → /etc/hosts akışı:** vhost tespitinde domaini otomatik öner/ekle, taramayı tekrarla.
- [ ] **Web CMS deep-dive:** WordPress→`wpscan`, vb. tespit edilince doğru aracı çağır, parse et.

### Faz 3 — Zafiyet → exploit köprüsü  *(son adım yönlendirmesi)*
- [ ] **searchsploit entegrasyonu:** ürün/sürümden bilinen exploit eşle; **çalıştırmaz**,
      net liste + hazır komut verir.
- [ ] **nuclei → PoC/exploit referansı:** bulguyu sonraki-adım komutuna bağla.
- [ ] **Default-cred katmanı (opt-in, profile-gated):** yaygın servislerde varsayılan kimlik denemesi.
- [ ] **(opt-in) hedefli brute-force sarmalayıcı** (`hydra`/`netexec`): yalnız profile + açık onayla.

### Faz 4 — Akıllı "sonraki adım" motoru
- [ ] `build_suggestions`'ı **önceliklendirilmiş, kanıta-dayalı, çalıştırılabilir** plana çevir.
- [ ] **"Attack path" özeti:** bulgulardan en olası foothold vektörünü sırala.
- [ ] Finding'lere **actionable/exploitability** işareti; UI'da öne çıkar.

### Faz 5 — Paralel yürütme & performans
- [ ] Bağımsız modülleri **paralel** çalıştır (roadmap açık maddesi).
- [ ] Çok-hedef paralelliği (`-tL`).

### Faz 6 — Çıktı & UX cilası
- [ ] Web viewer'da **attack-path paneli** + foothold-odaklı görünüm.
- [ ] Rapor: yönetici özeti + teknik detay ayrımı.

### Faz 7 — Scope guard & güvenlik
- [ ] Kapsam dışı hedef reddi (HTB subnet allowlist / açık onay).
- [ ] Saldırgan modüllerde emniyet kilidi + log.

## Test döngüsü (stajyer ajan)

Her faz sonunda **düşük-efor Haiku ajanı** gerçek HTB makinesinde Skopos'u kullanır:
belirli bir görev verilir (ör. "sadece Skopos çıktısıyla açık servisleri ve en olası
giriş vektörünü çıkar"), ajan deneyimini **objektif + pragmatik** raporlar
(ne işe yaradı, nerede takıldı, hangi flag/çıktı kafa karıştırdı, ne eksik).
Bulgular bir sonraki fazın backlog'una işlenir. Orkestrasyon: implementasyon Opus'ta,
test Haiku'da.

## İlk hedef makineler

- **Stream** (Medium · Linux · free) — birincil.
- **Scaffold** (Hard · Windows · free) — ileri/stretch (AD/SMB tarafı; Faz 2+ sonrası).
- DevHub / Fireflow (Medium · Linux) — **VIP+ kilitli**, bu hesapta oynanamıyor.
