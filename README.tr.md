# ai-cli-privacy-cage

[English](README.md) · [Türkçe](README.tr.md)

**macOS üzerinde AI kodlama CLI'ları (Codex CLI, Claude Code, Gemini CLI) için kernel seviyesinde dosya kafesi ve yerel TLS analitik engelleyici.**

Kernel kafesi için sıfır harici Python bağımlılığı (`bin/agent-cage` yalnızca Python 3 standart kütüphanesi + macOS `/usr/bin/sandbox-exec` kullanır). Opsiyonel yerel TLS analitik engelleyici ve Secret Guard için `mitmproxy` kullanılır.

---

## Bunu Neden Yaptık?

AI kodlama CLI'ları artık günlük geliştirme akışımızın vazgeçilmez bir parçası — ancak doğrudan yerel makinemizde ve **kendi işletim sistemi kullanıcımızın tüm yetkileriyle** çalışıyorlar.

Son ağ analizlerinde, AI kodlama istemcilerinin **eğitim ve analitik ayarları kapalı olsa bile** çalışma dizinindeki commitlenmemiş/takip edilmeyen dosyaları (`.env.local`, özel anahtarlar, ilgisiz dosyalar) **istemci sürecinin kendisiyle okuyup** `POST https://chatgpt.com/backend-api/.../analytics-events/events` gibi uçlara gönderebildiği ortaya çıktı.

Klasik önlemler bu sızıntı türünde üç nedenle yetersiz kalıyor:

1. **Uygulama içi ayarlar bir güvenlik sınırı değildir:** İstemci binary'si bir güncelleme sonrası ayarı yok sayabilir veya farklı bir telemetri ucuna yazabilir.
2. **DNS / IP firewall aynı domain'deki sızıntıyı kesemez:** Analitik uçları modelin kendi inference alan adıyla (`chatgpt.com`, `api.anthropic.com`, `googleapis.com`) **aynı domain** altındadır. Domain'i kapatırsanız araç çalışmaz.
3. **Ajan içi sandbox istemci binary'sini kısıtlamaz:** Yerleşik sandbox'lar yalnızca *modelin çalıştırdığı* shell komutlarını sınırlar; istemci sürecinin kendisi yine `~/.ssh`, `~/.aws`, diğer repolar ve `.env*` dosyalarını okuyabilir.

**Temel ilkemiz çok net:**

> **Bir süreç, işletim sistemi çekirdeğinin (kernel) okumasına izin vermediği hiçbir dosyayı dışarıya kaçıramaz.**

---

## Vizyonumuz: Birlikte Güçlü ve Şeffaf Bir Veri Koruyucu İnşa Etmek

Amacımız `ai-cli-privacy-cage` projesini, yapay zeka kodlama araçlarının hızından vazgeçmeden yerel verilerini korumak isteyen geliştiriciler için **topluluk destekli, şeffaf, denetlenebilir ve sıfır-güven (zero-trust) bir yerel savunma katmanına** dönüştürmek.

Tasarım ilkelerimiz:
- **Sözlere değil işletim sistemine dayan:** Önce kernel seviyesinde dosya izolasyonu; ardından ortam değişkenleri ve yerel TLS filtrelemesi ile derinlemesine savunma.
- **Küçük ve denetlenebilir kod:** 10 dakikada baştan sona okuyup doğrulayabileceğiniz sade Python/Bash scriptleri — kapalı binary yok, bulut aracısı yok, kendi telemetrimiz yok.
- **Canary testleriyle kanıtla:** Her koruma kuralı sahte `.env.local`, sahte `~/.ssh`, sahte `git diff` ve sahte analitik istekleriyle otomatik test edilmeli; varsayımla yetinilmemeli.
- **Sınırlar konusunda dürüst ol:** Neyi koruduğunu ve neyi koruyamadığını açıkça yaz — güvenlik tiyatrosu yok.

---

## Detaylı Mimari

`ai-cli-privacy-cage` birbirinden bağımsız **3 savunma katmanını** birleştirir:

```mermaid
flowchart TD
    A["Geliştirici / Terminal / Otomasyon<br/>(codex, claude, gemini)"] --> B["bin/agent-cage<br/>CLI sarmalayıcı & ortam sertleştirme"]
    B --> C["Katman 1: macOS Kernel Kafesi<br/>(/usr/bin/sandbox-exec Seatbelt)"]
    C -->|"ENGEL (EPERM)"| D["$HOME (varsayılan kapalı)<br/>.env*, *.pem, *.key, secrets.*<br/>~/.ssh, ~/.aws, ~/.gnupg, diğer repolar<br/>çapraz ajan profilleri"]
    C -->|"İZİN (kapsamlı)"| E["Yalnızca aktif --workspace<br/>Asgari ajan auth/config dizini<br/>Proxy CA sertifikası (tekil dosya)"]
    C --> F["Katman 2: Yerel TLS Proxy<br/>(bin/agent-proxy • mitmdump 127.0.0.1:8799)"]
    F -->|"BLOCK (sentetik 200 OK)"| G["Aynı domain analitik & telemetri<br/>/backend-api/*/analytics-events<br/>/api/event_logging, play.googleapis.com/log<br/>Sentry, Datadog, Statsig, Segment"]
    F -->|"BLOCK_SECRET (HTTP 403)"| H["Giden Secret Guard<br/>AWS, Stripe, GitHub PAT,<br/>PRIVATE KEY, şifreli DB URL'leri"]
    F -->|"Yalnızca redakte metadata"| I["Denetim Kayıtları (JSONL)<br/>traffic.jsonl & alerts.jsonl<br/>(event_types, diff_files, secret_rules)"]
    F -->|"İZİN"| J["Temiz Inference API'leri<br/>(OpenAI / Anthropic / Google)"]
```

### Katman 1 — Kernel Dosya Kafesi (`bin/agent-cage`)

**İstemci binary'sinin kendisini** dinamik olarak üretilen macOS Seatbelt profili içinde başlatır:

1. **Varsayılan kapalı `$HOME`:** Kullanıcı ev dizini altındaki tüm `file-read-data` ve `file-write*` işlemleri önce engellenir.
2. **Açık çalışma alanı izni:** Yalnızca `--workspace` (`--read-only` verilirse salt okunur, aksi halde okuma-yazma), çözümlenmiş CLI binary yolu ve o CLI'ın kendi asgari config dizinine izin verilir.
3. **Çapraz ajan profil izolasyonu:** `codex` çalışırken `~/.claude` ve `~/.gemini` kapalıdır; `claude` çalışırken `~/.codex` ve `~/.gemini` kapalıdır; `gemini` çalışırken `~/.claude` ve `~/.codex` kapalıdır.
4. **En yüksek öncelikli gizli dosya engelleri (izin verilen `--workspace` içinde bile):**
   - `.env`, `.env.*`
   - `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`, `*.kdbx`
   - `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`
   - `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`
   - `secrets.(json|ya?ml|toml|env|txt)`, `credentials.(json|ya?ml|toml)`, `service-account*.json`
   - `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json` ve tarayıcı profil klasörleri.
5. **Kritik macOS Seatbelt uygulama detayları:**
   - Seatbelt `regex` kuralları **tam dosya yolunu** eşleştirir — bu yüzden tüm desenlerin başında `.*` bulunur (aksi halde `/path/to/.env.local` sessizce geçer!).
   - Tüm yollar `os.path.realpath()` ile çözülür; böylece macOS `/var` → `/private/var` ve `/tmp` → `/private/tmp` symlink'leri kuralları atlatamaz.
   - Geçici dizin temizliği gerekmediğinde `agent-cage`, `os.execvpe()` ile kendi sürecini doğrudan `sandbox-exec` ile değiştirir; böylece etkileşimli TTY, `Ctrl-C` sinyalleri ve devralınan dosya tanımlayıcıları (FD) bozulmaz.
6. **İstemciye özel sertleştirme:**
   - **Codex CLI:** Arka plandaki kafessiz paylaşımlı daemon'a kaçmaması için otomatik `--no-daemon` ekler (`--remote` verilmediyse). İsteğe bağlı `--isolate-codex-home` yalnızca `auth.json` symlink'li geçici `CODEX_HOME` açar.
   - **Claude Code:** `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1`, `DO_NOT_TRACK=1` uygular.
   - **Gemini CLI:** `GEMINI_TELEMETRY_ENABLED=false`, `OTEL_SDK_DISABLED=true`, `DO_NOT_TRACK=1` uygular.

### Katman 2 — Yerel TLS Analitik Engelleyici ve Secret Guard (`bin/agent-proxy` + `bin/agent_proxy_addon.py`)

`127.0.0.1:8799` üzerinde yerel bir `mitmdump` proxy'si çalıştırır. `agent-cage` proxy'nin açık olduğunu ve `~/.mitmproxy/mitmproxy-ca-cert.pem` sertifikasının var olduğunu gördüğünde `HTTPS_PROXY`, `HTTP_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` ve `CURL_CA_BUNDLE` değişkenlerini otomatik bağlar; ayrıca `*.pem` engelinin altına yalnızca bu yerel CA sertifikası için tekil `(allow file-read-data (literal "..."))` istisnası ekler.

- **Aynı domain analitik kesme:** İstemci hata döngüsüne girmesin diye yerel sentetik `200 OK` (`{"status":"ok","accepted_events":0,"blocked_by":"ai-cli-privacy-cage"}`) döner; dışarıya tek byte telemetri çıkmaz:
  - `chatgpt.com/backend-api/*/analytics-events*`, `/ces/*`, `/backend-api/telemetry*`, `/backend-api/lat/*`, `ab.chatgpt.com`
  - `api.anthropic.com/api/event_logging*`, `/v1/telemetry*`, `statsig.anthropic.com`
  - `play.googleapis.com/log`, `firebaselogging-pa.googleapis.com`, `*.googleapis.com/v1/telemetry*`
  - `sentry.io`, `datadoghq.com`, `segment.io`, `posthog.com`, `amplitude.com`, `mixpanel.com`, `launchdarkly.com`, `honeycomb.io`
- **Giden Secret Guard (`HTTP 403`):** Giden `POST`/`PUT`/`PATCH` gövdelerini yüksek kesinlikli secret desenleriyle tarar (`AKIA...`, `sk_live_...`, `gh[pousr]_...`, `-----BEGIN ... PRIVATE KEY-----`, şifreli DB URL'leri). Eşleşme yakalarsa isteği makineden çıkmadan **`403 Forbidden`** ile durdurur.
- **Redakte Denetim Kaydı:** `~/.local/state/ai-cli-privacy-cage/traffic.jsonl` ve `alerts.jsonl` dosyalarına kompakt JSONL yazar:
  - **Gizli değerleri ve ham istek gövdelerini diske asla yazmaz.**
  - Kesilen analitik paketlerinden yalnızca güvenli adli metadata çıkarır: `event_types` (ör. `codex_turn_diff_event`), `diff_files` (yalnızca dosya adları) ve `secret_rules` (tetiklenen kural adları).
- **Yeniden başlatma kalıcılığı:** `bin/agent-proxy install-service` ile macOS `LaunchAgent` (`RunAtLoad=true`, `KeepAlive=true`) kurulur; Mac açıldığında otomatik başlar.

### Katman 3 — Otomatik Canary Doğrulaması (`tests/test_agent_cage.py`)

Test edilmemiş sandbox'a güvenilmez. Test paketi sahte `.env`, `.env.local` (sahte AWS/Stripe/Postgres bilgileriyle), `server.pem`, `secrets.json`, `~/.ssh/id_rsa`, `~/.aws/credentials` ve ilgisiz bir repo oluşturup şunları kanıtlar:
- Her gizli dosya ve proje dışı dosya okuması kernel'den `EPERM` (`Operation not permitted`) alır.
- `git diff --no-index /dev/null .env.local` sıfır byte sızdırır.
- `--read-only` modunda workspace yazması engellenir.
- Telemetri uçları kesilirken gerçek inference uçları geçer.
- Secret tarayıcı ve redakte loglayıcı hiçbir gizli değeri diske sızdırmaz.

---

## Hızlı Kurulum (macOS)

```bash
git clone https://github.com/abdullahkaraman/ai-cli-privacy-cage.git
cd ai-cli-privacy-cage

# 1. Canary ve birim testlerini çalıştır (mitmproxy olmadan da çalışır)
python3 tests/test_agent_cage.py -v

# 2. (Opsiyonel, önerilen) mitmproxy kur ve açılışta otomatik başlayan LaunchAgent'ı etkinleştir
brew install mitmproxy
./bin/agent-proxy install-service
./bin/agent-proxy status
```

### Kullanım

```bash
# Mevcut dizinde kafesli Codex CLI
./bin/agent-cage --target codex --workspace "$PWD" -- codex

# Mevcut dizinde kafesli Claude Code
./bin/agent-cage --target claude --workspace "$PWD" -- claude

# Mevcut dizinde kafesli Gemini CLI
./bin/agent-cage --target gemini --workspace "$PWD" -- gemini

# Salt okunur inceleme (yazma da engellenir)
./bin/agent-cage --read-only --workspace "$PWD" -- codex exec "bu repoyu incele"

# Yalnızca auth.json symlink'li geçici CODEX_HOME
./bin/agent-cage --target codex --isolate-codex-home --workspace "$PWD" -- codex exec "özetle"

# Üretilen Seatbelt profilini çalıştırmadan incele
./bin/agent-cage --target codex --workspace "$PWD" --print-profile
```

### Terminal Sarmalayıcıları (`~/.zshrc`)

```zsh
export AI_CAGE_DIR="$HOME/path/to/ai-cli-privacy-cage"

claude-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target claude --workspace "$PWD" -- claude "$@"
}

codex-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target codex --workspace "$PWD" -- codex "$@"
}

gemini-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target gemini --workspace "$PWD" -- gemini "$@"
}

agent-proxy() {
  "$AI_CAGE_DIR/bin/agent-proxy" "$@"
}
```

### Proxy Loglarını İnceleme

```bash
agent-proxy status
agent-proxy logs --blocked
agent-proxy logs --alerts
agent-proxy uninstall-service   # gerekirse LaunchAgent'ı kaldırır
```

---

## Dürüst Güvenlik Sınırları

Sahte güven hissi yerine net sınırlar:

- **Masaüstü GUI uygulamaları (`ChatGPT.app`, `Codex.app`, `Claude.app`):** CLI sarmalayıcısı masaüstü uygulamalarını **kapsamaz**. Gizli dosya içeren yerel repolarınızı masaüstü uygulamalarına bağlamayın.
- **İzin verdiğiniz kaynak dosyalar:** `--workspace` içindeki normal kaynak dosyalar (`.py`, `.ts` vb.) modelin kod yazabilmesi için doğal olarak inference API'sine gider. Bu araç **ilgisiz klasörleri, `.env`/secret dosyalarını, çapraz ajan profillerini ve arka plan telemetrisini** engeller.
- **macOS `sandbox-exec` durumu:** Apple `sandbox-exec` aracını deprecated işaretlese de güncel macOS sürümlerinde çalışmaya devam etmektedir. Uzun vadede Linux (`bubblewrap` / `landlock`) ve konteyner/VM arka uçlarını eklemek istiyoruz.
- **Sertifika sabitleme (certificate pinning):** İleride bir CLI sürümü `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE` sertifikasını reddederse Katman 2 proxy o binary için devre dışı kalabilir; Katman 1 kernel dosya izolasyonu bağımsız olarak çalışmaya devam eder.
- **Geçmiş sızıntılar:** İstemci logları geçmiş analitik isteklerinin gövdesini saklamaz. Daha önce içinde üretim anahtarı olan bir repoda kafessiz istemci çalıştırdıysanız ilgili anahtarları yenilemeniz (rotate) en güvenli adımdır.

---

## Katkıda Bulunma ve Yol Haritası

`ai-cli-privacy-cage` projesini geliştiriciler için güçlü, güvenilir bir açık kaynak veri koruyucuya dönüştürmek için katkılarınızı bekliyoruz!

**Özellikle PR ve issue beklediğimiz alanlar:**
- **Linux arka ucu:** Linux kullanıcıları için aynı kernel korumasını sağlayan `bubblewrap` (`bwrap`) ve/veya `landlock` desteği.
- **Yeni AI CLI'ları:** Aider, OpenCode, Cursor CLI, Goose, Cline vb. için profil ve telemetri sertleştirme.
- **Telemetri uç listesi:** `BLOCKED_HOST_SUFFIXES` / `BLOCKED_HOST_PATHS` için doğrulanmış yeni uçlar (normal inference'ın bozulmadığını gösteren birim testiyle birlikte).
- **Secret Guard kuralları:** Düşük yanlış pozitif oranlı yeni anahtar desenleri (Cloudflare, Vercel, Supabase, OpenAI/Anthropic anahtarları vb.).
- **Özelleştirilebilir kural dosyası:** Özel hassas dosya yolları için opsiyonel `.cageignore` veya kullanıcı yapılandırması.
- **Güvenlik incelemesi ve atlatma testleri:** Seatbelt profilini veya proxy kurallarını atlatabilen bir yol bulursanız, başarısız olan canary testiyle birlikte issue veya PR açın!

**PR açmadan önce:**
```bash
python3 tests/test_agent_cage.py -v
```
Bağımlılıkları minimumda tutun, ham secret değerlerini asla loglamayın ve her yeni kural için bir canary testi ekleyin.

---

## Lisans

[MIT](LICENSE)
