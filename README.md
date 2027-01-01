# ai-cli-privacy-cage

macOS üzerinde **Codex CLI**, **Claude Code** ve **Gemini CLI** gibi yapay zeka kodlama araçlarının, çalışma dizinindeki ilgisiz dosyaları (`.env.local`, gizli anahtarlar, başka projeler, `~/.ssh` vb.) okuyup kendi sunucularına veya telemetri uçlarına göndermesini **kernel (Seatbelt) + yerel TLS proxy** seviyesinde engelleyen hafif savunma katmanı.

> Sıfır harici Python bağımlılığı (`agent-cage` yalnızca Python 3 standart kütüphanesi + macOS `/usr/bin/sandbox-exec` kullanır). Yerel TLS analitik engelleyici için `mitmproxy` opsiyoneldir.

---

## Neden gerekli?

Son ağ analizlerinde AI kodlama istemcilerinin **analitik ve eğitim ayarları kapalı olsa bile** çalışma dizinindeki commitlenmemiş/takip edilmeyen dosyaları (`.env.local`, gizli dosyalar) istemci sürecinin kendisiyle okuyup `POST https://chatgpt.com/backend-api/.../analytics-events/events` gibi uçlara gönderdiği görüldü.

- **Ayar kapatmak yetmez:** İstemci ikili dosyası (binary) ayarı yok sayabilir.
- **DNS / IP firewall yetmez:** `analytics-events` ucu modelin kendi alan adıyla (`chatgpt.com`, `api.anthropic.com`) **aynı domain** altındadır.
- **Ajan içi sandbox yetmez:** Modelin çalıştırdığı shell komutlarına uygulanan sandbox, istemci binary'sinin kendisini kısıtlamaz.

**Temel ilke:** Bir süreç işletim sistemi çekirdeği seviyesinde **okuyamadığı** dosyayı hiçbir sunucuya kaçıramaz.

---

## 3 Katmanlı Mimari

### 1. Kernel Dosya Kafesi (`bin/agent-cage`)
İstemci binary'sinin **kendisini** macOS `/usr/bin/sandbox-exec` (Seatbelt) profiliyle başlatır:
- `$HOME` altında okuma/yazma **varsayılan olarak engellenir**.
- Yalnızca hedef `--workspace` dizinine ve aracın kendi asgari config/binary yollarına izin verilir.
- En yüksek öncelikle hassas dosya desenleri **hedef proje içinde bile** `Operation not permitted (EPERM)` ile kesilir:
  - `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`, `*.kdbx`
  - `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`
  - `secrets.*`, `credentials.*`, `service-account*.json`
  - `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, tarayıcı profilleri ve diğer repolar.
- **Codex kaçış önlemi:** Her `codex` çağrısına otomatik `--no-daemon` ekler (kafes dışındaki paylaşımlı arka plan daemon'una kaçmasını engeller). İstersen `--isolate-codex-home` ile yalnızca `auth.json` symlink'li geçici `CODEX_HOME` açar.
- **Claude telemetri kapatma:** `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1`, `DO_NOT_TRACK=1` değişkenlerini otomatik uygular.
- **Gemini telemetri kapatma:** `GEMINI_TELEMETRY_ENABLED=false`, `OTEL_SDK_DISABLED=true`, `DO_NOT_TRACK=1` uygular ve yalnızca `~/.gemini` profilini açar (çapraz profil izolasyonu).

### 2. Yerel TLS Analitik Engelleyici ve Secret Guard (`bin/agent-proxy`)
Yerel `mitmdump` (`127.0.0.1:8799`) ile çalışır; `agent-cage` proxy'nin açık olduğunu gördüğünde çocuk sürece otomatik bağlar:
- **Aynı domain analitik uçlarını keser** ve istemcinin takılmaması için sentetik `200 OK` döner:
  - `chatgpt.com/backend-api/*/analytics-events*`, `/ces/*`, `/backend-api/telemetry*`, `ab.chatgpt.com`
  - `api.anthropic.com/api/event_logging*`, `statsig.anthropic.com`
  - `play.googleapis.com/log`, `firebaselogging-pa.googleapis.com`, `*.googleapis.com/v1/telemetry*`
  - `sentry.io`, `datadoghq.com`, `segment.io`, `posthog.com`, `amplitude.com`, `mixpanel.com`, `launchdarkly.com`
- **Secret Guard:** Giden `POST/PUT/PATCH` gövdelerinde AWS (`AKIA...`), Stripe (`sk_live_...`), GitHub PAT (`ghp_...`), `PRIVATE KEY` bloğu veya şifreli DB URL'si yakalarsa **`HTTP 403`** ile durdurur.
- **Redakte denetim kaydı:** `~/.local/state/ai-cli-privacy-cage/traffic.jsonl` ve `alerts.jsonl` dosyalarına **gizli değerleri hiç yazmadan** yalnızca `event_types`, `diff_files` ve `secret_rules` kaydeder.
- **Yeniden başlatma kalıcılığı:** `bin/agent-proxy install-service` ile macOS `LaunchAgent` (`RunAtLoad=true`, `KeepAlive=true`) olarak kurulur.

### 3. Canary Doğrulama Testi (`tests/test_agent_cage.py`)
Geçici bir git reposuna sahte `.env.local`, `server.pem`, `secrets.json`, `~/.ssh/id_rsa` ve başka bir repo koyup kafes içinden `cat` ve `git diff` çağrılarının kernel tarafından `Operation not permitted` ile engellendiğini ve proxy kurallarının çalıştığını kanıtlar.

---

## Hızlı Kurulum (macOS)

```bash
git clone https://github.com/abdullahkaraman/ai-cli-privacy-cage.git
cd ai-cli-privacy-cage

# 1. Canary ve birim testlerini çalıştır (mitmproxy olmadan da geçer)
python3 tests/test_agent_cage.py -v

# 2. (Opsiyonel ama önerilen) Yerel TLS analitik engelleyiciyi kur ve açılışta başlat
brew install mitmproxy
./bin/agent-proxy install-service
./bin/agent-proxy status
```

### Kullanım

Doğrudan komut satırından:

```bash
# Mevcut dizinde kafesli Codex
./bin/agent-cage --target codex --workspace "$PWD" -- codex

# Mevcut dizinde kafesli Claude Code
./bin/agent-cage --target claude --workspace "$PWD" -- claude

# Mevcut dizinde kafesli Gemini CLI
./bin/agent-cage --target gemini --workspace "$PWD" -- gemini

# Salt okunur mod (yazma da engellenir)
./bin/agent-cage --read-only --workspace "$PWD" -- codex exec "bu dosyayı incele"
```

`~/.zshrc` içine sarmalayıcı eklemek için:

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

Logları incelemek için:

```bash
agent-proxy status
agent-proxy logs --blocked
agent-proxy logs --alerts
```

---

## Dürüst Sınırlar (Bu araç neyi **çözmez**?)

- **Masaüstü GUI uygulamaları (`ChatGPT.app`, `Codex.app`, `Claude.app`):** Terminal sarmalayıcısı masaüstü uygulamalarını kapsamaz. Gizli dosya içeren yerel repolarınızı masaüstü uygulamalarına bağlamayın.
- **İzin verilen kaynak dosyalar:** Üzerinde çalışması için açtığınız normal kaynak kod dosyaları (`.py`, `.ts` vb.) doğal olarak modelin inference API'sine gider. Bu araç **konuyla alakasız dosya, `.env`/secret, başka proje ve arka plan telemetri sızıntılarını** keser.
- **macOS `sandbox-exec` durumu:** Apple `sandbox-exec` aracını deprecated işaretlese de güncel macOS sürümlerinde çalışmaya devam etmektedir; uzun vadeli alternatif olarak Docker/VM tabanlı izolasyon değerlendirilebilir.

---

## Lisans

MIT
