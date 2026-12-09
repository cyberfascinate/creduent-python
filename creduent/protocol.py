"""OS-level creduent:// protocol handler registration and browser opener."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Dict, List, Optional

DEFAULT_RESOLVER_BASE_URL = "https://creduent.idevsec.com"
POWERSHELL_HOOK_START = "# >>> creduent-cli protocol hook >>>"
POWERSHELL_HOOK_END = "# <<< creduent-cli protocol hook <<<"


def normalize_creduent_uri(raw: str) -> str:
    """Normalize creduent://, web+creduent://, agent://, or bare domain/agent URIs."""
    trimmed = str(raw or "").strip().strip("\"'")
    if not trimmed:
        raise ValueError("Empty agent URI.")
    if re.search(r"[\s\r\n\0]", trimmed):
        raise ValueError("Agent URI must not contain whitespace or control characters.")

    lower = trimmed.lower()
    if lower.startswith("web+creduent://"):
        normalized = "creduent://" + trimmed[len("web+creduent://") :]
    elif lower.startswith("creduent://"):
        normalized = "creduent://" + trimmed[len("creduent://") :]
    elif lower.startswith("agent://"):
        normalized = "agent://" + trimmed[len("agent://") :]
    elif "://" not in trimmed:
        normalized = "creduent://" + trimmed.lstrip("/")
    else:
        raise ValueError(f'Unsupported URI scheme in "{trimmed}". Expected creduent:// or agent://.')

    without_scheme = re.sub(r"^(creduent|agent)://", "", normalized)
    if not without_scheme or without_scheme.startswith("/"):
        raise ValueError(f'Invalid agent URI "{trimmed}". Missing host/namespace.')
    return normalized


def build_resolver_url(raw_uri: str, base_url: str = DEFAULT_RESOLVER_BASE_URL) -> str:
    """Build the public resolver URL for a Creduent URI."""
    canonical = normalize_creduent_uri(raw_uri)
    clean_base = base_url.rstrip("/")
    return f"{clean_base}/resolver?uri={urllib.parse.quote(canonical, safe='')}"


def build_windows_handler_command(python_exec: str = sys.executable) -> str:
    """Build the Windows shell\\open\\command string for HKCU\\Software\\Classes\\creduent."""
    return f'"{python_exec}" -m creduent.cli open "%1"'


def build_powershell_hook_block() -> str:
    """Build the PowerShell $PROFILE CommandNotFoundAction block."""
    return "\n".join(
        [
            POWERSHELL_HOOK_START,
            "$ExecutionContext.InvokeCommand.CommandNotFoundAction = {",
            "  param($name, $eventArgs)",
            "  if ($name -like 'creduent://*' -or $name -like 'web+creduent://*') {",
            "    $target = $name",
            "    $eventArgs.CommandScriptBlock = { creduent open $target }.GetNewClosure()",
            "    $eventArgs.StopSearch = $true",
            "  }",
            "}",
            POWERSHELL_HOOK_END,
        ]
    )


def get_windows_powershell_profile_paths(user_home: Optional[Path] = None) -> List[Path]:
    """Return PowerShell 7 and Windows PowerShell 5.1 profile paths without spawning a shell."""
    home = user_home or Path.home()
    candidates = [home / "Documents"]
    for env_key in ("OneDrive", "OneDriveConsumer"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val) / "Documents")

    doc_roots: List[Path] = []
    for cand in candidates:
        if cand not in doc_roots and cand.exists():
            doc_roots.append(cand)
    if not doc_roots:
        doc_roots.append(home / "Documents")

    profiles: List[Path] = []
    for docs in doc_roots:
        profiles.append(docs / "PowerShell" / "Microsoft.PowerShell_profile.ps1")
        profiles.append(docs / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1")
    return profiles


def apply_powershell_hook_to_content(existing: str, install: bool) -> str:
    """Idempotently insert or remove the guarded PowerShell hook block."""
    pattern = re.compile(
        re.escape(POWERSHELL_HOOK_START) + r"[\s\S]*?" + re.escape(POWERSHELL_HOOK_END) + r"\r?\n?"
    )
    cleaned = pattern.sub("", existing).rstrip()
    if not install:
        return (cleaned + "\n") if cleaned else ""
    block = build_powershell_hook_block()
    return f"{cleaned}\n\n{block}\n" if cleaned else f"{block}\n"


def build_macos_info_plist() -> str:
    """Build macOS Info.plist registering the creduent URL scheme."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>applet</string>
  <key>CFBundleIdentifier</key>
  <string>com.idevsec.creduent.protocol</string>
  <key>CFBundleName</key>
  <string>CreduentProtocol</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>Creduent Agent Identity Protocol</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>creduent</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
"""


def build_linux_desktop_entry(python_exec: str = sys.executable) -> str:
    """Build a Linux XDG .desktop entry registering x-scheme-handler/creduent."""
    return (
        "[Desktop Entry]\n"
        "Name=Creduent Protocol Handler\n"
        "Comment=Resolve creduent:// AI agent identities\n"
        f'Exec="{python_exec}" -m creduent.cli open %u\n'
        "Type=Application\n"
        "Terminal=false\n"
        "NoDisplay=true\n"
        "MimeType=x-scheme-handler/creduent;x-scheme-handler/web+creduent;\n"
    )


def install_protocol_handler(powershell: Optional[bool] = None) -> Dict[str, object]:
    """Install OS-level creduent:// URL handler for the current user."""
    platform = sys.platform
    details: List[str] = []
    command = ""
    ps_installed = False
    ps_profile: Optional[str] = None

    if platform == "win32":
        command = build_windows_handler_command()
        reg_key = r"HKCU\Software\Classes\creduent"
        subprocess.run(["reg", "add", reg_key, "/ve", "/d", "URL:Creduent Protocol", "/f"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["reg", "add", reg_key, "/v", "URL Protocol", "/d", "", "/f"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["reg", "add", f"{reg_key}\\shell\\open\\command", "/ve", "/d", command, "/f"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        details.append(f"Registered Windows URI handler at {reg_key}")

        use_ps = True if powershell is None else powershell
        if use_ps:
            for profile_path in get_windows_powershell_profile_paths():
                try:
                    profile_path.parent.mkdir(parents=True, exist_ok=True)
                    current = profile_path.read_text(encoding="utf-8") if profile_path.exists() else ""
                    profile_path.write_text(apply_powershell_hook_to_content(current, True), encoding="utf-8")
                    ps_installed = True
                    ps_profile = ps_profile or str(profile_path)
                    details.append(f"Added PowerShell CommandNotFoundAction hook to {profile_path}")
                except OSError as exc:
                    details.append(f"Skipped PowerShell profile ({profile_path}): {exc}")
    elif platform == "darwin":
        app_path = Path.home() / "Applications" / "CreduentProtocol.app"
        app_path.parent.mkdir(parents=True, exist_ok=True)
        if app_path.exists():
            shutil.rmtree(app_path)
        safe_exec = f'"{sys.executable}" -m creduent.cli open '
        applescript = (
            "on open location this_URL\n"
            f'  do shell script "{safe_exec.replace(chr(34), chr(92) + chr(34))}" & quoted form of this_URL\n'
            "end open location\n"
        )
        tmp_script = app_path.parent / ".creduent-protocol.applescript"
        tmp_script.write_text(applescript, encoding="utf-8")
        try:
            subprocess.run(["osacompile", "-o", str(app_path), str(tmp_script)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            if tmp_script.exists():
                tmp_script.unlink()
        (app_path / "Contents" / "Info.plist").write_text(build_macos_info_plist(), encoding="utf-8")
        lsreg = Path("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister")
        if lsreg.exists():
            subprocess.run([str(lsreg), "-f", str(app_path)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        command = safe_exec.strip()
        details.append(f"Registered macOS URL handler bundle at {app_path}")
    else:
        desktop_path = Path.home() / ".local" / "share" / "applications" / "creduent-protocol.desktop"
        desktop_path.parent.mkdir(parents=True, exist_ok=True)
        desktop_path.write_text(build_linux_desktop_entry(), encoding="utf-8")
        try:
            subprocess.run(["xdg-mime", "default", "creduent-protocol.desktop", "x-scheme-handler/creduent"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
        command = f'"{sys.executable}" -m creduent.cli open %u'
        details.append(f"Registered Linux XDG handler at {desktop_path}")

    return {
        "platform": platform,
        "installed": True,
        "scheme": "creduent://",
        "command": command,
        "powershell_hook_installed": ps_installed,
        "powershell_profile_path": ps_profile,
        "details": details,
    }


def uninstall_protocol_handler(powershell: Optional[bool] = None) -> Dict[str, object]:
    """Remove OS-level creduent:// URL handler for the current user."""
    platform = sys.platform
    removed: List[str] = []

    if platform == "win32":
        res = subprocess.run(["reg", "delete", r"HKCU\Software\Classes\creduent", "/f"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            removed.append(r"HKCU\Software\Classes\creduent")
        remove_ps = True if powershell is None else powershell
        if remove_ps:
            for profile_path in get_windows_powershell_profile_paths():
                if profile_path.exists():
                    current = profile_path.read_text(encoding="utf-8")
                    updated = apply_powershell_hook_to_content(current, False)
                    if updated != current:
                        profile_path.write_text(updated, encoding="utf-8")
                        removed.append(f"PowerShell hook in {profile_path}")
    elif platform == "darwin":
        app_path = Path.home() / "Applications" / "CreduentProtocol.app"
        if app_path.exists():
            shutil.rmtree(app_path)
            removed.append(str(app_path))
    else:
        desktop_path = Path.home() / ".local" / "share" / "applications" / "creduent-protocol.desktop"
        if desktop_path.exists():
            desktop_path.unlink()
            removed.append(str(desktop_path))

    return {"platform": platform, "removed": removed}


def get_protocol_status() -> Dict[str, object]:
    """Inspect current OS-level creduent:// handler registration."""
    platform = sys.platform
    if platform == "win32":
        os_installed = False
        os_cmd: Optional[str] = None
        proc = subprocess.run(
            ["reg", "query", r"HKCU\Software\Classes\creduent\shell\open\command", "/ve"],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            match = re.search(r"REG_(?:SZ|EXPAND_SZ)\s+(.+)$", proc.stdout, re.MULTILINE)
            if match:
                os_installed = True
                os_cmd = match.group(1).strip()

        profile_paths = get_windows_powershell_profile_paths()
        active = [p for p in profile_paths if p.exists() and POWERSHELL_HOOK_START in p.read_text(encoding="utf-8")]
        return {
            "platform": platform,
            "os_handler_installed": os_installed,
            "os_handler_command": os_cmd,
            "powershell_hook_installed": len(active) > 0,
            "powershell_profile_path": str(active[0] if active else profile_paths[0]),
        }

    if platform == "darwin":
        app_path = Path.home() / "Applications" / "CreduentProtocol.app"
        return {
            "platform": platform,
            "os_handler_installed": (app_path / "Contents" / "Info.plist").exists(),
            "os_handler_command": str(app_path) if app_path.exists() else None,
        }

    desktop_path = Path.home() / ".local" / "share" / "applications" / "creduent-protocol.desktop"
    return {
        "platform": platform,
        "os_handler_installed": desktop_path.exists(),
        "os_handler_command": str(desktop_path) if desktop_path.exists() else None,
    }


def open_resolver_in_browser(raw_uri: str, base_url: str = DEFAULT_RESOLVER_BASE_URL) -> str:
    """Open a creduent:// URI in the default browser via the public resolver."""
    url = build_resolver_url(raw_uri, base_url=base_url)
    webbrowser.open(url)
    return url
