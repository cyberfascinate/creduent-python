from pathlib import Path
import pytest

from creduent.protocol import (
    POWERSHELL_HOOK_END,
    POWERSHELL_HOOK_START,
    apply_powershell_hook_to_content,
    build_linux_desktop_entry,
    build_macos_info_plist,
    build_powershell_hook_block,
    build_resolver_url,
    build_windows_handler_command,
    get_windows_powershell_profile_paths,
    normalize_creduent_uri,
)


def test_normalize_creduent_uri():
    assert normalize_creduent_uri("creduent://idevsec/steward") == "creduent://idevsec/steward"
    assert normalize_creduent_uri("web+creduent://idevsec/steward") == "creduent://idevsec/steward"
    assert normalize_creduent_uri("agent://acme.com/bot") == "agent://acme.com/bot"
    assert normalize_creduent_uri("cyberhavox/havox-ai") == "creduent://cyberhavox/havox-ai"

    with pytest.raises(ValueError):
        normalize_creduent_uri("")
    with pytest.raises(ValueError):
        normalize_creduent_uri("https://example.com")
    with pytest.raises(ValueError):
        normalize_creduent_uri("creduent://acme.com/bad agent")


def test_build_resolver_url_and_templates():
    assert (
        build_resolver_url("web+creduent://idevsec/steward")
        == "https://creduent.idevsec.com/resolver?uri=creduent%3A%2F%2Fidevsec%2Fsteward"
    )
    assert build_windows_handler_command(r"C:\Python312\python.exe") == r'"C:\Python312\python.exe" -m creduent.cli open "%1"'
    assert "<string>creduent</string>" in build_macos_info_plist()
    assert "MimeType=x-scheme-handler/creduent;x-scheme-handler/web+creduent;" in build_linux_desktop_entry("/usr/bin/python3")


def test_powershell_hook_idempotency_and_paths():
    paths = get_windows_powershell_profile_paths(Path("/tmp/u"))
    assert len(paths) == 2
    assert "PowerShell" in str(paths[0])
    assert "WindowsPowerShell" in str(paths[1])

    initial = "# Profile\nSet-Alias ll Get-ChildItem\n"
    installed = apply_powershell_hook_to_content(initial, True)
    assert POWERSHELL_HOOK_START in installed
    assert POWERSHELL_HOOK_END in installed
    assert apply_powershell_hook_to_content(installed, True) == installed
    assert apply_powershell_hook_to_content(installed, False) == initial
    assert ".GetNewClosure()" in build_powershell_hook_block()
