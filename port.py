"""
Streamlit frontend for the Nmap-based port scanner.

Existing functions `check_permissions`, `ping_target`, and `port_scanning`
are preserved and adapted for the UI. The app provides live console output,
progress feedback, and exportable results in a dark cybersecurity theme.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import datetime
from typing import Callable, Generator, List, Optional, Tuple

import streamlit as st

# Absolute path to bundled Nmap binary
NMAP_PATH = r"P:\project\Benkend_Complete\Port Scanner\port scanner\nmap\nmap.exe"


def check_permissions() -> bool:
    """Return True if the process has administrator/root privileges."""
    if os.name == "nt":
        try:
            import ctypes
            import ctypes.wintypes as wt

            # Primary check: IsUserAnAdmin (fast, common)
            if bool(ctypes.windll.shell32.IsUserAnAdmin()):
                return True

            # Fallback: query token elevation (more reliable on some UAC configs)
            TOKEN_QUERY = 0x0008
            TokenElevation = 20
            class TOKEN_ELEVATION(ctypes.Structure):
                _fields_ = [("TokenIsElevated", wt.DWORD)]

            token_handle = wt.HANDLE()
            if ctypes.windll.advapi32.OpenProcessToken(
                ctypes.windll.kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token_handle)
            ):
                elevation = TOKEN_ELEVATION()
                size = wt.DWORD(ctypes.sizeof(elevation))
                success = ctypes.windll.advapi32.GetTokenInformation(
                    token_handle, TokenElevation, ctypes.byref(elevation), size, ctypes.byref(size)
                )
                ctypes.windll.kernel32.CloseHandle(token_handle)
                if success and elevation.TokenIsElevated:
                    return True
        except Exception:
            # Last fallback: net session (may require network)
            return os.system("net session >nul 2>&1") == 0
        return False
    return os.geteuid() == 0


def ping_target(target: str) -> Tuple[bool, str]:
    """
    Ping the target to check reachability.

    Returns (reachable, output).
    """
    command = ["ping", "-n", "4", target] if os.name == "nt" else ["ping", "-c", "4", target]
    try:
        response = subprocess.run(command, capture_output=True, text=True)
        output = response.stdout or response.stderr
        return response.returncode == 0, output
    except Exception as exc:  # pragma: no cover - defensive guard
        return False, f"Ping error: {exc}"


def port_scanning(
    target: str,
    scan_choice: str,
    ports: Optional[str] = None,
    progress_cb: Optional[Callable[[int], None]] = None,
) -> Generator[str, None, int]:
    """
    Run an Nmap scan and yield output lines as they arrive.

    scan_choice: "Common Ports", "All 65535", "Specific", "Aggressive"
    ports: comma or range string for the "Specific" option
    progress_cb: optional callable invoked with a running count to update UI

    Yields each output line (stripped) and returns the process return code.
    """
    if not os.path.exists(NMAP_PATH):
        raise FileNotFoundError(f"Nmap not found at {NMAP_PATH}")

    command: List[str] = [NMAP_PATH]
    if scan_choice == "Common Ports":
        command.append(target)
    elif scan_choice == "All 65535":
        command.extend(["-p-", target])
    elif scan_choice == "Specific":
        if not ports:
            raise ValueError("Ports are required for specific scan.")
        command.extend(["-p", ports, target])
    elif scan_choice == "Aggressive":
        command.extend(["-A", target])
    else:
        raise ValueError(f"Unknown scan choice: {scan_choice}")

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        universal_newlines=True,
    )

    line_count = 0
    assert process.stdout is not None  # for type checkers
    for raw_line in iter(process.stdout.readline, ""):
        line = raw_line.rstrip("\n")
        line_count += 1
        if progress_cb:
            progress_cb(line_count)
        yield line
    process.wait()
    return process.returncode


def _inject_theme() -> None:
    """Apply custom dark cybersecurity theme."""
    st.set_page_config(page_title="VulnScanner Pro", layout="wide")
    st.markdown(
        """
        <style>
            @import url('https://fonts.googleapis.com/css2?family=Roboto+Mono:wght@400;600;700&display=swap');
            body {
                background: #0a0a0a;
                color: #e5e5e5;
                font-family: 'Roboto Mono', monospace;
            }
            .main {background: radial-gradient(circle at 10% 20%, #111 0%, #0a0a0a 30%);}
            .stApp {background: #0a0a0a;}
            h1, h2, h3, h4, h5, h6 {color: #ff4444;}
            .glow-title {
                font-size: 2.6rem;
                letter-spacing: 0.12em;
                text-shadow: 0 0 15px rgba(255, 68, 68, 0.6);
            }
            .card {
                padding: 1.2rem 1.4rem;
                border-radius: 12px;
                background: linear-gradient(135deg, rgba(25,25,25,0.9), rgba(15,15,15,0.95));
                border: 1px solid rgba(255,68,68,0.15);
                box-shadow: 0 12px 35px rgba(0,0,0,0.4);
            }
            .red-accent {color: #ff4444;}
            .stButton>button {
                width: 100%;
                border-radius: 8px;
                background: #ff4444;
                color: #0a0a0a;
                border: none;
                font-weight: 700;
            }
            .stButton>button:hover {background: #ff6666;}
            .console {
                background: #0e0e0e;
                border: 1px solid rgba(255,68,68,0.2);
                border-radius: 10px;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _init_state() -> None:
    """Initialize session state defaults."""
    defaults = {
        "is_admin": False,
        "ping_status": None,
        "ping_output": "",
        "scan_history": [],
        "last_output": "",
        "last_status": "",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _render_sidebar() -> None:
    """Sidebar with quick info and scan history."""
    with st.sidebar:
        st.markdown("### Quick Info")
        st.write("• Ensure Nmap path is reachable.")
        st.write("• Run as Administrator for full capability.")
        st.write("• Aggressive scans may take longer.")

        st.markdown("---")
        st.markdown("### Scan History")
        if st.session_state["scan_history"]:
            for entry in reversed(st.session_state["scan_history"]):
                st.markdown(
                    f"**{entry['timestamp']}** — {entry['target']} ({entry['scan']}) "
                    f"→ {'✅' if entry['success'] else '⚠️'}"
                )
        else:
            st.caption("No scans yet.")

        if st.button("Clear History"):
            st.session_state["scan_history"].clear()
            st.success("History cleared.")


def _admin_check_section() -> None:
    """Admin permission check card."""
    st.markdown("#### Admin Permission")
    if st.button("Check Admin Privileges"):
        st.session_state["is_admin"] = check_permissions()
        if st.session_state["is_admin"]:
            st.success("Administrator privileges confirmed.")
        else:
            st.error("Administrator privileges not detected. Run as admin for full access.")


def _ping_section(target: str) -> None:
    """Ping test card."""
    st.markdown("#### Ping Test")
    if st.button("Run Ping Test", disabled=not target):
        with st.spinner("Pinging target..."):
            ok, output = ping_target(target)
        st.session_state["ping_status"] = ok
        st.session_state["ping_output"] = output
        if ok:
            st.success("Target is reachable.")
        else:
            st.error("Ping failed.")
        st.code(output, language="bash")


def _scan_output_section(target: str, scan_choice: str, ports: str) -> None:
    """Execute scan and render live output."""
    console_placeholder = st.empty()
    status_placeholder = st.empty()
    progress_bar = st.progress(0)
    lines: List[str] = []
    progress_value = {"val": 0.02}

    def _progress_cb(count: int) -> None:
        # Heuristic progress to keep UI active while Nmap runs
        progress_value["val"] = min(0.95, progress_value["val"] + 0.015)
        progress_bar.progress(progress_value["val"])
        status_placeholder.info(f"Scanning... {count} lines received")

    start_time = time.time()
    return_code = 1
    try:
        for line in port_scanning(target, scan_choice, ports, progress_cb=_progress_cb):
            lines.append(line)
            console_placeholder.code("\n".join(lines[-400:]), language="bash")
        return_code = 0
    except FileNotFoundError as exc:
        status_placeholder.error(str(exc))
        return
    except ValueError as exc:
        status_placeholder.error(str(exc))
        return
    except Exception as exc:  # pragma: no cover - defensive guard
        status_placeholder.error(f"Scan error: {exc}")
        return

    duration = time.time() - start_time
    progress_bar.progress(1.0)
    success = return_code == 0
    summary = f"Completed in {duration:.1f}s with code {return_code}"
    st.session_state["last_output"] = "\n".join(lines)
    st.session_state["last_status"] = summary
    status_placeholder.success(summary if success else f"Scan finished with code {return_code}")

    st.session_state["scan_history"].append(
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "target": target,
            "scan": scan_choice if scan_choice != "Specific" else f"Specific ({ports})",
            "success": success,
        }
    )

    with st.expander("Scan Results", expanded=True):
        st.code("\n".join(lines), language="bash")
    with st.expander("Summary"):
        st.write(
            {
                "target": target,
                "scan_type": scan_choice,
                "ports": ports if ports else "N/A",
                "return_code": return_code,
                "duration_sec": round(duration, 2),
            }
        )

    st.download_button(
        "Export Results (TXT)",
        data=st.session_state["last_output"],
        file_name=f"scan_{target.replace(':', '_')}_{int(time.time())}.txt",
        mime="text/plain",
        use_container_width=True,
    )


def _app() -> None:
    _inject_theme()
    _init_state()
    _render_sidebar()

    st.markdown('<div class="glow-title">VULNSCANNER PRO</div>', unsafe_allow_html=True)

    with st.container():
        st.markdown('<div class="card">', unsafe_allow_html=True)
        target = st.text_input("Target IP / Hostname", placeholder="e.g., 192.168.1.1 or scanme.nmap.org")
        _admin_check_section()
        _ping_section(target)

        st.markdown("#### Scan Options")
        scan_choice = st.selectbox(
            "Scan Type",
            ("Common Ports", "All 65535", "Specific", "Aggressive"),
        )
        port_field = ""
        if scan_choice == "Specific":
            port_field = st.text_input("Ports (comma or range, e.g., 22,80,443 or 1-1024)")

        st.markdown("---")
        start_disabled = not target
        if not st.session_state["is_admin"]:
            st.warning("Run admin check before scanning.")
            start_disabled = True

        if st.button("START SCAN", type="primary", disabled=start_disabled):
            _scan_output_section(target.strip(), scan_choice, port_field.strip())

        st.markdown("</div>", unsafe_allow_html=True)


if __name__ == "__main__":
    try:
        _app()
    except SystemExit:
        sys.exit(0)
