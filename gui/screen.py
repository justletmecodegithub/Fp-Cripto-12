"""Pemutar di browser. Data operasi hanya dikirim sebagai teks, terpisah dari kode."""
from pathlib import Path

import streamlit as st


def asset(ext):
    return Path(__file__).with_name(f"terminal.{ext}").read_text(encoding="utf-8")


terminal = st.components.v2.component("ecsign_terminal", html=asset("html"),
                                      css=asset("css"), js=asset("js"))


def show(title, command, steps):
    terminal(data={"title": title, "command": command, "steps": steps})
