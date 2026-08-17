from __future__ import annotations

import os
import queue
import threading
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Optional

from scapy.all import PcapWriter, sniff

from sniffer import (
    SUPPORTED_FILTERS,
    analyze_pcap,
    export_csv,
    export_json,
    packet_matches_filter,
    packet_summary,
)


# ============================================================================
# UI CONFIGURATION
# ============================================================================

APP_TITLE = "CodeAlpha Basic Network Sniffer"
APP_SUBTITLE = "Educational network traffic capture and packet analysis"

BG = "#0b1220"
PANEL = "#111827"
PANEL_LIGHT = "#172033"
BORDER = "#263247"

TEXT = "#f8fafc"
MUTED = "#94a3b8"

ACCENT = "#38bdf8"
SUCCESS = "#22c55e"
WARNING = "#f59e0b"
DANGER = "#ef4444"

WINDOW_SIZE = "1400x900"
MIN_WINDOW_WIDTH = 1100
MIN_WINDOW_HEIGHT = 720


# ============================================================================
# GUI APPLICATION
# ============================================================================

class NetworkSnifferGUI:
    """
    Desktop interface for the CodeAlpha Basic Network Sniffer.

    The GUI runs on Tkinter's main thread while Scapy capture and offline
    PCAP analysis run in background worker threads. Worker threads never
    modify Tkinter widgets directly; results are sent through a queue.
    """

    def __init__(self, root: tk.Tk) -> None:
        self.root = root

        self.root.title(APP_TITLE)
        self.root.geometry(WINDOW_SIZE)
        self.root.minsize(MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
        self.root.configure(bg=BG)

        # ------------------------------------------------------------------
        # Operation state
        # ------------------------------------------------------------------

        self.capture_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.packet_queue: queue.Queue[dict[str, Any]] = queue.Queue()

        # Snapshot of the selected filter used by the current worker.
        # This avoids reading Tkinter variables from background threads.
        self.active_filter = "ALL"

        # LIVE / OFFLINE / READY
        self.mode = "READY"

        # ------------------------------------------------------------------
        # Packet storage
        # ------------------------------------------------------------------

        # Treeview item ID -> analyzed packet record.
        self.packet_records: dict[str, dict[str, Any]] = {}

        # Raw packets captured during the current live session.
        self.raw_packets: list[Any] = []

        self.current_pcap_path: Optional[Path] = None

        # ------------------------------------------------------------------
        # Statistics
        # ------------------------------------------------------------------

        self.packet_count = 0
        self.filtered_packet_count = 0

        self.protocol_counts: dict[str, int] = {
            protocol: 0
            for protocol in SUPPORTED_FILTERS
            if protocol != "ALL"
        }

        # ------------------------------------------------------------------
        # Build UI
        # ------------------------------------------------------------------

        self._configure_styles()
        self._build_interface()

        self._queue_poll_id = self.root.after(
            100,
            self._process_packet_queue,
        )

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self._on_close,
        )

    # ========================================================================
    # STYLES
    # ========================================================================

    def _configure_styles(self) -> None:
        style = ttk.Style()

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Treeview",
            background=PANEL,
            foreground=TEXT,
            fieldbackground=PANEL,
            rowheight=30,
            borderwidth=0,
            font=("Segoe UI", 10),
        )

        style.configure(
            "Treeview.Heading",
            background=PANEL_LIGHT,
            foreground=TEXT,
            font=("Segoe UI Semibold", 10),
            relief="flat",
        )

        style.map(
            "Treeview",
            background=[("selected", "#164e63")],
            foreground=[("selected", TEXT)],
        )

        style.configure(
            "TCombobox",
            fieldbackground=PANEL,
            background=PANEL,
            foreground=TEXT,
            arrowcolor=TEXT,
        )

    # ========================================================================
    # MAIN INTERFACE
    # ========================================================================

    def _build_interface(self) -> None:
        # ------------------------------------------------------------------
        # Header
        # ------------------------------------------------------------------

        header = tk.Frame(
            self.root,
            bg=BG,
            padx=22,
            pady=16,
        )
        header.pack(fill="x")

        tk.Label(
            header,
            text=APP_TITLE,
            bg=BG,
            fg=TEXT,
            font=("Segoe UI Semibold", 22),
        ).pack(side="left")

        self.status_label = tk.Label(
            header,
            text="● READY",
            bg=BG,
            fg=SUCCESS,
            font=("Segoe UI Semibold", 11),
        )
        self.status_label.pack(side="right")

        tk.Label(
            header,
            text=APP_SUBTITLE,
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(2, 0))

        # ------------------------------------------------------------------
        # Control panel
        # ------------------------------------------------------------------

        controls = tk.Frame(
            self.root,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        controls.pack(
            fill="x",
            padx=20,
            pady=(0, 8),
        )

        tk.Label(
            controls,
            text="Protocol Filter",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
        ).pack(side="left")

        self.filter_var = tk.StringVar(value="ALL")

        filter_values = [
            "ALL",
            *sorted(
                protocol
                for protocol in SUPPORTED_FILTERS
                if protocol != "ALL"
            ),
        ]

        self.filter_combo = ttk.Combobox(
            controls,
            textvariable=self.filter_var,
            values=filter_values,
            state="readonly",
            width=10,
        )
        self.filter_combo.pack(
            side="left",
            padx=(8, 12),
        )
        self.filter_combo.bind(
            "<<ComboboxSelected>>",
            self._on_filter_changed,
        )

        # Start
        self.start_button = tk.Button(
            controls,
            text="▶  Start Capture",
            command=self.start_capture,
            bg=SUCCESS,
            fg="white",
            activebackground="#16a34a",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
        )
        self.start_button.pack(
            side="left",
            padx=(0, 6),
        )

        # Stop
        self.stop_button = tk.Button(
            controls,
            text="■  Stop",
            command=self.stop_current_operation,
            bg=DANGER,
            fg="white",
            activebackground="#dc2626",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
            state="disabled",
        )
        self.stop_button.pack(
            side="left",
            padx=(0, 6),
        )

        # Open PCAP
        self.open_button = tk.Button(
            controls,
            text="📂  Open PCAP",
            command=self.open_pcap,
            bg="#2563eb",
            fg="white",
            activebackground="#1d4ed8",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
        )
        self.open_button.pack(
            side="left",
            padx=(0, 6),
        )

        # Save PCAP
        self.save_pcap_button = tk.Button(
            controls,
            text="💾  Save PCAP",
            command=self.save_pcap,
            bg="#7c3aed",
            fg="white",
            activebackground="#6d28d9",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
            state="disabled",
        )
        self.save_pcap_button.pack(
            side="left",
            padx=(0, 6),
        )

        # CSV
        self.export_csv_button = tk.Button(
            controls,
            text="CSV",
            command=self.export_csv_file,
            bg="#0f766e",
            fg="white",
            activebackground="#115e59",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
            state="disabled",
        )
        self.export_csv_button.pack(
            side="left",
            padx=(0, 6),
        )

        # JSON
        self.export_json_button = tk.Button(
            controls,
            text="JSON",
            command=self.export_json_file,
            bg="#0f766e",
            fg="white",
            activebackground="#115e59",
            activeforeground="white",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
            state="disabled",
        )
        self.export_json_button.pack(side="left")

        # Right-side information
        self.packet_count_label = tk.Label(
            controls,
            text="Packets: 0",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI Semibold", 10),
        )
        self.packet_count_label.pack(side="right")

        self.file_label = tk.Label(
            controls,
            text="Live capture mode",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
        )
        self.file_label.pack(
            side="right",
            padx=(0, 18),
        )

        # ------------------------------------------------------------------
        # Main content
        # ------------------------------------------------------------------

        main = tk.Frame(
            self.root,
            bg=BG,
        )
        main.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 20),
        )

        # ------------------------------------------------------------------
        # Packet table
        # ------------------------------------------------------------------

        table_frame = tk.Frame(
            main,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        table_frame.pack(
            fill="both",
            expand=True,
        )

        columns = (
            "time",
            "source",
            "destination",
            "protocol",
            "ports",
            "length",
            "ttl",
        )

        self.packet_table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
        )

        headings = {
            "time": "Time",
            "source": "Source",
            "destination": "Destination",
            "protocol": "Protocol",
            "ports": "Ports",
            "length": "Length",
            "ttl": "TTL",
        }

        widths = {
            "time": 85,
            "source": 200,
            "destination": 200,
            "protocol": 85,
            "ports": 125,
            "length": 80,
            "ttl": 70,
        }

        for column in columns:
            self.packet_table.heading(
                column,
                text=headings[column],
            )
            self.packet_table.column(
                column,
                width=widths[column],
                anchor="center",
            )

        vertical_scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.packet_table.yview,
        )
        horizontal_scrollbar = ttk.Scrollbar(
            table_frame,
            orient="horizontal",
            command=self.packet_table.xview,
        )

        self.packet_table.configure(
            yscrollcommand=vertical_scrollbar.set,
            xscrollcommand=horizontal_scrollbar.set,
        )

        self.packet_table.pack(
            side="left",
            fill="both",
            expand=True,
        )
        vertical_scrollbar.pack(
            side="right",
            fill="y",
        )
        horizontal_scrollbar.pack(
            side="bottom",
            fill="x",
        )

        self.packet_table.bind(
            "<<TreeviewSelect>>",
            self._show_packet_details,
        )

        # ------------------------------------------------------------------
        # Bottom section
        # ------------------------------------------------------------------

        bottom = tk.Frame(
            main,
            bg=BG,
        )
        bottom.pack(
            fill="both",
            pady=(12, 0),
        )

        # Packet details
        details_frame = tk.Frame(
            bottom,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        details_frame.pack(
            side="left",
            fill="both",
            expand=True,
        )

        tk.Label(
            details_frame,
            text="Packet Details",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI Semibold", 11),
        ).pack(anchor="w")

        details_container = tk.Frame(
            details_frame,
            bg=PANEL,
        )
        details_container.pack(
            fill="both",
            expand=True,
            pady=(8, 0),
        )

        self.details_text = tk.Text(
            details_container,
            height=12,
            bg=PANEL,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            wrap="word",
            font=("Consolas", 9),
            padx=6,
            pady=4,
        )

        details_scroll = ttk.Scrollbar(
            details_container,
            orient="vertical",
            command=self.details_text.yview,
        )
        self.details_text.configure(
            yscrollcommand=details_scroll.set,
        )

        self.details_text.pack(
            side="left",
            fill="both",
            expand=True,
        )
        details_scroll.pack(
            side="right",
            fill="y",
        )

        self.details_text.configure(
            state="disabled",
        )

        # Statistics
        statistics_frame = tk.Frame(
            bottom,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=14,
            pady=12,
            width=290,
        )
        statistics_frame.pack(
            side="right",
            fill="both",
            padx=(12, 0),
        )
        statistics_frame.pack_propagate(False)

        tk.Label(
            statistics_frame,
            text="Protocol Statistics",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI Semibold", 11),
        ).pack(anchor="w")

        self.statistics_text = tk.Text(
            statistics_frame,
            height=12,
            width=30,
            bg=PANEL,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Consolas", 9),
        )
        self.statistics_text.pack(
            fill="both",
            expand=True,
            pady=(8, 0),
        )
        self.statistics_text.configure(
            state="disabled",
        )

        self._clear_packet_details()
        self._update_statistics()
        self._update_export_buttons()

    # ========================================================================
    # STATE / RESET
    # ========================================================================

    def _reset_view(self) -> None:
        self.packet_table.delete(
            *self.packet_table.get_children()
        )

        self.packet_records.clear()
        self.raw_packets.clear()

        self.packet_count = 0
        self.filtered_packet_count = 0

        for protocol in self.protocol_counts:
            self.protocol_counts[protocol] = 0

        self.packet_count_label.config(
            text="Packets: 0"
        )

        self._clear_packet_details()
        self._update_statistics()
        self._update_export_buttons()

    def _set_status(
        self,
        text: str,
        color: str,
    ) -> None:
        self.status_label.config(
            text=text,
            fg=color,
        )

    def _is_worker_running(self) -> bool:
        return bool(
            self.capture_thread
            and self.capture_thread.is_alive()
        )

    # ========================================================================
    # LIVE CAPTURE
    # ========================================================================

    def start_capture(self) -> None:
        if self._is_worker_running():
            return

        self.stop_event.clear()

        self.active_filter = self.filter_var.get().upper()

        self._reset_view()

        self.mode = "LIVE"
        self.current_pcap_path = None

        self.file_label.config(
            text="Live capture mode"
        )

        self._set_status(
            "● CAPTURING",
            ACCENT,
        )

        self.start_button.config(
            state="disabled"
        )
        self.open_button.config(
            state="disabled"
        )
        self.stop_button.config(
            state="normal"
        )

        self.capture_thread = threading.Thread(
            target=self._capture_packets,
            name="live-capture",
            daemon=True,
        )
        self.capture_thread.start()

    def _capture_packets(self) -> None:
        try:
            sniff(
                prn=self._packet_callback,
                store=False,
                stop_filter=self._capture_stop_filter,
            )

            self.packet_queue.put(
                {
                    "type": "live_complete",
                }
            )

        except Exception as exc:
            self.packet_queue.put(
                {
                    "type": "error",
                    "message": str(exc),
                }
            )
        finally:
            self.packet_queue.put(
                {
                    "type": "stopped",
                }
            )

    def _capture_stop_filter(
        self,
        _packet: Any,
    ) -> bool:
        return self.stop_event.is_set()

    def _packet_callback(
        self,
        packet: Any,
    ) -> None:
        if self.stop_event.is_set():
            return

        # Keep raw packets independent of the active display filter so
        # Save PCAP preserves the complete live capture.
        self.raw_packets.append(packet)

        try:
            if not packet_matches_filter(
                packet,
                self.active_filter,
            ):
                return

            info = packet_summary(packet)

            self.packet_queue.put(
                {
                    "type": "packet",
                    "data": info,
                }
            )

        except Exception as exc:
            self.packet_queue.put(
                {
                    "type": "error",
                    "message": str(exc),
                }
            )

    # ========================================================================
    # PCAP / OFFLINE ANALYSIS
    # ========================================================================

    def open_pcap(self) -> None:
        if self._is_worker_running():
            messagebox.showwarning(
                "Operation Active",
                (
                    "Stop the current operation before "
                    "opening a capture file."
                ),
                parent=self.root,
            )
            return

        file_path = filedialog.askopenfilename(
            parent=self.root,
            title="Open Network Capture",
            filetypes=[
                (
                    "Network capture files",
                    "*.pcap *.pcapng *.cap",
                ),
                (
                    "PCAP files",
                    "*.pcap",
                ),
                (
                    "PCAPNG files",
                    "*.pcapng",
                ),
                (
                    "CAP files",
                    "*.cap",
                ),
                (
                    "All files",
                    "*.*",
                ),
            ],
        )

        if not file_path:
            return

        self.stop_event.clear()
        self.active_filter = self.filter_var.get().upper()

        self._reset_view()

        self.mode = "OFFLINE"
        self.current_pcap_path = Path(file_path)

        self.file_label.config(
            text=f"Offline: {os.path.basename(file_path)}"
        )

        self._set_status(
            "● ANALYZING PCAP",
            ACCENT,
        )

        self.start_button.config(
            state="disabled"
        )
        self.open_button.config(
            state="disabled"
        )
        self.stop_button.config(
            state="normal"
        )

        self.capture_thread = threading.Thread(
            target=self._analyze_pcap_thread,
            args=(file_path, self.active_filter),
            name="pcap-analysis",
            daemon=True,
        )
        self.capture_thread.start()

    def _analyze_pcap_thread(
        self,
        file_path: str,
        protocol_filter: str,
    ) -> None:
        try:
            result = analyze_pcap(
                file_path=file_path,
                protocol_filter=protocol_filter,
                packet_callback=self._queue_offline_packet,
                stop_event=self.stop_event,
            )

            self.packet_queue.put(
                {
                    "type": "pcap_complete",
                    "result": result,
                }
            )

        except Exception as exc:
            self.packet_queue.put(
                {
                    "type": "error",
                    "message": str(exc),
                }
            )
        finally:
            self.packet_queue.put(
                {
                    "type": "stopped",
                }
            )

    def _queue_offline_packet(
        self,
        info: dict[str, Any],
    ) -> None:
        self.packet_queue.put(
            {
                "type": "packet",
                "data": info,
            }
        )

    # ========================================================================
    # QUEUE / WORKER RESULT PROCESSING
    # ========================================================================

    def _process_packet_queue(self) -> None:
        try:
            while True:
                item = self.packet_queue.get_nowait()
                item_type = item.get("type")

                if item_type == "packet":
                    self._add_packet(item["data"])

                elif item_type == "live_complete":
                    self._live_capture_completed()

                elif item_type == "pcap_complete":
                    self._pcap_completed(item["result"])

                elif item_type == "stopped":
                    self._operation_finished()

                elif item_type == "error":
                    self._show_error(item["message"])

        except queue.Empty:
            pass

        try:
            self._queue_poll_id = self.root.after(
                100,
                self._process_packet_queue,
            )
        except tk.TclError:
            pass

    def _operation_finished(self) -> None:
        self.start_button.config(
            state="normal"
        )
        self.open_button.config(
            state="normal"
        )
        self.stop_button.config(
            state="disabled"
        )

        self._update_export_buttons()

        current_status = self.status_label.cget("text")

        if current_status in {
            "● CAPTURING",
            "● STOPPING...",
            "● STOPPING PCAP...",
        }:
            self._set_status(
                "● READY",
                SUCCESS,
            )

    def _live_capture_completed(self) -> None:
        self._update_export_buttons()

    def _pcap_completed(
        self,
        result: dict[str, Any],
    ) -> None:
        if result.get("cancelled"):
            self._set_status(
                "● PCAP STOPPED",
                WARNING,
            )
            return

        filename = os.path.basename(
            result["file_path"]
        )

        self.file_label.config(
            text=(
                f"Offline: {filename} | "
                f"Total: {result['total_packets']}"
            )
        )

        self.packet_count_label.config(
            text=(
                f"Packets: "
                f"{result['displayed_packets']}"
            )
        )

        self._set_status(
            "● PCAP COMPLETE",
            SUCCESS,
        )

        self._update_export_buttons()

    # ========================================================================
    # STOP
    # ========================================================================

    def stop_current_operation(self) -> None:
        if not self._is_worker_running():
            return

        self.stop_event.set()

        if self.mode == "OFFLINE":
            self._set_status(
                "● STOPPING PCAP...",
                WARNING,
            )
        else:
            self._set_status(
                "● STOPPING...",
                WARNING,
            )

    # ========================================================================
    # PACKET TABLE / DETAILS
    # ========================================================================

    def _add_packet(
        self,
        info: dict[str, Any],
    ) -> None:
        self.packet_count += 1
        self.filtered_packet_count += 1

        protocol = info.get(
            "protocol",
            "Unknown",
        )

        if protocol in self.protocol_counts:
            self.protocol_counts[protocol] += 1

        ports = ""

        if (
            info.get("source_port") is not None
            and info.get("destination_port") is not None
        ):
            ports = (
                f"{info['source_port']} → "
                f"{info['destination_port']}"
            )

        timestamp = str(
            info.get("timestamp", "")
        )

        time_display = (
            timestamp.split(" ", 1)[1]
            if " " in timestamp
            else timestamp
        )

        item_id = self.packet_table.insert(
            "",
            "end",
            values=(
                time_display,
                info.get("source", "N/A"),
                info.get("destination", "N/A"),
                protocol,
                ports,
                info.get("length", "N/A"),
                info.get("ttl", "N/A"),
            ),
        )

        self.packet_records[item_id] = info

        self.packet_table.selection_set(item_id)
        self.packet_table.see(item_id)

        self.packet_count_label.config(
            text=f"Packets: {self.packet_count}"
        )

        self._update_statistics()
        self._update_export_buttons()

    def _show_packet_details(
        self,
        _event: Any,
    ) -> None:
        selected = self.packet_table.selection()

        if not selected:
            return

        packet_info = self.packet_records.get(
            selected[0]
        )

        if packet_info is None:
            return

        source_port = packet_info.get(
            "source_port"
        )
        destination_port = packet_info.get(
            "destination_port"
        )

        details = (
            "PACKET DETAILS\n"
            "────────────────────────────────────────\n\n"
            f"Timestamp:          "
            f"{packet_info.get('timestamp', 'N/A')}\n"
            f"Source IP:          "
            f"{packet_info.get('source', 'N/A')}\n"
            f"Destination IP:     "
            f"{packet_info.get('destination', 'N/A')}\n"
            f"Protocol:           "
            f"{packet_info.get('protocol', 'Unknown')}\n"
            f"Source Port:        "
            f"{source_port if source_port is not None else 'N/A'}\n"
            f"Destination Port:   "
            f"{destination_port if destination_port is not None else 'N/A'}\n"
            f"Packet Length:      "
            f"{packet_info.get('length', 'N/A')} bytes\n"
            f"TTL / Hop Limit:    "
            f"{packet_info.get('ttl', 'N/A')}\n\n"
            "PAYLOAD (HEX)\n"
            "────────────────────────────────────────\n"
            f"{packet_info.get('payload_hex', 'No payload')}\n\n"
            "PAYLOAD (TEXT)\n"
            "────────────────────────────────────────\n"
            f"{packet_info.get('payload_text', 'No payload')}"
        )

        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("1.0", details)
        self.details_text.configure(state="disabled")
        self.details_text.see("1.0")

    def _clear_packet_details(self) -> None:
        self.details_text.configure(
            state="normal"
        )
        self.details_text.delete(
            "1.0",
            "end",
        )
        self.details_text.insert(
            "1.0",
            "Select a captured packet to inspect its details.",
        )
        self.details_text.configure(
            state="disabled"
        )

    # ========================================================================
    # STATISTICS
    # ========================================================================

    def _update_statistics(self) -> None:
        total = sum(
            self.protocol_counts.values()
        )

        lines = [
            f"Displayed packets: {total}",
            "",
        ]

        for protocol in sorted(
            self.protocol_counts
        ):
            count = self.protocol_counts[protocol]

            percentage = (
                count / total * 100
                if total
                else 0.0
            )

            lines.append(
                f"{protocol:<8} "
                f"{count:>5} "
                f"({percentage:>5.1f}%)"
            )

        self.statistics_text.configure(
            state="normal"
        )
        self.statistics_text.delete(
            "1.0",
            "end",
        )
        self.statistics_text.insert(
            "1.0",
            "\n".join(lines),
        )
        self.statistics_text.configure(
            state="disabled"
        )

    # ========================================================================
    # EXPORT BUTTON STATE
    # ========================================================================

    def _update_export_buttons(self) -> None:
        has_records = bool(
            self.packet_records
        )

        # Save PCAP only makes sense for a completed/stopped live capture.
        live_worker_finished = (
            self.mode == "LIVE"
            and not self._is_worker_running()
        )

        self.export_csv_button.config(
            state="normal" if has_records else "disabled"
        )

        self.export_json_button.config(
            state="normal" if has_records else "disabled"
        )

        self.save_pcap_button.config(
            state=(
                "normal"
                if self.raw_packets and live_worker_finished
                else "disabled"
            )
        )

    # ========================================================================
    # SAVE PCAP
    # ========================================================================

    def save_pcap(self) -> None:
        if not self.raw_packets:
            messagebox.showwarning(
                "No Raw Packets",
                "There are no raw live packets available to save.",
                parent=self.root,
            )
            return

        if self.mode != "LIVE" or self._is_worker_running():
            messagebox.showwarning(
                "Capture Still Active",
                "Stop the live capture before saving the PCAP file.",
                parent=self.root,
            )
            return

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        suggested_name = (
            f"network_capture_{timestamp}.pcap"
        )

        file_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save Network Capture",
            defaultextension=".pcap",
            initialfile=suggested_name,
            filetypes=[
                ("PCAP files", "*.pcap"),
                ("All files", "*.*"),
            ],
        )

        if not file_path:
            return

        try:
            with PcapWriter(
                file_path,
                append=False,
                sync=True,
            ) as writer:
                for packet in self.raw_packets:
                    writer.write(packet)

            messagebox.showinfo(
                "PCAP Saved",
                (
                    "Capture saved successfully.\n\n"
                    f"Packets: {len(self.raw_packets)}\n\n"
                    f"File:\n{file_path}"
                ),
                parent=self.root,
            )

        except Exception as exc:
            messagebox.showerror(
                "PCAP Save Error",
                str(exc),
                parent=self.root,
            )

    # ========================================================================
    # CSV EXPORT
    # ========================================================================

    def export_csv_file(self) -> None:
        records = list(
            self.packet_records.values()
        )

        if not records:
            messagebox.showwarning(
                "No Data",
                "There are no analyzed packets to export.",
                parent=self.root,
            )
            return

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        file_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export Packet Data as CSV",
            defaultextension=".csv",
            initialfile=(
                f"packet_analysis_{timestamp}.csv"
            ),
            filetypes=[
                ("CSV files", "*.csv"),
                ("All files", "*.*"),
            ],
        )

        if not file_path:
            return

        try:
            export_csv(
                records,
                file_path,
            )

            messagebox.showinfo(
                "CSV Export Complete",
                (
                    "CSV exported successfully.\n\n"
                    f"Records: {len(records)}\n\n"
                    f"File:\n{file_path}"
                ),
                parent=self.root,
            )

        except Exception as exc:
            messagebox.showerror(
                "CSV Export Error",
                str(exc),
                parent=self.root,
            )

    # ========================================================================
    # JSON EXPORT
    # ========================================================================

    def export_json_file(self) -> None:
        records = list(
            self.packet_records.values()
        )

        if not records:
            messagebox.showwarning(
                "No Data",
                "There are no analyzed packets to export.",
                parent=self.root,
            )
            return

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        file_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export Packet Data as JSON",
            defaultextension=".json",
            initialfile=(
                f"packet_analysis_{timestamp}.json"
            ),
            filetypes=[
                ("JSON files", "*.json"),
                ("All files", "*.*"),
            ],
        )

        if not file_path:
            return

        try:
            export_json(
                records,
                file_path,
            )

            messagebox.showinfo(
                "JSON Export Complete",
                (
                    "JSON exported successfully.\n\n"
                    f"Records: {len(records)}\n\n"
                    f"File:\n{file_path}"
                ),
                parent=self.root,
            )

        except Exception as exc:
            messagebox.showerror(
                "JSON Export Error",
                str(exc),
                parent=self.root,
            )

    # ========================================================================
    # FILTER
    # ========================================================================

    def _on_filter_changed(
        self,
        _event: Any,
    ) -> None:
        selected_filter = self.filter_var.get().upper()

        # In offline mode, apply the new selection the next time a PCAP
        # is opened. Do not touch the running worker from the UI callback.
        if self.mode == "OFFLINE":
            self._set_status(
                f"● FILTER: {selected_filter}",
                ACCENT,
            )
            return

        # If no worker is active, just update the status.
        if not self._is_worker_running():
            self._set_status(
                f"● FILTER: {selected_filter}",
                ACCENT,
            )
            return

        # Stop the current capture. The current capture keeps its existing
        # filter; the next capture will use the newly selected filter.
        self._set_status(
            f"● FILTER: {selected_filter}",
            ACCENT,
        )

        self.stop_event.set()

        self.root.after(
            100,
            self._restart_capture_after_filter_change,
        )

    def _restart_capture_after_filter_change(self) -> None:
        if self._is_worker_running():
            self.root.after(
                100,
                self._restart_capture_after_filter_change,
            )
            return

        self.start_capture()

    # ========================================================================
    # ERROR HANDLING
    # ========================================================================

    def _show_error(
        self,
        message: str,
    ) -> None:
        self._set_status(
            "● ERROR",
            DANGER,
        )

        self.start_button.config(
            state="normal"
        )
        self.open_button.config(
            state="normal"
        )
        self.stop_button.config(
            state="disabled"
        )

        self._update_export_buttons()

        messagebox.showerror(
            "Network Sniffer Error",
            message,
            parent=self.root,
        )

    # ========================================================================
    # CLOSE
    # ========================================================================

    def _on_close(self) -> None:
        self.stop_event.set()

        try:
            if self._queue_poll_id is not None:
                self.root.after_cancel(
                    self._queue_poll_id
                )
        except (tk.TclError, AttributeError):
            pass

        try:
            self.root.destroy()
        except tk.TclError:
            pass


# ============================================================================
# MAIN
# ============================================================================

def main() -> None:
    root = tk.Tk()
    NetworkSnifferGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()