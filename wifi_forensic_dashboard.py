import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import serial
import serial.tools.list_ports
import threading
import queue
import json
import csv
import hashlib
import os
import time
from datetime import datetime, timezone
from collections import defaultdict, deque

# Matplotlib provides the live 2D line graph.
try:
    import matplotlib
    matplotlib.use("TkAgg")
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    MATPLOTLIB_AVAILABLE = True
except Exception:
    MATPLOTLIB_AVAILABLE = False


# ============================================================
# WI-FI FORENSIC MONITORING SYSTEM
# ESP32-S3 | Host-side evidence storage | Scan-only compatible
# ============================================================

APP_NAME = "Wi-Fi Forensic Monitoring System"
BAUD_RATE = 115200
RSSI_CHANGE_THRESHOLD = 8       # dB; avoids logging tiny fluctuations
GRAPH_HISTORY = 30              # last 30 completed scans
MAX_INCIDENT_ROWS = 2000

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR) if os.path.basename(BASE_DIR).lower() == "application" else BASE_DIR
EVIDENCE_DIR = os.path.join(PROJECT_DIR, "evidence")
REPORT_DIR = os.path.join(PROJECT_DIR, "reports")
os.makedirs(EVIDENCE_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

OBSERVATION_FILE = os.path.join(EVIDENCE_DIR, "wifi_observations.csv")
INCIDENT_FILE = os.path.join(EVIDENCE_DIR, "incident_logs.csv")
MANIFEST_FILE = os.path.join(EVIDENCE_DIR, "integrity_manifest.json")
INTEGRITY_REPORT = os.path.join(EVIDENCE_DIR, "integrity_report.txt")
ANALYSIS_REPORT = os.path.join(REPORT_DIR, "analysis_report.txt")

OBSERVATION_HEADERS = [
    "timestamp", "scan_number", "uptime_ms", "ssid", "bssid",
    "rssi", "channel", "security"
]
INCIDENT_HEADERS = [
    "event_id", "timestamp", "scan_number", "event_type", "status",
    "ssid", "bssid", "rssi", "details"
]


def current_time():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def ensure_csv(path, headers):
    """Create a CSV or upgrade the earlier project CSV schema safely."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        with open(path, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(headers)
        return

    try:
        with open(path, "r", newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            old_headers = reader.fieldnames or []
            if old_headers == headers:
                return
            old_rows = list(reader)

        # Preserve old records while adding new columns.
        temp_path = path + ".upgrade.tmp"
        with open(temp_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()
            for row in old_rows:
                writer.writerow({key: row.get(key, "") for key in headers})
        os.replace(temp_path, path)
    except Exception as exc:
        raise RuntimeError(f"Could not prepare evidence CSV {path}: {exc}")


def initialize_csv():
    ensure_csv(OBSERVATION_FILE, OBSERVATION_HEADERS)
    ensure_csv(INCIDENT_FILE, INCIDENT_HEADERS)


initialize_csv()


def append_csv(path, row, headers):
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writerow({key: row.get(key, "") for key in headers})


def calculate_sha256(filepath):
    digest = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_integrity(filepath):
    digest = calculate_sha256(filepath)
    manifest = {}
    if os.path.exists(MANIFEST_FILE):
        try:
            with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except (json.JSONDecodeError, OSError):
            manifest = {}

    manifest[os.path.abspath(filepath)] = {
        "sha256": digest,
        "generated_at": current_time(),
        "file_size_bytes": os.path.getsize(filepath)
    }
    with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=4)

    with open(INTEGRITY_REPORT, "a", encoding="utf-8") as f:
        f.write(
            f"\nTime: {current_time()}\nFile: {filepath}\n"
            f"SHA-256: {digest}\n{'-' * 60}\n"
        )
    return digest


def verify_integrity(filepath):
    if not os.path.exists(MANIFEST_FILE):
        raise FileNotFoundError("No integrity manifest found. Generate a baseline hash first.")
    with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    entry = manifest.get(os.path.abspath(filepath))
    if entry is None:
        return False, None, None

    # Supports both the older manifest format (plain hash) and this version.
    original = entry.get("sha256") if isinstance(entry, dict) else entry
    current = calculate_sha256(filepath)
    return original == current, original, current


class WiFiForensicDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("1450x900")
        self.root.minsize(1120, 720)
        self.root.configure(bg="#E9EEF4")

        self.serial_connection = None
        self.serial_thread = None
        self.serial_running = False
        self.data_queue = queue.Queue()
        self.closing = False

        self.total_scans = 0
        self.total_networks = 0
        self.total_incidents = 0
        self.current_aps = {}
        self.previous_aps = None
        self.current_scan = {}
        self.scan_number = 0
        self.scan_in_progress = False
        self.scan_error_active = False
        self.last_status = "SCAN-ONLY MODE"
        self.last_scan_time = "Waiting for first scan"
        self.rssi_values = []
        self.rssi_history = defaultdict(lambda: deque(maxlen=GRAPH_HISTORY))
        self.scan_history = deque(maxlen=GRAPH_HISTORY)
        self.all_bssids = set()
        self.event_counter = 0
        self.search_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Disconnected")
        self.last_data_received = None

        self.create_styles()
        self.create_header()
        self.create_connection_panel()
        self.create_statistics()
        self.create_tabs()
        self.create_footer()

        self.root.after(150, self.process_queue)
        self.root.after(1000, self.update_clock_and_link_status)
        self.root.protocol("WM_DELETE_WINDOW", self.close_application)

    # ---------------------- UI styling ----------------------

    def create_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="white", foreground="#263445",
                        rowheight=27, fieldbackground="white",
                        font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background="#DCE5EF",
                        foreground="#243447", font=("Segoe UI", 9, "bold"))
        style.configure("TNotebook.Tab", padding=[16, 9],
                        font=("Segoe UI", 10, "bold"))
        style.configure("TButton", padding=7, font=("Segoe UI", 9, "bold"))

    def create_header(self):
        header = tk.Frame(self.root, bg="#172B43", height=88)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text="WI-FI FORENSIC MONITORING SYSTEM",
                 bg="#172B43", fg="white",
                 font=("Segoe UI", 20, "bold")).pack(anchor="w", padx=24, pady=(13, 2))
        tk.Label(header, text="Wireless & Network Forensics  |  ESP32-S3 Evidence Acquisition",
                 bg="#172B43", fg="#B9CADB",
                 font=("Segoe UI", 10)).pack(anchor="w", padx=26)

    def create_connection_panel(self):
        panel = tk.Frame(self.root, bg="white", padx=12, pady=10)
        panel.pack(fill="x", padx=14, pady=10)
        tk.Label(panel, text="DEVICE PORT", bg="white", fg="#172B43",
                 font=("Segoe UI", 9, "bold")).grid(row=0, column=0, padx=5)
        self.port_var = tk.StringVar(value="COM3")
        ttk.Entry(panel, textvariable=self.port_var, width=12).grid(row=0, column=1, padx=5)
        ttk.Button(panel, text="REFRESH PORTS", command=self.refresh_ports).grid(row=0, column=2, padx=5)
        self.connect_button = ttk.Button(panel, text="CONNECT ESP32", command=self.connect_device)
        self.connect_button.grid(row=0, column=3, padx=5)
        ttk.Button(panel, text="DISCONNECT", command=self.disconnect_device).grid(row=0, column=4, padx=5)
        self.connection_label = tk.Label(panel, text="● DISCONNECTED", fg="#C0392B",
                                         bg="white", font=("Segoe UI", 10, "bold"))
        self.connection_label.grid(row=0, column=5, padx=16)
        tk.Label(panel, text="Storage: LAPTOP", fg="#287A55", bg="white",
                 font=("Segoe UI", 9, "bold")).grid(row=0, column=6, padx=12)
        self.clock_label = tk.Label(panel, text="", fg="#667788", bg="white",
                                    font=("Segoe UI", 9))
        self.clock_label.grid(row=0, column=7, padx=8)

    def create_statistics(self):
        container = tk.Frame(self.root, bg="#E9EEF4")
        container.pack(fill="x", padx=14)
        self.stat_labels = {}
        cards = [("Unique APs Seen", "0"), ("Currently Visible", "0"),
                 ("Completed Scans", "0"), ("Recorded Events", "0")]
        for i, (name, value) in enumerate(cards):
            card = tk.Frame(container, bg="white", padx=14, pady=9,
                            highlightbackground="#D7E0EA", highlightthickness=1)
            card.grid(row=0, column=i, padx=5, pady=4, sticky="nsew")
            container.grid_columnconfigure(i, weight=1)
            tk.Label(card, text=name, bg="white", fg="#62758A",
                     font=("Segoe UI", 9)).pack(anchor="w")
            label = tk.Label(card, text=value, bg="white", fg="#172B43",
                             font=("Segoe UI", 22, "bold"))
            label.pack(anchor="w")
            self.stat_labels[name] = label

    def update_statistics(self):
        values = {
            "Unique APs Seen": self.total_networks,
            "Currently Visible": len(self.current_aps),
            "Completed Scans": self.total_scans,
            "Recorded Events": self.total_incidents
        }
        for name, value in values.items():
            self.stat_labels[name].config(text=str(value))

    def create_tabs(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=8)
        self.dashboard_tab = tk.Frame(self.notebook, bg="white")
        self.incident_tab = tk.Frame(self.notebook, bg="white")
        self.analysis_tab = tk.Frame(self.notebook, bg="white")
        self.evidence_tab = tk.Frame(self.notebook, bg="white")
        self.integrity_tab = tk.Frame(self.notebook, bg="white")
        for frame, title in [
            (self.dashboard_tab, "Live Monitoring"),
            (self.incident_tab, "Incident Logger"),
            (self.analysis_tab, "Data Analysis"),
            (self.evidence_tab, "Evidence Manager"),
            (self.integrity_tab, "Integrity Verification")
        ]:
            self.notebook.add(frame, text=title)
        self.create_monitoring_tab()
        self.create_incident_tab()
        self.create_analysis_tab()
        self.create_evidence_tab()
        self.create_integrity_tab()

    # ---------------------- Live monitoring ----------------------

    def create_monitoring_tab(self):
        top = tk.Frame(self.dashboard_tab, bg="white")
        top.pack(fill="x", padx=13, pady=(12, 5))
        tk.Label(top, text="LIVE WI-FI ACCESS POINT OBSERVATIONS",
                 bg="white", fg="#172B43",
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        tk.Label(top, text="Filter:", bg="white", fg="#526579").pack(side="left", padx=(25, 5))
        search = ttk.Entry(top, textvariable=self.search_var, width=28)
        search.pack(side="left")
        self.search_var.trace_add("write", lambda *_: self.refresh_ap_table())

        cols = ("SSID", "BSSID", "RSSI", "CHANNEL", "SECURITY", "LAST SEEN")
        table_frame = tk.Frame(self.dashboard_tab, bg="white")
        table_frame.pack(fill="both", expand=True, padx=12, pady=5)
        self.ap_tree = ttk.Treeview(table_frame, columns=cols, show="headings")
        widths = (220, 180, 90, 90, 140, 190)
        for col, width in zip(cols, widths):
            self.ap_tree.heading(col, text=col)
            self.ap_tree.column(col, width=width, anchor="center")
        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.ap_tree.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.ap_tree.xview)
        self.ap_tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.ap_tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        self.scan_label = tk.Label(self.dashboard_tab, text="Waiting for ESP32 observations...",
                                   bg="white", fg="#62758A", font=("Segoe UI", 9))
        self.scan_label.pack(anchor="w", padx=14, pady=8)

    def refresh_ap_table(self):
        if not hasattr(self, "ap_tree"):
            return
        for item in self.ap_tree.get_children():
            self.ap_tree.delete(item)
        query = self.search_var.get().strip().lower()
        for bssid, data in sorted(self.current_aps.items(),
                                  key=lambda item: (item[1].get("ssid", "").lower(), item[0])):
            ssid = data.get("ssid") or "[Hidden / blank SSID]"
            values = (
                ssid, bssid, data.get("rssi", ""), data.get("channel", ""),
                data.get("security", ""), data.get("last_seen", "")
            )
            if query and query not in " ".join(map(str, values)).lower():
                continue
            self.ap_tree.insert("", "end", values=values)

    # ---------------------- Incident logger ----------------------

    def create_incident_tab(self):
        toolbar = tk.Frame(self.incident_tab, bg="white")
        toolbar.pack(fill="x", padx=13, pady=(12, 4))
        tk.Label(toolbar, text="CONNECTIVITY AND ACCESS-POINT AVAILABILITY EVENTS",
                 bg="white", fg="#172B43",
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(toolbar, text="EXPORT EVENTS", command=self.export_incidents).pack(side="right")
        tk.Label(self.incident_tab,
                 text="AP_NOT_VISIBLE means not detected in that scan; it does not prove the router was switched off.",
                 bg="white", fg="#8A5A14", font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=3)

        cols = ("EVENT ID", "TIME", "SCAN", "EVENT", "STATUS", "SSID", "BSSID", "RSSI", "DETAILS")
        frame = tk.Frame(self.incident_tab, bg="white")
        frame.pack(fill="both", expand=True, padx=12, pady=5)
        self.incident_tree = ttk.Treeview(frame, columns=cols, show="headings")
        widths = (90, 165, 65, 145, 100, 170, 165, 65, 360)
        for col, width in zip(cols, widths):
            self.incident_tree.heading(col, text=col)
            self.incident_tree.column(col, width=width, anchor="center")
        sy = ttk.Scrollbar(frame, orient="vertical", command=self.incident_tree.yview)
        sx = ttk.Scrollbar(frame, orient="horizontal", command=self.incident_tree.xview)
        self.incident_tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.incident_tree.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

    def add_incident(self, event, status, ssid="", bssid="", rssi="", details=""):
        self.event_counter += 1
        event_id = f"EVT-{datetime.now().strftime('%Y%m%d')}-{self.event_counter:05d}"
        timestamp = current_time()
        row = {
            "event_id": event_id, "timestamp": timestamp,
            "scan_number": self.scan_number, "event_type": event,
            "status": status, "ssid": ssid or "[Hidden / blank SSID]",
            "bssid": bssid, "rssi": rssi, "details": details
        }
        append_csv(INCIDENT_FILE, row, INCIDENT_HEADERS)
        self.total_incidents += 1
        self.incident_tree.insert("", "end", values=(
            event_id, timestamp, self.scan_number, event, status,
            row["ssid"], bssid, rssi, details
        ))
        children = self.incident_tree.get_children()
        if len(children) > MAX_INCIDENT_ROWS:
            self.incident_tree.delete(children[0])
        self.update_statistics()

    def export_incidents(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile="incident_logs_export.csv"
        )
        if not path:
            return
        try:
            with open(INCIDENT_FILE, "r", newline="", encoding="utf-8") as src, \
                 open(path, "w", newline="", encoding="utf-8") as dst:
                dst.write(src.read())
            messagebox.showinfo("Export complete", f"Incident records exported to:\n{path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))

    # ---------------------- Analysis and visualizations ----------------------

    def create_analysis_tab(self):
        toolbar = tk.Frame(self.analysis_tab, bg="white")
        toolbar.pack(fill="x", padx=12, pady=8)
        tk.Label(toolbar, text="REAL-TIME SIGNAL AND CHANNEL ANALYSIS",
                 bg="white", fg="#172B43",
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(toolbar, text="GENERATE REPORT", command=self.generate_analysis).pack(side="right")

        if not MATPLOTLIB_AVAILABLE:
            tk.Label(self.analysis_tab,
                     text="Charts unavailable: install matplotlib using  python -m pip install matplotlib",
                     bg="white", fg="#B03A2E", font=("Segoe UI", 11, "bold")).pack(pady=30)
        else:
            # Single 2D line graph: signal strength over completed scans.
            self.figure = Figure(figsize=(12, 6.2), dpi=95, constrained_layout=True)
            self.ax_signal = self.figure.add_subplot(111)
            self.ax_signal.set_title("Live Wi-Fi Signal Strength (RSSI) — Line Graph")
            self.ax_signal.set_xlabel("Completed scan number")
            self.ax_signal.set_ylabel("Signal strength (dBm)")
            self.ax_signal.grid(True, linestyle="--", alpha=0.35)
            self.ax_signal.set_ylim(-100, -20)
            self.canvas = FigureCanvasTkAgg(self.figure, master=self.analysis_tab)
            self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=8, pady=5)

        # Create the summary label BEFORE the first graph refresh.
        # update_graphs() writes to this label, so its order matters.
        self.analysis_summary = tk.Label(
            self.analysis_tab, text="Graph updates after each completed scan.",
            bg="white", fg="#62758A", font=("Segoe UI", 9)
        )
        self.analysis_summary.pack(anchor="w", padx=14, pady=5)

        if MATPLOTLIB_AVAILABLE and hasattr(self, "canvas"):
            self.update_graphs()

    def update_graphs(self):
        """Refresh the 2D line graph using the latest completed scan history."""
        if not MATPLOTLIB_AVAILABLE or not hasattr(self, "canvas"):
            return

        self.ax_signal.clear()
        self.ax_signal.set_title("Live Wi-Fi Signal Strength (RSSI) — Line Graph")
        self.ax_signal.set_xlabel("Completed scan number")
        self.ax_signal.set_ylabel("Signal strength (dBm)")
        self.ax_signal.grid(True, linestyle="--", alpha=0.35)
        self.ax_signal.set_ylim(-100, -20)

        ranked = sorted(
            self.rssi_history.items(),
            key=lambda item: (sum(item[1]) / len(item[1])) if item[1] else -100,
            reverse=True
        )[:6]

        plotted = False
        for bssid, values in ranked:
            if not values:
                continue
            ap_data = self.current_aps.get(bssid, {})
            label = ap_data.get("ssid") or bssid[-8:]
            scan_numbers = list(range(max(1, self.total_scans - len(values) + 1),
                                      self.total_scans + 1))
            self.ax_signal.plot(
                scan_numbers, list(values),
                marker="o", markersize=4, linewidth=1.8,
                label=f"{label[:18]} ({bssid[-5:]})"
            )
            plotted = True

        if plotted:
            self.ax_signal.legend(loc="best", fontsize=8)
            self.ax_signal.set_xlim(left=1)
        else:
            self.ax_signal.text(
                0.5, 0.5, "Waiting for completed Wi-Fi scans...",
                ha="center", va="center", transform=self.ax_signal.transAxes
            )

        self.canvas.draw_idle()
        self.analysis_summary.config(
            text=f"Completed scans: {self.total_scans}  |  Unique APs: {self.total_networks}  |  "
                 f"RSSI samples: {len(self.rssi_values)}  |  Showing up to 6 strongest APs"
        )

    def generate_analysis(self):
        avg_rssi = sum(self.rssi_values) / len(self.rssi_values) if self.rssi_values else 0
        strongest = sorted(
            self.current_aps.values(),
            key=lambda item: int(item.get("rssi", -100)),
            reverse=True
        )[:10]
        lines = [
            "WI-FI FORENSIC ANALYSIS REPORT",
            "=" * 58,
            f"Project: {APP_NAME}",
            f"Analysis time: {current_time()}",
            "",
            "ACQUISITION SUMMARY",
            f"Unique access points observed: {self.total_networks}",
            f"Currently detected in latest completed scan: {len(self.current_aps)}",
            f"Completed scans: {self.total_scans}",
            f"Recorded events: {self.total_incidents}",
            f"Average RSSI across received AP observations: {avg_rssi:.2f} dBm",
            "",
            "CURRENTLY VISIBLE ACCESS POINTS (TOP 10)",
        ]
        for ap in strongest:
            lines.append(
                f"SSID={ap.get('ssid') or '[Hidden]'} | BSSID={ap.get('bssid')} | "
                f"RSSI={ap.get('rssi')} dBm | Channel={ap.get('channel')} | "
                f"Security={ap.get('security')}"
            )
        lines += [
            "", "EVIDENCE FILES",
            f"Observations: {OBSERVATION_FILE}",
            f"Incidents: {INCIDENT_FILE}",
            f"Integrity manifest: {MANIFEST_FILE}",
            "",
            "FORENSIC INTERPRETATION",
            "The ESP32 records access points detected during each scan. AP_NOT_VISIBLE means",
            "an AP was not detected in a later scan; it does not alone prove that the AP was",
            "powered off or that a client connection was interrupted. RSSI varies with distance,",
            "obstacles, interference, antenna orientation and device conditions.",
            "",
            "LIMITATIONS",
            "This is scan-based observation, not continuous packet capture. Events occurring",
            "between scan intervals may be missed. The ESP32 does not identify clients connected",
            "to an AP, decode protected traffic, or prove the cause of an AP becoming unavailable.",
            "=" * 58
        ]
        report = "\n".join(lines)
        with open(ANALYSIS_REPORT, "w", encoding="utf-8") as f:
            f.write(report)
        messagebox.showinfo("Analysis complete", f"Report saved:\n{ANALYSIS_REPORT}")

    # ---------------------- Evidence manager ----------------------

    def create_evidence_tab(self):
        tk.Label(self.evidence_tab, text="DIGITAL EVIDENCE MANAGEMENT",
                 bg="white", fg="#172B43",
                 font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=12)
        buttons = tk.Frame(self.evidence_tab, bg="white")
        buttons.pack(fill="x", padx=14)
        ttk.Button(buttons, text="OPEN EVIDENCE FOLDER",
                   command=lambda: self.open_folder(EVIDENCE_DIR)).pack(side="left", padx=4)
        ttk.Button(buttons, text="OPEN REPORT FOLDER",
                   command=lambda: self.open_folder(REPORT_DIR)).pack(side="left", padx=4)
        ttk.Button(buttons, text="REFRESH DETAILS", command=self.refresh_evidence).pack(side="left", padx=4)
        self.evidence_text = tk.Text(self.evidence_tab, height=18, bg="#F5F8FB",
                                     fg="#243447", font=("Consolas", 10),
                                     relief="flat", padx=12, pady=12)
        self.evidence_text.pack(fill="both", expand=True, padx=14, pady=10)
        self.refresh_evidence()

    def open_folder(self, path):
        try:
            os.startfile(path)  # Windows
        except Exception as exc:
            messagebox.showerror("Could not open folder", str(exc))

    def refresh_evidence(self):
        if not hasattr(self, "evidence_text"):
            return
        self.evidence_text.delete("1.0", tk.END)
        output = [
            "EVIDENCE STORAGE INFORMATION",
            "=" * 65,
            f"Project folder: {PROJECT_DIR}",
            f"Evidence folder: {EVIDENCE_DIR}",
            f"Report folder: {REPORT_DIR}",
            ""
        ]
        for path in [OBSERVATION_FILE, INCIDENT_FILE, MANIFEST_FILE,
                     INTEGRITY_REPORT, ANALYSIS_REPORT]:
            exists = os.path.exists(path)
            size = os.path.getsize(path) if exists else 0
            output += [
                f"File: {os.path.basename(path)}",
                f"Location: {path}",
                f"Status: {'AVAILABLE' if exists else 'NOT CREATED YET'}",
                f"Size: {size} bytes",
                "-" * 65
            ]
        self.evidence_text.insert(tk.END, "\n".join(output))

    # ---------------------- Integrity verification ----------------------

    def create_integrity_tab(self):
        tk.Label(self.integrity_tab, text="SHA-256 EVIDENCE INTEGRITY VERIFICATION",
                 bg="white", fg="#172B43",
                 font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=14)
        self.selected_file = tk.StringVar(value=OBSERVATION_FILE)
        ttk.Entry(self.integrity_tab, textvariable=self.selected_file, width=115).pack(
            anchor="w", padx=14, pady=7
        )
        buttons = tk.Frame(self.integrity_tab, bg="white")
        buttons.pack(anchor="w", padx=14, pady=5)
        ttk.Button(buttons, text="SELECT EVIDENCE FILE", command=self.select_evidence).pack(side="left", padx=4)
        ttk.Button(buttons, text="GENERATE SHA-256 BASELINE", command=self.generate_hash).pack(side="left", padx=4)
        ttk.Button(buttons, text="VERIFY INTEGRITY", command=self.verify_hash).pack(side="left", padx=4)
        self.hash_output = tk.Text(self.integrity_tab, height=14, bg="#F5F8FB",
                                   fg="#243447", font=("Consolas", 10),
                                   relief="flat", padx=12, pady=12)
        self.hash_output.pack(fill="both", expand=True, padx=14, pady=12)
        tk.Label(self.integrity_tab,
                 text="For a final evidence baseline, stop acquisition first, then generate the hash. "
                      "Do not regenerate a baseline to overwrite an unexpected change.",
                 bg="white", fg="#8A5A14", font=("Segoe UI", 9),
                 wraplength=1100, justify="left").pack(anchor="w", padx=14, pady=5)

    def select_evidence(self):
        path = filedialog.askopenfilename(initialdir=EVIDENCE_DIR,
                                          title="Select evidence file")
        if path:
            self.selected_file.set(path)

    def generate_hash(self):
        path = self.selected_file.get()
        if not os.path.isfile(path):
            messagebox.showerror("Invalid file", "Select a valid evidence file.")
            return
        try:
            digest = generate_integrity(path)
            self.hash_output.insert(tk.END, f"\nFILE: {path}\nSHA-256: {digest}\nBASELINE GENERATED\n{'=' * 65}\n")
            self.refresh_evidence()
            messagebox.showinfo("Hash generated", "SHA-256 baseline stored in the integrity manifest.")
        except Exception as exc:
            messagebox.showerror("Hash error", str(exc))

    def verify_hash(self):
        path = self.selected_file.get()
        if not os.path.isfile(path):
            messagebox.showerror("Invalid file", "Select a valid evidence file.")
            return
        try:
            match, original, current = verify_integrity(path)
        except Exception as exc:
            messagebox.showerror("Verification error", str(exc))
            return
        result = "MATCH — INTEGRITY VERIFIED" if match else (
            "NO BASELINE HASH" if original is None else "MISMATCH — FILE HAS CHANGED"
        )
        self.hash_output.insert(
            tk.END, f"\nFILE: {path}\nORIGINAL: {original}\nCURRENT: {current}\n"
                    f"RESULT: {result}\n{'=' * 65}\n"
        )
        messagebox.showinfo("Integrity verification", result)

    # ---------------------- Serial acquisition ----------------------

    def refresh_ports(self):
        ports = [p.device for p in serial.tools.list_ports.comports()]
        if ports:
            self.port_var.set("COM3" if "COM3" in ports else ports[0])
            messagebox.showinfo("Available serial ports", "\n".join(ports))
        else:
            messagebox.showwarning("No ports", "No serial ports detected. Check the USB cable and board.")

    def connect_device(self):
        if self.serial_connection is not None:
            return
        port = self.port_var.get().strip()
        if not port:
            messagebox.showwarning("Port required", "Enter the ESP32 serial port, for example COM3.")
            return
        try:
            self.serial_connection = serial.Serial(port, BAUD_RATE, timeout=1)
            # Do not clear the input buffer: preserve startup/first-scan records.
            self.serial_running = True
            self.serial_thread = threading.Thread(target=self.read_serial, daemon=True)
            self.serial_thread.start()
            self.connection_label.config(text="● CONNECTED", fg="#198754")
            self.status_var.set(f"Connected to {port} at {BAUD_RATE}")
        except Exception as exc:
            self.serial_connection = None
            messagebox.showerror("Connection error", str(exc))

    def disconnect_device(self):
        self.serial_running = False
        conn = self.serial_connection
        self.serial_connection = None
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        self.connection_label.config(text="● DISCONNECTED", fg="#C0392B")
        self.status_var.set("Disconnected")

    def read_serial(self):
        connection = self.serial_connection
        while self.serial_running and connection:
            try:
                line = connection.readline()
                if not line:
                    continue
                message = line.decode("utf-8", errors="replace").strip()
                if not message.startswith("{"):
                    continue
                try:
                    data = json.loads(message)
                    if isinstance(data, dict):
                        self.data_queue.put(data)
                except json.JSONDecodeError:
                    self.data_queue.put({
                        "type": "parse_error",
                        "details": "A serial line was received but was not valid JSON."
                    })
            except (serial.SerialException, OSError) as exc:
                if self.serial_running:
                    self.data_queue.put({"type": "serial_error", "details": str(exc)})
                break
            except Exception as exc:
                if self.serial_running:
                    self.data_queue.put({"type": "serial_error", "details": str(exc)})
                break

    def process_queue(self):
        if self.closing:
            return
        processed = 0
        while processed < 500:
            try:
                data = self.data_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self.handle_data(data)
            except Exception as exc:
                print("Data processing error:", exc)
            processed += 1
        self.root.after(150, self.process_queue)

    # ---------------------- Data interpretation ----------------------

    def handle_data(self, data):
        event_type = data.get("type", "")
        self.last_data_received = time.time()

        if event_type == "scan_start":
            self.scan_number += 1
            self.scan_in_progress = True
            self.current_scan = {}
            self.last_scan_time = current_time()
            return

        if event_type == "ap":
            bssid = str(data.get("bssid", "")).strip().upper()
            if not bssid:
                return
            ap = dict(data)
            ap["bssid"] = bssid
            ap["last_seen"] = current_time()
            self.current_scan[bssid] = ap
            self.all_bssids.add(bssid)
            self.total_networks = len(self.all_bssids)
            try:
                rssi = int(ap.get("rssi"))
                self.rssi_values.append(rssi)
                self.rssi_values = self.rssi_values[-5000:]
            except (ValueError, TypeError):
                pass
            append_csv(OBSERVATION_FILE, {
                "timestamp": current_time(),
                "scan_number": self.scan_number,
                "uptime_ms": ap.get("uptime_ms", ""),
                "ssid": ap.get("ssid", ""),
                "bssid": bssid,
                "rssi": ap.get("rssi", ""),
                "channel": ap.get("channel", ""),
                "security": ap.get("security", "")
            }, OBSERVATION_HEADERS)
            # Keep the table populated during the scan, not only after scan_end.
            self.current_aps[bssid] = ap
            self.refresh_ap_table()
            self.update_statistics()
            return

        if event_type == "scan_end":
            self.finish_scan(data)
            return

        if event_type in ("scan_error", "sd_error"):
            self.add_incident(
                "SCAN_FAILURE" if event_type == "scan_error" else "DEVICE_ERROR",
                data.get("status", "FAILED"), details=data.get("details", ""))
            self.scan_error_active = True
            self.last_status = "SCAN ERROR"
            self.scan_label.config(text=f"Latest scan failed: {data.get('details', '')}")
            return

        if event_type == "scan_status":
            # Firmware emits this after scan_end; a recovery event is recorded only
            # if a previous scan failure was seen.
            if self.scan_error_active:
                self.add_incident("SCAN_RECOVERED", "SUCCESS",
                                  details=data.get("details", "A later scan completed successfully."))
                self.scan_error_active = False
            return

        if event_type == "connectivity":
            status = data.get("status", "UNKNOWN")
            self.last_status = status
            self.add_incident("DEVICE_CONNECTIVITY", status,
                              details=data.get("details", ""))
            return

        if event_type == "system":
            self.last_status = data.get("status", "READY")
            self.status_var.set(data.get("details", self.last_status))
            return

        if event_type == "serial_error":
            self.connection_label.config(text="● SERIAL ERROR", fg="#C0392B")
            self.add_incident("SERIAL_ERROR", "ERROR", details=data.get("details", ""))
            return

        if event_type == "parse_error":
            self.add_incident("SERIAL_PARSE_WARNING", "WARNING", details=data.get("details", ""))
            return

    def finish_scan(self, data):
        new_scan = dict(self.current_scan)
        self.total_scans += 1
        self.last_scan_time = current_time()

        if self.previous_aps is None:
            # First scan is the baseline: record each AP as first observed.
            for bssid, ap in new_scan.items():
                self.add_incident(
                    "AP_FIRST_OBSERVED", "BASELINE",
                    ap.get("ssid", ""), bssid, ap.get("rssi", ""),
                    "Access point recorded in the initial baseline scan."
                )
        else:
            old_ids = set(self.previous_aps)
            new_ids = set(new_scan)
            for bssid in sorted(new_ids - old_ids):
                ap = new_scan[bssid]
                self.add_incident(
                    "AP_APPEARED", "OBSERVED",
                    ap.get("ssid", ""), bssid, ap.get("rssi", ""),
                    "Access point detected after being absent from the previous completed scan."
                )
            for bssid in sorted(old_ids - new_ids):
                old = self.previous_aps[bssid]
                self.add_incident(
                    "AP_NOT_VISIBLE", "NOT_DETECTED",
                    old.get("ssid", ""), bssid, old.get("rssi", ""),
                    "Previously observed access point was not detected in this completed scan. "
                    "This does not prove that the access point was powered off."
                )
            for bssid in sorted(old_ids & new_ids):
                old_rssi = self.safe_int(self.previous_aps[bssid].get("rssi"))
                new_rssi = self.safe_int(new_scan[bssid].get("rssi"))
                if old_rssi is not None and new_rssi is not None:
                    delta = new_rssi - old_rssi
                    if abs(delta) >= RSSI_CHANGE_THRESHOLD:
                        ap = new_scan[bssid]
                        direction = "stronger" if delta > 0 else "weaker"
                        self.add_incident(
                            "RSSI_CHANGE", "OBSERVED",
                            ap.get("ssid", ""), bssid, new_rssi,
                            f"Signal changed by {delta:+d} dB ({direction}); "
                            f"previous {old_rssi} dBm, current {new_rssi} dBm."
                        )

        self.previous_aps = new_scan
        self.current_aps = new_scan
        self.scan_history.append([
            {**ap, "scan_number": self.total_scans} for ap in new_scan.values()
        ])
        for bssid, ap in new_scan.items():
            value = self.safe_int(ap.get("rssi"))
            if value is not None:
                self.rssi_history[bssid].append(value)

        self.scan_in_progress = False
        self.last_status = "SCAN SUCCESSFUL"
        self.scan_label.config(
            text=f"Scan #{self.total_scans} | {data.get('count', len(new_scan))} access points | "
                 f"Completed: {self.last_scan_time}"
        )
        self.refresh_ap_table()
        self.update_statistics()
        self.update_graphs()

    @staticmethod
    def safe_int(value):
        try:
            return int(value)
        except (ValueError, TypeError):
            return None

    # ---------------------- Footer / housekeeping ----------------------

    def create_footer(self):
        footer = tk.Frame(self.root, bg="#172B43", height=32)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)
        tk.Label(footer,
                 text="DIGITAL FORENSICS LABORATORY  |  ESP32-S3  |  CSV EVIDENCE  |  SHA-256",
                 bg="#172B43", fg="white",
                 font=("Segoe UI", 8)).pack(side="left", padx=14, pady=7)
        tk.Label(footer, textvariable=self.status_var,
                 bg="#172B43", fg="#B9CADB",
                 font=("Segoe UI", 8)).pack(side="right", padx=14)

    def update_clock_and_link_status(self):
        if self.closing:
            return
        self.clock_label.config(text=datetime.now().strftime("%d-%b-%Y %H:%M:%S"))
        if self.serial_connection and self.last_data_received:
            age = time.time() - self.last_data_received
            if age > 90:
                self.status_var.set(f"Connected; no serial data for {int(age)} seconds")
        self.root.after(1000, self.update_clock_and_link_status)

    def close_application(self):
        self.closing = True
        self.serial_running = False
        conn = self.serial_connection
        self.serial_connection = None
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = WiFiForensicDashboard(root)
    root.mainloop()
