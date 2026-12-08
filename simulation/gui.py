"""
gui.py -- Tkinter front-end for simulator.py

Put this file in the same folder as simulator.py and functions.py, then run:
    python gui.py
"""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "common"))


import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

import simulator

DEFAULTS = {
    "V_a": 11,
    "T": 0.95,
    "eta": 0.8,
    "v_el": 0.1,
    "xi": 0.01,
    "beta": 0.92,
}

LABELS = {
    "V_a": "V_a  (modulation variance)",
    "T": "T  (channel transmittance)",
    "eta": "eta  (detector efficiency)",
    "v_el": "v_el  (electronic noise)",
    "xi": "xi  (excess noise)",
    "beta": "beta  (reconciliation efficiency)",
}


def fmt(v, digits=6):
    try:
        return f"{float(v):.{digits}f}"
    except (TypeError, ValueError):
        return str(v)


class SimulatorGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CV-QKD Reconciliation Simulator")
        self.geometry("820x760")
        self.minsize(720, 680)

        self.entries = {}
        self.out_vars = {}
        self.result_queue = queue.Queue()

        self._build_inputs()
        self._build_outputs()
        self._build_key_box()

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build_inputs(self):
        frame = ttk.LabelFrame(self, text="Input parameters", padding=10)
        frame.pack(fill="x", padx=12, pady=(12, 6))

        for r, (key, default) in enumerate(DEFAULTS.items()):
            ttk.Label(frame, text=LABELS[key]).grid(row=r // 2, column=(r % 2) * 2,
                                                    sticky="w", padx=(0, 8), pady=4)
            var = tk.StringVar(value=str(default))
            ttk.Entry(frame, textvariable=var, width=12).grid(
                row=r // 2, column=(r % 2) * 2 + 1, sticky="w", padx=(0, 24), pady=4)
            self.entries[key] = var

        btns = ttk.Frame(frame)
        btns.grid(row=3, column=0, columnspan=4, sticky="w", pady=(10, 0))

        self.run_btn = ttk.Button(btns, text="Run simulation", command=self.run)
        self.run_btn.pack(side="left")
        ttk.Button(btns, text="Reset defaults", command=self.reset).pack(side="left", padx=8)

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(btns, textvariable=self.status, foreground="#555").pack(side="left", padx=12)

        self.progress = ttk.Progressbar(frame, mode="indeterminate")
        self.progress.grid(row=4, column=0, columnspan=4, sticky="ew", pady=(8, 0))

    def _build_outputs(self):
        frame = ttk.LabelFrame(self, text="Results", padding=10)
        frame.pack(fill="x", padx=12, pady=6)

        for r, (key, label) in enumerate([
            ("snr", "SNR"),
            ("mi", "Mutual information  I(A:B)"),
            ("holevo", "Holevo bound  chi(B:E)"),
            ("skr", "Secret key rate"),
        ]):
            ttk.Label(frame, text=label).grid(row=r, column=0, sticky="w", padx=(0, 16), pady=3)
            var = tk.StringVar(value="--")
            ttk.Label(frame, textvariable=var, font=("Consolas", 11, "bold")).grid(
                row=r, column=1, sticky="w", pady=3)
            self.out_vars[key] = var

        # per-slice BER table
        cols = ("slice", "before", "after", "iters", "status")
        self.table = ttk.Treeview(frame, columns=cols, show="headings", height=4)
        heads = {"slice": "Slice", "before": "BER before EC", "after": "BER after EC",
                 "iters": "Iterations", "status": "Decoder"}
        for c in cols:
            self.table.heading(c, text=heads[c])
            self.table.column(c, anchor="center", width=130)
        self.table.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        frame.columnconfigure(1, weight=1)

    def _build_key_box(self):
        frame = ttk.LabelFrame(self, text="Secret key bits  [1:100]", padding=10)
        frame.pack(fill="both", expand=True, padx=12, pady=(6, 12))

        self.key_box = scrolledtext.ScrolledText(frame, height=8, font=("Consolas", 11), wrap="word")
        self.key_box.pack(fill="both", expand=True)
        self.key_box.configure(state="disabled")

        ttk.Button(frame, text="Copy bits", command=self.copy_bits).pack(anchor="e", pady=(6, 0))

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def reset(self):
        for k, v in DEFAULTS.items():
            self.entries[k].set(str(v))

    def copy_bits(self):
        self.clipboard_clear()
        self.clipboard_append(self.key_box.get("1.0", "end").strip())
        self.status.set("Bits copied to clipboard.")

    def _read_inputs(self):
        vals = {}
        for k, var in self.entries.items():
            try:
                vals[k] = float(var.get())
            except ValueError:
                raise ValueError(f"'{k}' must be a number (got '{var.get()}').")
        if vals["V_a"] <= 1:
            raise ValueError("V_a must be greater than 1.")
        if not (0 < vals["T"] <= 1):
            raise ValueError("T must be in (0, 1].")
        if not (0 < vals["eta"] <= 1):
            raise ValueError("eta must be in (0, 1].")
        if not (0 < vals["beta"] <= 1):
            raise ValueError("beta must be in (0, 1].")
        if vals["v_el"] < 0 or vals["xi"] < 0:
            raise ValueError("v_el and xi must be non-negative.")
        return vals

    def run(self):
        try:
            p = self._read_inputs()
        except ValueError as e:
            messagebox.showerror("Invalid input", str(e))
            return

        self.run_btn.state(["disabled"])
        self.progress.start(12)
        self.status.set("Running simulation... (this can take a while)")

        def worker():
            try:
                res = simulator.simulate(p["V_a"], p["T"], p["eta"],
                                         p["v_el"], p["xi"], p["beta"], verbose=False)
                self.result_queue.put(("ok", res))
            except Exception as exc:  # show any error in the GUI
                self.result_queue.put(("err", exc))

        threading.Thread(target=worker, daemon=True).start()
        self.after(150, self._poll)

    def _poll(self):
        try:
            kind, payload = self.result_queue.get_nowait()
        except queue.Empty:
            self.after(150, self._poll)
            return

        self.progress.stop()
        self.run_btn.state(["!disabled"])

        if kind == "err":
            self.status.set("Error.")
            messagebox.showerror("Simulation failed", f"{type(payload).__name__}: {payload}")
            return

        self._show(payload)
        self.status.set("Done.")

    def _show(self, r):
        self.out_vars["snr"].set(fmt(r["SNR"]))
        self.out_vars["mi"].set(fmt(r["mutual_information"]))
        self.out_vars["holevo"].set(fmt(r["holevo_bound"]))
        self.out_vars["skr"].set(fmt(r["secret_key_rate"]))

        self.table.delete(*self.table.get_children())
        for i in range(len(r["ber_before"])):
            self.table.insert("", "end", values=(
                i + 1,
                f"{r['ber_before'][i]:.5f}",
                f"{r['ber_after'][i]:.2e}",
                r["iterations"][i],
                "converged" if r["converged"][i] else "FAILED",
            ))

        bits = "".join(str(int(b)) for b in r["secret_key"][0:100])
        grouped = " ".join(bits[i:i + 10] for i in range(0, len(bits), 10))
        self.key_box.configure(state="normal")
        self.key_box.delete("1.0", "end")
        self.key_box.insert("1.0", grouped)
        self.key_box.configure(state="disabled")


if __name__ == "__main__":
    SimulatorGUI().mainloop()