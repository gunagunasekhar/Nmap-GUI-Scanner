"""GUI port scanner built on Nmap. Scan only systems you own or may test."""
import shutil, subprocess, threading, xml.etree.ElementTree as ET
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

SCANS = {"TCP connect": "-sT", "TCP SYN (admin/root)": "-sS", "UDP (admin/root)": "-sU",
         "Host discovery only": "-sn"}
COLS = ("host", "port", "state", "service", "version")


def build_command(target, scan, ports, version, os_detect, scripts):
    targets = target.split()
    if not targets or any(t.startswith("-") for t in targets):
        raise ValueError("Enter an IP, hostname or CIDR range.")
    cmd = ["nmap", SCANS[scan], "-oX", "-"]
    if scan != "Host discovery only":
        ports = ports.replace(" ", "")
        if ports:
            if not all(c.isdigit() or c in ",-" for c in ports):
                raise ValueError("Ports must look like 22,80,1000-2000.")
            cmd += ["-p", ports]
        if version: cmd.append("-sV")
        if os_detect: cmd.append("-O")
        if scripts: cmd += ["--script", "default,vuln"]
    return cmd + targets


def parse_xml(text):
    """Return (rows, notes) from Nmap XML output."""
    rows, notes = [], []
    for host in ET.fromstring(text).findall("host"):
        addr = host.find("address").get("addr")
        state = host.find("status").get("state")
        ports = host.findall("ports/port")
        if not ports:
            rows.append((addr, "-", state, "-", "-"))
        for p in ports:
            svc = p.find("service")
            get = (lambda k: svc.get(k, "")) if svc is not None else (lambda k: "")
            port = f"{p.get('portid')}/{p.get('protocol')}"
            rows.append((addr, port, p.find("state").get("state"), get("name"),
                         f"{get('product')} {get('version')}".strip()))
            for s in p.findall("script"):
                notes.append(f"[{addr} {port}] {s.get('id')}\n{s.get('output', '').strip()}\n")
        for m in host.findall("os/osmatch")[:3]:
            notes.append(f"[{addr}] OS guess: {m.get('name')} ({m.get('accuracy')}%)")
        for s in host.findall("hostscript/script"):
            notes.append(f"[{addr}] {s.get('id')}\n{s.get('output', '').strip()}\n")
    return rows, notes


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Nmap Port Scanner")
        self.geometry("850x600")
        self.rows, self.notes, self.proc = [], [], None

        top = ttk.Frame(self, padding=10); top.pack(fill="x")
        self.target = tk.StringVar(value="127.0.0.1")
        self.ports = tk.StringVar(value="1-1000")
        self.scan = tk.StringVar(value="TCP connect")
        ttk.Label(top, text="Target").grid(row=0, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.target, width=32).grid(row=0, column=1, padx=5)
        ttk.Label(top, text="Ports").grid(row=0, column=2)
        ttk.Entry(top, textvariable=self.ports, width=18).grid(row=0, column=3, padx=5)
        ttk.Combobox(top, textvariable=self.scan, values=list(SCANS), state="readonly",
                     width=22).grid(row=0, column=4)
        self.opts = [tk.BooleanVar(value=True), tk.BooleanVar(), tk.BooleanVar()]
        labels = ["Service versions", "OS detection (admin/root)", "Vulnerability scripts (slow)"]
        for i, (label, var) in enumerate(zip(labels, self.opts)):
            ttk.Checkbutton(top, text=label, variable=var).grid(row=1, column=i + 1, pady=8)

        bar = ttk.Frame(self, padding=(10, 0)); bar.pack(fill="x")
        self.start_btn = ttk.Button(bar, text="Start scan", command=self.start)
        self.start_btn.pack(side="left")
        ttk.Button(bar, text="Stop", command=self.stop).pack(side="left", padx=5)
        ttk.Button(bar, text="Save report", command=self.save).pack(side="left")
        self.status = ttk.Label(bar, text="Ready"); self.status.pack(side="right")

        self.table = ttk.Treeview(self, columns=COLS, show="headings", height=12)
        for c in COLS:
            self.table.heading(c, text=c.title())
            self.table.column(c, width=150)
        self.table.pack(fill="both", expand=True, padx=10, pady=10)
        self.output = tk.Text(self, height=10, wrap="word")
        self.output.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def start(self):
        try:
            cmd = build_command(self.target.get(), self.scan.get(), self.ports.get(),
                                *[v.get() for v in self.opts])
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True)
        except (ValueError, OSError) as e:
            return messagebox.showerror("Cannot start scan", str(e))
        self.table.delete(*self.table.get_children())
        self.output.delete("1.0", "end")
        self.rows, self.notes = [], []
        self.start_btn.config(state="disabled")
        self.status.config(text="Scanning...")
        self.result = None
        threading.Thread(target=self.wait, args=(self.proc,), daemon=True).start()
        self.poll()

    def wait(self, proc):
        out, err = proc.communicate()
        self.result = (proc.returncode, out, err)

    def poll(self):  # Tkinter widgets are updated only from the main thread
        if self.result is None:
            return self.after(200, self.poll)
        code, out, err = self.result
        self.start_btn.config(state="normal")
        if code != 0:
            self.status.config(text="Stopped or failed")
            return self.output.insert("end", err)
        self.rows, self.notes = parse_xml(out)
        for row in self.rows:
            self.table.insert("", "end", values=row)
        self.output.insert("end", "\n".join(self.notes) + ("\n" + err if err else ""))
        self.status.config(text=f"Done: {len(self.rows)} results")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def save(self):
        if not self.rows:
            return messagebox.showinfo("No results", "Run a scan first.")
        path = filedialog.asksaveasfilename(defaultextension=".txt")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\t".join(COLS) + "\n")
                f.writelines("\t".join(r) + "\n" for r in self.rows)
                f.write("\n" + "\n".join(self.notes))


if __name__ == "__main__":
    if not shutil.which("nmap"):
        raise SystemExit("Nmap not found. Install it from nmap.org and add it to PATH.")
    App().mainloop()
