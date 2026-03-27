import sys, os, time, threading, sqlite3, shutil, socket, uuid, platform
import psutil, requests
from flask import Flask, request
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from plyer import notification

from PyQt5.QtWidgets import *
from PyQt5.QtCore import QTimer
from PyQt5.QtGui import QColor, QFont
import pyqtgraph as pg

# ---------------- SERVER ---------------- #
app = Flask(__name__)
store = {}

@app.route("/data", methods=["POST"])
def receive():
    global store
    store = request.json
    return {"ok": True}

@app.route("/devices")
def devices():
    return {"local": store}

def run_server():
    app.run(port=5000)

# ---------------- ALERT ---------------- #
def alert(title, msg):
    notification.notify(title=title, message=msg, timeout=5)

# ---------------- FILE MONITOR ---------------- #
file_events = []

class Watcher(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            file_events.append(event.src_path)
            alert("⚠️ File Detected", event.src_path)

def scan_existing():
    path = os.path.expanduser("~/Downloads")
    files = []
    if os.path.exists(path):
        for f in os.listdir(path):
            if f.endswith((".exe",".zip",".bat",".ps1")):
                files.append(os.path.join(path, f))
    return files

# ---------------- URL ---------------- #
CHROME_HISTORY = os.path.expanduser(
    r"~\AppData\Local\Google\Chrome\User Data\Default\History"
)

def categorize(url):
    u = url.lower()
    if "youtube" in u: return "Streaming", 10, "#00c3ff"
    elif "bank" in u: return "Banking", 60, "#ff8800"
    elif "xxx" in u: return "Adult", 80, "#ff0055"
    elif "login" in u: return "Suspicious", 90, "#ff0000"
    else: return "Safe", 10, "#00ff9c"

def get_urls():
    try:
        temp = "temp.db"
        shutil.copy2(CHROME_HISTORY, temp)
        conn = sqlite3.connect(temp)
        cur = conn.cursor()
        cur.execute("SELECT url FROM urls ORDER BY last_visit_time DESC LIMIT 10")
        rows = cur.fetchall()
        conn.close()
        os.remove(temp)

        result = []
        for r in rows:
            url = r[0]
            cat, risk, color = categorize(url)
            result.append({"url": url, "category": cat, "risk": risk, "color": color})
        return result
    except:
        return []

# ---------------- SYSTEM INFO ---------------- #
def get_system_info():
    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "cpu": platform.processor(),
        "ram": round(psutil.virtual_memory().total / (1024**3), 2),
        "disk": round(psutil.disk_usage('/').total / (1024**3), 2),
        "ip": socket.gethostbyname(socket.gethostname()),
        "mac": ':'.join(['{:02x}'.format((uuid.getnode() >> i) & 0xff) for i in range(0,8*6,8)][::-1]),
        "battery": str(psutil.sensors_battery().percent) + "%" if psutil.sensors_battery() else "N/A"
    }

# ---------------- AGENT ---------------- #
def run_agent():
    observer = Observer()
    observer.schedule(Watcher(), os.path.expanduser("~/Downloads"), recursive=False)
    observer.start()

    while True:
        try:
            procs = []
            for p in psutil.process_iter(['pid','name','cpu_percent','memory_percent']):
                procs.append(p.info)

            data = {
                "cpu": psutil.cpu_percent(),
                "memory": psutil.virtual_memory().percent,
                "processes": sorted(procs, key=lambda x: x['memory_percent'], reverse=True)[:10],
                "urls": get_urls(),
                "files": scan_existing() + file_events,
                "system": get_system_info()
            }

            requests.post("http://127.0.0.1:5000/data", json=data)
            file_events.clear()

        except:
            pass

        time.sleep(3)

# ---------------- UI ---------------- #
class Dashboard(QWidget):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("ENTERPRISE SOC DASHBOARD")
        self.resize(1600, 950)

        self.setStyleSheet("""
        QWidget { background:#0b0f14; color:#00e5ff; font-size:14px; }

        QListWidget { background:#111827; font-size:16px; }
        QListWidget::item:selected { background:#00e5ff; color:black; }

        QTableWidget { background:#0f1720; border:1px solid #00e5ff; font-size:13px; }
        QHeaderView::section { background:#111827; color:#00e5ff; }
        QTextEdit { background:#0f1720; }
        """)

        main = QHBoxLayout()

        # Sidebar
        self.sidebar = QListWidget()
        self.sidebar.addItems([
            "Dashboard",
            "Threat Intelligence",
            "File Monitor",
            "System Info"
        ])
        self.sidebar.setFixedWidth(220)
        main.addWidget(self.sidebar)

        # Stack
        self.stack = QStackedWidget()
        self.stack.addWidget(self.dashboard_page())
        self.stack.addWidget(self.threat_page())
        self.stack.addWidget(self.file_page())
        self.stack.addWidget(self.system_page())

        main.addWidget(self.stack)
        self.setLayout(main)

        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)

        self.timer = QTimer()
        self.timer.timeout.connect(self.update_data)
        self.timer.start(2000)

    def dashboard_page(self):
        w = QWidget()
        l = QVBoxLayout()

        self.cpu = QLabel()
        self.mem = QLabel()
        self.threat = QLabel()

        l.addWidget(self.cpu)
        l.addWidget(self.mem)
        l.addWidget(self.threat)

        self.graph = pg.PlotWidget()
        self.graph.setBackground("#0b0f14")
        self.graph.showGrid(x=True, y=True)
        self.graph.setFixedHeight(250)

        self.curve = self.graph.plot(pen=pg.mkPen('#00e5ff', width=2))
        self.cpu_data = []

        l.addWidget(self.graph)

        self.proc = QTableWidget()
        self.proc.setColumnCount(4)
        self.proc.setHorizontalHeaderLabels(["PID","Name","CPU","Memory"])
        l.addWidget(self.proc)

        w.setLayout(l)
        return w

    def threat_page(self):
        w = QWidget()
        l = QVBoxLayout()

        self.urls = QTableWidget()
        self.urls.setColumnCount(3)
        self.urls.setHorizontalHeaderLabels(["URL","Category","Risk"])
        l.addWidget(self.urls)

        self.chart = pg.PlotWidget()
        self.chart.setBackground("#0b0f14")
        self.chart.setFixedHeight(200)
        l.addWidget(self.chart)

        w.setLayout(l)
        return w

    def file_page(self):
        w = QWidget()
        l = QVBoxLayout()

        self.files = QTextEdit()
        l.addWidget(self.files)

        w.setLayout(l)
        return w

    def system_page(self):
        w = QWidget()
        l = QVBoxLayout()

        self.sysinfo = QTextEdit()
        l.addWidget(self.sysinfo)

        w.setLayout(l)
        return w

    def update_data(self):
        try:
            d = requests.get("http://127.0.0.1:5000/devices").json()["local"]

            self.cpu.setText(f"CPU: {d['cpu']}%")
            self.mem.setText(f"Memory: {d['memory']}%")

            urls = d.get("urls",[])
            score = sum([u["risk"] for u in urls]) // max(len(urls),1)
            self.threat.setText(f"Threat Score: {score}")

            self.cpu_data.append(d["cpu"])
            self.curve.setData(self.cpu_data)

            # processes
            procs = d.get("processes",[])
            self.proc.setRowCount(len(procs))
            for i,p in enumerate(procs):
                self.proc.setItem(i,0,QTableWidgetItem(str(p['pid'])))
                self.proc.setItem(i,1,QTableWidgetItem(p['name']))
                self.proc.setItem(i,2,QTableWidgetItem(str(p['cpu_percent'])))
                self.proc.setItem(i,3,QTableWidgetItem(str(round(p['memory_percent'],2))))

            # urls
            self.urls.setRowCount(len(urls))
            categories = {}
            for i,u in enumerate(urls):
                self.urls.setItem(i,0,QTableWidgetItem(u["url"]))
                self.urls.setItem(i,1,QTableWidgetItem(u["category"]))
                self.urls.setItem(i,2,QTableWidgetItem(str(u["risk"])))
                categories[u["category"]] = categories.get(u["category"],0)+1

            self.chart.clear()
            x = list(categories.values())
            self.chart.addItem(pg.BarGraphItem(x=range(len(x)), height=x, width=0.5, brush='#00e5ff'))

            # files
            self.files.setText("\n".join(d.get("files",[])))

            # system
            sysinfo = d.get("system",{})
            self.sysinfo.setText("\n".join([f"{k}: {v}" for k,v in sysinfo.items()]))

        except:
            pass

# ---------------- MAIN ---------------- #
if __name__ == "__main__":
    threading.Thread(target=run_server, daemon=True).start()
    threading.Thread(target=run_agent, daemon=True).start()

    app_qt = QApplication(sys.argv)
    win = Dashboard()
    win.show()
    sys.exit(app_qt.exec_())
