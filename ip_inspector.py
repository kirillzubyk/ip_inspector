"""
ip_inspector.py
Программа на Tkinter: ввод IP -> показывает GEO, reverse DNS, WHOIS (если доступен),
опционально делает быстрый порт-скан по заданному списку портов.

Зависимости:
    pip install requests ipwhois
(если не нужен WHOIS - можно пропустить ipwhois)
"""

import threading
import socket
import requests
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# Попытка импортировать ipwhois — если нет, сообщим и продолжим без WHOIS
try:
    from ipwhois import IPWhois
    HAVE_IPWHOIS = True
except Exception:
    HAVE_IPWHOIS = False

# Список дефолтных портов для быстрого сканирования (не сканируем весь диапазон!)
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 8080]

# --- Функции запроса/сканирования ---

def get_my_ip():
    try:
        return requests.get('https://api.ipify.org', timeout=5).text.strip()
    except Exception:
        return None

def geo_lookup(ip):
    """Используем ip-api.com для простой гео-информации (без ключа)."""
    try:
        r = requests.get(f'http://ip-api.com/json/{ip}', timeout=6)
        data = r.json()
        if data.get('status') == 'fail':
            return None, f"Geo lookup failed: {data.get('message')}"
        return data, None
    except Exception as e:
        return None, f"Geo request error: {e}"

def reverse_dns(ip):
    try:
        host = socket.gethostbyaddr(ip)[0]
        return host, None
    except Exception as e:
        return None, f"Reverse DNS: {e}"

def whois_lookup(ip):
    if not HAVE_IPWHOIS:
        return None, "ipwhois not installed (pip install ipwhois) — WHOIS пропущен"
    try:
        obj = IPWhois(ip)
        data = obj.lookup_rdap(depth=1)
        return data, None
    except Exception as e:
        return None, f"WHOIS error: {e}"

def scan_ports(ip, ports, timeout=0.5):
    """Быстрый TCP-портскан: проверяем соединение (не агрессивный)."""
    results = {}
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, int(p)))
            results[p] = 'open'
        except Exception:
            results[p] = 'closed'
        finally:
            try:
                s.close()
            except Exception:
                pass
    return results

# --- GUI / Tkinter ---

class IPInspectorApp:
    def __init__(self, root):
        self.root = root
        root.title("IP Inspector (legal & educational)")
        root.geometry("720x560")
        root.resizable(True, True)

        # Верхняя панель — предупреждение
        warn = ("Внимание: выполняй порт-сканирование ТОЛЬКО на хостах, "
                "к которым у тебя есть разрешение. Автор не несёт ответственности.")
        ttk.Label(root, text=warn, foreground="darkred", wraplength=700).pack(padx=8, pady=6)

        frame = ttk.Frame(root)
        frame.pack(fill='x', padx=8)

        ttk.Label(frame, text="IP / Hostname:").grid(row=0, column=0, sticky='w')
        self.ip_entry = ttk.Entry(frame, width=30)
        self.ip_entry.grid(row=0, column=1, sticky='w', padx=6)
        self.ip_entry.insert(0, "")

        # My IP button
        ttk.Button(frame, text="Определить мой IP", command=self.fill_my_ip).grid(row=0, column=2, padx=6)

        # Ports entry
        ttk.Label(frame, text="Порты (csv):").grid(row=1, column=0, sticky='w', pady=6)
        self.ports_entry = ttk.Entry(frame, width=40)
        self.ports_entry.grid(row=1, column=1, columnspan=2, sticky='w')
        self.ports_entry.insert(0, ",".join(map(str, DEFAULT_PORTS)))

        # Checkbox to enable port scan
        self.scan_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frame, text="Выполнить быстрый порт-скан", variable=self.scan_var).grid(row=2, column=1, sticky='w', pady=4)

        # Lookup button
        self.lookup_btn = ttk.Button(frame, text="Lookup", command=self.on_lookup)
        self.lookup_btn.grid(row=3, column=1, sticky='w', pady=8)

        # Clear button
        ttk.Button(frame, text="Очистить", command=self.clear_output).grid(row=3, column=2, sticky='w')

        # Results area
        self.output = scrolledtext.ScrolledText(root, wrap='word', height=25, font=("Consolas", 10))
        self.output.pack(fill='both', expand=True, padx=8, pady=6)

        # Status bar
        self.status = ttk.Label(root, text="Готов", relief='sunken', anchor='w')
        self.status.pack(fill='x', padx=0, pady=0)

    def fill_my_ip(self):
        myip = get_my_ip()
        if myip:
            self.ip_entry.delete(0, 'end')
            self.ip_entry.insert(0, myip)
        else:
            messagebox.showwarning("Ошибка", "Не удалось определить публичный IP")

    def clear_output(self):
        self.output.delete('1.0', 'end')

    def set_status(self, text):
        self.status.config(text=text)

    def on_lookup(self):
        ip_or_host = self.ip_entry.get().strip()
        if not ip_or_host:
            messagebox.showinfo("Введите IP", "Пожалуйста, введите IP-адрес или hostname.")
            return

        # Попробуем разрешить hostname в IP (если введено имя)
        try:
            ip_addr = socket.gethostbyname(ip_or_host)
        except Exception:
            messagebox.showerror("Ошибка", f"Не удалось резолвить {ip_or_host}")
            return

        ports_text = self.ports_entry.get().strip()
        ports = []
        if ports_text:
            try:
                ports = [int(p.strip()) for p in ports_text.split(",") if p.strip()]
            except Exception:
                messagebox.showerror("Ошибка", "Неверный формат портов. Ожидается CSV: 80,443,22")
                return

        do_scan = self.scan_var.get()

        # Запустить в отдельном потоке
        t = threading.Thread(target=self.lookup_worker, args=(ip_or_host, ip_addr, ports, do_scan), daemon=True)
        t.start()

    def append_output(self, text):
        # Вставляем в main thread правильно
        def inner():
            self.output.insert('end', text + "\n")
            self.output.see('end')
        self.output.after(0, inner)

    def lookup_worker(self, original_input, ip_addr, ports, do_scan):
        self.set_status("Выполняется запрос...")
        self.append_output(f"=== Обработка: {original_input} -> {ip_addr} ===")

        # GEO
        self.append_output("-> GEO: запрос ip-api.com ...")
        geo, err = geo_lookup(ip_addr)
        if err:
            self.append_output(f"   Ошибка GEO: {err}")
        else:
            self.append_output(f"   Страна: {geo.get('country', '—')}  Регион: {geo.get('regionName','—')}  Город: {geo.get('city','—')}")
            self.append_output(f"   Провайдер/ORG: {geo.get('isp','—')} / {geo.get('org','—')}")
            self.append_output(f"   Координаты: {geo.get('lat','—')},{geo.get('lon','—')}  Часовой пояс: {geo.get('timezone','—')}")

        # Reverse DNS
        self.append_output("-> Reverse DNS...")
        host, err = reverse_dns(ip_addr)
        if err:
            self.append_output(f"   {err}")
        else:
            self.append_output(f"   Hostname: {host}")

        # WHOIS (RDAP) через ipwhois (опционально)
        self.append_output("-> WHOIS/RDAP...")
        whois_data, err = whois_lookup(ip_addr)
        if err:
            self.append_output(f"   {err}")
        else:
            # Выводим кратко: название сети, роутер, роли
            net = whois_data.get('network', {}) if isinstance(whois_data, dict) else {}
            self.append_output(f"   Name: {net.get('name','—')}, Handle: {net.get('handle','—')}, Country: {net.get('country','—')}")

        # Port scan (опционально)
        if do_scan and ports:
            self.append_output("-> Порт-скан (быстрый, только указанные порты):")
            # предупреждение (последняя проверка)
            self.append_output("   (Проверяй только свои хосты или при наличии разрешения!)")
            scan_res = scan_ports(ip_addr, ports, timeout=0.6)
            for p in ports:
                state = scan_res.get(p, 'unknown')
                self.append_output(f"   {p}: {state}")
        else:
            self.append_output("-> Порт-скан пропущен (отключён или список портов пуст).")

        self.append_output("=== Готово ===")
        self.set_status("Готов")

def main():
    root = tk.Tk()
    app = IPInspectorApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
