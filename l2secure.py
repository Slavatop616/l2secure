import os, fcntl, struct, subprocess, threading, hashlib, uuid, cmd, sys
from crypto_engine import CryptoEngine
from network_manager import NetworkManager

TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454ca, 0x0002, 0x1000

class SecureSwitch(cmd.Cmd):
    intro = '=== L2 SECURE SWITCH ===\nКоманды: show, add, del, connect, raw, status, exit'
    prompt = '(l2) '

    def __init__(self, iface):
        super().__init__()
        self.crypto = CryptoEngine()
        # Генерируем начальный UID
        self.my_uids = {"default": os.urandom(6).hex()}
        self.net = NetworkManager(iface, self.packet_handler)
        self.sessions = {}
        self.pending_keys = {}
        self.net.start_sniffing()
        print(f"[*] Node UP. Interface: {iface}")
        self.do_show("")

    # --- Управление сессиями и TAP ---

    def _create_tap(self, name):
        try:
            fd = os.open("/dev/net/tun", os.O_RDWR)
            ifr = struct.pack("16sH", name.encode(), IFF_TAP | IFF_NO_PI)
            fcntl.ioctl(fd, TUNSETIFF, ifr)
            # Отключаем ARP, чтобы упростить L2 взаимодействие
            subprocess.run(["ip", "link", "set", name, "up", "arp", "off"], check=True)
            return fd
        except Exception as e:
            print(f"[-] Ошибка TAP {name}: {e}")
            return None

    def _tap_worker(self, fp):
        s = self.sessions[fp]
        while self.net.running:
            try:
                data = os.read(s['fd'], 2048)
                enc = self.crypto.encrypt(s['key'], data)
                self.net.send_packet(b'\x03', fp + enc)
            except: break

    # --- Обработка протокола ---

    def packet_handler(self, p_type, payload):
        if p_type == b'\x01': # Request
            received_hmac, peer_pub = payload[:32], payload[32:]
            for name, uid in self.my_uids.items():
                if self.crypto.calc_hmac(uid, peer_pub) == received_hmac:
                    my_priv, my_pub = self.crypto.generate_key_pair()
                    s_key = self.crypto.get_shared_key(my_priv, peer_pub)
                    fp = self.crypto.get_session_id(my_pub, peer_pub)
                    self._setup_session(fp, s_key)
                    self.net.send_packet(b'\x02', self.crypto.calc_hmac(uid, my_pub) + my_pub)
                    break

        elif p_type == b'\x02': # Response
            r_hmac, peer_pub = payload[:32], payload[32:]
            if self.pending_keys:
                # Берем последний созданный ключ
                my_pub = list(self.pending_keys.keys())[-1]
                my_priv = self.pending_keys.pop(my_pub)
                s_key = self.crypto.get_shared_key(my_priv, peer_pub)
                fp = self.crypto.get_session_id(my_pub, peer_pub)
                self._setup_session(fp, s_key)

        elif p_type == b'\x03': # Data
            fp, data = payload[:8], payload[8:]
            if fp in self.sessions:
                try:
                    dec = self.crypto.decrypt(self.sessions[fp]['key'], data)
                    # Если пакет начинается с метки RAW, выводим в консоль
                    if dec.startswith(b"RAW:"):
                        print(f"\n[RAW MSG from {fp.hex()[:4]}]: {dec[4:].decode(errors='ignore')}")
                        print(self.prompt, end="", flush=True)
                    else:
                        # Иначе кидаем в TAP (для системного трафика)
                        os.write(self.sessions[fp]['fd'], dec)
                except: pass

    def _setup_session(self, fp, key):
        if fp not in self.sessions:
            name = f"l2s_{fp.hex()[:4]}"
            fd = self._create_tap(name)
            self.sessions[fp] = {'key': key, 'fd': fd, 'name': name}
            threading.Thread(target=self._tap_worker, args=(fp,), daemon=True).start()
            print(f"\n[+] Соединение! Интерфейс: {name} (FP: {fp.hex()[:8]})")
            print(self.prompt, end="", flush=True)

    # --- Новые команды пользователя ---

    def do_show(self, arg):
        """Показать текущие UID (личности): show"""
        print("\n--- ВАШИ UID (ЛИЧНОСТИ) ---")
        for name, val in self.my_uids.items():
            print(f" Имя: {name:<10} | UID: {val}")
        print("-" * 30)

    def do_add(self, arg):
        """Создать новый случайный UID: add <имя>"""
        if not arg:
            print("[-] Укажите имя личности (например: add work)")
            return
        new_uid = os.urandom(6).hex()
        self.my_uids[arg] = new_uid
        print(f"[+] Личность '{arg}' создана. UID: {new_uid}")

    def do_del(self, arg):
        """Удалить личность: del <имя>"""
        if arg in self.my_uids:
            if arg == "default" and len(self.my_uids) == 1:
                print("[-] Нельзя удалить последнюю личность")
                return
            del self.my_uids[arg]
            print(f"[+] Личность '{arg}' удалена")
        else:
            print("[-] Имя не найдено")

    def do_raw(self, arg):
        """Отправить сырую строку в туннель: raw <fp_prefix> <message>"""
        try:
            prefix, msg = arg.split(maxsplit=1)
            # Ищем сессию по префиксу Fingerprint (например, первым 4 символам)
            target_fp = None
            for fp in self.sessions:
                if fp.hex().startswith(prefix):
                    target_fp = fp
                    break
            
            if target_fp:
                # Добавляем префикс RAW:, чтобы приемник понял, что это текст, а не сетевой пакет
                payload = b"RAW:" + msg.encode()
                enc = self.crypto.encrypt(self.sessions[target_fp]['key'], payload)
                self.net.send_packet(b'\x03', target_fp + enc)
                print(f"[>] Отправлено в {prefix}...")
            else:
                print("[-] Сессия с таким префиксом не найдена")
        except:
            print("[-] Использование: raw <fp_prefix> <сообщение>")

    def do_status(self, arg):
        """Показать активные туннели"""
        print("\n--- АКТИВНЫЕ ТУННЕЛИ ---")
        for fp, s in self.sessions.items():
            print(f" Интерфейс: {s['name']} | FP: {fp.hex()}")
        print("")

    def do_connect(self, arg):
        """Подключиться к удаленному UID: connect <uid>"""
        if not arg: return
        my_priv, my_pub = self.crypto.generate_key_pair()
        self.pending_keys[my_pub] = my_priv
        self.net.send_packet(b'\x01', self.crypto.calc_hmac(arg, my_pub) + my_pub)
        print("[*] Запрос отправлен...")

    def do_exit(self, arg):
        self.net.running = False
        return True

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: sudo python3 main.py <iface>")
        sys.exit(1)
    SecureSwitch(sys.argv[1]).cmdloop()
