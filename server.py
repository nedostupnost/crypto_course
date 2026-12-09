import json
import os
import secrets
import socket
import threading
from crypto_utils import generate_prime, recv_json, send_json, short_num

HOST = "127.0.0.1"
PORT = 9090
DB_FILE = "users_db.json"
PARAMS_FILE = "system_params.json"
ROUNDS = 5


class FiatShamirServer:
    def __init__(self):
        self.lock = threading.Lock()
        self.n, self.rounds = self._init_system_params()
        self.users = self._load_users()

    def _init_system_params(self) -> tuple[int, int]:
        """
        Загружает открытый модуль N из файла или генерирует новый.
        Простые множители p и q используются только для вычисления N и нигде не сохраняются.
        """
        if os.path.exists(PARAMS_FILE):
            with open(PARAMS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                print(f"[СЕРВЕР] Загружены системные параметры из {PARAMS_FILE}")
                return data["n"], data["rounds"]

        print("[СЕРВЕР] Генерация 256-битных простых чисел p и q...")
        p = generate_prime(256)
        q = generate_prime(256)
        while p == q:
            q = generate_prime(256)

        n = p * q
        del p, q

        with open(PARAMS_FILE, "w", encoding="utf-8") as f:
            json.dump({"n": n, "rounds": ROUNDS}, f, indent=2)

        print(f"[СЕРВЕР] Сгенерирован открытый модуль N = {short_num(n)}")
        return n, ROUNDS

    def _load_users(self) -> dict[str, int]:
        """Загружает базу открытых ключей (логин -> V) из JSON-файла."""
        if not os.path.exists(DB_FILE):
            return {}
        with open(DB_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_users(self) -> None:
        with open(DB_FILE, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)

    def handle_client(self, conn: socket.socket, addr: tuple) -> None:
        print(f"\n[ПОДКЛЮЧЕНИЕ] Клиент {addr}")
        sock_file = conn.makefile("r", encoding="utf-8")

        try:
            send_json(conn, {"n": self.n, "rounds": self.rounds})
            print(f"[СЕРВЕР -> {addr}] Отправлены открытые параметры (N, раундов={self.rounds})")

            while True:
                request = recv_json(sock_file)
                if not request:
                    break

                action = request.get("action")
                if action == "register":
                    self._handle_register(conn, request)
                elif action == "auth":
                    self._handle_auth(conn, sock_file, request)
                elif action == "exit":
                    break
        except Exception as e:
            print(f"[ОШИБКА] Клиент {addr}: {e}")
        finally:
            sock_file.close()
            conn.close()
            print(f"[ОТКЛЮЧЕНИЕ] Клиент {addr}")

    def _handle_register(self, conn: socket.socket, request: dict) -> None:
        login = request.get("login", "").strip()
        v = request.get("v")

        if not login or not isinstance(v, int) or not (1 < v < self.n):
            send_json(conn, {"status": "error", "message": "Некорректные данные регистрации."})
            return

        with self.lock:
            if login in self.users:
                send_json(conn, {"status": "error", "message": "Логин уже занят."})
                return
            self.users[login] = v
            self._save_users()

        print(f"[РЕГИСТРАЦИЯ] Пользователь '{login}' добавлен. Открытый ключ V = {short_num(v)}")
        send_json(conn, {"status": "ok", "message": "Регистрация успешно завершена."})

    def _handle_auth(self, conn: socket.socket, sock_file, request: dict) -> None:
        login = request.get("login", "").strip()
        with self.lock:
            v = self.users.get(login)

        if v is None:
            print(f"[АВТОРИЗАЦИЯ] Отказ: логин '{login}' не найден.")
            send_json(conn, {"status": "error", "message": "Пользователь не найден."})
            return

        print(f"\n[АВТОРИЗАЦИЯ] Начало протокола Фиата-Шамира для '{login}'")
        print(f"  Открытый ключ V = {short_num(v)}")
        send_json(conn, {"status": "start"})

        for round_num in range(1, self.rounds + 1):
            commit_msg = recv_json(sock_file)
            if not commit_msg or "x" not in commit_msg:
                return
            x = commit_msg["x"]

            if x % self.n == 0:
                print(f"  [Раунд {round_num}] ОШИБКА: получено x ≡ 0 (mod N)!")
                send_json(conn, {"status": "fail", "message": "Недопустимое значение x."})
                return

            e = secrets.randbelow(2)
            print(f"  [Раунд {round_num}/{self.rounds}] Получено x = {short_num(x, 8)} | Отправлен вызов e = {e}")
            send_json(conn, {"e": e})

            resp_msg = recv_json(sock_file)
            if not resp_msg or "y" not in resp_msg:
                return
            y = resp_msg["y"]

            lhs = pow(y, 2, self.n)
            rhs = (x * pow(v, e, self.n)) % self.n
            is_valid = (y % self.n != 0) and (lhs == rhs)

            print(f"  [Раунд {round_num}/{self.rounds}] Получено y = {short_num(y, 8)}")
            print(f"    Проверка y^2 mod N == (x * V^e) mod N -> {'УСПЕХ' if is_valid else 'ПРОВАЛ'}")

            if not is_valid:
                send_json(conn, {"round_ok": False, "status": "fail", "message": f"Ошибка проверки в раунде {round_num}."})
                print(f"[АВТОРИЗАЦИЯ] Пользователю '{login}' ОТКАЗАНО в доступе.")
                return

            send_json(conn, {"round_ok": True})

        send_json(conn, {"status": "authenticated", "message": f"Добро пожаловать, {login}!"})
        print(f"[АВТОРИЗАЦИЯ] Пользователь '{login}' УСПЕШНО прошёл все {self.rounds} раундов!")

    def start(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_sock.bind((HOST, PORT))
            server_sock.listen()
            print(f"[СЕРВЕР] Запущен на {HOST}:{PORT}. Ожидание подключений...")

            while True:
                conn, addr = server_sock.accept()
                threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    FiatShamirServer().start() 