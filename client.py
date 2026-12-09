import getpass
import secrets
import socket
from crypto_utils import derive_secret_key, recv_json, send_json, short_num

HOST = "127.0.0.1"
PORT = 9090


def register_user(sock, sock_file, n: int) -> None:
    print("\n--- РЕГИСТРАЦИЯ ---")
    login = input("Введите логин: ").strip()
    password = getpass.getpass("Введите секретную фразу (не отображается): ")

    s = derive_secret_key(password, n)
    v = pow(s, 2, n)

    print(f"[КЛИЕНТ] Вычислен закрытый ключ S (в ОЗУ) = {short_num(s, 8)}")
    print(f"[КЛИЕНТ] Вычислен открытый ключ V = S^2 mod N = {short_num(v, 8)}")
    print("[КЛИЕНТ] Отправка (логин, V) на сервер...")

    del s, password

    send_json(sock, {"action": "register", "login": login, "v": v})
    response = recv_json(sock_file)
    print(f"[СЕРВЕР] {response.get('message')}")


def authenticate_user(sock, sock_file, n: int, rounds: int) -> None:
    print("\n--- АВТОРИЗАЦИЯ ПО ПРОТОКОЛУ ФИАТА-ШАМИРА ---")
    login = input("Введите логин: ").strip()
    password = getpass.getpass("Введите секретную фразу (не отображается): ")

    s = derive_secret_key(password, n)
    del password

    send_json(sock, {"action": "auth", "login": login})
    init_resp = recv_json(sock_file)

    if init_resp.get("status") != "start":
        print(f"[СЕРВЕР] Ошибка: {init_resp.get('message')}")
        del s
        return

    for round_num in range(1, rounds + 1):
        r = secrets.randbelow(n - 1) + 1
        x = pow(r, 2, n)

        print(f"\n  [Раунд {round_num}/{rounds}]")
        print(f"    1. Сгенерировано случайное r = {short_num(r, 8)}")
        print(f"    2. Вычислено и отправлено x = r^2 mod N = {short_num(x, 8)}")
        send_json(sock, {"x": x})

        challenge = recv_json(sock_file)
        if "e" not in challenge:
            print(f"[СЕРВЕР] Протокол прерван: {challenge.get('message')}")
            del s
            return

        e = challenge["e"]
        print(f"    3. Получен вызов от сервера: e = {e}")

        if e == 0:
            y = r
            formula = "y = r"
        else:
            y = (r * s) % n
            formula = "y = (r * S) mod N"

        print(f"    4. Отправлен ответ ({formula}): y = {short_num(y, 8)}")
        send_json(sock, {"y": y})

        round_result = recv_json(sock_file)
        if not round_result.get("round_ok"):
            print(f"\n[РЕЗУЛЬТАТ] ОТКАЗ В ДОСТУПЕ: {round_result.get('message')}")
            del s
            return
        print("    5. Раунд успешно пройден!")

    final_resp = recv_json(sock_file)
    del s
    print(f"\n[РЕЗУЛЬТАТ] {final_resp.get('message')}")


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.connect((HOST, PORT))
        except ConnectionRefusedError:
            print("Не удалось подключиться к серверу. Сначала запустите server.py.")
            return

        sock_file = sock.makefile("r", encoding="utf-8")

        params = recv_json(sock_file)
        n = params["n"]
        rounds = params["rounds"]

        print("=== Клиент протокола Фиата-Шамира ===")
        print(f"Получены открытые параметры от сервера:")
        print(f"  Модуль N = {short_num(n)}")
        print(f"  Количество раундов t = {rounds}")

        while True:
            print("\nВыберите действие:")
            print("1. Регистрация нового пользователя")
            print("2. Авторизация (вход)")
            print("3. Выход")
            choice = input("> ").strip()

            if choice == "1":
                register_user(sock, sock_file, n)
            elif choice == "2":
                authenticate_user(sock, sock_file, n, rounds)
            elif choice == "3":
                send_json(sock, {"action": "exit"})
                break
            else:
                print("Неверный выбор.")


if __name__ == "__main__":
    main() 