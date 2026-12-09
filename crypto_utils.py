import hashlib
import json
import math
import secrets


def is_probable_prime(n: int, k: int = 40) -> bool:
    """
    Вероятностный тест простоты Миллера-Рабина.
    При k=40 вероятность ошибки составляет не более 4^(-40), что достаточно для криптографии.
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int = 256) -> int:
    """Генерирует криптографически стойкое простое число заданной битности."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def derive_secret_key(password: str, n: int) -> int:
    """
    Вычисляет закрытый ключ S на основе пароля пользователя в оперативной памяти.
    Гарантирует выполнение условия протокола: 1 < S < N и НОД(S, N) = 1.
    """
    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
    s = int(digest, 16) % (n - 2) + 2

    while math.gcd(s, n) != 1:
        s += 1
        if s >= n:
            s = 2
    return s


def send_json(sock, data: dict) -> None:
    """Отправляет JSON-сообщение с разделителем новой строки для корректной сборки TCP-пакетов."""
    payload = (json.dumps(data) + "\n").encode("utf-8")
    sock.sendall(payload)


def recv_json(sock_file) -> dict | None:
    """Читает одно JSON-сообщение из буферизованного сокета."""
    line = sock_file.readline()
    if not line:
        return None
    return json.loads(line.strip())


def short_num(num: int, length: int = 16) -> str:
    """Сокращает длинные числа для аккуратного вывода в консоль."""
    s = str(num)
    if len(s) <= length * 2:
        return s
    return f"{s[:length]}...{s[-length:]} ({len(s)} цифр)" 